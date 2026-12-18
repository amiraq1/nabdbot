-- Outbox direct-access hardening:
--   1. Revoke direct UPDATE and DELETE on public.outbox from nabdbot_app,
--      nabdbot_worker, nabdbot_audit, nabdbot_admin, and PUBLIC while keeping
--      SELECT and INSERT as needed under FORCE ROW LEVEL SECURITY.
--   2. Convert claim_outbox() and complete_outbox() to SECURITY DEFINER owned by
--      nabdbot_owner with pinned search_path, EXECUTE restricted to nabdbot_worker,
--      and explicit session_user role membership verification.
-- Executed under nabdbot_owner so function ownership stays with the table owner
-- under FORCE ROW LEVEL SECURITY.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Revoke direct UPDATE and DELETE on public.outbox
-- ---------------------------------------------------------------------------
-- Keep existing SELECT/INSERT grants for nabdbot_app and nabdbot_worker (under
-- FORCE RLS) so app can enqueue/inspect and worker can inspect, while forcing
-- all lease claims, retries, and completions through SECURITY DEFINER functions.
REVOKE UPDATE, DELETE ON TABLE public.outbox
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- ---------------------------------------------------------------------------
-- 2. Harden claim_outbox() and complete_outbox() as SECURITY DEFINER owned by
--    nabdbot_owner, pinned search_path, EXECUTE worker only, session_user check
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.claim_outbox(
    p_limit INTEGER DEFAULT 10,
    p_lease_seconds INTEGER DEFAULT 60,
    p_lease_owner TEXT DEFAULT NULL
)
RETURNS TABLE (
    id BIGINT,
    user_id UUID,
    run_id UUID,
    topic TEXT,
    payload JSONB,
    status TEXT,
    attempts INTEGER,
    available_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ,
    lease_owner TEXT,
    lease_token UUID,
    lease_expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_user_id UUID;
    v_lease_owner TEXT;
    v_lease_expires TIMESTAMPTZ;
    v_row RECORD;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE') THEN
        RAISE EXCEPTION 'claim_outbox fail-closed: restricted to nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
        RAISE EXCEPTION 'claim_outbox limit must be between 1 and 100'
            USING ERRCODE = '22023';
    END IF;

    IF p_lease_seconds IS NULL OR p_lease_seconds < 1 OR p_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'claim_outbox lease_seconds must be between 1 and 3600'
            USING ERRCODE = '22023';
    END IF;

    v_user_id := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RETURN;
    END IF;

    v_lease_owner := COALESCE(
        NULLIF(trim(p_lease_owner), ''),
        NULLIF(pg_catalog.current_setting('app.outbox_lease_owner', true), ''),
        session_user || ':' || pg_catalog.pg_backend_pid()::TEXT
    );
    v_lease_expires := v_now + pg_catalog.make_interval(secs => p_lease_seconds);

    FOR v_row IN
        WITH claimable AS (
            SELECT o.id
            FROM public.outbox AS o
            WHERE o.user_id = v_user_id
              AND o.status = 'pending'
              AND o.available_at <= v_now
              AND (o.lease_expires_at IS NULL OR o.lease_expires_at <= v_now)
            ORDER BY o.available_at ASC, o.id ASC
            LIMIT p_limit
            FOR UPDATE SKIP LOCKED
        )
        UPDATE public.outbox AS o
        SET attempts = o.attempts + 1,
            available_at = v_lease_expires,
            lease_owner = v_lease_owner,
            lease_token = pg_catalog.gen_random_uuid(),
            lease_expires_at = v_lease_expires
        FROM claimable AS c
        WHERE o.id = c.id
        RETURNING
            o.id,
            o.user_id,
            o.run_id,
            o.topic,
            o.payload,
            o.status,
            o.attempts,
            o.available_at,
            o.created_at,
            o.lease_owner,
            o.lease_token,
            o.lease_expires_at
    LOOP
        PERFORM pg_catalog.set_config(
            'app.outbox_tx_lease_' || v_row.id::TEXT,
            v_row.lease_token::TEXT || '|' || v_row.lease_owner,
            true
        );

        id := v_row.id;
        user_id := v_row.user_id;
        run_id := v_row.run_id;
        topic := v_row.topic;
        payload := v_row.payload;
        status := v_row.status;
        attempts := v_row.attempts;
        available_at := v_row.available_at;
        created_at := v_row.created_at;
        lease_owner := v_row.lease_owner;
        lease_token := v_row.lease_token;
        lease_expires_at := v_row.lease_expires_at;
        RETURN NEXT;
    END LOOP;
END;
$$;

ALTER FUNCTION public.claim_outbox(INTEGER, INTEGER, TEXT)
    OWNER TO nabdbot_owner;

CREATE OR REPLACE FUNCTION public.complete_outbox(
    p_outbox_id BIGINT,
    p_status TEXT,
    p_retry_delay_seconds INTEGER DEFAULT 30,
    p_lease_owner TEXT DEFAULT NULL,
    p_lease_token UUID DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_user_id UUID;
    v_next_available TIMESTAMPTZ;
    v_current_status TEXT;
    v_eff_owner TEXT;
    v_eff_token UUID;
    v_tx_lease TEXT;
    v_sep_pos INTEGER;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE') THEN
        RAISE EXCEPTION 'complete_outbox fail-closed: restricted to nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;

    IF p_outbox_id IS NULL THEN
        RETURN false;
    END IF;

    IF p_status IS NULL OR p_status NOT IN ('delivered', 'failed', 'pending') THEN
        RAISE EXCEPTION 'invalid outbox completion status: %', COALESCE(p_status, '<null>')
            USING ERRCODE = '23514';
    END IF;

    IF p_retry_delay_seconds IS NULL OR p_retry_delay_seconds < 0 OR p_retry_delay_seconds > 86400 THEN
        RAISE EXCEPTION 'retry_delay_seconds must be between 0 and 86400'
            USING ERRCODE = '22023';
    END IF;

    v_user_id := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RETURN false;
    END IF;

    SELECT o.status
    INTO v_current_status
    FROM public.outbox AS o
    WHERE o.id = p_outbox_id
      AND o.user_id = v_user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF v_current_status IN ('delivered', 'failed') THEN
        RAISE EXCEPTION 'outbox terminal state % cannot transition to %', v_current_status, p_status
            USING ERRCODE = '23514';
    END IF;

    IF p_lease_owner IS NOT NULL OR p_lease_token IS NOT NULL THEN
        IF p_lease_owner IS NULL OR length(trim(p_lease_owner)) = 0 OR p_lease_token IS NULL THEN
            RETURN false;
        END IF;
        v_eff_owner := trim(p_lease_owner);
        v_eff_token := p_lease_token;
    ELSE
        v_tx_lease := NULLIF(pg_catalog.current_setting('app.outbox_tx_lease_' || p_outbox_id::TEXT, true), '');
        IF v_tx_lease IS NULL THEN
            RETURN false;
        END IF;
        v_sep_pos := pg_catalog.strpos(v_tx_lease, '|');
        IF v_sep_pos <> 37 THEN
            RETURN false;
        END IF;
        v_eff_token := pg_catalog.substr(v_tx_lease, 1, 36)::UUID;
        v_eff_owner := pg_catalog.substr(v_tx_lease, 38);
    END IF;

    v_next_available := CASE
        WHEN p_status = 'pending' THEN v_now + pg_catalog.make_interval(secs => p_retry_delay_seconds)
        ELSE v_now
    END;

    UPDATE public.outbox AS o
    SET status = p_status,
        available_at = v_next_available,
        lease_owner = NULL,
        lease_token = NULL,
        lease_expires_at = NULL,
        completed_at = CASE WHEN p_status IN ('delivered', 'failed') THEN v_now ELSE NULL END
    WHERE o.id = p_outbox_id
      AND o.user_id = v_user_id
      AND o.status = 'pending'
      AND o.lease_owner = v_eff_owner
      AND o.lease_token = v_eff_token
      AND o.lease_expires_at > v_now;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    PERFORM pg_catalog.set_config('app.outbox_tx_lease_' || p_outbox_id::TEXT, '', true);
    RETURN true;
END;
$$;

ALTER FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER, TEXT, UUID)
    OWNER TO nabdbot_owner;

REVOKE ALL ON FUNCTION public.claim_outbox(INTEGER, INTEGER, TEXT)
    FROM PUBLIC, nabdbot_app, nabdbot_audit, nabdbot_admin;
REVOKE ALL ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER, TEXT, UUID)
    FROM PUBLIC, nabdbot_app, nabdbot_audit, nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.claim_outbox(INTEGER, INTEGER, TEXT)
    TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER, TEXT, UUID)
    TO nabdbot_worker;

COMMIT;
