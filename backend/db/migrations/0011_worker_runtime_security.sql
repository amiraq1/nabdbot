-- Narrow worker runtime security additions.
-- Reproduce the canonical audit chain functions from 0007, changing only role authorization.
-- Worker authorization remains context-bound; direct audit table writes stay revoked.
BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- The baseline grant is broader than the worker runtime needs; state changes
-- must go through finalize_worker_run with its role and tenant checks.
REVOKE UPDATE ON TABLE public.agent_runs FROM nabdbot_worker;

-- The worker needs a bounded dispatch list before it knows the tenant context
-- required by claim_outbox(). It receives UUIDs only, never outbox data.
-- This narrowly scoped owner policy becomes visible only inside the definer
-- function while session_user is a member of nabdbot_worker.
DROP POLICY IF EXISTS outbox_worker_discovery_owner_select ON public.outbox;
CREATE POLICY outbox_worker_discovery_owner_select
    ON public.outbox
    FOR SELECT
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.worker_tenant_discovery', true) = 'true'
        AND pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE')
    );

CREATE OR REPLACE FUNCTION public.discover_outbox_tenants(p_limit INTEGER DEFAULT 50)
RETURNS TABLE (user_id UUID)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE') THEN
        RAISE EXCEPTION 'discover_outbox_tenants fail-closed: restricted to nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 100 THEN
        RAISE EXCEPTION 'discover_outbox_tenants limit must be between 1 and 100'
            USING ERRCODE = '22023';
    END IF;

    PERFORM pg_catalog.set_config('app.worker_tenant_discovery', 'true', true);
    RETURN QUERY
    SELECT DISTINCT o.user_id
    FROM public.outbox AS o
    WHERE o.status = 'pending'
      AND o.available_at <= pg_catalog.clock_timestamp()
      AND (o.lease_expires_at IS NULL OR o.lease_expires_at <= pg_catalog.clock_timestamp())
    ORDER BY o.user_id
    LIMIT p_limit;
END;
$$;

ALTER FUNCTION public.discover_outbox_tenants(INTEGER) OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.discover_outbox_tenants(INTEGER)
    FROM PUBLIC, nabdbot_app, nabdbot_audit, nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.discover_outbox_tenants(INTEGER) TO nabdbot_worker;

-- Audit writes remain function-only: worker has no direct table/sequence privileges.
CREATE OR REPLACE FUNCTION public.record_audit_intent(
    p_correlation_id UUID,
    p_actor_type TEXT,
    p_action TEXT,
    p_resource_type TEXT,
    p_resource_id TEXT DEFAULT NULL,
    p_run_id UUID DEFAULT NULL,
    p_action_id UUID DEFAULT NULL,
    p_idempotency_key TEXT DEFAULT NULL,
    p_metadata JSONB DEFAULT '{}'::jsonb,
    p_request_id TEXT DEFAULT NULL
)
RETURNS TABLE (
    audit_id BIGINT,
    correlation_id UUID,
    sequence BIGINT,
    prev_hash CHAR(64),
    entry_hash CHAR(64),
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_user_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_last_seq BIGINT;
    v_last_hash CHAR(64);
    v_cp_seq BIGINT;
    v_cp_hash CHAR(64);
    v_next_seq BIGINT;
    v_prev_hash CHAR(64);
    v_entry_hash CHAR(64);
    v_metadata JSONB := COALESCE(p_metadata, '{}'::jsonb);
    v_inserted_id BIGINT;
    v_inserted_corr UUID;
    v_inserted_seq BIGINT;
    v_inserted_prev CHAR(64);
    v_inserted_entry CHAR(64);
    v_inserted_at TIMESTAMPTZ;
BEGIN
    IF NOT (pg_catalog.pg_has_role(session_user, 'nabdbot_app', 'USAGE')
        OR pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE')) THEN
        RAISE EXCEPTION 'audit intent fail-closed: restricted to nabdbot_app or nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;

    v_user_id := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'audit intent fail-closed: missing app.current_user_id'
            USING ERRCODE = '42501';
    END IF;

    IF p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'audit intent fail-closed: correlation_id is required'
            USING ERRCODE = '23514';
    END IF;

    IF p_actor_type IS NULL OR p_actor_type NOT IN ('user', 'worker', 'system') THEN
        RAISE EXCEPTION 'audit intent fail-closed: invalid actor_type %', COALESCE(p_actor_type, '<null>')
            USING ERRCODE = '23514';
    END IF;

    IF p_action IS NULL OR length(trim(p_action)) = 0 THEN
        RAISE EXCEPTION 'audit intent fail-closed: action must be non-empty'
            USING ERRCODE = '23514';
    END IF;

    IF p_resource_type IS NULL OR length(trim(p_resource_type)) = 0 THEN
        RAISE EXCEPTION 'audit intent fail-closed: resource_type must be non-empty'
            USING ERRCODE = '23514';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('audit_chain:' || v_user_id::TEXT, 0)
    );

    SELECT a.sequence, a.entry_hash
    INTO v_last_seq, v_last_hash
    FROM public.audit_log AS a
    WHERE a.user_id = v_user_id
      AND a.sequence IS NOT NULL
    ORDER BY a.sequence DESC
    LIMIT 1;

    IF NOT FOUND THEN
        SELECT cp.up_to_sequence, cp.entry_hash
        INTO v_cp_seq, v_cp_hash
        FROM public.audit_checkpoints AS cp
        WHERE cp.chain_id = v_user_id
          AND cp.user_id = v_user_id
        ORDER BY cp.up_to_sequence DESC
        LIMIT 1;

        IF FOUND THEN
            v_next_seq := v_cp_seq + 1;
            v_prev_hash := v_cp_hash;
        ELSE
            v_next_seq := 1;
            v_prev_hash := pg_catalog.repeat('0', 64)::CHAR(64);
        END IF;
    ELSE
        v_next_seq := v_last_seq + 1;
        v_prev_hash := v_last_hash;
    END IF;

    v_entry_hash := public.compute_audit_entry_hash(
        v_prev_hash::TEXT,
        v_next_seq,
        v_user_id,
        p_correlation_id,
        p_actor_type,
        'intent',
        p_action,
        p_resource_type,
        p_resource_id,
        p_run_id,
        p_action_id,
        p_idempotency_key,
        'pending',
        v_metadata,
        p_request_id,
        v_now
    );

    INSERT INTO public.audit_log (
        user_id,
        chain_id,
        correlation_id,
        actor_type,
        phase,
        action,
        resource_type,
        resource_id,
        run_id,
        action_id,
        idempotency_key,
        outcome,
        metadata,
        request_id,
        sequence,
        prev_hash,
        entry_hash,
        anonymized,
        created_at
    )
    VALUES (
        v_user_id,
        v_user_id,
        p_correlation_id,
        p_actor_type,
        'intent',
        p_action,
        p_resource_type,
        p_resource_id,
        p_run_id,
        p_action_id,
        p_idempotency_key,
        'pending',
        v_metadata,
        p_request_id,
        v_next_seq,
        v_prev_hash,
        v_entry_hash,
        false,
        v_now
    )
    RETURNING
        id,
        correlation_id,
        sequence,
        prev_hash,
        entry_hash,
        created_at
    INTO
        v_inserted_id,
        v_inserted_corr,
        v_inserted_seq,
        v_inserted_prev,
        v_inserted_entry,
        v_inserted_at;

    RETURN QUERY SELECT
        v_inserted_id,
        v_inserted_corr,
        v_inserted_seq,
        v_inserted_prev,
        v_inserted_entry,
        v_inserted_at;
END;
$$;

ALTER FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    OWNER TO nabdbot_owner;

CREATE OR REPLACE FUNCTION public.record_audit_outcome(
    p_correlation_id UUID,
    p_outcome TEXT,
    p_phase TEXT DEFAULT 'outcome',
    p_actor_type TEXT DEFAULT 'worker',
    p_action TEXT DEFAULT NULL,
    p_resource_type TEXT DEFAULT NULL,
    p_resource_id TEXT DEFAULT NULL,
    p_run_id UUID DEFAULT NULL,
    p_action_id UUID DEFAULT NULL,
    p_idempotency_key TEXT DEFAULT NULL,
    p_metadata JSONB DEFAULT '{}'::jsonb,
    p_request_id TEXT DEFAULT NULL
)
RETURNS TABLE (
    audit_id BIGINT,
    correlation_id UUID,
    phase TEXT,
    outcome TEXT,
    sequence BIGINT,
    prev_hash CHAR(64),
    entry_hash CHAR(64),
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_user_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_intent RECORD;
    v_action TEXT;
    v_resource_type TEXT;
    v_resource_id TEXT;
    v_run_id UUID;
    v_action_id UUID;
    v_idempotency_key TEXT;
    v_request_id TEXT;
    v_last_seq BIGINT;
    v_last_hash CHAR(64);
    v_cp_seq BIGINT;
    v_cp_hash CHAR(64);
    v_next_seq BIGINT;
    v_prev_hash CHAR(64);
    v_entry_hash CHAR(64);
    v_metadata JSONB := COALESCE(p_metadata, '{}'::jsonb);
    v_inserted_id BIGINT;
    v_inserted_corr UUID;
    v_inserted_phase TEXT;
    v_inserted_outcome TEXT;
    v_inserted_seq BIGINT;
    v_inserted_prev CHAR(64);
    v_inserted_entry CHAR(64);
    v_inserted_at TIMESTAMPTZ;
BEGIN
    IF NOT (pg_catalog.pg_has_role(session_user, 'nabdbot_app', 'USAGE')
        OR pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE')) THEN
        RAISE EXCEPTION 'audit outcome fail-closed: restricted to nabdbot_app or nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;

    v_user_id := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RAISE EXCEPTION 'audit outcome fail-closed: missing app.current_user_id'
            USING ERRCODE = '42501';
    END IF;

    IF p_correlation_id IS NULL THEN
        RAISE EXCEPTION 'audit outcome fail-closed: correlation_id is required'
            USING ERRCODE = '23514';
    END IF;

    IF p_phase IS NULL OR p_phase NOT IN ('outcome', 'unresolved') THEN
        RAISE EXCEPTION 'audit outcome fail-closed: invalid phase %', COALESCE(p_phase, '<null>')
            USING ERRCODE = '23514';
    END IF;

    IF p_outcome IS NULL OR p_outcome NOT IN ('success', 'denied', 'error', 'unresolved') THEN
        RAISE EXCEPTION 'audit outcome fail-closed: invalid outcome %', COALESCE(p_outcome, '<null>')
            USING ERRCODE = '23514';
    END IF;

    IF p_phase = 'unresolved' AND p_outcome <> 'unresolved' THEN
        RAISE EXCEPTION 'audit outcome fail-closed: phase=unresolved requires outcome=unresolved'
            USING ERRCODE = '23514';
    END IF;

    IF p_actor_type IS NULL OR p_actor_type NOT IN ('user', 'worker', 'system') THEN
        RAISE EXCEPTION 'audit outcome fail-closed: invalid actor_type %', COALESCE(p_actor_type, '<null>')
            USING ERRCODE = '23514';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('audit_chain:' || v_user_id::TEXT, 0)
    );

    SELECT
        a.action,
        a.resource_type,
        a.resource_id,
        a.run_id,
        a.action_id,
        a.idempotency_key,
        a.request_id
    INTO v_intent
    FROM public.audit_log AS a
    WHERE a.user_id = v_user_id
      AND a.correlation_id = p_correlation_id
      AND a.phase = 'intent'
    LIMIT 1;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit outcome fail-closed: matching intent not found for correlation_id %', p_correlation_id
            USING ERRCODE = '23503';
    END IF;

    v_action := COALESCE(NULLIF(trim(p_action), ''), v_intent.action);
    v_resource_type := COALESCE(NULLIF(trim(p_resource_type), ''), v_intent.resource_type);
    v_resource_id := COALESCE(p_resource_id, v_intent.resource_id);
    v_run_id := COALESCE(p_run_id, v_intent.run_id);
    v_action_id := COALESCE(p_action_id, v_intent.action_id);
    v_idempotency_key := COALESCE(p_idempotency_key, v_intent.idempotency_key);
    v_request_id := COALESCE(p_request_id, v_intent.request_id);

    SELECT a.sequence, a.entry_hash
    INTO v_last_seq, v_last_hash
    FROM public.audit_log AS a
    WHERE a.user_id = v_user_id
      AND a.sequence IS NOT NULL
    ORDER BY a.sequence DESC
    LIMIT 1;

    IF NOT FOUND THEN
        SELECT cp.up_to_sequence, cp.entry_hash
        INTO v_cp_seq, v_cp_hash
        FROM public.audit_checkpoints AS cp
        WHERE cp.chain_id = v_user_id
          AND cp.user_id = v_user_id
        ORDER BY cp.up_to_sequence DESC
        LIMIT 1;

        IF FOUND THEN
            v_next_seq := v_cp_seq + 1;
            v_prev_hash := v_cp_hash;
        ELSE
            v_next_seq := 1;
            v_prev_hash := pg_catalog.repeat('0', 64)::CHAR(64);
        END IF;
    ELSE
        v_next_seq := v_last_seq + 1;
        v_prev_hash := v_last_hash;
    END IF;

    v_entry_hash := public.compute_audit_entry_hash(
        v_prev_hash::TEXT,
        v_next_seq,
        v_user_id,
        p_correlation_id,
        p_actor_type,
        p_phase,
        v_action,
        v_resource_type,
        v_resource_id,
        v_run_id,
        v_action_id,
        v_idempotency_key,
        p_outcome,
        v_metadata,
        v_request_id,
        v_now
    );

    INSERT INTO public.audit_log (
        user_id,
        chain_id,
        correlation_id,
        actor_type,
        phase,
        action,
        resource_type,
        resource_id,
        run_id,
        action_id,
        idempotency_key,
        outcome,
        metadata,
        request_id,
        sequence,
        prev_hash,
        entry_hash,
        anonymized,
        created_at
    )
    VALUES (
        v_user_id,
        v_user_id,
        p_correlation_id,
        p_actor_type,
        p_phase,
        v_action,
        v_resource_type,
        v_resource_id,
        v_run_id,
        v_action_id,
        v_idempotency_key,
        p_outcome,
        v_metadata,
        v_request_id,
        v_next_seq,
        v_prev_hash,
        v_entry_hash,
        false,
        v_now
    )
    RETURNING
        id,
        correlation_id,
        phase,
        outcome,
        sequence,
        prev_hash,
        entry_hash,
        created_at
    INTO
        v_inserted_id,
        v_inserted_corr,
        v_inserted_phase,
        v_inserted_outcome,
        v_inserted_seq,
        v_inserted_prev,
        v_inserted_entry,
        v_inserted_at;

    RETURN QUERY SELECT
        v_inserted_id,
        v_inserted_corr,
        v_inserted_phase,
        v_inserted_outcome,
        v_inserted_seq,
        v_inserted_prev,
        v_inserted_entry,
        v_inserted_at;
END;
$$;

ALTER FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    OWNER TO nabdbot_owner;

REVOKE ALL ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;
REVOKE ALL ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    TO nabdbot_app, nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT)
    TO nabdbot_app, nabdbot_worker;

-- Worker run transitions are exposed through one bounded function rather than
-- granting direct UPDATE on agent_runs. FORCE RLS still binds it to the tenant.
CREATE OR REPLACE FUNCTION public.finalize_worker_run(
    p_run_id UUID,
    p_status TEXT,
    p_error_code TEXT,
    p_event_type TEXT,
    p_event_payload JSONB
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_user UUID := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    v_updated_id UUID;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'USAGE') THEN
        RAISE EXCEPTION 'finalize_worker_run fail-closed: restricted to nabdbot_worker'
            USING ERRCODE = '42501';
    END IF;
    IF v_user IS NULL OR p_run_id IS NULL THEN
        RAISE EXCEPTION 'finalize_worker_run requires user and run context'
            USING ERRCODE = '42501';
    END IF;
    IF p_status IS NULL
       OR p_event_type IS NULL
       OR p_status NOT IN ('completed', 'failed', 'unresolved_audit_state')
       OR p_event_type NOT IN (
           'approval.executed', 'approval.execution_failed', 'run.unresolved_audit_state'
       )
       OR p_event_payload IS NULL
       OR pg_catalog.jsonb_typeof(p_event_payload) <> 'object'
    THEN
        RAISE EXCEPTION 'finalize_worker_run invalid transition payload'
            USING ERRCODE = '23514';
    END IF;
    IF p_status = 'completed' AND (p_error_code IS NOT NULL OR p_event_type <> 'approval.executed')
       OR p_status = 'failed'
          AND (p_error_code IS NULL OR p_error_code !~ '^[A-Z0-9_]{1,64}$'
               OR p_event_type <> 'approval.execution_failed')
       OR p_status = 'unresolved_audit_state'
          AND (p_error_code IS DISTINCT FROM 'UNRESOLVED_AUDIT_STATE'
               OR p_event_type <> 'run.unresolved_audit_state')
    THEN
        RAISE EXCEPTION 'finalize_worker_run status and event do not match'
            USING ERRCODE = '23514';
    END IF;

    UPDATE public.agent_runs AS r
    SET status = p_status,
        error_code = p_error_code,
        finished_at = pg_catalog.clock_timestamp()
    WHERE r.id = p_run_id
      AND r.user_id = v_user
      AND (
          r.status IN ('queued', 'running', 'awaiting_approval')
          OR (p_status = 'unresolved_audit_state' AND r.status = 'unresolved_audit_state')
      )
    RETURNING r.id INTO v_updated_id;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM public.run_events AS e
        WHERE e.run_id = p_run_id
          AND e.user_id = v_user
          AND e.event_type = p_event_type
          AND e.payload = p_event_payload
    ) THEN
        INSERT INTO public.run_events (run_id, user_id, event_type, payload)
        VALUES (p_run_id, v_user, p_event_type, p_event_payload);
    END IF;
    RETURN true;
END;
$$;

ALTER FUNCTION public.finalize_worker_run(UUID, TEXT, TEXT, TEXT, JSONB)
    OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.finalize_worker_run(UUID, TEXT, TEXT, TEXT, JSONB)
    FROM PUBLIC, nabdbot_app, nabdbot_audit, nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.finalize_worker_run(UUID, TEXT, TEXT, TEXT, JSONB)
    TO nabdbot_worker;

COMMIT;
