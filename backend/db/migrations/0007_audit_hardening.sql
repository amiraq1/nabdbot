-- PR-5 Hardening (H1, H2, M1, M2, M3): Audit write-path lockdown, checkpoint-anchored
-- chain verification, account-deletion enforcement & audit anonymization, and outbox
-- state-machine / lease-token enforcement.
-- Executed under nabdbot_owner so all new tables, triggers, views, and functions are
-- owned by the migration role under FORCE ROW LEVEL SECURITY.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. H1 + M2: Extend public.audit_log for chain tracking & anonymization,
--    and REVOKE direct INSERT from runtime/audit/admin roles.
-- ---------------------------------------------------------------------------
ALTER TABLE public.audit_log
    ADD COLUMN IF NOT EXISTS chain_id UUID NULL,
    ADD COLUMN IF NOT EXISTS anonymized BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS anonymized_at TIMESTAMPTZ NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_audit_log_anonymized_state'
          AND conrelid = 'public.audit_log'::regclass
    ) THEN
        ALTER TABLE public.audit_log
            ADD CONSTRAINT chk_audit_log_anonymized_state CHECK (
                (anonymized = false AND anonymized_at IS NULL)
                OR (anonymized = true AND user_id IS NULL AND anonymized_at IS NOT NULL)
            );
    END IF;
END $$;

-- Replace (COALESCE(user_id, 0000...), sequence) with chain_id-scoped uniqueness
-- so multiple deleted accounts (where user_id IS NULL) keep distinct, verifiable chains.
DROP INDEX IF EXISTS public.uq_audit_log_user_sequence;
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_chain_sequence
    ON public.audit_log (
        COALESCE(chain_id, user_id, '00000000-0000-0000-0000-000000000000'::uuid),
        sequence
    )
    WHERE sequence IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_log_chain_seq
    ON public.audit_log (
        COALESCE(chain_id, user_id, '00000000-0000-0000-0000-000000000000'::uuid),
        sequence ASC
    )
    WHERE sequence IS NOT NULL;

-- H1: Revoke direct INSERT on audit_log and sequence advancement from app/worker/audit/admin.
-- Runtime audit writes must flow exclusively through SECURITY DEFINER
-- record_audit_intent() and record_audit_outcome().
REVOKE INSERT ON TABLE public.audit_log
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

REVOKE USAGE, UPDATE ON SEQUENCE public.audit_log_id_seq
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

DROP POLICY IF EXISTS audit_log_app_worker_insert ON public.audit_log;
DROP POLICY IF EXISTS audit_log_audit_insert ON public.audit_log;

-- M2: Allow nabdbot_owner to update ONLY anonymization columns on audit_log,
-- strictly confined by FORCE RLS to app.account_deletion = 'true'.
GRANT UPDATE (
    user_id,
    chain_id,
    metadata,
    resource_id,
    prev_hash,
    entry_hash,
    anonymized,
    anonymized_at
) ON TABLE public.audit_log TO nabdbot_owner;

DROP POLICY IF EXISTS audit_log_owner_anonymize_select ON public.audit_log;
CREATE POLICY audit_log_owner_anonymize_select
    ON public.audit_log
    FOR SELECT
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        AND user_id IS NULL
        AND anonymized = true
    );

DROP POLICY IF EXISTS audit_log_owner_anonymize_update ON public.audit_log;
CREATE POLICY audit_log_owner_anonymize_update
    ON public.audit_log
    FOR UPDATE
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        AND user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid
        AND anonymized = false
    )
    WITH CHECK (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        AND user_id IS NULL
        AND anonymized = true
    );

-- ---------------------------------------------------------------------------
-- 2. H2: Audit checkpoints table (FORCE RLS) for retention-purge chain anchoring
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.audit_checkpoints (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NULL,
    chain_id UUID NOT NULL,
    up_to_sequence BIGINT NOT NULL
        CONSTRAINT chk_audit_checkpoints_seq_pos CHECK (up_to_sequence > 0),
    entry_hash CHAR(64) NOT NULL
        CONSTRAINT chk_audit_checkpoints_entry_hash CHECK (entry_hash ~ '^[0-9a-f]{64}$'),
    anonymized BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_audit_checkpoints_chain_seq UNIQUE (chain_id, up_to_sequence)
);

CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_user_seq
    ON public.audit_checkpoints (user_id, up_to_sequence DESC)
    WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_chain_seq
    ON public.audit_checkpoints (chain_id, up_to_sequence DESC);

ALTER TABLE public.audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_checkpoints FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_checkpoints_app_select ON public.audit_checkpoints;
DROP POLICY IF EXISTS audit_checkpoints_audit_select ON public.audit_checkpoints;
DROP POLICY IF EXISTS audit_checkpoints_owner_select ON public.audit_checkpoints;
DROP POLICY IF EXISTS audit_checkpoints_owner_insert ON public.audit_checkpoints;
DROP POLICY IF EXISTS audit_checkpoints_owner_update ON public.audit_checkpoints;

CREATE POLICY audit_checkpoints_app_select
    ON public.audit_checkpoints
    FOR SELECT
    TO nabdbot_app
    USING (user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY audit_checkpoints_audit_select
    ON public.audit_checkpoints
    FOR SELECT
    TO nabdbot_audit
    USING (true);

CREATE POLICY audit_checkpoints_owner_select
    ON public.audit_checkpoints
    FOR SELECT
    TO nabdbot_owner
    USING (
        user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid
        OR pg_catalog.current_setting('app.retention_purge', true) = 'true'
        OR pg_catalog.current_setting('app.account_deletion', true) = 'true'
    );

CREATE POLICY audit_checkpoints_owner_insert
    ON public.audit_checkpoints
    FOR INSERT
    TO nabdbot_owner
    WITH CHECK (
        pg_catalog.current_setting('app.retention_purge', true) = 'true'
    );

CREATE POLICY audit_checkpoints_owner_update
    ON public.audit_checkpoints
    FOR UPDATE
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        AND user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid
    )
    WITH CHECK (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        AND user_id IS NULL
        AND anonymized = true
    );

REVOKE ALL ON TABLE public.audit_checkpoints
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

REVOKE ALL ON SEQUENCE public.audit_checkpoints_id_seq
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

GRANT SELECT ON TABLE public.audit_checkpoints TO nabdbot_app, nabdbot_audit;

-- ---------------------------------------------------------------------------
-- 3. H1 + H2: Harden record_audit_intent / record_audit_outcome as SECURITY DEFINER
--    owned by nabdbot_owner with pinned search_path, EXECUTE restricted to nabdbot_app,
--    strict app.current_user_id validation, and checkpoint-aware continuation.
-- ---------------------------------------------------------------------------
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
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_app', 'USAGE') THEN
        RAISE EXCEPTION 'audit intent fail-closed: restricted to nabdbot_app'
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
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_app', 'USAGE') THEN
        RAISE EXCEPTION 'audit outcome fail-closed: restricted to nabdbot_app'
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

REVOKE ALL ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) TO nabdbot_app;

-- ---------------------------------------------------------------------------
-- 4. H2: Truncation-aware chain verification view (security_invoker = true)
-- ---------------------------------------------------------------------------
-- First visible row with sequence > 1 is INVALID ('truncated_chain') unless an
-- audit_checkpoints anchor row exists with up_to_sequence = sequence - 1 and
-- matching entry_hash = prev_hash.
CREATE OR REPLACE VIEW public.audit_log_chain_verification
WITH (security_invoker = true) AS
WITH chained AS (
    SELECT
        a.id,
        a.user_id,
        COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid) AS effective_chain_id,
        a.correlation_id,
        a.phase,
        a.outcome,
        a.sequence,
        a.prev_hash,
        a.entry_hash,
        public.compute_audit_entry_hash(
            a.prev_hash::TEXT,
            a.sequence,
            a.user_id,
            a.correlation_id,
            a.actor_type,
            a.phase,
            a.action,
            a.resource_type,
            a.resource_id,
            a.run_id,
            a.action_id,
            a.idempotency_key,
            a.outcome,
            a.metadata,
            a.request_id,
            a.created_at
        ) AS expected_entry_hash,
        LAG(a.sequence) OVER (
            PARTITION BY COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid)
            ORDER BY a.sequence ASC
        ) AS prev_sequence,
        LAG(a.entry_hash) OVER (
            PARTITION BY COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid)
            ORDER BY a.sequence ASC
        ) AS prev_entry_hash
    FROM public.audit_log AS a
    WHERE a.sequence IS NOT NULL
)
SELECT
    c.id,
    c.user_id,
    c.correlation_id,
    c.phase,
    c.outcome,
    c.sequence,
    c.prev_hash,
    c.entry_hash,
    c.expected_entry_hash,
    (
        c.entry_hash = c.expected_entry_hash
        AND (
            (c.prev_sequence IS NULL AND c.sequence = 1 AND c.prev_hash = pg_catalog.repeat('0', 64)::CHAR(64))
            OR (
                c.prev_sequence IS NULL
                AND c.sequence > 1
                AND cp.up_to_sequence IS NOT NULL
                AND c.sequence = cp.up_to_sequence + 1
                AND c.prev_hash = cp.entry_hash
            )
            OR (
                c.prev_sequence IS NOT NULL
                AND c.sequence = c.prev_sequence + 1
                AND c.prev_hash = c.prev_entry_hash
            )
        )
    ) AS is_valid,
    CASE
        WHEN c.entry_hash IS DISTINCT FROM c.expected_entry_hash THEN 'entry_hash_mismatch'
        WHEN c.prev_sequence IS NULL AND c.sequence = 1 AND c.prev_hash IS DISTINCT FROM pg_catalog.repeat('0', 64)::CHAR(64) THEN 'genesis_prev_hash_mismatch'
        WHEN c.prev_sequence IS NULL AND c.sequence > 1 AND cp.up_to_sequence IS NULL THEN 'truncated_chain'
        WHEN c.prev_sequence IS NULL AND c.sequence > 1 AND c.sequence IS DISTINCT FROM (cp.up_to_sequence + 1) THEN 'truncated_chain'
        WHEN c.prev_sequence IS NULL AND c.sequence > 1 AND c.prev_hash IS DISTINCT FROM cp.entry_hash THEN 'checkpoint_prev_hash_mismatch'
        WHEN c.prev_sequence IS NOT NULL AND c.sequence IS DISTINCT FROM (c.prev_sequence + 1) THEN 'sequence_gap'
        WHEN c.prev_sequence IS NOT NULL AND c.prev_hash IS DISTINCT FROM c.prev_entry_hash THEN 'prev_hash_mismatch'
        ELSE 'ok'
    END AS verification_status
FROM chained AS c
LEFT JOIN LATERAL (
    SELECT ac.up_to_sequence, ac.entry_hash
    FROM public.audit_checkpoints AS ac
    WHERE ac.chain_id = c.effective_chain_id
      AND ac.up_to_sequence < c.sequence
    ORDER BY ac.up_to_sequence DESC
    LIMIT 1
) AS cp ON (c.prev_sequence IS NULL AND c.sequence > 1);

-- ---------------------------------------------------------------------------
-- 5. H2: Update purge_audit_log to persist checkpoint anchors before deleting
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.purge_audit_log(
    p_retention_days INTEGER DEFAULT 180,
    p_confirm BOOLEAN DEFAULT false
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_cutoff TIMESTAMPTZ;
    v_deleted BIGINT := 0;
    v_chain RECORD;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_admin', 'USAGE') THEN
        RAISE EXCEPTION 'purge_audit_log is restricted to nabdbot_admin'
            USING ERRCODE = '42501';
    END IF;

    IF p_confirm IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'explicit purge guard failed: p_confirm must be true'
            USING ERRCODE = '22023';
    END IF;

    IF p_retention_days IS NULL OR p_retention_days < 180 THEN
        RAISE EXCEPTION 'retention guard violation: audit_log minimum retention is 180 days (got %)', p_retention_days
            USING ERRCODE = '22023';
    END IF;

    v_cutoff := now() - pg_catalog.make_interval(days => p_retention_days);

    PERFORM pg_catalog.set_config('app.retention_purge', 'true', true);

    FOR v_chain IN
        SELECT DISTINCT ON (COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid))
            a.user_id,
            COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid) AS eff_chain_id,
            a.sequence,
            a.entry_hash,
            a.anonymized
        FROM public.audit_log AS a
        WHERE a.created_at < v_cutoff
          AND a.sequence IS NOT NULL
        ORDER BY COALESCE(a.chain_id, a.user_id, '00000000-0000-0000-0000-000000000000'::uuid), a.sequence DESC
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended('audit_chain:' || v_chain.eff_chain_id::TEXT, 0)
        );

        INSERT INTO public.audit_checkpoints (
            user_id,
            chain_id,
            up_to_sequence,
            entry_hash,
            anonymized,
            created_at
        )
        VALUES (
            v_chain.user_id,
            v_chain.eff_chain_id,
            v_chain.sequence,
            v_chain.entry_hash,
            v_chain.anonymized,
            now()
        )
        ON CONFLICT (chain_id, up_to_sequence) DO NOTHING;
    END LOOP;

    DELETE FROM public.audit_log AS a
    WHERE a.created_at < v_cutoff;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;

    PERFORM pg_catalog.set_config('app.retention_purge', 'false', true);

    RETURN COALESCE(v_deleted, 0);
END;
$$;

ALTER FUNCTION public.purge_audit_log(INTEGER, BOOLEAN) OWNER TO nabdbot_owner;

-- ---------------------------------------------------------------------------
-- 6. M1 + M2: Revoke direct DELETE on users from app; anonymize retained
--    audit_log rows on account deletion while keeping hash chain verifiable.
-- ---------------------------------------------------------------------------
-- M1: Direct DELETE on public.users is revoked from nabdbot_app (account deletion
-- must go through delete_user_account() to guarantee tombstone + audit anonymization).
REVOKE DELETE ON TABLE public.users
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- M2 Documentation (Anonymization + Verifiable Hash Chain):
--   When delete_user_account() runs:
--     1. Retained audit_log rows (and any prior audit_checkpoints) for the user
--        have user_id set to NULL, anonymized = true, anonymized_at = now(),
--        and a fresh random per-account chain_id assigned so multiple deleted
--        accounts remain isolated and unlinkable to the deleted user_id.
--     2. metadata is recursively scrubbed of PII keys (email, display_name,
--        ip, user_agent, phone, content/prompt/message, tokens, etc.) and any
--        string occurrences of the user's UUID, email, or display_name.
--     3. To keep the retained chain cryptographically verifiable under
--        compute_audit_entry_hash() after scrubbing user_id and PII metadata,
--        retained chained rows are re-chained in sequence ASC order starting
--        from the user's existing checkpoint anchor (or 64x '0' if sequence = 1)
--        over the anonymized fields, preserving sequence numbers and any
--        pre-existing purge checkpoints.
CREATE OR REPLACE FUNCTION public.scrub_audit_metadata(
    p_metadata JSONB,
    p_user_id UUID DEFAULT NULL,
    p_email TEXT DEFAULT NULL,
    p_display_name TEXT DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_kind TEXT;
    v_text TEXT;
    v_result JSONB;
    v_pii_keys CONSTANT TEXT[] := ARRAY[
        'email', 'primary_email', 'user_email', 'secondary_email',
        'recipient', 'recipients', 'to', 'cc', 'bcc', 'from', 'sender', 'reply_to',
        'display_name', 'name', 'full_name', 'first_name', 'last_name',
        'given_name', 'family_name', 'username',
        'phone', 'phone_number', 'mobile',
        'ip', 'ip_address', 'client_ip', 'remote_addr', 'x_forwarded_for',
        'user_agent', 'user_agent_summary',
        'address', 'street', 'city', 'postal_code', 'location',
        'user_id', 'subject', 'provider_subject', 'sub',
        'content', 'message', 'body', 'text', 'fact_text',
        'prompt', 'response', 'title', 'payload',
        'token', 'access_token', 'refresh_token', 'id_token',
        'secret', 'password', 'authorization', 'cookie', 'pii'
    ];
BEGIN
    IF p_metadata IS NULL THEN
        RETURN '{}'::jsonb;
    END IF;

    v_kind := pg_catalog.jsonb_typeof(p_metadata);

    IF v_kind = 'object' THEN
        SELECT COALESCE(
            pg_catalog.jsonb_object_agg(
                e.key,
                public.scrub_audit_metadata(e.value, p_user_id, p_email, p_display_name)
            ),
            '{}'::jsonb
        )
        INTO v_result
        FROM pg_catalog.jsonb_each(p_metadata) AS e(key, value)
        WHERE NOT (pg_catalog.lower(pg_catalog.btrim(e.key)) = ANY(v_pii_keys));

        RETURN v_result;
    ELSIF v_kind = 'array' THEN
        SELECT COALESCE(
            pg_catalog.jsonb_agg(
                public.scrub_audit_metadata(elem, p_user_id, p_email, p_display_name)
            ),
            '[]'::jsonb
        )
        INTO v_result
        FROM pg_catalog.jsonb_array_elements(p_metadata) AS t(elem);

        RETURN v_result;
    ELSIF v_kind = 'string' THEN
        v_text := p_metadata #>> '{}';
        IF (p_user_id IS NOT NULL AND pg_catalog.strpos(pg_catalog.lower(v_text), pg_catalog.lower(p_user_id::TEXT)) > 0)
           OR (p_email IS NOT NULL AND pg_catalog.length(pg_catalog.btrim(p_email)) > 0 AND pg_catalog.strpos(pg_catalog.lower(v_text), pg_catalog.lower(p_email)) > 0)
           OR (p_display_name IS NOT NULL AND pg_catalog.length(pg_catalog.btrim(p_display_name)) > 0 AND pg_catalog.strpos(pg_catalog.lower(v_text), pg_catalog.lower(p_display_name)) > 0)
        THEN
            RETURN pg_catalog.to_jsonb('[REDACTED]'::TEXT);
        END IF;
        RETURN p_metadata;
    END IF;

    RETURN p_metadata;
END;
$$;

ALTER FUNCTION public.scrub_audit_metadata(JSONB, UUID, TEXT, TEXT) OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.scrub_audit_metadata(JSONB, UUID, TEXT, TEXT) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.delete_user_account(
    p_user_id UUID DEFAULT NULL
)
RETURNS TABLE (
    status TEXT,
    user_id_hash CHAR(64),
    deleted_at TIMESTAMPTZ,
    purge_after TIMESTAMPTZ,
    already_deleted BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_ctx_user_id UUID;
    v_now TIMESTAMPTZ := now();
    v_purge_after TIMESTAMPTZ := v_now + INTERVAL '30 days';
    v_hash CHAR(64);
    v_email TEXT;
    v_display_name TEXT;
    v_deleted_user_id UUID;
    v_anon_chain_id UUID;
    v_anchor_hash CHAR(64);
    v_prev_hash CHAR(64);
    v_scrubbed_meta JSONB;
    v_scrubbed_res_id TEXT;
    v_new_entry_hash CHAR(64);
    v_audit_row RECORD;
    v_tombstone RECORD;
    v_tombstone_found BOOLEAN := false;
BEGIN
    v_ctx_user_id := NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid;
    IF v_ctx_user_id IS NULL THEN
        RAISE EXCEPTION 'account deletion fail-closed: missing app.current_user_id'
            USING ERRCODE = '42501';
    END IF;

    IF p_user_id IS NOT NULL AND p_user_id IS DISTINCT FROM v_ctx_user_id THEN
        RAISE EXCEPTION 'account deletion fail-closed: p_user_id does not match app.current_user_id'
            USING ERRCODE = '42501';
    END IF;

    v_hash := pg_catalog.encode(
        pg_catalog.sha256(pg_catalog.convert_to(v_ctx_user_id::TEXT, 'UTF8')),
        'hex'
    )::CHAR(64);

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('audit_chain:' || v_ctx_user_id::TEXT, 0)
    );

    SELECT u.primary_email, u.display_name
    INTO v_email, v_display_name
    FROM public.users AS u
    WHERE u.id = v_ctx_user_id;

    PERFORM pg_catalog.set_config('app.account_deletion', 'true', true);

    DELETE FROM public.users AS u
    WHERE u.id = v_ctx_user_id
    RETURNING u.id INTO v_deleted_user_id;

    IF v_deleted_user_id IS NOT NULL THEN
        v_anon_chain_id := pg_catalog.gen_random_uuid();

        -- Preserve the latest purge checkpoint anchor (if any) before anonymizing
        -- the checkpoint row's user_id/chain_id.
        SELECT cp.entry_hash
        INTO v_anchor_hash
        FROM public.audit_checkpoints AS cp
        WHERE cp.user_id = v_ctx_user_id
        ORDER BY cp.up_to_sequence DESC
        LIMIT 1;

        UPDATE public.audit_checkpoints AS cp
        SET user_id = NULL,
            chain_id = v_anon_chain_id,
            anonymized = true
        WHERE cp.user_id = v_ctx_user_id;

        -- Anonymize unchained audit rows (e.g. alert rows with sequence IS NULL)
        UPDATE public.audit_log AS a
        SET user_id = NULL,
            chain_id = v_anon_chain_id,
            metadata = public.scrub_audit_metadata(a.metadata, v_ctx_user_id, v_email, v_display_name),
            resource_id = CASE
                WHEN a.resource_id = v_ctx_user_id::TEXT THEN '[REDACTED]'
                ELSE a.resource_id
            END,
            anonymized = true,
            anonymized_at = v_now
        WHERE a.user_id = v_ctx_user_id
          AND a.sequence IS NULL
          AND a.anonymized = false;

        -- Anonymize chained audit rows in sequence order and re-chain hashes over
        -- the scrubbed fields, anchored at the preserved checkpoint or 64x '0'.
        v_prev_hash := COALESCE(v_anchor_hash, pg_catalog.repeat('0', 64)::CHAR(64));

        FOR v_audit_row IN
            SELECT
                a.id,
                a.sequence,
                a.correlation_id,
                a.actor_type,
                a.phase,
                a.action,
                a.resource_type,
                a.resource_id,
                a.run_id,
                a.action_id,
                a.idempotency_key,
                a.outcome,
                a.metadata,
                a.request_id,
                a.created_at
            FROM public.audit_log AS a
            WHERE a.user_id = v_ctx_user_id
              AND a.sequence IS NOT NULL
              AND a.anonymized = false
            ORDER BY a.sequence ASC
        LOOP
            v_scrubbed_meta := public.scrub_audit_metadata(
                v_audit_row.metadata, v_ctx_user_id, v_email, v_display_name
            );
            v_scrubbed_res_id := CASE
                WHEN v_audit_row.resource_id = v_ctx_user_id::TEXT THEN '[REDACTED]'
                ELSE v_audit_row.resource_id
            END;
            v_new_entry_hash := public.compute_audit_entry_hash(
                v_prev_hash::TEXT,
                v_audit_row.sequence,
                NULL::UUID,
                v_audit_row.correlation_id,
                v_audit_row.actor_type,
                v_audit_row.phase,
                v_audit_row.action,
                v_audit_row.resource_type,
                v_scrubbed_res_id,
                v_audit_row.run_id,
                v_audit_row.action_id,
                v_audit_row.idempotency_key,
                v_audit_row.outcome,
                v_scrubbed_meta,
                v_audit_row.request_id,
                v_audit_row.created_at
            );

            UPDATE public.audit_log AS a
            SET user_id = NULL,
                chain_id = v_anon_chain_id,
                metadata = v_scrubbed_meta,
                resource_id = v_scrubbed_res_id,
                prev_hash = v_prev_hash,
                entry_hash = v_new_entry_hash,
                anonymized = true,
                anonymized_at = v_now
            WHERE a.id = v_audit_row.id
              AND a.user_id = v_ctx_user_id
              AND a.anonymized = false;

            v_prev_hash := v_new_entry_hash;
        END LOOP;

        INSERT INTO public.deleted_accounts_tombstone (
            user_id_hash,
            deleted_at,
            purge_after
        )
        VALUES (
            v_hash,
            v_now,
            v_purge_after
        )
        ON CONFLICT (user_id_hash) DO NOTHING;

        SELECT t.deleted_at, t.purge_after
        INTO v_tombstone
        FROM public.deleted_accounts_tombstone AS t
        WHERE t.user_id_hash = v_hash;

        PERFORM pg_catalog.set_config('app.account_deletion', 'false', true);

        RETURN QUERY SELECT
            'deleted'::TEXT,
            v_hash,
            v_tombstone.deleted_at,
            v_tombstone.purge_after,
            false;
        RETURN;
    END IF;

    SELECT t.deleted_at, t.purge_after
    INTO v_tombstone
    FROM public.deleted_accounts_tombstone AS t
    WHERE t.user_id_hash = v_hash;
    v_tombstone_found := FOUND;

    PERFORM pg_catalog.set_config('app.account_deletion', 'false', true);

    IF v_tombstone_found THEN
        RETURN QUERY SELECT
            'already_deleted'::TEXT,
            v_hash,
            v_tombstone.deleted_at,
            v_tombstone.purge_after,
            true;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        'not_found'::TEXT,
        v_hash,
        NULL::TIMESTAMPTZ,
        NULL::TIMESTAMPTZ,
        false;
END;
$$;

ALTER FUNCTION public.delete_user_account(UUID) OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.delete_user_account(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.delete_user_account(UUID) TO nabdbot_app;

-- ---------------------------------------------------------------------------
-- 7. M3: Outbox state-machine trigger + lease owner/token enforcement
-- ---------------------------------------------------------------------------
ALTER TABLE public.outbox
    ADD COLUMN IF NOT EXISTS lease_owner TEXT NULL,
    ADD COLUMN IF NOT EXISTS lease_token UUID NULL,
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ NULL,
    ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_outbox_lease_tuple'
          AND conrelid = 'public.outbox'::regclass
    ) THEN
        ALTER TABLE public.outbox
            ADD CONSTRAINT chk_outbox_lease_tuple CHECK (
                (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
                OR (
                    lease_owner IS NOT NULL
                    AND length(trim(lease_owner)) > 0
                    AND lease_token IS NOT NULL
                    AND lease_expires_at IS NOT NULL
                )
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_outbox_terminal_no_lease'
          AND conrelid = 'public.outbox'::regclass
    ) THEN
        ALTER TABLE public.outbox
            ADD CONSTRAINT chk_outbox_terminal_no_lease CHECK (
                status = 'pending'
                OR (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)
            );
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.outbox_enforce_state_machine()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.run_id IS DISTINCT FROM OLD.run_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'immutable outbox fields cannot be modified'
            USING ERRCODE = '22000';
    END IF;

    IF OLD.status IN ('delivered', 'failed') THEN
        IF NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'outbox terminal state % cannot transition to %', OLD.status, NEW.status
                USING ERRCODE = '23514';
        END IF;
        IF NEW.lease_token IS NOT NULL OR NEW.lease_owner IS NOT NULL THEN
            RAISE EXCEPTION 'outbox terminal state % cannot be leased', OLD.status
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_outbox_state_machine ON public.outbox;
CREATE TRIGGER trg_outbox_state_machine
    BEFORE UPDATE ON public.outbox
    FOR EACH ROW
    EXECUTE FUNCTION public.outbox_enforce_state_machine();

DROP FUNCTION IF EXISTS public.claim_outbox(INTEGER, INTEGER);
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
SECURITY INVOKER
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

DROP FUNCTION IF EXISTS public.complete_outbox(BIGINT, TEXT, INTEGER);
CREATE OR REPLACE FUNCTION public.complete_outbox(
    p_outbox_id BIGINT,
    p_status TEXT,
    p_retry_delay_seconds INTEGER DEFAULT 30,
    p_lease_owner TEXT DEFAULT NULL,
    p_lease_token UUID DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY INVOKER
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

REVOKE ALL ON FUNCTION public.claim_outbox(INTEGER, INTEGER, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER, TEXT, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_outbox(INTEGER, INTEGER, TEXT) TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER, TEXT, UUID) TO nabdbot_worker;

COMMIT;
