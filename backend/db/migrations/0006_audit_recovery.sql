-- PR-5 (SEC-05 + SEC-13): Audit hash chain, intent/outcome pairing, fail-closed
-- recording functions, worker outbox with FOR UPDATE SKIP LOCKED, run_events
-- operational stream, retention purge guards (7d / 180d), and idempotent account
-- deletion with zero-PII tombstone.
-- Executed under nabdbot_owner so all new relations, views, and functions are
-- owned by the migration role under FORCE ROW LEVEL SECURITY.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Extend public.audit_log for hash chain & intent/outcome/unresolved pairing
-- ---------------------------------------------------------------------------
ALTER TABLE public.audit_log
    ADD COLUMN IF NOT EXISTS correlation_id UUID NULL,
    ADD COLUMN IF NOT EXISTS sequence BIGINT NULL;

ALTER TABLE public.audit_log
    DROP CONSTRAINT IF EXISTS chk_audit_log_phase;

ALTER TABLE public.audit_log
    ADD CONSTRAINT chk_audit_log_phase CHECK (
        phase IN ('intent', 'outcome', 'unresolved', 'alert')
    );

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_audit_log_prev_hash_hex'
          AND conrelid = 'public.audit_log'::regclass
    ) THEN
        ALTER TABLE public.audit_log
            ADD CONSTRAINT chk_audit_log_prev_hash_hex CHECK (
                prev_hash IS NULL OR prev_hash ~ '^[0-9a-f]{64}$'
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_audit_log_entry_hash_hex'
          AND conrelid = 'public.audit_log'::regclass
    ) THEN
        ALTER TABLE public.audit_log
            ADD CONSTRAINT chk_audit_log_entry_hash_hex CHECK (
                entry_hash IS NULL OR entry_hash ~ '^[0-9a-f]{64}$'
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_audit_log_sequence_pos'
          AND conrelid = 'public.audit_log'::regclass
    ) THEN
        ALTER TABLE public.audit_log
            ADD CONSTRAINT chk_audit_log_sequence_pos CHECK (
                sequence IS NULL OR sequence > 0
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_audit_log_hash_chain_tuple'
          AND conrelid = 'public.audit_log'::regclass
    ) THEN
        ALTER TABLE public.audit_log
            ADD CONSTRAINT chk_audit_log_hash_chain_tuple CHECK (
                (sequence IS NULL AND prev_hash IS NULL AND entry_hash IS NULL)
                OR (sequence IS NOT NULL AND prev_hash IS NOT NULL AND entry_hash IS NOT NULL)
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_audit_log_correlation_id
    ON public.audit_log (correlation_id)
    WHERE correlation_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at
    ON public.audit_log (created_at);

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_user_sequence
    ON public.audit_log (
        COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid),
        sequence
    )
    WHERE sequence IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_correlation_phase
    ON public.audit_log (correlation_id, phase)
    WHERE correlation_id IS NOT NULL
      AND phase IN ('intent', 'outcome', 'unresolved');

-- Canonical SHA-256 entry hash over all immutable audit chain fields.
-- Uses UTC timestamp formatting and JSON array encoding to prevent delimiter
-- ambiguity and session TimeZone drift.
CREATE OR REPLACE FUNCTION public.compute_audit_entry_hash(
    p_prev_hash TEXT,
    p_sequence BIGINT,
    p_user_id UUID,
    p_correlation_id UUID,
    p_actor_type TEXT,
    p_phase TEXT,
    p_action TEXT,
    p_resource_type TEXT,
    p_resource_id TEXT,
    p_run_id UUID,
    p_action_id UUID,
    p_idempotency_key TEXT,
    p_outcome TEXT,
    p_metadata JSONB,
    p_request_id TEXT,
    p_created_at TIMESTAMPTZ
)
RETURNS CHAR(64)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    SELECT pg_catalog.encode(
        pg_catalog.sha256(
            pg_catalog.convert_to(
                pg_catalog.jsonb_build_array(
                    p_prev_hash,
                    p_sequence,
                    p_user_id::TEXT,
                    p_correlation_id::TEXT,
                    p_actor_type,
                    p_phase,
                    p_action,
                    p_resource_type,
                    p_resource_id,
                    p_run_id::TEXT,
                    p_action_id::TEXT,
                    p_idempotency_key,
                    p_outcome,
                    COALESCE(p_metadata, '{}'::JSONB),
                    p_request_id,
                    pg_catalog.to_char(
                        p_created_at AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                    )
                )::TEXT,
                'UTF8'
            )
        ),
        'hex'
    )::CHAR(64);
$$;

-- FAIL-CLOSED AUDIT INTENT RECORDING (SEC-05):
-- Must be called BEFORE any sensitive or external side effect executes.
-- Contract:
--   1. Requires an authenticated tenant identity in SET LOCAL app.current_user_id;
--      missing/empty/invalid identity raises an error and aborts the transaction.
--   2. Validates actor_type, correlation_id, action, and resource_type; invalid inputs
--      raise an exception so the caller MUST abort before touching tools or network.
--   3. Acquires a transaction-scoped per-user advisory lock to serialize hash chain
--      appends without requiring UPDATE privilege on public.audit_log.
--   4. Rejects duplicate intent for the same correlation_id or idempotency_key.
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
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_user_id UUID;
    v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
    v_last_seq BIGINT;
    v_last_hash CHAR(64);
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
        v_next_seq := 1;
        v_prev_hash := pg_catalog.repeat('0', 64)::CHAR(64);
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
        created_at
    )
    VALUES (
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

-- FAIL-CLOSED AUDIT OUTCOME / UNRESOLVED RECORDING (SEC-05):
-- Must pair with an existing 'intent' record for the same (user_id, correlation_id).
-- Contract:
--   1. Fails closed when app.current_user_id is absent/empty/invalid or when no
--      matching 'intent' row exists for correlation_id under the caller's RLS scope.
--   2. Supports phase='outcome' (outcome in 'success'/'denied'/'error'/'unresolved')
--      or phase='unresolved' (requires outcome='unresolved') when an external action
--      succeeded but downstream audit outcome persistence must be flagged for manual
--      reconciliation and idempotency lock.
--   3. Serializes per-user hash chain continuation via pg_advisory_xact_lock.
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
SECURITY INVOKER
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
        v_next_seq := 1;
        v_prev_hash := pg_catalog.repeat('0', 64)::CHAR(64);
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
        created_at
    )
    VALUES (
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

-- Security-invoker views for unresolved intent listing & hash-chain tamper detection.
CREATE OR REPLACE VIEW public.audit_unresolved_intents
WITH (security_invoker = true) AS
SELECT
    i.id AS intent_audit_id,
    i.user_id,
    i.correlation_id,
    i.actor_type,
    i.action,
    i.resource_type,
    i.resource_id,
    i.run_id,
    i.action_id,
    i.idempotency_key,
    i.request_id,
    i.sequence AS intent_sequence,
    i.entry_hash AS intent_entry_hash,
    i.created_at AS intent_created_at,
    u.id AS unresolved_audit_id,
    u.created_at AS unresolved_created_at
FROM public.audit_log AS i
LEFT JOIN public.audit_log AS u
  ON u.correlation_id = i.correlation_id
 AND u.phase = 'unresolved'
WHERE i.phase = 'intent'
  AND i.correlation_id IS NOT NULL
  AND NOT EXISTS (
      SELECT 1
      FROM public.audit_log AS o
      WHERE o.correlation_id = i.correlation_id
        AND o.phase = 'outcome'
  );

CREATE OR REPLACE VIEW public.audit_log_chain_verification
WITH (security_invoker = true) AS
WITH chained AS (
    SELECT
        a.id,
        a.user_id,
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
            PARTITION BY COALESCE(a.user_id, '00000000-0000-0000-0000-000000000000'::uuid)
            ORDER BY a.sequence ASC
        ) AS prev_sequence,
        LAG(a.entry_hash) OVER (
            PARTITION BY COALESCE(a.user_id, '00000000-0000-0000-0000-000000000000'::uuid)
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
            (c.prev_sequence IS NULL AND (c.sequence > 1 OR c.prev_hash = pg_catalog.repeat('0', 64)::CHAR(64)))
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
        WHEN c.prev_sequence IS NOT NULL AND c.sequence IS DISTINCT FROM (c.prev_sequence + 1) THEN 'sequence_gap'
        WHEN c.prev_sequence IS NOT NULL AND c.prev_hash IS DISTINCT FROM c.prev_entry_hash THEN 'prev_hash_mismatch'
        ELSE 'ok'
    END AS verification_status
FROM chained AS c;

-- ---------------------------------------------------------------------------
-- 2. Operational run_events table (7d retention, FORCE RLS)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.run_events (
    id BIGSERIAL PRIMARY KEY,
    run_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL
        CONSTRAINT chk_run_events_event_type_nonempty CHECK (length(trim(event_type)) > 0),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_run_events_id_user_id UNIQUE (id, user_id),
    CONSTRAINT fk_run_events_run_user
        FOREIGN KEY (run_id, user_id)
        REFERENCES public.agent_runs(id, user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_run_events_run_id_id
    ON public.run_events (run_id, id ASC);

CREATE INDEX IF NOT EXISTS idx_run_events_created_at
    ON public.run_events (created_at);

ALTER TABLE public.run_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.run_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS run_events_isolation_policy ON public.run_events;
DROP POLICY IF EXISTS run_events_owner_retention_select ON public.run_events;
DROP POLICY IF EXISTS run_events_owner_retention_delete ON public.run_events;

CREATE POLICY run_events_isolation_policy
    ON public.run_events
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY run_events_owner_retention_select
    ON public.run_events
    FOR SELECT
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.retention_purge', true) = 'true'
        AND created_at < now() - INTERVAL '7 days'
    );

CREATE POLICY run_events_owner_retention_delete
    ON public.run_events
    FOR DELETE
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.retention_purge', true) = 'true'
        AND created_at < now() - INTERVAL '7 days'
    );

-- ---------------------------------------------------------------------------
-- 3. Outbox table (FORCE RLS, composite FK, worker-only SKIP LOCKED claim)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.outbox (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    run_id UUID NULL,
    topic TEXT NOT NULL
        CONSTRAINT chk_outbox_topic_nonempty CHECK (length(trim(topic)) > 0),
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_outbox_status CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0
        CONSTRAINT chk_outbox_attempts_nonneg CHECK (attempts >= 0),
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_outbox_id_user_id UNIQUE (id, user_id),
    CONSTRAINT fk_outbox_run_user
        FOREIGN KEY (run_id, user_id)
        REFERENCES public.agent_runs(id, user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_outbox_claimable
    ON public.outbox (status, available_at, id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_outbox_user_created
    ON public.outbox (user_id, created_at DESC);

ALTER TABLE public.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS outbox_isolation_policy ON public.outbox;
CREATE POLICY outbox_isolation_policy
    ON public.outbox
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::uuid);

-- Atomically claim available pending outbox records for the active tenant
-- using FOR UPDATE SKIP LOCKED and a visibility lease on available_at.
-- Restricted to nabdbot_worker under FORCE RLS.
CREATE OR REPLACE FUNCTION public.claim_outbox(
    p_limit INTEGER DEFAULT 10,
    p_lease_seconds INTEGER DEFAULT 60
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
    created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_user_id UUID;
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

    RETURN QUERY
    WITH claimable AS (
        SELECT o.id
        FROM public.outbox AS o
        WHERE o.user_id = v_user_id
          AND o.status = 'pending'
          AND o.available_at <= v_now
        ORDER BY o.available_at ASC, o.id ASC
        LIMIT p_limit
        FOR UPDATE SKIP LOCKED
    )
    UPDATE public.outbox AS o
    SET attempts = o.attempts + 1,
        available_at = v_now + pg_catalog.make_interval(secs => p_lease_seconds)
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
        o.created_at;
END;
$$;

-- Complete or retry an outbox item under FORCE RLS (worker only).
CREATE OR REPLACE FUNCTION public.complete_outbox(
    p_outbox_id BIGINT,
    p_status TEXT,
    p_retry_delay_seconds INTEGER DEFAULT 30
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_user_id UUID;
    v_next_available TIMESTAMPTZ;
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

    v_next_available := CASE
        WHEN p_status = 'pending' THEN v_now + pg_catalog.make_interval(secs => p_retry_delay_seconds)
        ELSE v_now
    END;

    UPDATE public.outbox AS o
    SET status = p_status,
        available_at = v_next_available
    WHERE o.id = p_outbox_id
      AND o.user_id = v_user_id;

    RETURN FOUND;
END;
$$;

-- ---------------------------------------------------------------------------
-- 4. Zero-PII deleted_accounts_tombstone table (SEC-13, ADR-004)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.deleted_accounts_tombstone (
    user_id_hash CHAR(64) PRIMARY KEY
        CONSTRAINT chk_tombstone_user_id_hash CHECK (user_id_hash ~ '^[0-9a-f]{64}$'),
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    purge_after TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '30 days'),
    CONSTRAINT chk_tombstone_purge_after CHECK (purge_after > deleted_at)
);

CREATE INDEX IF NOT EXISTS idx_deleted_accounts_tombstone_purge_after
    ON public.deleted_accounts_tombstone (purge_after);

ALTER TABLE public.deleted_accounts_tombstone ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deleted_accounts_tombstone FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS deleted_accounts_tombstone_owner_policy ON public.deleted_accounts_tombstone;
DROP POLICY IF EXISTS deleted_accounts_tombstone_admin_select_policy ON public.deleted_accounts_tombstone;

CREATE POLICY deleted_accounts_tombstone_owner_policy
    ON public.deleted_accounts_tombstone
    FOR ALL
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
        OR (
            pg_catalog.current_setting('app.retention_purge', true) = 'true'
            AND purge_after < now()
        )
    )
    WITH CHECK (
        pg_catalog.current_setting('app.account_deletion', true) = 'true'
    );

CREATE POLICY deleted_accounts_tombstone_admin_select_policy
    ON public.deleted_accounts_tombstone
    FOR SELECT
    TO nabdbot_admin
    USING (true);

-- ---------------------------------------------------------------------------
-- 5. Admin-only retention purge functions (7d run_events, 180d audit_log)
-- ---------------------------------------------------------------------------
-- Retain DELETE on public.audit_log ONLY for nabdbot_owner (confined by FORCE RLS
-- policies audit_log_owner_retention_select / audit_log_owner_retention_delete
-- requiring app.retention_purge = 'true' and created_at < now() - INTERVAL '180 days').
-- Keep DELETE REVOKEd from all runtime roles.
GRANT DELETE ON TABLE public.audit_log TO nabdbot_owner;

DROP POLICY IF EXISTS audit_log_owner_retention_select ON public.audit_log;
DROP POLICY IF EXISTS audit_log_owner_retention_delete ON public.audit_log;
CREATE POLICY audit_log_owner_retention_select
    ON public.audit_log
    FOR SELECT
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.retention_purge', true) = 'true'
        AND created_at < now() - INTERVAL '180 days'
    );

CREATE POLICY audit_log_owner_retention_delete
    ON public.audit_log
    FOR DELETE
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.retention_purge', true) = 'true'
        AND created_at < now() - INTERVAL '180 days'
    );

CREATE OR REPLACE FUNCTION public.purge_run_events(
    p_retention_days INTEGER DEFAULT 7,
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
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'nabdbot_admin', 'USAGE') THEN
        RAISE EXCEPTION 'purge_run_events is restricted to nabdbot_admin'
            USING ERRCODE = '42501';
    END IF;

    IF p_confirm IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'explicit purge guard failed: p_confirm must be true'
            USING ERRCODE = '22023';
    END IF;

    IF p_retention_days IS NULL OR p_retention_days < 7 THEN
        RAISE EXCEPTION 'retention guard violation: run_events minimum retention is 7 days (got %)', p_retention_days
            USING ERRCODE = '22023';
    END IF;

    v_cutoff := now() - pg_catalog.make_interval(days => p_retention_days);

    PERFORM pg_catalog.set_config('app.retention_purge', 'true', true);
    DELETE FROM public.run_events AS re
    WHERE re.created_at < v_cutoff;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    PERFORM pg_catalog.set_config('app.retention_purge', 'false', true);

    RETURN COALESCE(v_deleted, 0);
END;
$$;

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
    DELETE FROM public.audit_log AS a
    WHERE a.created_at < v_cutoff;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    PERFORM pg_catalog.set_config('app.retention_purge', 'false', true);

    RETURN COALESCE(v_deleted, 0);
END;
$$;

-- ---------------------------------------------------------------------------
-- 6. Idempotent single-transaction account deletion + zero-PII tombstone
-- ---------------------------------------------------------------------------
-- Deletes user row (cascading conversations, messages, agent_runs, run_events,
-- approvals, memories, identities, sessions, refresh_tokens, usage_quotas, and
-- outbox) and inserts a SHA-256 user_id_hash tombstone in the same transaction.
-- Anonymized audit_log entries remain intact for 180-day retention (ADR-004).
-- Idempotent when invoked repeatedly for the same user_id.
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
    v_deleted_user_id UUID;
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

    PERFORM pg_catalog.set_config('app.account_deletion', 'true', true);

    DELETE FROM public.users AS u
    WHERE u.id = v_ctx_user_id
    RETURNING u.id INTO v_deleted_user_id;

    IF v_deleted_user_id IS NOT NULL THEN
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

-- ---------------------------------------------------------------------------
-- 7. Least-privilege grants for new tables, views, sequences, and functions
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
    public.run_events,
    public.outbox,
    public.deleted_accounts_tombstone,
    public.audit_unresolved_intents,
    public.audit_log_chain_verification
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

REVOKE ALL ON SEQUENCE
    public.run_events_id_seq,
    public.outbox_id_seq
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- run_events: app & worker can append and read within FORCE RLS; deletion only via retention purge or user cascade.
GRANT SELECT, INSERT ON TABLE public.run_events TO nabdbot_app, nabdbot_worker;
GRANT USAGE, SELECT ON SEQUENCE public.run_events_id_seq TO nabdbot_app, nabdbot_worker;

-- outbox: app enqueues/reads/deletes; worker reads/updates via claim_outbox / complete_outbox.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.outbox TO nabdbot_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.outbox TO nabdbot_worker;
GRANT USAGE, SELECT ON SEQUENCE public.outbox_id_seq TO nabdbot_app, nabdbot_worker;

-- deleted_accounts_tombstone: admin read-only; no direct app/worker/audit access.
GRANT SELECT ON TABLE public.deleted_accounts_tombstone TO nabdbot_admin;

-- Security-invoker audit views: app (own rows via FORCE RLS) & audit reader.
GRANT SELECT ON TABLE
    public.audit_unresolved_intents,
    public.audit_log_chain_verification
TO nabdbot_app, nabdbot_audit;

-- Functions: strictly least-privilege EXECUTE grants.
REVOKE ALL ON FUNCTION public.compute_audit_entry_hash(TEXT, BIGINT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, TEXT, JSONB, TEXT, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_outbox(INTEGER, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.purge_run_events(INTEGER, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.purge_audit_log(INTEGER, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.delete_user_account(UUID) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.compute_audit_entry_hash(TEXT, BIGINT, UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, TEXT, JSONB, TEXT, TIMESTAMPTZ) TO nabdbot_app, nabdbot_audit;
GRANT EXECUTE ON FUNCTION public.record_audit_intent(UUID, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.record_audit_outcome(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, UUID, TEXT, JSONB, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.claim_outbox(INTEGER, INTEGER) TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.complete_outbox(BIGINT, TEXT, INTEGER) TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.purge_run_events(INTEGER, BOOLEAN) TO nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.purge_audit_log(INTEGER, BOOLEAN) TO nabdbot_admin;
GRANT EXECUTE ON FUNCTION public.delete_user_account(UUID) TO nabdbot_app;

COMMIT;
