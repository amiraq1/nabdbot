-- PR-3 (SEC-02 + SEC-09): Atomic approvals lifecycle functions and Model Gateway
-- atomic usage quotas, provider registry, and hard no-paid-fallback enforcement.
-- Executed under nabdbot_owner so all new relations, constraints, triggers, and
-- SECURITY INVOKER functions are owned by the migration role under FORCE RLS.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Extend public.approvals invariants (SEC-02)
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_approvals_pending_timestamps_null'
          AND conrelid = 'public.approvals'::regclass
    ) THEN
        ALTER TABLE public.approvals
            ADD CONSTRAINT chk_approvals_pending_timestamps_null CHECK (
                status <> 'pending' OR (decided_at IS NULL AND consumed_at IS NULL)
            );
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_approvals_consumed_has_timestamp'
          AND conrelid = 'public.approvals'::regclass
    ) THEN
        ALTER TABLE public.approvals
            ADD CONSTRAINT chk_approvals_consumed_has_timestamp CHECK (
                status <> 'consumed' OR consumed_at IS NOT NULL
            );
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_approvals_pending_expires
    ON public.approvals (expires_at)
    WHERE status = 'pending';

-- Freeze immutable approval fields (payload snapshot, action_hash, tool/schema,
-- connector/destination, idempotency_key, TTL) once the card is created.
CREATE OR REPLACE FUNCTION public.approvals_enforce_immutable_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.run_id IS DISTINCT FROM OLD.run_id
       OR NEW.step_id IS DISTINCT FROM OLD.step_id
       OR NEW.user_id IS DISTINCT FROM OLD.user_id
       OR NEW.tool_name IS DISTINCT FROM OLD.tool_name
       OR NEW.tool_schema_version IS DISTINCT FROM OLD.tool_schema_version
       OR NEW.connector_account_id IS DISTINCT FROM OLD.connector_account_id
       OR NEW.destination IS DISTINCT FROM OLD.destination
       OR NEW.action_hash IS DISTINCT FROM OLD.action_hash
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.approved_payload_snapshot IS DISTINCT FROM OLD.approved_payload_snapshot
       OR NEW.summary_json IS DISTINCT FROM OLD.summary_json
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'immutable approval fields cannot be modified'
            USING ERRCODE = '22000';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_approvals_immutable_fields ON public.approvals;
CREATE TRIGGER trg_approvals_immutable_fields
    BEFORE UPDATE ON public.approvals
    FOR EACH ROW
    EXECUTE FUNCTION public.approvals_enforce_immutable_fields();

-- ---------------------------------------------------------------------------
-- 2. Atomic approval lifecycle functions (SECURITY INVOKER, nabdbot_app only)
-- ---------------------------------------------------------------------------

-- Atomically decide a pending, unexpired approval under SELECT ... FOR UPDATE.
-- Requires SET LOCAL app.current_user_id = '<user_id>' in the caller transaction.
CREATE OR REPLACE FUNCTION public.decide_approval(
    p_approval_id UUID,
    p_decision TEXT
)
RETURNS TABLE (
    approval_id UUID,
    status TEXT,
    decided_at TIMESTAMPTZ,
    outcome TEXT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_target_status TEXT;
    v_row RECORD;
BEGIN
    IF p_decision IN ('approve', 'approved') THEN
        v_target_status := 'approved';
    ELSIF p_decision IN ('reject', 'rejected') THEN
        v_target_status := 'rejected';
    ELSE
        RAISE EXCEPTION 'invalid approval decision: %', COALESCE(p_decision, '<null>')
            USING ERRCODE = '23514';
    END IF;

    IF p_approval_id IS NULL THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'not_found'::TEXT;
        RETURN;
    END IF;

    SELECT
        a.id,
        a.status,
        a.expires_at,
        a.decided_at
    INTO v_row
    FROM public.approvals AS a
    WHERE a.id = p_approval_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'not_found'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'pending' AND v_row.expires_at <= v_now THEN
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.id = v_row.id
          AND a.status = 'pending';

        RETURN QUERY SELECT v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, 'expired'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'expired' THEN
        RETURN QUERY SELECT v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, 'expired'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'consumed' THEN
        RETURN QUERY SELECT v_row.id, 'consumed'::TEXT, v_row.decided_at, 'already_consumed'::TEXT;
        RETURN;
    END IF;

    IF v_row.status <> 'pending' THEN
        RETURN QUERY SELECT v_row.id, v_row.status, v_row.decided_at, 'already_decided'::TEXT;
        RETURN;
    END IF;

    UPDATE public.approvals AS a
    SET status = v_target_status,
        decided_at = v_now
    WHERE a.id = v_row.id
      AND a.status = 'pending'
      AND a.expires_at > v_now;

    IF NOT FOUND THEN
        RETURN QUERY SELECT v_row.id, v_row.status, v_row.decided_at, 'already_decided'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_row.id, v_target_status, v_now, 'decided'::TEXT;
END;
$$;

-- Atomically consume an approved, unexpired approval matching action_hash exactly once.
-- Enforces 300s TTL at consumption time under SELECT ... FOR UPDATE (TC-SEC-37).
CREATE OR REPLACE FUNCTION public.consume_approval(
    p_approval_id UUID,
    p_action_hash TEXT
)
RETURNS TABLE (
    approval_id UUID,
    status TEXT,
    consumed_at TIMESTAMPTZ,
    idempotency_key TEXT,
    approved_payload_snapshot JSONB,
    tool_name TEXT,
    tool_schema_version INTEGER,
    connector_account_id TEXT,
    destination TEXT,
    outcome TEXT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_row RECORD;
BEGIN
    IF p_approval_id IS NULL THEN
        RETURN QUERY SELECT
            NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'not_found'::TEXT;
        RETURN;
    END IF;

    SELECT
        a.id,
        a.status,
        a.expires_at,
        a.consumed_at,
        a.action_hash,
        a.idempotency_key,
        a.approved_payload_snapshot,
        a.tool_name,
        a.tool_schema_version,
        a.connector_account_id,
        a.destination
    INTO v_row
    FROM public.approvals AS a
    WHERE a.id = p_approval_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'not_found'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'consumed' THEN
        RETURN QUERY SELECT
            v_row.id, 'consumed'::TEXT, v_row.consumed_at, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'already_consumed'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'rejected' THEN
        RETURN QUERY SELECT
            v_row.id, 'rejected'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'rejected'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'expired' THEN
        RETURN QUERY SELECT
            v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'expired'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'pending' THEN
        IF v_row.expires_at <= v_now THEN
            UPDATE public.approvals AS a
            SET status = 'expired'
            WHERE a.id = v_row.id
              AND a.status = 'pending';

            RETURN QUERY SELECT
                v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
                NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
                'expired'::TEXT;
            RETURN;
        END IF;

        RETURN QUERY SELECT
            v_row.id, 'pending'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'not_approved'::TEXT;
        RETURN;
    END IF;

    -- status = 'approved': enforce TTL at actual consumption time first.
    IF v_row.expires_at <= v_now THEN
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.id = v_row.id
          AND a.status = 'approved';

        RETURN QUERY SELECT
            v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'expired'::TEXT;
        RETURN;
    END IF;

    -- Enforce exact lowercase SHA-256 hex match on action_hash.
    IF p_action_hash IS NULL
       OR p_action_hash !~ '^[0-9a-f]{64}$'
       OR v_row.action_hash <> p_action_hash::CHAR(64)
    THEN
        RETURN QUERY SELECT
            v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'action_hash_mismatch'::TEXT;
        RETURN;
    END IF;

    UPDATE public.approvals AS a
    SET status = 'consumed',
        consumed_at = v_now
    WHERE a.id = v_row.id
      AND a.status = 'approved'
      AND a.expires_at > v_now
      AND a.action_hash = p_action_hash::CHAR(64);

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            'already_consumed'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT
        v_row.id,
        'consumed'::TEXT,
        v_now,
        v_row.idempotency_key,
        v_row.approved_payload_snapshot,
        v_row.tool_name,
        v_row.tool_schema_version,
        v_row.connector_account_id,
        v_row.destination,
        'consumed'::TEXT;
END;
$$;

-- Mark pending approvals past expires_at as expired within caller's RLS context.
CREATE OR REPLACE FUNCTION public.expire_approvals()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_expired_count INTEGER := 0;
BEGIN
    WITH expired AS (
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.status = 'pending'
          AND a.expires_at <= v_now
        RETURNING a.id
    )
    SELECT COUNT(*)::INTEGER
    INTO v_expired_count
    FROM expired;

    RETURN COALESCE(v_expired_count, 0);
END;
$$;

-- ---------------------------------------------------------------------------
-- 3. Model Gateway registry, hard no-paid-fallback config, and usage quotas
-- ---------------------------------------------------------------------------

-- Registry of model providers (admin-only writes like public.tools; app/worker read).
CREATE TABLE IF NOT EXISTS public.model_providers (
    provider TEXT NOT NULL
        CONSTRAINT chk_model_providers_provider_nonempty CHECK (length(trim(provider)) > 0),
    model TEXT NOT NULL
        CONSTRAINT chk_model_providers_model_nonempty CHECK (length(trim(model)) > 0),
    priority INTEGER NOT NULL
        CONSTRAINT chk_model_providers_priority_pos CHECK (priority > 0),
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    is_paid BOOLEAN NOT NULL DEFAULT false,
    rpm_limit INTEGER NOT NULL
        CONSTRAINT chk_model_providers_rpm_pos CHECK (rpm_limit > 0),
    tpm_limit BIGINT NOT NULL
        CONSTRAINT chk_model_providers_tpm_pos CHECK (tpm_limit > 0),
    daily_requests_limit INTEGER NOT NULL
        CONSTRAINT chk_model_providers_daily_req_pos CHECK (daily_requests_limit > 0),
    daily_tokens_limit BIGINT NOT NULL
        CONSTRAINT chk_model_providers_daily_tok_pos CHECK (daily_tokens_limit > 0),
    notes TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_model_providers PRIMARY KEY (provider, model),
    CONSTRAINT uq_model_providers_priority UNIQUE (priority)
);

-- Seed ADR-008 providers idempotently (NoMask primary enabled, Cloudflare disabled
-- pending auth recheck, NVIDIA second fallback).

INSERT INTO public.model_providers (
    provider, model, priority, is_enabled, is_paid,
    rpm_limit, tpm_limit, daily_requests_limit, daily_tokens_limit, notes
)
VALUES
    (
        'nomask',
        'solar-mini-4-5',
        1,
        true,
        false,
        50,
        2000000,
        1000,
        20000000,
        'ADR-008 primary free-tier provider (50 RPM / 2,000,000 TPM)'
    ),
    (
        'cloudflare',
        'gpt-oss-120b',
        2,
        false,
        false,
        20,
        100000,
        200,
        10000,
        'ADR-008 first fallback; disabled pending auth recheck (3/3 Authentication error on 2026-12-18)'
    ),
    (
        'nvidia',
        'kimi-k3.1-pro',
        3,
        true,
        false,
        40,
        500000,
        500,
        2000000,
        'ADR-008 second fallback free-tier provider'
    )
ON CONFLICT (provider, model) DO NOTHING;

-- Singleton gateway policy row enforcing allow_paid_fallback = false (config/timings.json, ADR-008).
CREATE TABLE IF NOT EXISTS public.model_gateway_config (
    singleton_key TEXT PRIMARY KEY DEFAULT 'default'
        CONSTRAINT chk_model_gateway_config_singleton CHECK (singleton_key = 'default'),
    allow_paid_fallback BOOLEAN NOT NULL DEFAULT false
        CONSTRAINT chk_model_gateway_config_no_paid_fallback CHECK (allow_paid_fallback = false),
    request_timeout_seconds INTEGER NOT NULL DEFAULT 45
        CONSTRAINT chk_model_gateway_config_timeout CHECK (request_timeout_seconds > 0),
    max_retries INTEGER NOT NULL DEFAULT 2
        CONSTRAINT chk_model_gateway_config_retries CHECK (max_retries >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO public.model_gateway_config (
    singleton_key, allow_paid_fallback, request_timeout_seconds, max_retries
)
VALUES ('default', false, 45, 2)
ON CONFLICT (singleton_key) DO NOTHING;

-- Per-user, per-provider/model atomic usage quota windows (minute / day).
CREATE TABLE IF NOT EXISTS public.usage_quotas (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    window_kind TEXT NOT NULL
        CONSTRAINT chk_usage_quotas_window_kind CHECK (window_kind IN ('minute', 'day')),
    window_start TIMESTAMPTZ NOT NULL,
    requests_used INTEGER NOT NULL DEFAULT 0
        CONSTRAINT chk_usage_quotas_requests_used_nonneg CHECK (requests_used >= 0),
    requests_limit INTEGER NOT NULL
        CONSTRAINT chk_usage_quotas_requests_limit_pos CHECK (requests_limit > 0),
    tokens_used BIGINT NOT NULL DEFAULT 0
        CONSTRAINT chk_usage_quotas_tokens_used_nonneg CHECK (tokens_used >= 0),
    tokens_limit BIGINT NOT NULL
        CONSTRAINT chk_usage_quotas_tokens_limit_pos CHECK (tokens_limit > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_usage_quotas_user_provider_model_window
        UNIQUE (user_id, provider, model, window_kind, window_start),
    CONSTRAINT uq_usage_quotas_id_user_id
        UNIQUE (id, user_id),
    CONSTRAINT fk_usage_quotas_provider_model
        FOREIGN KEY (provider, model)
        REFERENCES public.model_providers (provider, model)
        ON DELETE RESTRICT,
    CONSTRAINT chk_usage_quotas_requests_within_limit
        CHECK (requests_used <= requests_limit)
);

CREATE INDEX IF NOT EXISTS idx_usage_quotas_user_window
    ON public.usage_quotas (user_id, window_kind, window_start DESC);

-- Enable + FORCE RLS on usage_quotas (fail-closed on app.current_user_id).
ALTER TABLE public.usage_quotas ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_quotas FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS usage_quotas_isolation_policy ON public.usage_quotas;
CREATE POLICY usage_quotas_isolation_policy
    ON public.usage_quotas
    FOR ALL
    TO nabdbot_owner, nabdbot_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 4. Atomic quota reservation & settlement functions (SECURITY INVOKER)
-- ---------------------------------------------------------------------------

-- Atomically reserve 1 request + p_est_tokens in both minute and day windows
-- using INSERT ... ON CONFLICT DO UPDATE ... WHERE limit checks.
-- Never exceeds limits under concurrency; refuses paid fallback unconditionally.
CREATE OR REPLACE FUNCTION public.reserve_model_quota(
    p_provider TEXT,
    p_model TEXT,
    p_est_tokens BIGINT,
    p_allow_paid_fallback BOOLEAN DEFAULT false
)
RETURNS TABLE (
    allowed BOOLEAN,
    status TEXT,
    reason TEXT,
    provider TEXT,
    model TEXT,
    minute_window_start TIMESTAMPTZ,
    day_window_start TIMESTAMPTZ,
    minute_requests_used INTEGER,
    minute_requests_limit INTEGER,
    minute_tokens_used BIGINT,
    minute_tokens_limit BIGINT,
    day_requests_used INTEGER,
    day_requests_limit INTEGER,
    day_tokens_used BIGINT,
    day_tokens_limit BIGINT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_minute_start TIMESTAMPTZ := date_trunc('minute', timezone('UTC', v_now)) AT TIME ZONE 'UTC';
    v_day_start TIMESTAMPTZ := date_trunc('day', timezone('UTC', v_now)) AT TIME ZONE 'UTC';
    v_user_id UUID;
    v_allow_paid BOOLEAN;
    v_provider RECORD;
    v_min_req_used INTEGER;
    v_min_req_limit INTEGER;
    v_min_tok_used BIGINT;
    v_min_tok_limit BIGINT;
    v_day_req_used INTEGER;
    v_day_req_limit INTEGER;
    v_day_tok_used BIGINT;
    v_day_tok_limit BIGINT;
BEGIN
    IF COALESCE(p_allow_paid_fallback, false) THEN
        RAISE EXCEPTION 'paid fallback is strictly prohibited (allow_paid_fallback=false)'
            USING ERRCODE = '23514';
    END IF;

    IF p_est_tokens IS NULL OR p_est_tokens < 0 THEN
        RAISE EXCEPTION 'estimated tokens must be >= 0'
            USING ERRCODE = '23514';
    END IF;

    SELECT cfg.allow_paid_fallback
    INTO v_allow_paid
    FROM public.model_gateway_config AS cfg
    WHERE cfg.singleton_key = 'default';

    IF NOT FOUND OR v_allow_paid IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'paid fallback policy violation'
            USING ERRCODE = '23514';
    END IF;

    v_user_id := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'missing_user_context'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT;
        RETURN;
    END IF;

    SELECT
        mp.provider,
        mp.model,
        mp.is_enabled,
        mp.is_paid,
        mp.rpm_limit,
        mp.tpm_limit,
        mp.daily_requests_limit,
        mp.daily_tokens_limit
    INTO v_provider
    FROM public.model_providers AS mp
    WHERE mp.provider = p_provider
      AND mp.model = p_model;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'provider_not_found'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT;
        RETURN;
    END IF;

    IF v_provider.is_paid THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'paid_fallback_refused'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT;
        RETURN;
    END IF;

    IF NOT v_provider.is_enabled THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'provider_disabled'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT,
            NULL::INTEGER, NULL::INTEGER, NULL::BIGINT, NULL::BIGINT;
        RETURN;
    END IF;

    IF 1 > v_provider.rpm_limit OR p_est_tokens > v_provider.tpm_limit THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'minute_quota_exceeded'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, v_provider.rpm_limit, NULL::BIGINT, v_provider.tpm_limit,
            NULL::INTEGER, v_provider.daily_requests_limit, NULL::BIGINT, v_provider.daily_tokens_limit;
        RETURN;
    END IF;

    IF 1 > v_provider.daily_requests_limit OR p_est_tokens > v_provider.daily_tokens_limit THEN
        RETURN QUERY SELECT
            false, 'denied'::TEXT, 'day_quota_exceeded'::TEXT, p_provider, p_model,
            v_minute_start, v_day_start,
            NULL::INTEGER, v_provider.rpm_limit, NULL::BIGINT, v_provider.tpm_limit,
            NULL::INTEGER, v_provider.daily_requests_limit, NULL::BIGINT, v_provider.daily_tokens_limit;
        RETURN;
    END IF;

    BEGIN
        INSERT INTO public.usage_quotas AS q (
            user_id,
            provider,
            model,
            window_kind,
            window_start,
            requests_used,
            tokens_used,
            requests_limit,
            tokens_limit,
            updated_at
        )
        VALUES (
            v_user_id,
            p_provider,
            p_model,
            'minute',
            v_minute_start,
            1,
            p_est_tokens,
            v_provider.rpm_limit,
            v_provider.tpm_limit,
            v_now
        )
        ON CONFLICT (user_id, provider, model, window_kind, window_start)
        DO UPDATE SET
            requests_used = q.requests_used + 1,
            tokens_used = q.tokens_used + EXCLUDED.tokens_used,
            updated_at = v_now
        WHERE q.requests_used + 1 <= q.requests_limit
          AND q.tokens_used + EXCLUDED.tokens_used <= q.tokens_limit
        RETURNING q.requests_used, q.requests_limit, q.tokens_used, q.tokens_limit
        INTO v_min_req_used, v_min_req_limit, v_min_tok_used, v_min_tok_limit;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'minute_quota_exceeded' USING ERRCODE = 'P0001';
        END IF;

        INSERT INTO public.usage_quotas AS q (
            user_id,
            provider,
            model,
            window_kind,
            window_start,
            requests_used,
            tokens_used,
            requests_limit,
            tokens_limit,
            updated_at
        )
        VALUES (
            v_user_id,
            p_provider,
            p_model,
            'day',
            v_day_start,
            1,
            p_est_tokens,
            v_provider.daily_requests_limit,
            v_provider.daily_tokens_limit,
            v_now
        )
        ON CONFLICT (user_id, provider, model, window_kind, window_start)
        DO UPDATE SET
            requests_used = q.requests_used + 1,
            tokens_used = q.tokens_used + EXCLUDED.tokens_used,
            updated_at = v_now
        WHERE q.requests_used + 1 <= q.requests_limit
          AND q.tokens_used + EXCLUDED.tokens_used <= q.tokens_limit
        RETURNING q.requests_used, q.requests_limit, q.tokens_used, q.tokens_limit
        INTO v_day_req_used, v_day_req_limit, v_day_tok_used, v_day_tok_limit;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'day_quota_exceeded' USING ERRCODE = 'P0001';
        END IF;
    EXCEPTION
        WHEN SQLSTATE 'P0001' THEN
            -- Subtransaction automatically rolled back both minute and day updates.
            RETURN QUERY SELECT
                false, 'denied'::TEXT, SQLERRM, p_provider, p_model,
                v_minute_start, v_day_start,
                NULL::INTEGER, v_provider.rpm_limit, NULL::BIGINT, v_provider.tpm_limit,
                NULL::INTEGER, v_provider.daily_requests_limit, NULL::BIGINT, v_provider.daily_tokens_limit;
            RETURN;
    END;

    RETURN QUERY SELECT
        true,
        'allowed'::TEXT,
        'reserved'::TEXT,
        p_provider,
        p_model,
        v_minute_start,
        v_day_start,
        v_min_req_used,
        v_min_req_limit,
        v_min_tok_used,
        v_min_tok_limit,
        v_day_req_used,
        v_day_req_limit,
        v_day_tok_used,
        v_day_tok_limit;
END;
$$;

-- Settle actual tokens after a model call completes (replaces est_tokens delta, floored at 0).
CREATE OR REPLACE FUNCTION public.settle_model_quota(
    p_provider TEXT,
    p_model TEXT,
    p_est_tokens BIGINT,
    p_actual_tokens BIGINT,
    p_minute_window_start TIMESTAMPTZ DEFAULT NULL,
    p_day_window_start TIMESTAMPTZ DEFAULT NULL
)
RETURNS TABLE (
    settled BOOLEAN,
    minute_tokens_used BIGINT,
    day_tokens_used BIGINT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
#variable_conflict use_column
DECLARE
    v_now TIMESTAMPTZ := now();
    v_min_start TIMESTAMPTZ := COALESCE(
        p_minute_window_start,
        date_trunc('minute', timezone('UTC', v_now)) AT TIME ZONE 'UTC'
    );
    v_day_start TIMESTAMPTZ := COALESCE(
        p_day_window_start,
        date_trunc('day', timezone('UTC', v_now)) AT TIME ZONE 'UTC'
    );
    v_user_id UUID;
    v_delta BIGINT;
    v_min_tok BIGINT;
    v_day_tok BIGINT;
BEGIN
    IF p_est_tokens IS NULL OR p_est_tokens < 0 THEN
        RAISE EXCEPTION 'estimated tokens must be >= 0' USING ERRCODE = '23514';
    END IF;

    IF p_actual_tokens IS NULL OR p_actual_tokens < 0 THEN
        RAISE EXCEPTION 'actual tokens must be >= 0' USING ERRCODE = '23514';
    END IF;

    v_user_id := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    IF v_user_id IS NULL THEN
        RETURN QUERY SELECT false, NULL::BIGINT, NULL::BIGINT;
        RETURN;
    END IF;

    v_delta := p_actual_tokens - p_est_tokens;

    UPDATE public.usage_quotas AS q
    SET tokens_used = GREATEST(0, q.tokens_used + v_delta),
        updated_at = v_now
    WHERE q.user_id = v_user_id
      AND q.provider = p_provider
      AND q.model = p_model
      AND q.window_kind = 'minute'
      AND q.window_start = v_min_start
    RETURNING q.tokens_used INTO v_min_tok;

    UPDATE public.usage_quotas AS q
    SET tokens_used = GREATEST(0, q.tokens_used + v_delta),
        updated_at = v_now
    WHERE q.user_id = v_user_id
      AND q.provider = p_provider
      AND q.model = p_model
      AND q.window_kind = 'day'
      AND q.window_start = v_day_start
    RETURNING q.tokens_used INTO v_day_tok;

    RETURN QUERY SELECT
        (v_min_tok IS NOT NULL OR v_day_tok IS NOT NULL),
        v_min_tok,
        v_day_tok;
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Least-privilege table and function grants
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
    public.model_providers,
    public.model_gateway_config,
    public.usage_quotas
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- model_providers & model_gateway_config: read-only for app/worker, admin-only management.
GRANT SELECT ON TABLE
    public.model_providers,
    public.model_gateway_config
TO nabdbot_app, nabdbot_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.model_providers
TO nabdbot_admin;

GRANT SELECT, UPDATE ON TABLE public.model_gateway_config
TO nabdbot_admin;

-- usage_quotas: app only (SELECT/INSERT/UPDATE under FORCE RLS; no DELETE).
GRANT SELECT, INSERT, UPDATE ON TABLE public.usage_quotas
TO nabdbot_app;

-- Functions: strictly EXECUTE only for nabdbot_app (trigger helper revoked from PUBLIC).
REVOKE ALL ON FUNCTION public.approvals_enforce_immutable_fields() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.decide_approval(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.consume_approval(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.expire_approvals() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.reserve_model_quota(TEXT, TEXT, BIGINT, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.settle_model_quota(TEXT, TEXT, BIGINT, BIGINT, TIMESTAMPTZ, TIMESTAMPTZ) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.decide_approval(UUID, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.consume_approval(UUID, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.expire_approvals() TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.reserve_model_quota(TEXT, TEXT, BIGINT, BOOLEAN) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.settle_model_quota(TEXT, TEXT, BIGINT, BIGINT, TIMESTAMPTZ, TIMESTAMPTZ) TO nabdbot_app;

COMMIT;
