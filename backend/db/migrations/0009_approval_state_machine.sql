-- Phase 1 (SEC-02, FINDING-02): approval lifecycle hardening.
--
-- Audit finding: nabdbot_app and nabdbot_worker held INSERT/UPDATE/DELETE on
-- public.approvals, so either role could self-approve, replay a consumed approval
-- (consumed -> approved) or delete approval evidence with plain SQL. The
-- lifecycle functions were SECURITY INVOKER and therefore needed that broad DML.
--
-- This migration:
--   1. Removes all runtime DML on public.approvals (SELECT only, still under FORCE RLS).
--   2. Enforces the approval state machine and monotonic timestamps in triggers that
--      apply to every role.
--   3. Replaces the lifecycle functions with narrowly scoped SECURITY DEFINER
--      functions owned by nabdbot_owner (which remains bound by FORCE RLS and the
--      app.current_user_id context):
--        request_approval  -> nabdbot_worker (creates PENDING cards only)
--        decide_approval   -> nabdbot_app    (human decision relayed by the API)
--        consume_approval  -> nabdbot_worker (execution authorization, exactly once)
--        expire_approvals  -> nabdbot_worker (TTL sweeper)
--
-- Never edit 0001-0008; this file is purely additive.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Privileges: runtime roles lose all approval DML
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE public.approvals
    FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

GRANT SELECT ON TABLE public.approvals TO nabdbot_app, nabdbot_worker;

-- Replace the broad FOR ALL policy: runtime roles may only read their own rows.
-- The owner policy is what the SECURITY DEFINER functions run under; it is still
-- scoped to app.current_user_id (FORCE RLS applies to the owner as well).
DROP POLICY IF EXISTS approvals_isolation_policy ON public.approvals;
DROP POLICY IF EXISTS approvals_select_policy ON public.approvals;
DROP POLICY IF EXISTS approvals_owner_policy ON public.approvals;

CREATE POLICY approvals_select_policy
    ON public.approvals
    FOR SELECT
    TO nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY approvals_owner_policy
    ON public.approvals
    FOR ALL
    TO nabdbot_owner
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 2. State machine and creation guard (apply to every role, including the owner)
-- ---------------------------------------------------------------------------
-- Allowed transitions:
--   pending  -> approved | rejected | expired
--   approved -> consumed | expired
-- rejected, expired and consumed are terminal. Immutable columns, decided_at and
-- consumed_at can never be rewritten once set.
CREATE OR REPLACE FUNCTION public.approvals_enforce_state_machine()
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

    IF NEW.status = OLD.status THEN
        IF NEW.decided_at IS DISTINCT FROM OLD.decided_at
           OR NEW.consumed_at IS DISTINCT FROM OLD.consumed_at
        THEN
            RAISE EXCEPTION 'approval timestamps cannot be rewritten'
                USING ERRCODE = '22000';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status = 'pending' AND NEW.status = 'approved' THEN
        IF NEW.decided_at IS NULL OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'approval transition pending->approved requires decided_at and no consumed_at'
                USING ERRCODE = '22000';
        END IF;
    ELSIF OLD.status = 'pending' AND NEW.status = 'rejected' THEN
        IF NEW.decided_at IS NULL OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'approval transition pending->rejected requires decided_at and no consumed_at'
                USING ERRCODE = '22000';
        END IF;
    ELSIF OLD.status = 'pending' AND NEW.status = 'expired' THEN
        IF NEW.decided_at IS DISTINCT FROM OLD.decided_at OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'approval transition pending->expired cannot set timestamps'
                USING ERRCODE = '22000';
        END IF;
    ELSIF OLD.status = 'approved' AND NEW.status = 'consumed' THEN
        IF NEW.consumed_at IS NULL OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
            RAISE EXCEPTION 'approval transition approved->consumed requires consumed_at and unchanged decided_at'
                USING ERRCODE = '22000';
        END IF;
    ELSIF OLD.status = 'approved' AND NEW.status = 'expired' THEN
        IF NEW.decided_at IS DISTINCT FROM OLD.decided_at OR NEW.consumed_at IS NOT NULL THEN
            RAISE EXCEPTION 'approval transition approved->expired cannot change timestamps'
                USING ERRCODE = '22000';
        END IF;
    ELSE
        RAISE EXCEPTION 'invalid approval status transition % -> %', OLD.status, NEW.status
            USING ERRCODE = '22000';
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.approvals_enforce_pending_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM 'pending'
       OR NEW.decided_at IS NOT NULL
       OR NEW.consumed_at IS NOT NULL
    THEN
        RAISE EXCEPTION 'approvals must be created in the pending state'
            USING ERRCODE = '22000';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_approvals_immutable_fields ON public.approvals;
DROP TRIGGER IF EXISTS trg_approvals_state_machine ON public.approvals;
DROP TRIGGER IF EXISTS trg_approvals_pending_insert ON public.approvals;

DROP FUNCTION IF EXISTS public.approvals_enforce_immutable_fields();

CREATE TRIGGER trg_approvals_state_machine
    BEFORE UPDATE ON public.approvals
    FOR EACH ROW
    EXECUTE FUNCTION public.approvals_enforce_state_machine();

CREATE TRIGGER trg_approvals_pending_insert
    BEFORE INSERT ON public.approvals
    FOR EACH ROW
    EXECUTE FUNCTION public.approvals_enforce_pending_insert();

-- Consumed and decided approvals must carry their timestamps.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_approvals_decided_has_timestamp'
          AND conrelid = 'public.approvals'::regclass
    ) THEN
        ALTER TABLE public.approvals
            ADD CONSTRAINT chk_approvals_decided_has_timestamp CHECK (
                status NOT IN ('approved', 'rejected', 'consumed') OR decided_at IS NOT NULL
            );
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- 3. Lifecycle functions (SECURITY DEFINER, owner nabdbot_owner)
-- ---------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.decide_approval(UUID, TEXT);
DROP FUNCTION IF EXISTS public.consume_approval(UUID, TEXT);
DROP FUNCTION IF EXISTS public.expire_approvals();

-- request_approval: create a PENDING approval card for the current user's run.
-- Worker only. Cannot create any status other than pending, always applies the
-- 300 s TTL, validates run ownership/mode and the tool registry entry.
CREATE OR REPLACE FUNCTION public.request_approval(
    p_run_id UUID,
    p_step_id UUID,
    p_tool_name TEXT,
    p_tool_schema_version INTEGER,
    p_connector_account_id TEXT,
    p_destination TEXT,
    p_action_hash TEXT,
    p_idempotency_key TEXT,
    p_payload JSONB,
    p_summary JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    approval_id UUID,
    status TEXT,
    expires_at TIMESTAMPTZ,
    outcome TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    v_user UUID := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    v_now TIMESTAMPTZ := now();
    v_existing RECORD;
    v_id UUID;
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'user context (app.current_user_id) is required'
            USING ERRCODE = '42501';
    END IF;

    IF p_action_hash IS NULL OR p_action_hash !~ '^[0-9a-f]{64}$'
       OR p_idempotency_key IS NULL OR length(btrim(p_idempotency_key)) = 0
       OR p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object'
       OR p_summary IS NULL OR jsonb_typeof(p_summary) <> 'object'
       OR p_tool_name IS NULL OR p_tool_schema_version IS NULL
    THEN
        RAISE EXCEPTION 'invalid approval request arguments'
            USING ERRCODE = '23514';
    END IF;

    PERFORM 1
    FROM public.agent_runs AS r
    WHERE r.id = p_run_id
      AND r.user_id = v_user
      AND r.mode = 'execute'
      AND r.status IN ('queued', 'running', 'awaiting_approval');
    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'run_not_eligible'::TEXT;
        RETURN;
    END IF;

    PERFORM 1
    FROM public.tools AS t
    WHERE t.name = p_tool_name
      AND t.is_enabled
      AND t.requires_approval
      AND t.schema_version = p_tool_schema_version
      AND 'execute' = ANY (t.allowed_modes);
    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'tool_not_permitted'::TEXT;
        RETURN;
    END IF;

    SELECT a.id, a.status, a.expires_at, a.action_hash, a.run_id
    INTO v_existing
    FROM public.approvals AS a
    WHERE a.user_id = v_user
      AND a.idempotency_key = p_idempotency_key;
    IF FOUND THEN
        IF v_existing.action_hash = p_action_hash::CHAR(64) AND v_existing.run_id = p_run_id THEN
            RETURN QUERY SELECT v_existing.id, v_existing.status, v_existing.expires_at, 'duplicate'::TEXT;
        ELSE
            RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'idempotency_conflict'::TEXT;
        END IF;
        RETURN;
    END IF;

    INSERT INTO public.approvals AS a (
        run_id, step_id, user_id, tool_name, tool_schema_version,
        connector_account_id, destination, action_hash, idempotency_key,
        approved_payload_snapshot, summary_json, status, expires_at, created_at
    )
    VALUES (
        p_run_id, p_step_id, v_user, p_tool_name, p_tool_schema_version,
        p_connector_account_id, p_destination, p_action_hash::CHAR(64), p_idempotency_key,
        p_payload, p_summary, 'pending', v_now + INTERVAL '300 seconds', v_now
    )
    RETURNING a.id INTO v_id;

    RETURN QUERY SELECT v_id, 'pending'::TEXT, v_now + INTERVAL '300 seconds', 'created'::TEXT;
END;
$$;

-- decide_approval: the authenticated user's approve/reject decision. API role only.
-- Requires pending + unexpired + matching action_hash, under SELECT ... FOR UPDATE.
CREATE OR REPLACE FUNCTION public.decide_approval(
    p_approval_id UUID,
    p_decision TEXT,
    p_action_hash TEXT
)
RETURNS TABLE (
    approval_id UUID,
    status TEXT,
    decided_at TIMESTAMPTZ,
    outcome TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    v_user UUID := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    v_now TIMESTAMPTZ := now();
    v_target_status TEXT;
    v_row RECORD;
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'user context (app.current_user_id) is required'
            USING ERRCODE = '42501';
    END IF;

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

    SELECT a.id, a.status, a.expires_at, a.decided_at, a.action_hash
    INTO v_row
    FROM public.approvals AS a
    WHERE a.id = p_approval_id
      AND a.user_id = v_user
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, 'not_found'::TEXT;
        RETURN;
    END IF;

    IF v_row.status = 'pending' AND v_row.expires_at <= v_now THEN
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.id = v_row.id AND a.status = 'pending';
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

    IF p_action_hash IS NULL
       OR p_action_hash !~ '^[0-9a-f]{64}$'
       OR v_row.action_hash <> p_action_hash::CHAR(64)
    THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, 'action_hash_mismatch'::TEXT;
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

-- consume_approval: atomically turn an approved, unexpired approval into a single
-- execution authorization. Worker only. Every binding is compared against the
-- stored immutable values, not trusted from the caller.
CREATE OR REPLACE FUNCTION public.consume_approval(
    p_approval_id UUID,
    p_action_hash TEXT,
    p_run_id UUID,
    p_step_id UUID,
    p_tool_name TEXT,
    p_tool_schema_version INTEGER,
    p_connector_account_id TEXT,
    p_destination TEXT,
    p_payload JSONB,
    p_idempotency_key TEXT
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
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    v_user UUID := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    v_now TIMESTAMPTZ := now();
    v_row RECORD;
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'user context (app.current_user_id) is required'
            USING ERRCODE = '42501';
    END IF;

    IF p_approval_id IS NULL THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'not_found'::TEXT;
        RETURN;
    END IF;

    SELECT a.id, a.status, a.expires_at, a.consumed_at, a.run_id, a.step_id,
           a.action_hash, a.idempotency_key, a.approved_payload_snapshot,
           a.tool_name, a.tool_schema_version, a.connector_account_id, a.destination
    INTO v_row
    FROM public.approvals AS a
    WHERE a.id = p_approval_id
      AND a.user_id = v_user
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'not_found'::TEXT;
        RETURN;
    END IF;

    IF v_row.status IN ('consumed', 'rejected', 'expired') THEN
        RETURN QUERY SELECT v_row.id, v_row.status,
            CASE WHEN v_row.status = 'consumed' THEN v_row.consumed_at ELSE NULL END,
            NULL::TEXT, NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT,
            CASE v_row.status
                WHEN 'consumed' THEN 'already_consumed'
                ELSE v_row.status
            END;
        RETURN;
    END IF;

    -- TTL is enforced at the instant of consumption, for pending and approved rows.
    IF v_row.expires_at <= v_now THEN
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.id = v_row.id AND a.status IN ('pending', 'approved');
        RETURN QUERY SELECT v_row.id, 'expired'::TEXT, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'expired'::TEXT;
        RETURN;
    END IF;

    IF v_row.status <> 'approved' THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'not_approved'::TEXT;
        RETURN;
    END IF;

    IF p_action_hash IS NULL
       OR p_action_hash !~ '^[0-9a-f]{64}$'
       OR v_row.action_hash <> p_action_hash::CHAR(64)
    THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'action_hash_mismatch'::TEXT;
        RETURN;
    END IF;

    IF p_run_id IS DISTINCT FROM v_row.run_id
       OR p_step_id IS DISTINCT FROM v_row.step_id
       OR p_tool_name IS DISTINCT FROM v_row.tool_name
       OR p_tool_schema_version IS DISTINCT FROM v_row.tool_schema_version
       OR p_connector_account_id IS DISTINCT FROM v_row.connector_account_id
       OR p_destination IS DISTINCT FROM v_row.destination
       OR p_idempotency_key IS DISTINCT FROM v_row.idempotency_key
       OR p_payload IS DISTINCT FROM v_row.approved_payload_snapshot
    THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'binding_mismatch'::TEXT;
        RETURN;
    END IF;

    -- Policy is revalidated at consumption time: the tool must still be enabled, still
    -- require approval, still be authorized for execute mode, and still be at the approved
    -- schema version (the schema version alone does not represent the current authorization
    -- policy). The run must also still be live and owned by this user.
    PERFORM 1
    FROM public.tools AS t
    WHERE t.name = v_row.tool_name
      AND t.is_enabled
      AND t.requires_approval
      AND 'execute' = ANY (t.allowed_modes)
      AND t.schema_version = v_row.tool_schema_version;
    IF NOT FOUND THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'tool_not_permitted'::TEXT;
        RETURN;
    END IF;

    PERFORM 1
    FROM public.agent_runs AS r
    WHERE r.id = v_row.run_id
      AND r.user_id = v_user
      AND r.mode = 'execute'
      AND r.status IN ('queued', 'running', 'awaiting_approval');
    IF NOT FOUND THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'run_not_eligible'::TEXT;
        RETURN;
    END IF;

    UPDATE public.approvals AS a
    SET status = 'consumed',
        consumed_at = v_now
    WHERE a.id = v_row.id
      AND a.status = 'approved'
      AND a.expires_at > v_now;

    IF NOT FOUND THEN
        RETURN QUERY SELECT v_row.id, v_row.status, NULL::TIMESTAMPTZ, NULL::TEXT,
            NULL::JSONB, NULL::TEXT, NULL::INTEGER, NULL::TEXT, NULL::TEXT, 'already_consumed'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT v_row.id, 'consumed'::TEXT, v_now, v_row.idempotency_key,
        v_row.approved_payload_snapshot, v_row.tool_name, v_row.tool_schema_version,
        v_row.connector_account_id, v_row.destination, 'consumed'::TEXT;
END;
$$;

-- expire_approvals: TTL sweeper for the current user's pending and approved rows.
CREATE OR REPLACE FUNCTION public.expire_approvals()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
#variable_conflict use_column
DECLARE
    v_user UUID := NULLIF(current_setting('app.current_user_id', true), '')::uuid;
    v_now TIMESTAMPTZ := now();
    v_count INTEGER := 0;
BEGIN
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'user context (app.current_user_id) is required'
            USING ERRCODE = '42501';
    END IF;

    WITH expired AS (
        UPDATE public.approvals AS a
        SET status = 'expired'
        WHERE a.user_id = v_user
          AND a.status IN ('pending', 'approved')
          AND a.expires_at <= v_now
        RETURNING a.id
    )
    SELECT COUNT(*)::INTEGER INTO v_count FROM expired;

    RETURN COALESCE(v_count, 0);
END;
$$;

-- ---------------------------------------------------------------------------
-- 4. Ownership and EXECUTE grants
-- ---------------------------------------------------------------------------
ALTER FUNCTION public.request_approval(UUID, UUID, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB) OWNER TO nabdbot_owner;
ALTER FUNCTION public.decide_approval(UUID, TEXT, TEXT) OWNER TO nabdbot_owner;
ALTER FUNCTION public.consume_approval(UUID, TEXT, UUID, UUID, TEXT, INTEGER, TEXT, TEXT, JSONB, TEXT) OWNER TO nabdbot_owner;
ALTER FUNCTION public.expire_approvals() OWNER TO nabdbot_owner;

REVOKE ALL ON FUNCTION public.approvals_enforce_state_machine() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.approvals_enforce_pending_insert() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.request_approval(UUID, UUID, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.decide_approval(UUID, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.consume_approval(UUID, TEXT, UUID, UUID, TEXT, INTEGER, TEXT, TEXT, JSONB, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.expire_approvals() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.request_approval(UUID, UUID, TEXT, INTEGER, TEXT, TEXT, TEXT, TEXT, JSONB, JSONB) TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.decide_approval(UUID, TEXT, TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.consume_approval(UUID, TEXT, UUID, UUID, TEXT, INTEGER, TEXT, TEXT, JSONB, TEXT) TO nabdbot_worker;
GRANT EXECUTE ON FUNCTION public.expire_approvals() TO nabdbot_worker;

COMMIT;
