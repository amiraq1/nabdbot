-- PR-1 (SEC-01): Core PostgreSQL tables, constraints, and indexes for Nabdbot.
-- Executed under nabdbot_owner so all relations are owned by the migration role,
-- separate from runtime application/worker/admin/audit roles.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

CREATE TABLE IF NOT EXISTS public.users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    primary_email TEXT NOT NULL,
    display_name TEXT,
    preferred_locale TEXT NOT NULL DEFAULT 'ar'
        CONSTRAINT chk_users_preferred_locale CHECK (preferred_locale IN ('ar', 'en')),
    status TEXT NOT NULL DEFAULT 'active'
        CONSTRAINT chk_users_status CHECK (status IN ('active', 'suspended', 'deleted')),
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_users_primary_email UNIQUE (primary_email)
);

CREATE INDEX IF NOT EXISTS idx_users_status
    ON public.users (status);

CREATE TABLE IF NOT EXISTS public.conversations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    title TEXT,
    default_mode TEXT NOT NULL DEFAULT 'discussion'
        CONSTRAINT chk_conversations_default_mode CHECK (default_mode IN ('discussion', 'execute')),
    archived_at TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_conversations_id_user_id UNIQUE (id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_conversations_user_updated
    ON public.conversations (user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS public.agent_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    mode TEXT NOT NULL
        CONSTRAINT chk_agent_runs_mode CHECK (mode IN ('discussion', 'execute')),
    status TEXT NOT NULL DEFAULT 'queued'
        CONSTRAINT chk_agent_runs_status CHECK (
            status IN (
                'queued',
                'running',
                'awaiting_approval',
                'unresolved_audit_state',
                'completed',
                'failed',
                'cancelled',
                'timed_out'
            )
        ),
    active_exec_ms INTEGER NOT NULL DEFAULT 0
        CONSTRAINT chk_agent_runs_active_exec_ms CHECK (active_exec_ms >= 0),
    last_resumed_at TIMESTAMPTZ,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    CONSTRAINT uq_agent_runs_id_user_id UNIQUE (id, user_id),
    CONSTRAINT fk_agent_runs_conversation_user
        FOREIGN KEY (conversation_id, user_id)
        REFERENCES public.conversations(id, user_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_agent_runs_user_status
    ON public.agent_runs (user_id, status);

CREATE INDEX IF NOT EXISTS idx_agent_runs_conversation_created
    ON public.agent_runs (conversation_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    conversation_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    role TEXT NOT NULL
        CONSTRAINT chk_messages_role CHECK (role IN ('user', 'assistant', 'system_notice')),
    mode TEXT NOT NULL
        CONSTRAINT chk_messages_mode CHECK (mode IN ('discussion', 'execute')),
    content TEXT NOT NULL,
    run_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_messages_conversation_user
        FOREIGN KEY (conversation_id, user_id)
        REFERENCES public.conversations(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_messages_run_user
        FOREIGN KEY (run_id, user_id)
        REFERENCES public.agent_runs(id, user_id)
        ON DELETE SET NULL (run_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_conversation_created
    ON public.messages (conversation_id, created_at ASC);

CREATE INDEX IF NOT EXISTS idx_messages_user_created
    ON public.messages (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.tools (
    name TEXT PRIMARY KEY,
    min_scope TEXT NOT NULL
        CONSTRAINT chk_tools_min_scope CHECK (min_scope IN ('P0', 'P1')),
    allowed_modes TEXT[] NOT NULL DEFAULT ARRAY['execute']::TEXT[]
        CONSTRAINT chk_tools_allowed_modes CHECK (
            allowed_modes <@ ARRAY['discussion', 'execute']::TEXT[]
        ),
    requires_approval BOOLEAN NOT NULL DEFAULT true,
    is_enabled BOOLEAN NOT NULL DEFAULT true,
    schema_version INTEGER NOT NULL DEFAULT 1
        CONSTRAINT chk_tools_schema_version CHECK (schema_version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.approvals (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL,
    -- FK to run_steps is attached when run_steps is introduced in the orchestration migration.
    step_id UUID NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL REFERENCES public.tools(name),
    tool_schema_version INTEGER NOT NULL DEFAULT 1
        CONSTRAINT chk_approvals_tool_schema_version CHECK (tool_schema_version > 0),
    connector_account_id TEXT NULL,
    destination TEXT NULL,
    action_hash CHAR(64) NOT NULL
        CONSTRAINT chk_approvals_action_hash CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    idempotency_key TEXT NOT NULL,
    approved_payload_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_approvals_status CHECK (
            status IN ('pending', 'approved', 'rejected', 'expired', 'consumed')
        ),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '300 seconds'),
    decided_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_approvals_user_idempotency_key UNIQUE (user_id, idempotency_key),
    CONSTRAINT fk_approvals_run_user
        FOREIGN KEY (run_id, user_id)
        REFERENCES public.agent_runs(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT chk_approvals_ttl CHECK (
        expires_at > created_at AND expires_at <= created_at + INTERVAL '300 seconds'
    )
);

CREATE INDEX IF NOT EXISTS idx_approvals_user_status_expires
    ON public.approvals (user_id, status, expires_at);

CREATE TABLE IF NOT EXISTS public.memories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    fact_text TEXT NOT NULL,
    category TEXT,
    source TEXT NOT NULL
        CONSTRAINT chk_memories_source CHECK (
            source IN ('user_explicit', 'assistant_inferred', 'web_fetch', 'external_integration')
        ),
    source_ref TEXT,
    status TEXT NOT NULL DEFAULT 'pending_review'
        CONSTRAINT chk_memories_status CHECK (
            status IN ('pending_review', 'active', 'disabled')
        ),
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_memories_user_status_updated
    ON public.memories (user_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS public.audit_log (
    id BIGSERIAL PRIMARY KEY,
    -- Intentionally nullable without FK so anonymized audit entries outlive account deletion (ADR-004).
    user_id UUID NULL,
    actor_type TEXT NOT NULL
        CONSTRAINT chk_audit_log_actor_type CHECK (actor_type IN ('user', 'worker', 'system')),
    phase TEXT NOT NULL
        CONSTRAINT chk_audit_log_phase CHECK (phase IN ('intent', 'outcome', 'alert')),
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    run_id UUID NULL,
    action_id UUID NULL,
    idempotency_key TEXT NULL,
    outcome TEXT NOT NULL DEFAULT 'pending'
        CONSTRAINT chk_audit_log_outcome CHECK (
            outcome IN ('pending', 'success', 'denied', 'error', 'unresolved')
        ),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    request_id TEXT,
    prev_hash CHAR(64) NULL,
    entry_hash CHAR(64) NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_log_user_created
    ON public.audit_log (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_run_action
    ON public.audit_log (run_id, action_id);

CREATE INDEX IF NOT EXISTS idx_audit_log_idempotency
    ON public.audit_log (idempotency_key)
    WHERE idempotency_key IS NOT NULL;

-- An action emits at most one 'intent' and one 'outcome' record per idempotency_key.
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_log_idempotency_phase
    ON public.audit_log (idempotency_key, phase)
    WHERE idempotency_key IS NOT NULL AND phase IN ('intent', 'outcome');

COMMIT;
