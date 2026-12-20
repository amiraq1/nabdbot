-- Additive production-backend foundations; existing migrations remain immutable.
BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- Existing API records expose provider/model metadata, which the core schema lacked.
ALTER TABLE public.agent_runs
    ADD COLUMN IF NOT EXISTS provider TEXT,
    ADD COLUMN IF NOT EXISTS model TEXT;
ALTER TABLE public.messages
    ADD COLUMN IF NOT EXISTS provider TEXT,
    ADD COLUMN IF NOT EXISTS model TEXT;

-- Android generates the PKCE verifier locally; persist its S256 challenge for exchange.
ALTER TABLE public.oidc_auth_challenges
    ADD COLUMN IF NOT EXISTS code_challenge CHAR(43);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_oidc_challenges_code_challenge'
          AND conrelid = 'public.oidc_auth_challenges'::regclass
    ) THEN
        ALTER TABLE public.oidc_auth_challenges
            ADD CONSTRAINT chk_oidc_challenges_code_challenge CHECK (
                code_challenge IS NULL OR code_challenge ~ '^[A-Za-z0-9_-]{43}$'
            );
    END IF;
END $$;

-- Durable hashed one-time tickets are needed across workers/restarts and for atomic consumption.
CREATE TABLE IF NOT EXISTS public.sse_tickets (
    ticket_hash CHAR(64) PRIMARY KEY
        CONSTRAINT chk_sse_tickets_hash CHECK (ticket_hash ~ '^[0-9a-f]{64}$'),
    run_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_sse_tickets_run_user
        FOREIGN KEY (run_id, user_id)
        REFERENCES public.agent_runs(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_sse_tickets_session_user
        FOREIGN KEY (session_id, user_id)
        REFERENCES public.sessions(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT chk_sse_tickets_ttl CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_sse_tickets_user_expires
    ON public.sse_tickets (user_id, expires_at)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_sse_tickets_session_unconsumed
    ON public.sse_tickets (session_id)
    WHERE consumed_at IS NULL;

ALTER TABLE public.sse_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sse_tickets FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sse_tickets_isolation_policy ON public.sse_tickets;
DROP POLICY IF EXISTS sse_tickets_hash_lookup_policy ON public.sse_tickets;

CREATE POLICY sse_tickets_isolation_policy
    ON public.sse_tickets
    FOR ALL
    TO nabdbot_owner, nabdbot_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

-- Narrow pre-auth SELECT only; write/consume still requires the resolved tenant GUC.
CREATE POLICY sse_tickets_hash_lookup_policy
    ON public.sse_tickets
    FOR SELECT
    TO nabdbot_app
    USING (ticket_hash = NULLIF(current_setting('app.sse_ticket_hash', true), '')::bpchar);

REVOKE ALL ON TABLE public.sse_tickets FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;
GRANT SELECT, INSERT, UPDATE ON TABLE public.sse_tickets TO nabdbot_app;

COMMIT;
