-- PR-1 (SEC-01): Row-Level Security (FORCE RLS) and least-privilege grants.
-- All sensitive tables fail closed (0 rows / denied writes) when app.current_user_id is absent.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Enable and FORCE Row-Level Security on every sensitive table
-- ---------------------------------------------------------------------------
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users FORCE ROW LEVEL SECURITY;

ALTER TABLE public.conversations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.conversations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.messages FORCE ROW LEVEL SECURITY;

ALTER TABLE public.agent_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE public.approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approvals FORCE ROW LEVEL SECURITY;

ALTER TABLE public.memories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.memories FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_log FORCE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- 2. Reset policies idempotently
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS users_isolation_policy ON public.users;
DROP POLICY IF EXISTS conversations_isolation_policy ON public.conversations;
DROP POLICY IF EXISTS messages_isolation_policy ON public.messages;
DROP POLICY IF EXISTS agent_runs_isolation_policy ON public.agent_runs;
DROP POLICY IF EXISTS approvals_isolation_policy ON public.approvals;
DROP POLICY IF EXISTS memories_isolation_policy ON public.memories;

DROP POLICY IF EXISTS audit_log_app_worker_select ON public.audit_log;
DROP POLICY IF EXISTS audit_log_app_worker_insert ON public.audit_log;
DROP POLICY IF EXISTS audit_log_owner_select ON public.audit_log;
DROP POLICY IF EXISTS audit_log_owner_insert ON public.audit_log;
DROP POLICY IF EXISTS audit_log_audit_select ON public.audit_log;
DROP POLICY IF EXISTS audit_log_audit_insert ON public.audit_log;

-- ---------------------------------------------------------------------------
-- 3. Tenant-isolation policies using app.current_user_id (fail-closed)
-- ---------------------------------------------------------------------------
CREATE POLICY users_isolation_policy
    ON public.users
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY conversations_isolation_policy
    ON public.conversations
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY messages_isolation_policy
    ON public.messages
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY agent_runs_isolation_policy
    ON public.agent_runs
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY approvals_isolation_policy
    ON public.approvals
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY memories_isolation_policy
    ON public.memories
    FOR ALL
    TO nabdbot_owner, nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

-- audit_log policies: app/worker see & insert only current user's records;
-- nabdbot_audit can insert & read across records; nobody gets UPDATE/DELETE policies.
CREATE POLICY audit_log_app_worker_select
    ON public.audit_log
    FOR SELECT
    TO nabdbot_app, nabdbot_worker
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY audit_log_app_worker_insert
    ON public.audit_log
    FOR INSERT
    TO nabdbot_app, nabdbot_worker
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY audit_log_owner_select
    ON public.audit_log
    FOR SELECT
    TO nabdbot_owner
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY audit_log_owner_insert
    ON public.audit_log
    FOR INSERT
    TO nabdbot_owner
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY audit_log_audit_select
    ON public.audit_log
    FOR SELECT
    TO nabdbot_audit
    USING (true);

CREATE POLICY audit_log_audit_insert
    ON public.audit_log
    FOR INSERT
    TO nabdbot_audit
    WITH CHECK (true);

-- ---------------------------------------------------------------------------
-- 4. Fine-grained table & sequence privileges per role
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
    public.users,
    public.conversations,
    public.messages,
    public.agent_runs,
    public.approvals,
    public.memories,
    public.tools,
    public.audit_log
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

REVOKE ALL ON SEQUENCE public.audit_log_id_seq
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- Prevent UPDATE/DELETE/TRUNCATE on audit_log even for application/worker/audit/admin/owner roles
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_log
FROM PUBLIC, nabdbot_owner, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- users: app gets CRUD (strictly confined by FORCE RLS); worker gets SELECT only
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.users
TO nabdbot_app;

GRANT SELECT ON TABLE
    public.users
TO nabdbot_worker;

-- User-owned operational tables: app & worker get CRUD (strictly confined by FORCE RLS)
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.conversations,
    public.messages,
    public.agent_runs,
    public.approvals,
    public.memories
TO nabdbot_app, nabdbot_worker;

-- audit_log: append-only (INSERT + SELECT) for app, worker, and dedicated audit role
GRANT SELECT, INSERT ON TABLE public.audit_log
TO nabdbot_app, nabdbot_worker, nabdbot_audit;

GRANT USAGE, SELECT ON SEQUENCE public.audit_log_id_seq
TO nabdbot_app, nabdbot_worker, nabdbot_audit;

-- tools: read-only for app/worker, full management exclusively for nabdbot_admin
GRANT SELECT ON TABLE public.tools
TO nabdbot_app, nabdbot_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tools
TO nabdbot_admin;

COMMIT;
