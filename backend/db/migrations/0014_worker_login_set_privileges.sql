-- A NOINHERIT worker login can SET ROLE but does not have role privileges via USAGE.
-- Keep the same worker membership and EXECUTE grants; authorize only the existing
-- ability to SET ROLE for worker-gated functions and the discovery RLS policy.
BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

DO $$
DECLARE
    v_function RECORD;
    v_definition TEXT;
    v_rewritten TEXT;
    v_old_check CONSTANT TEXT := 'pg_has_role(session_user, ''nabdbot_worker'', ''USAGE'')';
    v_new_check CONSTANT TEXT := 'pg_has_role(session_user, ''nabdbot_worker'', ''SET'')';
    v_updated INTEGER := 0;
BEGIN
    FOR v_function IN
        SELECT p.oid, p.proname
        FROM pg_catalog.pg_proc AS p
        JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.prokind = 'f'
          AND pg_catalog.strpos(p.prosrc, v_old_check) > 0
        ORDER BY p.proname, p.oid
    LOOP
        v_definition := pg_catalog.pg_get_functiondef(v_function.oid);
        v_rewritten := pg_catalog.replace(v_definition, v_old_check, v_new_check);
        IF v_rewritten = v_definition THEN
            RAISE EXCEPTION 'Expected worker role check was not found in public.%', v_function.proname;
        END IF;
        EXECUTE v_rewritten;
        v_updated := v_updated + 1;
        RAISE NOTICE 'Updated worker role check in public.%', v_function.proname;
    END LOOP;

    IF v_updated <> 6 THEN
        RAISE EXCEPTION 'Expected to update 6 worker-gated functions, updated %', v_updated;
    END IF;
END;
$$;

DROP POLICY IF EXISTS outbox_worker_discovery_owner_select ON public.outbox;
CREATE POLICY outbox_worker_discovery_owner_select
    ON public.outbox
    FOR SELECT
    TO nabdbot_owner
    USING (
        pg_catalog.current_setting('app.worker_tenant_discovery', true) = 'true'
        AND pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'SET')
    );

COMMIT;
