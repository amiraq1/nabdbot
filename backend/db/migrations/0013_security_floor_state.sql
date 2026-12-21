BEGIN;
SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;
CREATE TABLE IF NOT EXISTS public.security_floor_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    seq BIGINT NOT NULL CHECK (seq > 0),
    min_version_code INTEGER NOT NULL CHECK (min_version_code > 0),
    valid_until TIMESTAMPTZ NOT NULL,
    key_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    signature TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION public.enforce_security_floor_monotonic()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.seq <> 1 THEN
            RAISE EXCEPTION 'initial security floor sequence must be one' USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.seq <> OLD.seq + 1 THEN
        RAISE EXCEPTION 'security floor sequence must increment by exactly one' USING ERRCODE = '23514';
    END IF;
    IF NEW.min_version_code < OLD.min_version_code THEN
        RAISE EXCEPTION 'security floor minimum version cannot decrease' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
ALTER FUNCTION public.enforce_security_floor_monotonic() OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.enforce_security_floor_monotonic() FROM PUBLIC;
DROP TRIGGER IF EXISTS security_floor_monotonic ON public.security_floor_state;
CREATE TRIGGER security_floor_monotonic BEFORE INSERT OR UPDATE ON public.security_floor_state
FOR EACH ROW EXECUTE FUNCTION public.enforce_security_floor_monotonic();
REVOKE ALL ON TABLE public.security_floor_state FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;
GRANT SELECT ON TABLE public.security_floor_state TO nabdbot_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.security_floor_state TO nabdbot_admin;
COMMIT;
