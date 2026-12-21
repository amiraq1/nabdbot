-- PR #6: retain a hash-only OIDC identity tombstone so a deleted Google
-- identity cannot create a fresh account after its user/identity rows cascade.
-- No raw provider subject is stored. This relation intentionally has no purge
-- path: the digest is retained to enforce the no-re-authentication contract.
BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

CREATE TABLE public.deleted_oidc_identity_hashes (
    provider TEXT NOT NULL
        CONSTRAINT chk_deleted_oidc_identity_provider CHECK (provider = 'google'),
    subject_hash CHAR(64) NOT NULL
        CONSTRAINT chk_deleted_oidc_identity_subject_hash CHECK (subject_hash ~ '^[0-9a-f]{64}$'),
    deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, subject_hash)
);

ALTER TABLE public.deleted_oidc_identity_hashes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deleted_oidc_identity_hashes FORCE ROW LEVEL SECURITY;

CREATE POLICY deleted_oidc_identity_hashes_deletion_owner_policy
    ON public.deleted_oidc_identity_hashes
    FOR ALL
    TO nabdbot_owner
    USING (current_setting('app.account_deletion', true) = 'true')
    WITH CHECK (current_setting('app.account_deletion', true) = 'true');

REVOKE ALL ON TABLE public.deleted_oidc_identity_hashes
    FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

-- Narrow pre-auth check: callers can ask whether one verified provider subject
-- is tombstoned, but cannot enumerate or read identity hashes.
CREATE FUNCTION public.is_deleted_oidc_identity(
    p_provider TEXT,
    p_provider_subject TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_hash CHAR(64);
    v_previous_deletion_flag TEXT;
    v_found BOOLEAN;
BEGIN
    IF p_provider IS DISTINCT FROM 'google'
       OR p_provider_subject IS NULL
       OR length(trim(p_provider_subject)) = 0
       OR length(p_provider_subject) > 512
    THEN
        RETURN false;
    END IF;

    v_hash := pg_catalog.encode(
        pg_catalog.sha256(pg_catalog.convert_to(p_provider || ':' || p_provider_subject, 'UTF8')),
        'hex'
    )::CHAR(64);
    v_previous_deletion_flag := pg_catalog.current_setting('app.account_deletion', true);
    PERFORM pg_catalog.set_config('app.account_deletion', 'true', true);
    SELECT EXISTS (
        SELECT 1
        FROM public.deleted_oidc_identity_hashes AS d
        WHERE d.provider = p_provider AND d.subject_hash = v_hash
    ) INTO v_found;
    PERFORM pg_catalog.set_config(
        'app.account_deletion', COALESCE(v_previous_deletion_flag, ''), true
    );
    RETURN v_found;
EXCEPTION WHEN OTHERS THEN
    PERFORM pg_catalog.set_config(
        'app.account_deletion', COALESCE(v_previous_deletion_flag, ''), true
    );
    RAISE;
END;
$$;

ALTER FUNCTION public.is_deleted_oidc_identity(TEXT, TEXT) OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.is_deleted_oidc_identity(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_deleted_oidc_identity(TEXT, TEXT) TO nabdbot_app;

-- Extend the existing account-deletion transaction: capture only the identity
-- digest before the existing SECURITY DEFINER primitive cascades user data and
-- anonymizes audit rows, then store the digest in the same transaction.
CREATE FUNCTION public.delete_user_account_with_identity(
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
DECLARE
    v_ctx_user_id UUID;
    v_provider TEXT;
    v_provider_subject TEXT;
    v_subject_hash CHAR(64);
    v_previous_deletion_flag TEXT;
    v_deleted RECORD;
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

    SELECT i.provider, i.provider_subject
    INTO v_provider, v_provider_subject
    FROM public.identities AS i
    WHERE i.user_id = v_ctx_user_id AND i.provider = 'google'
    ORDER BY i.created_at ASC
    LIMIT 1;

    IF FOUND THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(v_provider || ':' || v_provider_subject, 0)
        );
        v_subject_hash := pg_catalog.encode(
            pg_catalog.sha256(pg_catalog.convert_to(v_provider || ':' || v_provider_subject, 'UTF8')),
            'hex'
        )::CHAR(64);
    END IF;

    SELECT d.status, d.user_id_hash, d.deleted_at, d.purge_after, d.already_deleted
    INTO v_deleted
    FROM public.delete_user_account(v_ctx_user_id) AS d;

    IF v_deleted.status = 'deleted' AND v_subject_hash IS NOT NULL THEN
        v_previous_deletion_flag := pg_catalog.current_setting('app.account_deletion', true);
        PERFORM pg_catalog.set_config('app.account_deletion', 'true', true);
        INSERT INTO public.deleted_oidc_identity_hashes (provider, subject_hash)
        VALUES (v_provider, v_subject_hash)
        ON CONFLICT (provider, subject_hash) DO NOTHING;
        PERFORM pg_catalog.set_config(
            'app.account_deletion', COALESCE(v_previous_deletion_flag, ''), true
        );
    END IF;

    RETURN QUERY SELECT
        v_deleted.status,
        v_deleted.user_id_hash,
        v_deleted.deleted_at,
        v_deleted.purge_after,
        v_deleted.already_deleted;
END;
$$;

ALTER FUNCTION public.delete_user_account_with_identity(UUID) OWNER TO nabdbot_owner;
REVOKE ALL ON FUNCTION public.delete_user_account_with_identity(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.delete_user_account_with_identity(UUID) TO nabdbot_app;

COMMIT;
