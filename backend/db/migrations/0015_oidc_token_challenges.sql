-- Credential Manager sends a Google ID token directly; these challenges no longer redirect.
BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

ALTER TABLE public.oidc_auth_challenges
    ALTER COLUMN redirect_uri DROP NOT NULL;

ALTER TABLE public.oidc_auth_challenges
    DROP CONSTRAINT IF EXISTS chk_oidc_challenges_redirect_uri_nonempty;

ALTER TABLE public.oidc_auth_challenges
    ADD CONSTRAINT chk_oidc_challenges_redirect_uri_nonempty
    CHECK (redirect_uri IS NULL OR length(trim(redirect_uri)) > 0);

COMMENT ON COLUMN public.oidc_auth_challenges.redirect_uri IS
    'NULL for Google Credential Manager ID-token challenges; retained only for legacy rows.';

COMMIT;
