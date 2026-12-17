-- PR-2 (SEC-04 + SEC-07): Authentication, OIDC PKCE challenges, sessions, and refresh rotation.
-- Executed under nabdbot_owner so all new relations and SECURITY INVOKER functions are owned
-- by the migration role, strictly isolated with ENABLE + FORCE ROW LEVEL SECURITY.

BEGIN;

SET LOCAL ROLE nabdbot_owner;
SET LOCAL search_path = pg_catalog, public;

-- ---------------------------------------------------------------------------
-- 1. Tables, constraints, and indexes
-- ---------------------------------------------------------------------------

-- External OIDC identity links (MVP restricted to Google per ADR-006).
CREATE TABLE IF NOT EXISTS public.identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL
        CONSTRAINT chk_identities_provider CHECK (provider IN ('google')),
    provider_subject TEXT NOT NULL
        CONSTRAINT chk_identities_provider_subject_nonempty CHECK (length(trim(provider_subject)) > 0),
    email_verified BOOLEAN NOT NULL
        CONSTRAINT chk_identities_email_verified CHECK (email_verified = true),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_identities_provider_subject UNIQUE (provider, provider_subject),
    CONSTRAINT uq_identities_id_user_id UNIQUE (id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_identities_user_id
    ON public.identities (user_id);

-- Pre-identity OIDC + PKCE challenges (SEC-04, 300s TTL per config/timings.json).
-- state_hash and nonce_hash store SHA-256 lowercase hex digests; code_verifier_hash
-- optionally binds a SHA-256 digest of the PKCE verifier when provided/checked server-side.
CREATE TABLE IF NOT EXISTS public.oidc_auth_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    state_hash CHAR(64) NOT NULL
        CONSTRAINT chk_oidc_challenges_state_hash CHECK (state_hash ~ '^[0-9a-f]{64}$'),
    nonce_hash CHAR(64) NOT NULL
        CONSTRAINT chk_oidc_challenges_nonce_hash CHECK (nonce_hash ~ '^[0-9a-f]{64}$'),
    code_verifier_hash CHAR(64) NULL
        CONSTRAINT chk_oidc_challenges_code_verifier_hash CHECK (
            code_verifier_hash IS NULL OR code_verifier_hash ~ '^[0-9a-f]{64}$'
        ),
    redirect_uri TEXT NOT NULL
        CONSTRAINT chk_oidc_challenges_redirect_uri_nonempty CHECK (length(trim(redirect_uri)) > 0),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '300 seconds'),
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_oidc_challenges_state_hash UNIQUE (state_hash),
    CONSTRAINT chk_oidc_challenges_ttl CHECK (
        expires_at > created_at AND expires_at <= created_at + INTERVAL '300 seconds'
    )
);

CREATE INDEX IF NOT EXISTS idx_oidc_challenges_state_expires
    ON public.oidc_auth_challenges (state_hash, expires_at);

CREATE INDEX IF NOT EXISTS idx_oidc_challenges_expires_unconsumed
    ON public.oidc_auth_challenges (expires_at)
    WHERE consumed_at IS NULL;

-- Authenticated device sessions (ADR-003: max 5 concurrent sessions, 30d absolute lifetime).
-- device_id is descriptive display metadata only and never an authentication factor (SEC-04).
CREATE TABLE IF NOT EXISTS public.sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    device_id TEXT NULL
        CONSTRAINT chk_sessions_device_id_nonempty CHECK (
            device_id IS NULL OR length(trim(device_id)) > 0
        ),
    user_agent_summary TEXT NULL,
    ip_hash CHAR(64) NULL
        CONSTRAINT chk_sessions_ip_hash CHECK (ip_hash IS NULL OR ip_hash ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '30 days'),
    CONSTRAINT uq_sessions_id_user_id UNIQUE (id, user_id),
    CONSTRAINT chk_sessions_expires_after_created CHECK (absolute_expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_revoked
    ON public.sessions (user_id, revoked_at);

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON public.sessions (user_id, absolute_expires_at)
    WHERE revoked_at IS NULL;

-- Rotating refresh tokens bound to (session_id, user_id) and rotation family (SEC-07, ADR-003).
CREATE TABLE IF NOT EXISTS public.refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL,
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL
        CONSTRAINT chk_refresh_tokens_token_hash CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    family_id UUID NOT NULL DEFAULT gen_random_uuid(),
    parent_id UUID NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '30 days'),
    used_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT uq_refresh_tokens_id_family_session_user UNIQUE (id, family_id, session_id, user_id),
    CONSTRAINT fk_refresh_tokens_session_user
        FOREIGN KEY (session_id, user_id)
        REFERENCES public.sessions(id, user_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_parent
        FOREIGN KEY (parent_id, family_id, session_id, user_id)
        REFERENCES public.refresh_tokens(id, family_id, session_id, user_id)
        ON DELETE SET NULL (parent_id),
    CONSTRAINT chk_refresh_tokens_expires_after_issued CHECK (expires_at > issued_at),
    CONSTRAINT chk_refresh_tokens_not_self_parent CHECK (parent_id IS NULL OR parent_id <> id)
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id
    ON public.refresh_tokens (family_id);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session_id
    ON public.refresh_tokens (session_id);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_expires
    ON public.refresh_tokens (user_id, expires_at);

-- At most one active (unused and unrevoked) refresh token can exist in a rotation family.
CREATE UNIQUE INDEX IF NOT EXISTS uq_refresh_tokens_one_active_per_family
    ON public.refresh_tokens (family_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- 2. Enable and FORCE Row-Level Security on all auth/session tables
-- ---------------------------------------------------------------------------
ALTER TABLE public.identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.identities FORCE ROW LEVEL SECURITY;

ALTER TABLE public.oidc_auth_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.oidc_auth_challenges FORCE ROW LEVEL SECURITY;

ALTER TABLE public.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sessions FORCE ROW LEVEL SECURITY;

ALTER TABLE public.refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.refresh_tokens FORCE ROW LEVEL SECURITY;

-- ---------------------------------------------------------------------------
-- 3. Reset and create fail-closed RLS policies
-- ---------------------------------------------------------------------------
DROP POLICY IF EXISTS identities_isolation_policy ON public.identities;
DROP POLICY IF EXISTS identities_oidc_lookup_policy ON public.identities;

DROP POLICY IF EXISTS oidc_challenges_select_policy ON public.oidc_auth_challenges;
DROP POLICY IF EXISTS oidc_challenges_insert_policy ON public.oidc_auth_challenges;
DROP POLICY IF EXISTS oidc_challenges_update_policy ON public.oidc_auth_challenges;
DROP POLICY IF EXISTS oidc_challenges_delete_owner_policy ON public.oidc_auth_challenges;

DROP POLICY IF EXISTS sessions_isolation_policy ON public.sessions;

DROP POLICY IF EXISTS refresh_tokens_isolation_policy ON public.refresh_tokens;
DROP POLICY IF EXISTS refresh_tokens_hash_lookup_policy ON public.refresh_tokens;

-- identities: user-scoped CRUD + narrow pre-auth SELECT for verified OIDC subject lookup.
CREATE POLICY identities_isolation_policy
    ON public.identities
    FOR ALL
    TO nabdbot_owner, nabdbot_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY identities_oidc_lookup_policy
    ON public.identities
    FOR SELECT
    TO nabdbot_owner, nabdbot_app
    USING (
        provider = NULLIF(current_setting('app.oidc_provider', true), '')
        AND provider_subject = NULLIF(current_setting('app.oidc_provider_subject', true), '')
    );

-- oidc_auth_challenges: fail-closed on app.oidc_state_hash; single-use & unexpired enforced on UPDATE.
CREATE POLICY oidc_challenges_select_policy
    ON public.oidc_auth_challenges
    FOR SELECT
    TO nabdbot_owner, nabdbot_app
    USING (state_hash = NULLIF(current_setting('app.oidc_state_hash', true), '')::bpchar);

CREATE POLICY oidc_challenges_insert_policy
    ON public.oidc_auth_challenges
    FOR INSERT
    TO nabdbot_owner, nabdbot_app
    WITH CHECK (
        state_hash = NULLIF(current_setting('app.oidc_state_hash', true), '')::bpchar
        AND consumed_at IS NULL
    );

CREATE POLICY oidc_challenges_update_policy
    ON public.oidc_auth_challenges
    FOR UPDATE
    TO nabdbot_owner, nabdbot_app
    USING (
        state_hash = NULLIF(current_setting('app.oidc_state_hash', true), '')::bpchar
        AND consumed_at IS NULL
        AND expires_at > now()
    )
    WITH CHECK (
        state_hash = NULLIF(current_setting('app.oidc_state_hash', true), '')::bpchar
        AND consumed_at IS NOT NULL
    );

CREATE POLICY oidc_challenges_delete_owner_policy
    ON public.oidc_auth_challenges
    FOR DELETE
    TO nabdbot_owner
    USING (
        state_hash = NULLIF(current_setting('app.oidc_state_hash', true), '')::bpchar
        OR (
            current_setting('app.oidc_cleanup', true) = 'true'
            AND expires_at < now()
        )
    );

-- sessions: strict tenant isolation on app.current_user_id.
CREATE POLICY sessions_isolation_policy
    ON public.sessions
    FOR ALL
    TO nabdbot_owner, nabdbot_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

-- refresh_tokens: strict tenant isolation + narrow SELECT-only lookup by presented token_hash
-- so POST /v1/auth/refresh can resolve user_id before pinning SET LOCAL app.current_user_id.
CREATE POLICY refresh_tokens_isolation_policy
    ON public.refresh_tokens
    FOR ALL
    TO nabdbot_owner, nabdbot_app
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::uuid);

CREATE POLICY refresh_tokens_hash_lookup_policy
    ON public.refresh_tokens
    FOR SELECT
    TO nabdbot_owner, nabdbot_app
    USING (token_hash = NULLIF(current_setting('app.refresh_token_hash', true), '')::bpchar);

-- ---------------------------------------------------------------------------
-- 4. Least-privilege table grants (app only as needed; worker/audit/admin none)
-- ---------------------------------------------------------------------------
REVOKE ALL ON TABLE
    public.identities,
    public.oidc_auth_challenges,
    public.sessions,
    public.refresh_tokens
FROM PUBLIC, nabdbot_app, nabdbot_worker, nabdbot_audit, nabdbot_admin;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.identities,
    public.sessions
TO nabdbot_app;

-- App cannot hard-delete OIDC challenges or refresh tokens (preserves replay/reuse detection).
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.oidc_auth_challenges,
    public.refresh_tokens
TO nabdbot_app;

-- ---------------------------------------------------------------------------
-- 5. SECURITY INVOKER functions with pinned search_path
-- ---------------------------------------------------------------------------

-- Atomically consume an OIDC PKCE challenge via single-use UPDATE ... RETURNING,
-- falling back to a fail-closed SELECT to distinguish already_consumed / expired / not_found.
CREATE OR REPLACE FUNCTION public.consume_oidc_challenge(
    p_state_hash TEXT
)
RETURNS TABLE (
    challenge_id UUID,
    nonce_hash CHAR(64),
    code_verifier_hash CHAR(64),
    redirect_uri TEXT,
    status TEXT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_now TIMESTAMPTZ := now();
    v_consumed RECORD;
    v_existing RECORD;
BEGIN
    IF p_state_hash IS NULL OR p_state_hash !~ '^[0-9a-f]{64}$' THEN
        RETURN QUERY SELECT NULL::UUID, NULL::CHAR(64), NULL::CHAR(64), NULL::TEXT, 'not_found'::TEXT;
        RETURN;
    END IF;

    UPDATE public.oidc_auth_challenges AS c
    SET consumed_at = v_now
    WHERE c.state_hash = p_state_hash::CHAR(64)
      AND c.consumed_at IS NULL
      AND c.expires_at > v_now
    RETURNING
        c.id,
        c.nonce_hash,
        c.code_verifier_hash,
        c.redirect_uri
    INTO v_consumed;

    IF FOUND THEN
        RETURN QUERY SELECT
            v_consumed.id,
            v_consumed.nonce_hash,
            v_consumed.code_verifier_hash,
            v_consumed.redirect_uri,
            'consumed'::TEXT;
        RETURN;
    END IF;

    -- Plain SELECT (without FOR UPDATE) applies only oidc_challenges_select_policy
    -- (still fail-closed on app.oidc_state_hash), so consumed/expired rows remain
    -- distinguishable from missing/cross-context rows while keeping UPDATE RLS strict.
    SELECT
        c.id,
        c.expires_at,
        c.consumed_at
    INTO v_existing
    FROM public.oidc_auth_challenges AS c
    WHERE c.state_hash = p_state_hash::CHAR(64);

    IF NOT FOUND THEN
        RETURN QUERY SELECT NULL::UUID, NULL::CHAR(64), NULL::CHAR(64), NULL::TEXT, 'not_found'::TEXT;
        RETURN;
    END IF;

    IF v_existing.consumed_at IS NOT NULL THEN
        RETURN QUERY SELECT v_existing.id, NULL::CHAR(64), NULL::CHAR(64), NULL::TEXT, 'already_consumed'::TEXT;
        RETURN;
    END IF;

    IF v_existing.expires_at <= v_now THEN
        RETURN QUERY SELECT v_existing.id, NULL::CHAR(64), NULL::CHAR(64), NULL::TEXT, 'expired'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT NULL::UUID, NULL::CHAR(64), NULL::CHAR(64), NULL::TEXT, 'not_found'::TEXT;
END;
$$;

-- Atomically rotate a refresh token with FOR UPDATE locking and reuse family revocation.
-- Requires SET LOCAL app.current_user_id = '<user_id>' in the caller transaction.
CREATE OR REPLACE FUNCTION public.rotate_refresh_token(
    p_token_hash TEXT,
    p_new_token_hash TEXT,
    p_new_expires_at TIMESTAMPTZ DEFAULT (now() + INTERVAL '30 days')
)
RETURNS TABLE (
    status TEXT,
    new_token_id UUID,
    session_id UUID,
    family_id UUID,
    user_id UUID,
    expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_now TIMESTAMPTZ := now();
    v_lookup RECORD;
    v_session RECORD;
    v_token RECORD;
    v_effective_expires_at TIMESTAMPTZ;
    v_new_token_id UUID;
BEGIN
    IF p_new_token_hash IS NULL OR p_new_token_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid new refresh token hash format' USING ERRCODE = '23514';
    END IF;

    IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
        RETURN QUERY SELECT 'token_not_found'::TEXT, NULL::UUID, NULL::UUID, NULL::UUID, NULL::UUID, NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    -- Lock ordering: resolve session_id first, then lock sessions BEFORE refresh_tokens
    -- so concurrent rotation and revoke_session never invert lock order.
    SELECT rt.session_id, rt.user_id
    INTO v_lookup
    FROM public.refresh_tokens AS rt
    WHERE rt.token_hash = p_token_hash::CHAR(64);

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'token_not_found'::TEXT, NULL::UUID, NULL::UUID, NULL::UUID, NULL::UUID, NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    SELECT s.id, s.user_id, s.revoked_at, s.absolute_expires_at
    INTO v_session
    FROM public.sessions AS s
    WHERE s.id = v_lookup.session_id
      AND s.user_id = v_lookup.user_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'token_not_found'::TEXT, NULL::UUID, NULL::UUID, NULL::UUID, NULL::UUID, NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    SELECT
        rt.id,
        rt.session_id,
        rt.user_id,
        rt.family_id,
        rt.expires_at,
        rt.used_at,
        rt.revoked_at
    INTO v_token
    FROM public.refresh_tokens AS rt
    WHERE rt.token_hash = p_token_hash::CHAR(64)
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'token_not_found'::TEXT, NULL::UUID, NULL::UUID, NULL::UUID, NULL::UUID, NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    -- Reuse of an already-rotated token revokes the entire token family and session (SEC-07).
    IF v_token.used_at IS NOT NULL THEN
        UPDATE public.refresh_tokens AS rt
        SET revoked_at = COALESCE(rt.revoked_at, v_now)
        WHERE rt.family_id = v_token.family_id
          AND rt.user_id = v_token.user_id
          AND rt.revoked_at IS NULL;

        UPDATE public.sessions AS s
        SET revoked_at = COALESCE(s.revoked_at, v_now)
        WHERE s.id = v_session.id
          AND s.user_id = v_session.user_id
          AND s.revoked_at IS NULL;

        RETURN QUERY SELECT
            'token_reuse_detected'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    IF v_session.revoked_at IS NOT NULL THEN
        UPDATE public.refresh_tokens AS rt
        SET revoked_at = COALESCE(rt.revoked_at, v_now)
        WHERE rt.id = v_token.id
          AND rt.revoked_at IS NULL;

        RETURN QUERY SELECT
            'session_revoked'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    IF v_token.revoked_at IS NOT NULL THEN
        RETURN QUERY SELECT
            'token_revoked'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    IF v_session.absolute_expires_at <= v_now THEN
        RETURN QUERY SELECT
            'session_expired'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    IF v_token.expires_at <= v_now THEN
        RETURN QUERY SELECT
            'token_expired'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    v_effective_expires_at := LEAST(
        COALESCE(p_new_expires_at, v_now + INTERVAL '30 days'),
        v_session.absolute_expires_at
    );

    IF v_effective_expires_at <= v_now THEN
        RETURN QUERY SELECT
            'session_expired'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    -- Mark parent used before inserting child to satisfy uq_refresh_tokens_one_active_per_family.
    UPDATE public.refresh_tokens AS rt
    SET used_at = v_now
    WHERE rt.id = v_token.id
      AND rt.used_at IS NULL
      AND rt.revoked_at IS NULL;

    IF NOT FOUND THEN
        RETURN QUERY SELECT
            'token_reuse_detected'::TEXT,
            NULL::UUID,
            v_session.id,
            v_token.family_id,
            v_token.user_id,
            NULL::TIMESTAMPTZ;
        RETURN;
    END IF;

    INSERT INTO public.refresh_tokens (
        session_id,
        user_id,
        token_hash,
        family_id,
        parent_id,
        issued_at,
        expires_at
    )
    VALUES (
        v_session.id,
        v_token.user_id,
        p_new_token_hash::CHAR(64),
        v_token.family_id,
        v_token.id,
        v_now,
        v_effective_expires_at
    )
    RETURNING id INTO v_new_token_id;

    UPDATE public.sessions AS s
    SET last_seen_at = v_now
    WHERE s.id = v_session.id
      AND s.user_id = v_session.user_id;

    RETURN QUERY SELECT
        'rotated'::TEXT,
        v_new_token_id,
        v_session.id,
        v_token.family_id,
        v_token.user_id,
        v_effective_expires_at;
END;
$$;

-- Revoke a session and all unrevoked refresh tokens attached to it (lock order: sessions -> refresh_tokens).
CREATE OR REPLACE FUNCTION public.revoke_session(
    p_session_id UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_now TIMESTAMPTZ := now();
    v_revoked_id UUID;
BEGIN
    UPDATE public.sessions AS s
    SET revoked_at = COALESCE(s.revoked_at, v_now)
    WHERE s.id = p_session_id
    RETURNING s.id INTO v_revoked_id;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    UPDATE public.refresh_tokens AS rt
    SET revoked_at = COALESCE(rt.revoked_at, v_now)
    WHERE rt.session_id = v_revoked_id
      AND rt.revoked_at IS NULL;

    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION public.consume_oidc_challenge(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rotate_refresh_token(TEXT, TEXT, TIMESTAMPTZ) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.revoke_session(UUID) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.consume_oidc_challenge(TEXT) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.rotate_refresh_token(TEXT, TEXT, TIMESTAMPTZ) TO nabdbot_app;
GRANT EXECUTE ON FUNCTION public.revoke_session(UUID) TO nabdbot_app;

COMMIT;
