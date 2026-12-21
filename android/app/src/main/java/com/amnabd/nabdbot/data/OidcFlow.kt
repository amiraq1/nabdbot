package com.amnabd.nabdbot.data

internal data class OidcStartResponse(
    val state: String,
    val nonce: String,
    val expiresInSeconds: Long
)

internal data class OidcTokenResponse(
    val accessToken: String,
    val expiresInSeconds: Long,
    val refreshToken: String,
    val refreshExpiresAt: String
)

/** Injectable boundary around Android Credential Manager; the server-issued nonce is passed verbatim. */
internal fun interface GoogleIdTokenProvider {
    suspend fun getIdToken(serverClientId: String, nonce: String): String
}

/**
 * Executes the backend challenge, Google Credential Manager request and ID-token exchange as one
 * cancellable operation. Pending state is encrypted in [SecureSessionStore] and always cleared.
 */
internal class OidcSignInFlow(
    private val serverClientId: String,
    private val start: suspend () -> Result<OidcStartResponse>,
    private val credentialProvider: GoogleIdTokenProvider,
    private val exchange: suspend (idToken: String, state: String, deviceId: String) -> Result<OidcTokenResponse>,
    private val sessionStore: SecureSessionStore,
    private val deviceId: () -> String = sessionStore::getOrCreateDeviceId,
    private val nowEpochMillis: () -> Long = System::currentTimeMillis
) {
    suspend fun signIn(): UserSession {
        sessionStore.clearPendingFlow()
        require(serverClientId.isNotBlank()) { "Google sign-in is not configured." }

        val challenge = start().getOrThrow()
        require(challenge.state.length in MIN_CHALLENGE_LENGTH..MAX_CHALLENGE_LENGTH)
        require(challenge.nonce.length in MIN_CHALLENGE_LENGTH..MAX_CHALLENGE_LENGTH)
        require(challenge.state.all(::isOpaqueTokenCharacter))
        require(challenge.nonce.all(::isOpaqueTokenCharacter))
        require(challenge.expiresInSeconds in 1..MAX_CHALLENGE_TTL_SECONDS)

        val pending = PendingOidcFlow(
            state = challenge.state,
            nonce = challenge.nonce,
            expiresAtEpochMillis = nowEpochMillis() + challenge.expiresInSeconds * 1_000L
        )
        check(sessionStore.savePendingFlow(pending)) { "Unable to persist sign-in challenge." }

        try {
            val idToken = credentialProvider.getIdToken(serverClientId, challenge.nonce)
            require(idToken.isNotBlank() && idToken.length <= MAX_ID_TOKEN_CHARS)
            check(pending.expiresAtEpochMillis > nowEpochMillis()) { "Sign-in challenge expired." }
            val currentDeviceId = deviceId()
            val tokens = exchange(idToken, challenge.state, currentDeviceId).getOrThrow()
            val session = UserSession(
                accessToken = tokens.accessToken,
                refreshToken = tokens.refreshToken,
                expiresAtEpochMillis = nowEpochMillis() + tokens.expiresInSeconds * 1_000L,
                refreshExpiresAt = tokens.refreshExpiresAt,
                deviceId = currentDeviceId
            )
            check(sessionStore.saveSession(session)) { "Unable to persist authenticated session." }
            return session
        } finally {
            sessionStore.clearPendingFlow(challenge.state)
        }
    }

    private fun isOpaqueTokenCharacter(char: Char): Boolean =
        char.isLetterOrDigit() || char == '-' || char == '_' || char == '.'

    private companion object {
        const val MIN_CHALLENGE_LENGTH = 20
        const val MAX_CHALLENGE_LENGTH = 256
        const val MAX_CHALLENGE_TTL_SECONDS = 600L
        const val MAX_ID_TOKEN_CHARS = 8_192
    }
}
