package com.amnabd.nabdbot.data

import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Exact redirect URI used by the backend contract and allowlist. */
const val OIDC_REDIRECT_URI = "com.nabdbot.app:/oauth2redirect"

internal data class OidcCallback(val code: String, val state: String)

internal enum class OidcCallbackFailure {
    INVALID_CALLBACK,
    STATE_INVALID,
    CODE_MISSING,
    EXPIRED,
    CANCELLED
}

internal class OidcCallbackException(val failure: OidcCallbackFailure) : Exception(
    when (failure) {
        OidcCallbackFailure.INVALID_CALLBACK -> "The sign-in callback is invalid."
        OidcCallbackFailure.STATE_INVALID -> "The sign-in state is invalid."
        OidcCallbackFailure.CODE_MISSING -> "The sign-in response did not include an authorization code."
        OidcCallbackFailure.EXPIRED -> "The sign-in request expired."
        OidcCallbackFailure.CANCELLED -> "Sign-in was cancelled."
    }
)

/** PKCE helpers use a CSPRNG verifier and the unpadded base64url S256 encoding from RFC 7636. */
internal object Pkce {
    private const val VERIFIER_BYTES = 32
    private const val MIN_VERIFIER_LENGTH = 43
    private const val MAX_VERIFIER_LENGTH = 128
    private const val UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

    fun createVerifier(random: SecureRandom = SecureRandom()): String {
        val bytes = ByteArray(VERIFIER_BYTES)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    fun challenge(verifier: String): String {
        require(verifier.length in MIN_VERIFIER_LENGTH..MAX_VERIFIER_LENGTH)
        require(verifier.all { it in UNRESERVED })
        val digest = MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
    }
}

/**
 * Checks the app redirect, server-issued state, expiry, and authorization code. Pending state is
 * cleared in `finally` for success, provider cancellation, malformed callbacks, and mismatches.
 */
internal fun validateAndClearOidcCallback(
    rawCallback: String?,
    pending: PendingOidcFlow?,
    clearPending: () -> Unit,
    nowEpochMillis: Long = System.currentTimeMillis()
): OidcCallback {
    return try {
        val flow = pending ?: throw OidcCallbackException(OidcCallbackFailure.STATE_INVALID)
        if (flow.expiresAtEpochMillis <= nowEpochMillis) {
            throw OidcCallbackException(OidcCallbackFailure.EXPIRED)
        }
        val uri = runCatching { URI(rawCallback ?: "") }.getOrNull()
            ?: throw OidcCallbackException(OidcCallbackFailure.INVALID_CALLBACK)
        val expected = URI(flow.redirectUri)
        if (uri.scheme != expected.scheme || uri.rawPath != expected.rawPath ||
            uri.rawAuthority != null || uri.rawFragment != null
        ) {
            throw OidcCallbackException(OidcCallbackFailure.INVALID_CALLBACK)
        }
        val parameters = parseQuery(uri.rawQuery)
        val states = parameters["state"].orEmpty()
        if (states.size != 1 || !constantTimeEquals(states.single(), flow.state)) {
            throw OidcCallbackException(OidcCallbackFailure.STATE_INVALID)
        }
        if (parameters["error"].orEmpty().isNotEmpty()) {
            throw OidcCallbackException(OidcCallbackFailure.CANCELLED)
        }
        val codes = parameters["code"].orEmpty()
        if (codes.size != 1 || codes.single().isBlank()) {
            throw OidcCallbackException(OidcCallbackFailure.CODE_MISSING)
        }
        OidcCallback(code = codes.single(), state = states.single())
    } finally {
        clearPending()
    }
}

private fun parseQuery(rawQuery: String?): Map<String, List<String>> {
    if (rawQuery.isNullOrEmpty()) return emptyMap()
    val result = linkedMapOf<String, MutableList<String>>()
    rawQuery.split('&').forEach { pair ->
        val separator = pair.indexOf('=')
        val rawKey = if (separator < 0) pair else pair.substring(0, separator)
        val rawValue = if (separator < 0) "" else pair.substring(separator + 1)
        val key = runCatching { URLDecoder.decode(rawKey, Charsets.UTF_8.name()) }.getOrNull()
            ?: throw OidcCallbackException(OidcCallbackFailure.INVALID_CALLBACK)
        val value = runCatching { URLDecoder.decode(rawValue, Charsets.UTF_8.name()) }.getOrNull()
            ?: throw OidcCallbackException(OidcCallbackFailure.INVALID_CALLBACK)
        result.getOrPut(key) { mutableListOf() }.add(value)
    }
    return result
}

private fun constantTimeEquals(left: String, right: String): Boolean =
    MessageDigest.isEqual(left.toByteArray(Charsets.UTF_8), right.toByteArray(Charsets.UTF_8))
