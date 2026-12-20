package com.amnabd.nabdbot.data

import com.amnabd.nabdbot.NabdbotDestination
import com.amnabd.nabdbot.isDeveloperCredentialEnabled
import com.amnabd.nabdbot.sessionGateDestination
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

internal class MemoryEncryptedSessionStorage : EncryptedSessionStorage {
    var iv: String? = null
    var ciphertext: String? = null
    var clearCount = 0

    override fun readIv(): String? = iv
    override fun readCiphertext(): String? = ciphertext
    override fun write(iv: String, ciphertext: String): Boolean {
        this.iv = iv
        this.ciphertext = ciphertext
        return true
    }
    override fun clear() {
        iv = null
        ciphertext = null
        clearCount++
    }
}

internal class TestSessionCipher : SessionCipher {
    var clearKeyCount = 0
    override fun encrypt(plaintext: ByteArray): Ciphertext = Ciphertext(
        iv = ByteArray(12) { index -> index.toByte() },
        bytes = plaintext.map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
    )
    override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == 12)
        return ciphertext.map { (it.toInt() xor 0x5a).toByte() }.toByteArray()
    }
    override fun clearKey() {
        clearKeyCount++
    }
}

class SecureSessionStoreTest {
    @Test
    fun pkceMatchesRfc7636S256Vector() {
        val verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        assertEquals(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            Pkce.challenge(verifier)
        )
    }

    @Test
    fun pkceVerifierHasSufficientEntropyAndOnlyUnreservedCharacters() {
        val verifier = Pkce.createVerifier()
        assertEquals(43, verifier.length)
        assertTrue(verifier.matches(Regex("^[A-Za-z0-9_-]{43}$")))
        assertFalse(verifier == Pkce.createVerifier())
        assertEquals(43, Pkce.challenge(verifier).length)
    }

    @Test
    fun encryptedStoreRoundTripsSessionAndKeepsPlaintextOutOfStorage() {
        val storage = MemoryEncryptedSessionStorage()
        val store = SecureSessionStore(storage, TestSessionCipher())
        val session = sampleSession()

        assertTrue(store.saveSession(session))
        assertFalse(storage.ciphertext.orEmpty().contains(session.accessToken))
        assertFalse(storage.ciphertext.orEmpty().contains(session.refreshToken))
        assertEquals(session, store.readSession())
    }

    @Test
    fun wipeRemovesSessionAndEncryptedRecord() {
        val storage = MemoryEncryptedSessionStorage()
        val cipher = TestSessionCipher()
        val store = SecureSessionStore(storage, cipher)
        assertTrue(store.saveSession(sampleSession()))

        store.clear()

        assertNull(store.readSession())
        assertNull(storage.iv)
        assertNull(storage.ciphertext)
        assertEquals(1, cipher.clearKeyCount)
    }

    @Test
    fun corruptedCiphertextFailsClosedAndWipesStoredValues() {
        val storage = MemoryEncryptedSessionStorage()
        val cipher = TestSessionCipher()
        val store = SecureSessionStore(storage, cipher)
        assertTrue(store.saveSession(sampleSession()))
        storage.ciphertext = Base64.getEncoder().encodeToString("corrupted".toByteArray())

        assertNull(store.readSession())
        assertNull(storage.iv)
        assertNull(storage.ciphertext)
        assertEquals(1, cipher.clearKeyCount)
    }

    @Test
    fun mismatchedCallbackStateIsRejectedAndPendingStateIsCleared() {
        val (store, _) = storeWithPendingFlow()

        val failure = assertThrows(OidcCallbackException::class.java) {
            validateAndClearOidcCallback(
                "com.nabdbot.app:/oauth2redirect?code=secret-code&state=wrong-state",
                store.readPendingFlow(),
                store::clearPendingFlow,
                nowEpochMillis = 1_000L
            )
        }

        assertEquals(OidcCallbackFailure.STATE_INVALID, failure.failure)
        assertNull(store.readPendingFlow())
    }

    @Test
    fun callbackWithoutCodeIsRejectedAndPendingStateIsCleared() {
        val (store, _) = storeWithPendingFlow()

        val failure = assertThrows(OidcCallbackException::class.java) {
            validateAndClearOidcCallback(
                "com.nabdbot.app:/oauth2redirect?state=server-state-value-123456",
                store.readPendingFlow(),
                store::clearPendingFlow,
                nowEpochMillis = 1_000L
            )
        }

        assertEquals(OidcCallbackFailure.CODE_MISSING, failure.failure)
        assertNull(store.readPendingFlow())
    }

    @Test
    fun validCallbackReturnsCodeAndClearsPendingState() {
        val (store, flow) = storeWithPendingFlow()

        val callback = validateAndClearOidcCallback(
            "com.nabdbot.app:/oauth2redirect?code=auth-code&state=${flow.state}",
            store.readPendingFlow(),
            store::clearPendingFlow,
            nowEpochMillis = 1_000L
        )

        assertEquals("auth-code", callback.code)
        assertEquals(flow.state, callback.state)
        assertNull(store.readPendingFlow())
    }

    @Test
    fun sessionGateBlocksUnauthenticatedNavigationAndAllowsActiveSession() {
        assertEquals(
            NabdbotDestination.ONBOARDING,
            sessionGateDestination(false, NabdbotDestination.SETTINGS)
        )
        assertEquals(
            NabdbotDestination.CHAT,
            sessionGateDestination(true, NabdbotDestination.CHAT)
        )
    }

    @Test
    fun developerCredentialsAreAvailableOnlyInDebugBuilds() {
        assertFalse(isDeveloperCredentialEnabled(false, "dev-token"))
        assertTrue(isDeveloperCredentialEnabled(true, "dev-token"))
        assertFalse(isDeveloperCredentialEnabled(true, "  "))
    }

    private fun storeWithPendingFlow(): Pair<SecureSessionStore, PendingOidcFlow> {
        val store = SecureSessionStore(MemoryEncryptedSessionStorage(), TestSessionCipher())
        val flow = PendingOidcFlow(
            state = "server-state-value-123456",
            codeVerifier = "verifier-never-logs-and-stays-encrypted-0123456789abcd",
            redirectUri = OIDC_REDIRECT_URI,
            expiresAtEpochMillis = 5_000L
        )
        assertTrue(store.savePendingFlow(flow))
        return store to flow
    }

    private fun sampleSession() = UserSession(
        accessToken = "access-token-secret",
        refreshToken = "refresh-token-secret",
        expiresAtEpochMillis = 10_000L,
        refreshExpiresAt = "2030-01-01T00:00:00Z",
        deviceId = "device-id-display-only",
        email = "user@example.test",
        displayName = "User"
    )
}
