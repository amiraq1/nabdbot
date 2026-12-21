package com.amnabd.nabdbot.data

import com.amnabd.nabdbot.NabdbotDestination
import com.amnabd.nabdbot.isDeveloperCredentialEnabled
import com.amnabd.nabdbot.sessionGateDestination
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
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
    fun pendingServerNonceIsPersistedEncryptedAndCanBeClearedWithoutLosingSession() {
        val storage = MemoryEncryptedSessionStorage()
        val store = SecureSessionStore(storage, TestSessionCipher())
        val session = sampleSession()
        val pending = PendingOidcFlow(
            state = "server-state-value-123456",
            nonce = "server-nonce-value-abcdef012345",
            expiresAtEpochMillis = 5_000L
        )

        assertTrue(store.saveSession(session))
        assertTrue(store.savePendingFlow(pending))
        assertFalse(storage.ciphertext.orEmpty().contains(pending.state))
        assertFalse(storage.ciphertext.orEmpty().contains(pending.nonce))
        assertEquals(pending, store.readPendingFlow())

        store.clearPendingFlow(pending.state)

        assertNull(store.readPendingFlow())
        assertEquals(session, store.readSession())
    }

    @Test
    fun clearPendingFlowForOlderChallengeDoesNotRemoveNewerChallenge() {
        val store = SecureSessionStore(MemoryEncryptedSessionStorage(), TestSessionCipher())
        val newer = PendingOidcFlow("new-state-value-123456", "new-nonce-value-abcdef", 5_000L)
        assertTrue(store.savePendingFlow(newer))

        store.clearPendingFlow("old-state-value-123456")

        assertEquals(newer, store.readPendingFlow())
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
    fun signInFlowWiresWebClientIdAndServerNonceExchangesIdTokenAndPersistsSession() = runBlocking {
        val storage = MemoryEncryptedSessionStorage()
        val store = SecureSessionStore(storage, TestSessionCipher())
        val state = "server-state-value-123456"
        val nonce = "server-nonce-value-abcdef012345"
        val idToken = "signed-google-id-token"
        var requestedClientId: String? = null
        var requestedNonce: String? = null
        var exchangedToken: String? = null
        var exchangedState: String? = null
        var exchangedDeviceId: String? = null
        val now = 10_000L
        val flow = OidcSignInFlow(
            serverClientId = "web-client.apps.googleusercontent.com",
            start = { Result.success(OidcStartResponse(state, nonce, 300L)) },
            credentialProvider = GoogleIdTokenProvider { clientId, requestNonce ->
                requestedClientId = clientId
                requestedNonce = requestNonce
                assertEquals(nonce, store.readPendingFlow()?.nonce)
                idToken
            },
            exchange = { token, receivedState, deviceId ->
                exchangedToken = token
                exchangedState = receivedState
                exchangedDeviceId = deviceId
                Result.success(
                    OidcTokenResponse(
                        accessToken = "access-token",
                        expiresInSeconds = 900,
                        refreshToken = "refresh-token",
                        refreshExpiresAt = "2030-01-01T00:00:00Z"
                    )
                )
            },
            sessionStore = store,
            deviceId = { "device-test" },
            nowEpochMillis = { now }
        )

        val session = flow.signIn()

        assertEquals("web-client.apps.googleusercontent.com", requestedClientId)
        assertEquals(nonce, requestedNonce)
        assertEquals(idToken, exchangedToken)
        assertEquals(state, exchangedState)
        assertEquals("device-test", exchangedDeviceId)
        assertEquals("access-token", session.accessToken)
        assertEquals(session, store.readSession())
        assertNull(store.readPendingFlow())
        assertFalse(storage.ciphertext.orEmpty().contains(idToken))
    }

    @Test
    fun signInCancellationClearsOnlyItsPendingChallenge() {
        val store = SecureSessionStore(MemoryEncryptedSessionStorage(), TestSessionCipher())
        val flow = OidcSignInFlow(
            serverClientId = "web-client.apps.googleusercontent.com",
            start = {
                Result.success(
                    OidcStartResponse(
                        "cancel-state-value-123456",
                        "cancel-nonce-value-abcdef0123",
                        300L
                    )
                )
            },
            credentialProvider = GoogleIdTokenProvider { _, _ ->
                throw CancellationException("User cancelled Credential Manager")
            },
            exchange = { _, _, _ -> error("exchange must not run after cancellation") },
            sessionStore = store
        )

        assertThrows(CancellationException::class.java) { runBlocking { flow.signIn() } }
        assertNull(store.readPendingFlow())
        assertNull(store.readSession())
    }

    @Test
    fun signInBackendErrorClearsPendingChallengeAndDoesNotPersistSession() {
        val store = SecureSessionStore(MemoryEncryptedSessionStorage(), TestSessionCipher())
        val flow = OidcSignInFlow(
            serverClientId = "web-client.apps.googleusercontent.com",
            start = {
                Result.success(
                    OidcStartResponse(
                        "error-state-value-123456",
                        "error-nonce-value-abcdef0123",
                        300L
                    )
                )
            },
            credentialProvider = GoogleIdTokenProvider { _, _ -> "temporary-id-token" },
            exchange = { _, _, _ -> Result.failure(IllegalStateException("exchange failed")) },
            sessionStore = store
        )

        val error = assertThrows(IllegalStateException::class.java) {
            runBlocking { flow.signIn() }
        }

        assertEquals("exchange failed", error.message)
        assertNull(store.readPendingFlow())
        assertNull(store.readSession())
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

    private fun sampleSession() = UserSession(
        accessToken = "access-token-secret",
        refreshToken = "refresh-token-secret",
        expiresAtEpochMillis = 10_000,
        refreshExpiresAt = "2030-01-01T00:00:00Z",
        deviceId = "device-id-display-only",
        email = "user@example.test",
        displayName = "User"
    )
}
