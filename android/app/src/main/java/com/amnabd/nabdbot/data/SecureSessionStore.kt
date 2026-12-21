package com.amnabd.nabdbot.data

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import java.util.UUID

/** The encrypted session payload held only in app memory after decryption. */
data class UserSession(
    val accessToken: String,
    val refreshToken: String,
    val expiresAtEpochMillis: Long,
    val refreshExpiresAt: String,
    val deviceId: String,
    val email: String? = null,
    val displayName: String? = null
)

/** Short-lived OIDC state and nonce stay encrypted while a sign-in attempt is active. */
data class PendingOidcFlow(
    val state: String,
    val nonce: String,
    val expiresAtEpochMillis: Long
)

internal data class Ciphertext(val iv: ByteArray, val bytes: ByteArray)

/** Injectable seam: production uses Android Keystore; JVM tests can provide a deterministic cipher. */
internal interface SessionCipher {
    fun encrypt(plaintext: ByteArray): Ciphertext
    fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray
    fun clearKey() = Unit
}

internal interface EncryptedSessionStorage {
    fun readIv(): String?
    fun readCiphertext(): String?
    fun write(iv: String, ciphertext: String): Boolean
    fun clear()
}

private class SharedPreferencesEncryptedSessionStorage(context: Context) : EncryptedSessionStorage {
    private val preferences: SharedPreferences = context.applicationContext.getSharedPreferences(
        PREFS_NAME,
        Context.MODE_PRIVATE
    )

    override fun readIv(): String? = preferences.getString(KEY_IV, null)
    override fun readCiphertext(): String? = preferences.getString(KEY_CIPHERTEXT, null)

    override fun write(iv: String, ciphertext: String): Boolean = preferences.edit()
        .putString(KEY_IV, iv)
        .putString(KEY_CIPHERTEXT, ciphertext)
        .commit()

    // Force logout/corruption cleanup to reach disk before returning; apply() is asynchronous.
    @SuppressLint("ApplySharedPref")
    override fun clear() {
        preferences.edit().clear().commit()
    }

    private companion object {
        const val PREFS_NAME = "nabdbot_secure_session"
        const val KEY_IV = "iv"
        const val KEY_CIPHERTEXT = "ciphertext"
    }
}

/** AES-256-GCM with a non-exportable key generated and retained by Android Keystore. */
internal class AndroidKeystoreSessionCipher : SessionCipher {
    override fun encrypt(plaintext: ByteArray): Ciphertext {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        return Ciphertext(cipher.iv, cipher.doFinal(plaintext))
    }

    override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == GCM_IV_BYTES) { "Invalid encrypted session." }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    override fun clearKey() {
        runCatching {
            val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (store.containsAlias(KEY_ALIAS)) store.deleteEntry(KEY_ALIAS)
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "nabdbot.session.aes256gcm"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BITS = 128
    }
}

/**
 * Stores the entire authentication record as one authenticated AES-GCM ciphertext. SharedPreferences
 * contains only a base64 IV and ciphertext; malformed or unauthentic data fails closed and is wiped.
 */
class SecureSessionStore internal constructor(
    private val storage: EncryptedSessionStorage,
    private val cipher: SessionCipher
) {
    constructor(context: Context) : this(
        SharedPreferencesEncryptedSessionStorage(context),
        AndroidKeystoreSessionCipher()
    )

    @Synchronized
    fun readSession(): UserSession? = readRecord()?.session

    @Synchronized
    fun saveSession(session: UserSession): Boolean = updateRecord { it.copy(session = session) }

    @Synchronized
    fun readPendingFlow(): PendingOidcFlow? = readRecord()?.pendingFlow

    @Synchronized
    fun savePendingFlow(flow: PendingOidcFlow): Boolean =
        updateRecord { it.copy(pendingFlow = flow) }

    @Synchronized
    fun clearPendingFlow(expectedState: String? = null) {
        val record = readRecord() ?: return
        if (expectedState != null && record.pendingFlow?.state != expectedState) return
        val updated = record.copy(pendingFlow = null)
        if (updated.session == null && updated.deviceId == null) {
            storage.clear()
        } else {
            writeRecord(updated)
        }
    }

    /** A random, display-only installation identifier; it is not an authentication factor. */
    @Synchronized
    fun getOrCreateDeviceId(): String {
        val record = readRecord() ?: Record()
        record.deviceId?.let { return it }
        val id = UUID.randomUUID().toString()
        writeRecord(record.copy(deviceId = id))
        return id
    }

    @Synchronized
    fun clear() {
        storage.clear()
        cipher.clearKey()
    }

    private fun updateRecord(transform: (Record) -> Record): Boolean {
        val current = readRecord() ?: Record()
        return writeRecord(transform(current))
    }

    private fun readRecord(): Record? {
        val ivText = storage.readIv()
        val ciphertextText = storage.readCiphertext()
        if (ivText == null && ciphertextText == null) return Record()
        if (ivText.isNullOrBlank() || ciphertextText.isNullOrBlank()) {
            wipeCorruptRecord()
            return null
        }
        return try {
            val plaintext = cipher.decrypt(
                Base64.getDecoder().decode(ivText),
                Base64.getDecoder().decode(ciphertextText)
            )
            try {
                decodeRecord(String(plaintext, Charsets.UTF_8))
            } finally {
                plaintext.fill(0)
            }
        } catch (_: Exception) {
            wipeCorruptRecord()
            null
        }
    }

    private fun writeRecord(record: Record): Boolean {
        if (record.session == null && record.pendingFlow == null && record.deviceId == null) {
            storage.clear()
            return true
        }
        return try {
            val plaintext = encodeRecord(record).toByteArray(Charsets.UTF_8)
            val sealed = try {
                cipher.encrypt(plaintext)
            } finally {
                plaintext.fill(0)
            }
            storage.write(
                Base64.getEncoder().encodeToString(sealed.iv),
                Base64.getEncoder().encodeToString(sealed.bytes)
            )
        } catch (_: Exception) {
            false
        }
    }

    private fun wipeCorruptRecord() {
        storage.clear()
        cipher.clearKey()
    }

    private fun encodeRecord(record: Record): String {
        val root = JSONObject()
        record.deviceId?.let { root.put("device_id", it) }
        record.session?.let { session ->
            root.put("session", JSONObject().apply {
                put("access_token", session.accessToken)
                put("refresh_token", session.refreshToken)
                put("expires_at_epoch_ms", session.expiresAtEpochMillis)
                put("refresh_expires_at", session.refreshExpiresAt)
                put("device_id", session.deviceId)
                put("email", session.email)
                put("display_name", session.displayName)
            })
        }
        record.pendingFlow?.let { flow ->
            root.put("pending_oidc", JSONObject().apply {
                put("state", flow.state)
                put("nonce", flow.nonce)
                put("expires_at_epoch_ms", flow.expiresAtEpochMillis)
            })
        }
        return root.toString()
    }

    private fun decodeRecord(value: String): Record {
        val root = JSONObject(value)
        val sessionJson = root.optJSONObject("session")
        val session = sessionJson?.let {
            UserSession(
                accessToken = it.getString("access_token"),
                refreshToken = it.getString("refresh_token"),
                expiresAtEpochMillis = it.getLong("expires_at_epoch_ms"),
                refreshExpiresAt = it.optString("refresh_expires_at"),
                deviceId = it.optString("device_id"),
                email = it.optNullableString("email"),
                displayName = it.optNullableString("display_name")
            )
        }
        val pendingJson = root.optJSONObject("pending_oidc")
        // Drop an obsolete browser/PKCE flow that has no nonce; preserve any valid session.
        val pendingFlow = pendingJson?.let {
            val state = it.optString("state").takeIf(String::isNotBlank)
            val nonce = it.optString("nonce").takeIf(String::isNotBlank)
            val expiry = it.optLong("expires_at_epoch_ms", 0L)
            if (state == null || nonce == null || expiry <= 0L) null
            else PendingOidcFlow(state, nonce, expiry)
        }
        return Record(
            session = session,
            pendingFlow = pendingFlow,
            deviceId = root.optNullableString("device_id")
        )
    }

    private data class Record(
        val session: UserSession? = null,
        val pendingFlow: PendingOidcFlow? = null,
        val deviceId: String? = null
    )

    private companion object {
        fun JSONObject.optNullableString(key: String): String? =
            if (isNull(key)) null else optString(key).ifEmpty { null }
    }
}
