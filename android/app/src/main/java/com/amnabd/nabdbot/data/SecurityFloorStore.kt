package com.amnabd.nabdbot.data

import android.content.Context
import android.os.SystemClock
import com.amnabd.nabdbot.BuildConfig
import org.json.JSONObject
import java.util.Base64

/** Durable cache stores the original signed payload and signature together with both clocks. */
class SecurityFloorStore(context: Context, private val keys: Map<String, ByteArray> = ProductionFloorKeys.keys,
                         private val revoked: Set<String> = ProductionFloorKeys.revoked) {
    private val prefs = context.getSharedPreferences("verified_security_floor", Context.MODE_PRIVATE)

    @Synchronized fun recordHardUpgradeMinimum(minimum: Long) {
        if (minimum <= 0L) return
        val saved = prefs.getLong("hard_upgrade_minimum", 0L)
        val effective = maxOf(saved, minimum)
        prefs.edit().putLong("hard_upgrade_minimum", effective).commit()
        ApiSecurityPolicy.minimumVersionCode = maxOf(
            ApiSecurityPolicy.minimumVersionCode.takeIf { it != Long.MAX_VALUE } ?: 0L, effective
        )
        ApiSecurityPolicy.hardUpgradeRequired = true
        ApiSecurityPolicy.executeAllowed = false
        ApiSecurityPolicy.stateListener?.invoke()
    }

    @Synchronized fun restoreHardUpgradeGate() {
        val minimum = prefs.getLong("hard_upgrade_minimum", 0L)
        if (minimum > BuildConfig.VERSION_CODE) {
            ApiSecurityPolicy.minimumVersionCode = maxOf(
                ApiSecurityPolicy.minimumVersionCode.takeIf { it != Long.MAX_VALUE } ?: 0L, minimum
            )
            ApiSecurityPolicy.hardUpgradeRequired = true
            ApiSecurityPolicy.executeAllowed = false
        } else if (minimum > 0L) {
            prefs.edit().remove("hard_upgrade_minimum").commit()
        }
        ApiSecurityPolicy.stateListener?.invoke()
    }

    @Synchronized fun load(): VerifiedFloor? {
        val raw = prefs.getString("record", null) ?: return null
        return try {
            val j = JSONObject(raw)
            val payload = Base64.getDecoder().decode(j.getString("payload_b64"))
            val signature = Base64.getDecoder().decode(j.getString("signature_b64"))
            val floor = SecurityFloor.verifyPersistedPayload(
                payload, signature, j.getString("key_id"), keys, revoked
            )
            floor.copy(verifiedWallMillis = j.getLong("wall"), verifiedElapsedMillis = j.getLong("elapsed"))
        } catch (_: Exception) {
            prefs.edit().remove("record").commit()
            ApiSecurityPolicy.reset()
            restoreHardUpgradeGate()
            null
        }
    }

    @Synchronized fun accept(envelope: FloorEnvelope, wall: Long = System.currentTimeMillis(),
                             elapsed: Long = SystemClock.elapsedRealtime()): Boolean {
        return try {
            val candidate = SecurityFloor.verify(envelope, keys, revoked)
            val previous = load()
            val identicalCachedFloor = previous != null && candidate.seq == previous.seq &&
                candidate.payload.contentEquals(previous.payload) &&
                candidate.signature.contentEquals(previous.signature)
            val validAtAcceptance = if (identicalCachedFloor) {
                SecurityFloor.isWithinGraceAtAcceptance(candidate.validUntil, wall)
            } else {
                SecurityFloor.isFreshAtAcceptance(candidate.validUntil, wall)
            }
            if (!validAtAcceptance || !SecurityFloor.accept(previous, candidate)) return false
            val record = JSONObject()
                .put("key_id", candidate.keyId)
                .put("payload_b64", Base64.getEncoder().encodeToString(candidate.payload))
                .put("signature_b64", Base64.getEncoder().encodeToString(candidate.signature))
                .put("wall", wall)
                .put("elapsed", elapsed)
                .toString()
            if (!prefs.edit().putString("record", record).commit()) return false
            ApiSecurityPolicy.apply(candidate, wall, elapsed)
            val hardMinimum = prefs.getLong("hard_upgrade_minimum", 0L)
            if (hardMinimum > BuildConfig.VERSION_CODE) {
                ApiSecurityPolicy.minimumVersionCode = maxOf(ApiSecurityPolicy.minimumVersionCode, hardMinimum)
                ApiSecurityPolicy.hardUpgradeRequired = true
                ApiSecurityPolicy.executeAllowed = false
            } else if (hardMinimum > 0L) {
                prefs.edit().remove("hard_upgrade_minimum").commit()
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun refresh(baseUrl: String): Boolean {
        if (ApiSecurityPolicy.hardUpgradeRequired) return false
        return try {
            val conn = java.net.URL("${normalizeBaseUrl(baseUrl)}/v1/security-floor")
                .openConnection() as java.net.HttpURLConnection
            try {
                conn.connectTimeout = 10_000
                conn.readTimeout = 10_000
                conn.setRequestProperty("Accept", "application/json")
                conn.setRequestProperty("X-App-Version-Code", BuildConfig.VERSION_CODE.toString())
                val code = conn.responseCode
                if (code !in 200..299) false else {
                    val j = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
                    val envelope = FloorEnvelope(
                        j.getLong("seq"), j.getLong("min_version_code"),
                        java.time.Instant.parse(j.getString("valid_until")).epochSecond,
                        j.getString("key_id"), j.getString("payload"), j.getString("signature"),
                        j.getString("valid_until")
                    )
                    accept(envelope)
                }
            } finally {
                conn.disconnect()
            }
        } catch (_: Exception) {
            false
        }
    }

    fun currentAge(): FloorAge? = load()?.let {
        SecurityFloor.age(it, System.currentTimeMillis(), SystemClock.elapsedRealtime())
    }
}

/** Explicit release-key map; inject base64url raw 32-byte public keys via Gradle property floorKeys. */
internal object ProductionFloorKeys {
    val keys: Map<String, ByteArray> by lazy {
        val encoded = BuildConfig.SECURITY_FLOOR_KEYS
        if (encoded.isBlank()) emptyMap() else JSONObject(encoded).let { j ->
            j.keys().asSequence().toList().associateWith { keyId -> SecurityFloor.decodeBase64Url(j.getString(keyId)) }
        }
    }
    val revoked: Set<String> by lazy {
        val value = BuildConfig.SECURITY_FLOOR_REVOKED_KEYS
        if (value.isBlank()) emptySet() else value.split(',').map(String::trim).filter(String::isNotEmpty).toSet()
    }
}
