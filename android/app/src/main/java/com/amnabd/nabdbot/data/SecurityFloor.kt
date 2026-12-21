package com.amnabd.nabdbot.data

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64

/** Immutable signed floor. Payload is retained byte-for-byte and verified before parsing. */
data class VerifiedFloor(val seq: Long, val minVersionCode: Long, val validUntil: Long,
                        val keyId: String, val payload: ByteArray, val signature: ByteArray,
                        val verifiedWallMillis: Long, val verifiedElapsedMillis: Long) {
    override fun equals(other: Any?): Boolean = other is VerifiedFloor && seq == other.seq &&
        minVersionCode == other.minVersionCode && validUntil == other.validUntil && keyId == other.keyId &&
        payload.contentEquals(other.payload) && signature.contentEquals(other.signature) &&
        verifiedWallMillis == other.verifiedWallMillis && verifiedElapsedMillis == other.verifiedElapsedMillis
    override fun hashCode(): Int = seq.hashCode()
}

data class FloorEnvelope(val seq: Long, val minVersionCode: Long, val validUntil: Long,
                        val keyId: String, val payload: String, val signature: String,
                        val validUntilText: String? = null)

enum class FloorAge { FRESH, GRACE, EXPIRED }

object SecurityFloor {
    const val GRACE_SECONDS = 86_400L

    fun expiryMirrorMatches(payloadValue: String, envelopeValue: String): Boolean = payloadValue == envelopeValue
    fun isFreshAtAcceptance(validUntilEpochSeconds: Long, nowWallMillis: Long): Boolean =
        nowWallMillis / 1000L < validUntilEpochSeconds
    fun isWithinGraceAtAcceptance(validUntilEpochSeconds: Long, nowWallMillis: Long): Boolean =
        nowWallMillis / 1000L < validUntilEpochSeconds + GRACE_SECONDS

    fun verify(envelope: FloorEnvelope, trustedKeys: Map<String, ByteArray>, revokedIds: Set<String> = emptySet()): VerifiedFloor {
        val raw = envelope.payload.toByteArray(StandardCharsets.UTF_8)
        val signatureBytes = decodeBase64Url(envelope.signature)
        val (verified, validUntilText) = verifySignedPayload(raw, signatureBytes, envelope.keyId, trustedKeys, revokedIds)
        require(envelope.keyId == verified.keyId && envelope.minVersionCode == verified.minVersionCode &&
            envelope.seq == verified.seq && envelope.validUntil == verified.validUntil &&
            (envelope.validUntilText == null || expiryMirrorMatches(validUntilText, envelope.validUntilText))) {
            "envelope mismatch"
        }
        return verified
    }

    /** Re-verifies a persisted raw payload using the separately stored outer key id. */
    fun verifyPersistedPayload(payload: ByteArray, signature: ByteArray, keyId: String,
                               trustedKeys: Map<String, ByteArray>, revokedIds: Set<String> = emptySet()): VerifiedFloor =
        verifySignedPayload(payload, signature, keyId, trustedKeys, revokedIds).first

    private fun verifySignedPayload(raw: ByteArray, signature: ByteArray, keyId: String,
                                    trustedKeys: Map<String, ByteArray>, revokedIds: Set<String>): Pair<VerifiedFloor, String> {
        require(keyId.isNotBlank() && keyId !in revokedIds) { "untrusted key" }
        val publicKey = trustedKeys[keyId] ?: throw IllegalArgumentException("unknown key")
        require(publicKey.size == 32) { "invalid public key" }
        require(signature.size == 64) { "invalid signature length" }

        // Verify the exact stored or received UTF-8 bytes before parsing any signed field.
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        verifier.update(raw, 0, raw.size)
        require(verifier.verifySignature(signature)) { "invalid signature" }

        val text = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(raw)).toString()
        val json = JSONObject(text)
        val payloadKeyId = json.getString("key_id")
        val minVersion = json.exactLong("min_version_code")
        val seq = json.exactLong("seq")
        val validUntilText = json.getString("valid_until")
        val validUntil = Instant.parse(validUntilText).epochSecond
        require(payloadKeyId == keyId) { "payload key id mismatch" }
        require(seq > 0 && minVersion > 0 && validUntil > 0) { "invalid floor fields" }

        // Reject alternate encodings, extra keys, duplicate keys and whitespace after signature verification.
        val canonical = "{\"key_id\":${JSONObject.quote(payloadKeyId)},\"min_version_code\":$minVersion," +
            "\"seq\":$seq,\"valid_until\":${JSONObject.quote(validUntilText)}}"
        require(raw.contentEquals(canonical.toByteArray(StandardCharsets.UTF_8))) { "noncanonical payload" }
        return VerifiedFloor(seq, minVersion, validUntil, payloadKeyId, raw, signature, 0, 0) to validUntilText
    }

    private fun JSONObject.exactLong(name: String): Long {
        val value = get(name)
        require(value is Number) { "$name must be an integer" }
        val encoded = value.toString()
        require(encoded.matches(Regex("0|[1-9][0-9]*"))) { "$name must be an integer" }
        return encoded.toLong()
    }

    fun accept(previous: VerifiedFloor?, candidate: VerifiedFloor): Boolean {
        if (previous == null) return true
        return when {
            candidate.seq < previous.seq -> false
            candidate.minVersionCode < previous.minVersionCode -> false
            candidate.seq == previous.seq -> candidate.payload.contentEquals(previous.payload) &&
                candidate.signature.contentEquals(previous.signature)
            else -> true
        }
    }

    /** Negative or unprovable age is expired; whole seconds preserve inclusive 24h behavior. */
    fun age(floor: VerifiedFloor, nowWallMillis: Long, nowElapsedMillis: Long): FloorAge {
        val wallDelta = nowWallMillis - floor.verifiedWallMillis
        val elapsedDelta = nowElapsedMillis - floor.verifiedElapsedMillis
        if (wallDelta < 0 || elapsedDelta < 0) return FloorAge.EXPIRED
        val wallAge = wallDelta / 1000
        val elapsedAge = elapsedDelta / 1000
        if (kotlin.math.abs(wallAge - elapsedAge) > 60) return FloorAge.EXPIRED
        val effectiveAge = maxOf(wallAge, elapsedAge)
        val nowEpoch = floor.verifiedWallMillis / 1000 + effectiveAge
        return when {
            nowEpoch < floor.validUntil -> FloorAge.FRESH
            nowEpoch < floor.validUntil + GRACE_SECONDS -> FloorAge.GRACE
            else -> FloorAge.EXPIRED
        }
    }

    fun decodeBase64Url(value: String): ByteArray {
        require(value.isNotEmpty() && '=' !in value && value.matches(Regex("[A-Za-z0-9_-]+")))
        return Base64.getUrlDecoder().decode(value)
    }
}
