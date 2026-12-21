package com.amnabd.nabdbot.data

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.time.Instant

class SecurityFloorTest {
    private fun floor(seq: Long = 4, payload: ByteArray = "signed".toByteArray()) = VerifiedFloor(
        seq, 10, 1_000_000, "active", payload, byteArrayOf(1), 100_000, 500_000
    )

    @Test fun lowerSequenceRejectedAndIdenticalSequenceIsIdempotent() {
        assertFalse(SecurityFloor.accept(floor(), floor(seq = 3)))
        assertTrue(SecurityFloor.accept(floor(), floor()))
        assertFalse(SecurityFloor.accept(floor(), floor(payload = "different".toByteArray())))
        assertFalse(SecurityFloor.accept(floor().copy(minVersionCode = 11), floor(seq = 5)))
    }

    @Test fun backendGoldenVectorVerifiesAndTamperingOrUnknownKeyFails() {
        val fixture = JSONObject(javaClass.classLoader!!.getResourceAsStream("security_floor_golden.json")!!
            .bufferedReader().use { it.readText() })
        val keyId = fixture.getString("key_id")
        val envelope = FloorEnvelope(
            fixture.getLong("seq"), fixture.getLong("min_version_code"),
            Instant.parse(fixture.getString("valid_until")).epochSecond, keyId,
            fixture.getString("payload"), fixture.getString("signature"), fixture.getString("valid_until")
        )
        val key = SecurityFloor.decodeBase64Url(fixture.getString("test_public_key"))
        assertEquals(1L, SecurityFloor.verify(envelope, mapOf(keyId to key)).seq)
        try {
            SecurityFloor.verify(envelope.copy(payload = envelope.payload + " "), mapOf(keyId to key))
            fail("tampered payload must fail")
        } catch (_: IllegalArgumentException) { }
        try {
            SecurityFloor.verify(envelope, emptyMap())
            fail("unknown key must fail")
        } catch (_: IllegalArgumentException) { }
        try {
            SecurityFloor.verify(envelope, mapOf(keyId to ByteArray(32) { 1 }))
            fail("wrong key must fail")
        } catch (_: IllegalArgumentException) { }
        try {
            SecurityFloor.verify(envelope, mapOf(keyId to key), setOf(keyId))
            fail("revoked key must fail")
        } catch (_: IllegalArgumentException) { }
        try {
            SecurityFloor.verify(envelope.copy(validUntilText = "2030-01-01T00:00:00Z"), mapOf(keyId to key))
            fail("different exact expiry mirror must fail")
        } catch (_: IllegalArgumentException) { }
    }

    @Test fun ageUsesInclusiveExpiryAndTwentyFourHourGraceBoundaries() {
        val expiring = floor().copy(validUntil = 600)
        assertEquals(FloorAge.GRACE, SecurityFloor.age(expiring, 600_000, 1_000_000))
        // Expiry is at epoch 600s; this is exactly 23h59m after that point.
        assertEquals(FloorAge.GRACE, SecurityFloor.age(expiring, 86_940_000, 87_340_000))
        assertEquals(FloorAge.GRACE, SecurityFloor.age(expiring, 86_999_000, 87_399_000))
        assertEquals(FloorAge.EXPIRED, SecurityFloor.age(expiring, 87_000_000, 87_400_000))
        assertEquals(FloorAge.EXPIRED, SecurityFloor.age(expiring, 87_001_000, 87_401_000))
    }

    @Test fun freshAndGraceAcceptanceWindowsHaveExactBoundaries() {
        assertTrue(SecurityFloor.isFreshAtAcceptance(600, 599_999))
        assertFalse(SecurityFloor.isFreshAtAcceptance(600, 600_000))
        assertTrue(SecurityFloor.isWithinGraceAtAcceptance(600, 600_000))
        assertTrue(SecurityFloor.isWithinGraceAtAcceptance(600, 86_999_000))
        assertFalse(SecurityFloor.isWithinGraceAtAcceptance(600, 87_000_000))
        assertFalse(SecurityFloor.expiryMirrorMatches("2030-01-01T00:00:00.123Z", "2030-01-01T00:00:00Z"))
        assertTrue(SecurityFloor.expiryMirrorMatches("2030-01-01T00:00:00.123Z", "2030-01-01T00:00:00.123Z"))
    }

    @Test fun backwardOrInconsistentClockIsConservativelyExpired() {
        val f = floor()
        assertEquals(FloorAge.EXPIRED, SecurityFloor.age(f, 99_999, 500_001))
        assertEquals(FloorAge.EXPIRED, SecurityFloor.age(f, 200_000, 900_000))
    }
}
