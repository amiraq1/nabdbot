package com.amnabd.nabdbot.data

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.amnabd.nabdbot.BuildConfig
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class SecurityFloorStoreTest {
    private data class Fixture(val envelope: FloorEnvelope, val keys: Map<String, ByteArray>)

    @After fun resetPolicy() {
        ApiSecurityPolicy.reset()
        ApiSecurityPolicy.minimumVersionCode = Long.MAX_VALUE
        ApiSecurityPolicy.stateListener = null
        ApiSecurityPolicy.onHardUpgradeMinimum = null
    }

    @Test fun acceptedFloorSurvivesStoreRecreationAndExpiredCacheStillEnforcesMinimum() {
        val fixture = fixture()
        val prefs = MemoryPreferences()
        val context = MemoryContext(prefs)
        val firstStore = SecurityFloorStore(context, fixture.keys)
        val verifiedWall = Instant.parse("2026-12-21T09:00:00Z").toEpochMilli()
        val verifiedElapsed = 10_000L

        assertTrue(firstStore.accept(fixture.envelope, verifiedWall, verifiedElapsed))
        val persistedBeforeRestart = prefs.getString("record", null)
        assertNotNull(persistedBeforeRestart)

        ApiSecurityPolicy.reset()
        val restartedStore = SecurityFloorStore(context, fixture.keys)
        val cached = restartedStore.load()
        assertNotNull(cached)
        ApiSecurityPolicy.apply(cached!!, verifiedWall, verifiedElapsed)
        assertEquals(fixture.envelope.seq, cached.seq)
        assertEquals(fixture.envelope.minVersionCode, cached.minVersionCode)
        assertEquals(verifiedWall, cached.verifiedWallMillis)
        assertEquals(verifiedElapsed, cached.verifiedElapsedMillis)
        assertEquals(persistedBeforeRestart, prefs.getString("record", null))

        val expiry = fixture.envelope.validUntil * 1_000L
        val afterGraceWall = expiry + SecurityFloor.GRACE_SECONDS * 1_000L
        val afterGraceElapsed = verifiedElapsed + (afterGraceWall - verifiedWall)
        ApiSecurityPolicy.refreshAge(cached, afterGraceWall, afterGraceElapsed)
        assertEquals(FloorAge.EXPIRED, ApiSecurityPolicy.floorAge)
        assertFalse(ApiSecurityPolicy.executeAllowed)
        assertEquals(fixture.envelope.minVersionCode, ApiSecurityPolicy.minimumVersionCode)
        assertTrue(SecurityFloorStore(context, fixture.keys).load() != null)
    }

    @Test fun rejectedSignatureAndExpiredFetchDoNotReplaceFloorOrVerifiedAt() {
        val fixture = fixture()
        val prefs = MemoryPreferences()
        val context = MemoryContext(prefs)
        val store = SecurityFloorStore(context, fixture.keys)
        val wall = Instant.parse("2026-12-21T09:00:00Z").toEpochMilli()
        val elapsed = 25_000L
        assertTrue(store.accept(fixture.envelope, wall, elapsed))
        val before = prefs.getString("record", null)
        val changedFirstChar = if (fixture.envelope.signature.first() == 'A') 'B' else 'A'
        val tampered = fixture.envelope.copy(
            signature = changedFirstChar + fixture.envelope.signature.drop(1)
        )

        assertFalse(store.accept(tampered, wall + 10_000L, elapsed + 10_000L))
        assertEquals(before, prefs.getString("record", null))
        val expiredWall = Instant.parse("2027-01-02T00:00:00Z").toEpochMilli()
        assertFalse(store.accept(fixture.envelope, expiredWall, elapsed + (expiredWall - wall)))
        assertEquals(before, prefs.getString("record", null))
        val cached = SecurityFloorStore(context, fixture.keys).load()
        assertEquals(wall, cached?.verifiedWallMillis)
        assertEquals(elapsed, cached?.verifiedElapsedMillis)
    }

    @Test fun identicalFloorCanBeReverifiedWithinGraceButNotAtTheInclusiveBoundary() {
        val fixture = fixture()
        val prefs = MemoryPreferences()
        val context = MemoryContext(prefs)
        val store = SecurityFloorStore(context, fixture.keys)
        val originalWall = Instant.parse("2026-12-31T12:00:00Z").toEpochMilli()
        val originalElapsed = 50_000L
        assertTrue(store.accept(fixture.envelope, originalWall, originalElapsed))

        val withinGraceWall = Instant.parse("2027-01-01T12:00:00Z").toEpochMilli()
        val withinGraceElapsed = originalElapsed + withinGraceWall - originalWall
        assertTrue(store.accept(fixture.envelope, withinGraceWall, withinGraceElapsed))
        val reverified = store.load()!!
        assertEquals(fixture.envelope.seq, reverified.seq)
        assertEquals(withinGraceWall, reverified.verifiedWallMillis)
        assertEquals(FloorAge.GRACE, SecurityFloor.age(reverified, withinGraceWall, withinGraceElapsed))

        val graceBoundary = fixture.envelope.validUntil * 1_000L + SecurityFloor.GRACE_SECONDS * 1_000L
        val boundaryElapsed = withinGraceElapsed + graceBoundary - withinGraceWall
        val recordAtBoundary = prefs.getString("record", null)
        assertFalse(store.accept(fixture.envelope, graceBoundary, boundaryElapsed))
        assertEquals(recordAtBoundary, prefs.getString("record", null))
        assertEquals(FloorAge.EXPIRED, SecurityFloor.age(reverified, graceBoundary, boundaryElapsed))
    }

    @Test fun hardUpgradeMinimumSurvivesRestartAndCorruptFloorLoad() {
        val fixture = fixture()
        val prefs = MemoryPreferences()
        val context = MemoryContext(prefs)
        val store = SecurityFloorStore(context, fixture.keys)
        val minimum = maxOf(fixture.envelope.minVersionCode, BuildConfig.VERSION_CODE.toLong() + 1L)
        store.recordHardUpgradeMinimum(minimum)
        assertTrue(ApiSecurityPolicy.hardUpgradeRequired)

        ApiSecurityPolicy.reset()
        val restarted = SecurityFloorStore(context, fixture.keys)
        restarted.restoreHardUpgradeGate()
        assertTrue(ApiSecurityPolicy.hardUpgradeRequired)
        assertEquals(minimum, ApiSecurityPolicy.minimumVersionCode)

        prefs.edit().putString("record", "not-json").commit()
        ApiSecurityPolicy.reset()
        assertNull(restarted.load())
        assertTrue(ApiSecurityPolicy.hardUpgradeRequired)
        assertEquals(minimum, ApiSecurityPolicy.minimumVersionCode)
    }

    private fun fixture(): Fixture {
        val json = JSONObject(javaClass.classLoader!!.getResourceAsStream("security_floor_golden.json")!!
            .bufferedReader().use { it.readText() })
        val keyId = json.getString("key_id")
        val validUntil = json.getString("valid_until")
        return Fixture(
            FloorEnvelope(
                json.getLong("seq"), json.getLong("min_version_code"),
                Instant.parse(validUntil).epochSecond, keyId,
                json.getString("payload"), json.getString("signature"), validUntil
            ),
            mapOf(keyId to SecurityFloor.decodeBase64Url(json.getString("test_public_key")))
        )
    }

    private class MemoryContext(private val preferences: SharedPreferences) : ContextWrapper(null) {
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = preferences
    }

    private class MemoryPreferences : SharedPreferences {
        private val values = mutableMapOf<String, Any>()
        private object Removed

        override fun getAll(): MutableMap<String, *> = synchronized(values) { values.toMutableMap() }
        override fun getString(key: String, defValue: String?): String? = synchronized(values) { values[key] as? String ?: defValue }
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String, defValues: MutableSet<String>?): MutableSet<String>? =
            synchronized(values) { (values[key] as? Set<String>)?.toMutableSet() ?: defValues }
        override fun getInt(key: String, defValue: Int): Int = synchronized(values) { values[key] as? Int ?: defValue }
        override fun getLong(key: String, defValue: Long): Long = synchronized(values) { values[key] as? Long ?: defValue }
        override fun getFloat(key: String, defValue: Float): Float = synchronized(values) { values[key] as? Float ?: defValue }
        override fun getBoolean(key: String, defValue: Boolean): Boolean = synchronized(values) { values[key] as? Boolean ?: defValue }
        override fun contains(key: String): Boolean = synchronized(values) { values.containsKey(key) }
        override fun edit(): SharedPreferences.Editor = MemoryEditor()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) = Unit

        private inner class MemoryEditor : SharedPreferences.Editor {
            private val changes = mutableMapOf<String, Any?>()
            private var clearAll = false
            override fun putString(key: String, value: String?): SharedPreferences.Editor = apply { changes[key] = value }
            override fun putStringSet(key: String, values: MutableSet<String>?): SharedPreferences.Editor = apply { changes[key] = values?.toSet() }
            override fun putInt(key: String, value: Int): SharedPreferences.Editor = apply { changes[key] = value }
            override fun putLong(key: String, value: Long): SharedPreferences.Editor = apply { changes[key] = value }
            override fun putFloat(key: String, value: Float): SharedPreferences.Editor = apply { changes[key] = value }
            override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = apply { changes[key] = value }
            override fun remove(key: String): SharedPreferences.Editor = apply { changes[key] = Removed }
            override fun clear(): SharedPreferences.Editor = apply { clearAll = true }
            override fun commit(): Boolean = synchronized(values) {
                if (clearAll) values.clear()
                changes.forEach { (key, value) ->
                    if (value === Removed || value == null) values.remove(key) else values[key] = value
                }
                true
            }
            override fun apply() { commit() }
        }
    }
}
