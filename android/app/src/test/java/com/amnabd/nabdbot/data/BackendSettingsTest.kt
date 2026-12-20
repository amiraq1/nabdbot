package com.amnabd.nabdbot.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackendSettingsTest {
    private class MemoryStorage : BackendSettingsStorage {
        val values = mutableMapOf<String, String>()

        override fun getString(key: String): String? = values[key]

        override fun putStrings(values: Map<String, String>): Boolean {
            this.values.putAll(values)
            return true
        }

        override fun clear() {
            values.clear()
        }
    }

    @Test
    fun saveTrimsBaseUrlAndPersistsDevelopmentCredentials() {
        val storage = MemoryStorage()
        val settings = BackendSettings(storage)

        assertTrue(settings.save("  https://api.example.test///  ", " dev-token ", " provider-key "))

        assertEquals("https://api.example.test", settings.baseUrl)
        assertEquals(" dev-token ", settings.devToken)
        assertEquals(" provider-key ", settings.providerKey)
        assertTrue(settings.load() === settings)
    }

    @Test
    fun blankBaseUrlDoesNotOverwriteExistingSettings() {
        val storage = MemoryStorage()
        val settings = BackendSettings(storage)
        assertTrue(settings.save("https://api.example.test", "token"))

        assertFalse(settings.save("  ///  ", "replacement"))

        assertEquals("https://api.example.test", settings.baseUrl)
        assertEquals("token", settings.devToken)
    }

    @Test
    fun unsetValuesAreEmptyAndClearRemovesAllValues() {
        val storage = MemoryStorage()
        val settings = BackendSettings(storage)

        assertEquals("", settings.baseUrl)
        assertEquals("", settings.devToken)
        assertEquals("", settings.providerKey)

        settings.save("https://api.example.test", "token", "key")
        settings.clear()

        assertTrue(storage.values.isEmpty())
        assertEquals("", settings.baseUrl)
    }
}
