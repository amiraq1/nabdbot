package com.amnabd.nabdbot.data

import android.content.Context
import android.content.SharedPreferences

/** Minimal persistence boundary so settings behavior can be tested without Android runtime stubs. */
internal interface BackendSettingsStorage {
    fun getString(key: String): String?
    fun putStrings(values: Map<String, String>): Boolean
    fun clear()
}

private class SharedPreferencesBackendSettingsStorage(context: Context) : BackendSettingsStorage {
    private val prefs: SharedPreferences = context.applicationContext.getSharedPreferences(
        "nabdbot_backend",
        Context.MODE_PRIVATE
    )

    override fun getString(key: String): String? = prefs.getString(key, null)

    override fun putStrings(values: Map<String, String>): Boolean {
        val editor = prefs.edit()
        values.forEach { (key, value) -> editor.putString(key, value) }
        return editor.commit()
    }

    override fun clear() {
        prefs.edit().clear().apply()
    }
}

/**
 * Backend endpoint configuration persisted in SharedPreferences.
 *
 * Dev-only storage: the base URL, developer token, and optional provider key
 * are stored in plain (unencrypted) SharedPreferences. EncryptedSharedPreferences
 * is not used because this wiring slice allows no new dependencies; the token is
 * a low-privilege local dev credential only, and the provider key is dev-only.
 * Production session tokens must be stored in Android Keystore /
 * EncryptedSharedPreferences (ADR-001). None of these values is ever logged.
 */
class BackendSettings internal constructor(private val storage: BackendSettingsStorage) {
    constructor(context: Context) : this(SharedPreferencesBackendSettingsStorage(context))

    /** Persisted backend base URL (no trailing slash). Empty if unset. */
    val baseUrl: String
        get() = storage.getString(KEY_BASE_URL)?.trim()?.trimEnd('/').orEmpty()

    /** Persisted developer token. Empty if unset. Never logged. */
    val devToken: String
        get() = storage.getString(KEY_DEV_TOKEN).orEmpty()

    /** Persisted optional provider (BYOK) key. Dev-only plain storage, never logged. */
    val providerKey: String
        get() = storage.getString(KEY_PROVIDER_KEY).orEmpty()

    /** Reload settings from storage (same process, fresh snapshot). */
    fun load(): BackendSettings = this

    /**
     * Persist the backend configuration.
     *
     * @return true if the base URL was written; false when the URL is blank.
     */
    fun save(
        baseUrl: String,
        devToken: String,
        providerKey: String = ""
    ): Boolean {
        val url = baseUrl.trim().trimEnd('/')
        if (url.isEmpty()) return false
        return storage.putStrings(
            mapOf(
                KEY_BASE_URL to url,
                KEY_DEV_TOKEN to devToken,
                KEY_PROVIDER_KEY to providerKey
            )
        )
    }

    /** Clear all persisted backend configuration. */
    fun clear() = storage.clear()

    private companion object {
        const val KEY_BASE_URL = "base_url"
        const val KEY_DEV_TOKEN = "dev_token"
        const val KEY_PROVIDER_KEY = "provider_key"
    }
}
