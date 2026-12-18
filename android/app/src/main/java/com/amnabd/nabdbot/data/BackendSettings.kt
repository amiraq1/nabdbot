package com.amnabd.nabdbot.data

import android.content.Context
import android.content.SharedPreferences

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
class BackendSettings(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Persisted backend base URL (no trailing slash). Empty if unset. */
    val baseUrl: String
        get() = prefs.getString(KEY_BASE_URL, null)?.trim()?.trimEnd('/').orEmpty()

    /** Persisted developer token. Empty if unset. Never logged. */
    val devToken: String
        get() = prefs.getString(KEY_DEV_TOKEN, null).orEmpty()

    /** Persisted optional provider (BYOK) key. Dev-only plain storage, never logged. */
    val providerKey: String
        get() = prefs.getString(KEY_PROVIDER_KEY, null).orEmpty()

    /** Reload settings from [prefs] (same process, fresh snapshot). */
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
        return prefs.edit()
            .putString(KEY_BASE_URL, url)
            .putString(KEY_DEV_TOKEN, devToken)
            .putString(KEY_PROVIDER_KEY, providerKey)
            .commit()
    }

    /** Clear all persisted backend configuration. */
    fun clear() {
        prefs.edit().clear().apply()
    }

    private companion object {
        const val PREFS_NAME = "nabdbot_backend"
        const val KEY_BASE_URL = "base_url"
        const val KEY_DEV_TOKEN = "dev_token"
        const val KEY_PROVIDER_KEY = "provider_key"
    }
}