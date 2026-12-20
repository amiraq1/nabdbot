package com.amnabd.nabdbot.data

import android.content.Context
import android.content.SharedPreferences
import com.amnabd.nabdbot.BuildConfig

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
 * The backend URL is configuration; developer tokens and optional provider keys are plaintext
 * debug-only values. Release builds discard and never expose those development credentials.
 * Production session tokens are handled only by [SecureSessionStore].
 */
class BackendSettings internal constructor(private val storage: BackendSettingsStorage) {
    constructor(context: Context) : this(SharedPreferencesBackendSettingsStorage(context))

    init {
        if (!BuildConfig.DEBUG) {
            storage.putStrings(mapOf(KEY_DEV_TOKEN to "", KEY_PROVIDER_KEY to ""))
        }
    }

    /** Persisted backend base URL (no trailing slash). Empty if unset. */
    val baseUrl: String
        get() = storage.getString(KEY_BASE_URL)?.trim()?.trimEnd('/').orEmpty()

    /** Persisted developer token. Empty if unset. Never logged. */
    val devToken: String
        get() = if (BuildConfig.DEBUG) storage.getString(KEY_DEV_TOKEN).orEmpty() else ""

    /** Persisted optional provider (BYOK) key. Dev-only plain storage, never logged. */
    val providerKey: String
        get() = if (BuildConfig.DEBUG) storage.getString(KEY_PROVIDER_KEY).orEmpty() else ""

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
                KEY_DEV_TOKEN to if (BuildConfig.DEBUG) devToken else "",
                KEY_PROVIDER_KEY to if (BuildConfig.DEBUG) providerKey else ""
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
