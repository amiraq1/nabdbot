package com.amnabd.nabdbot.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** Outcome of sending a chat message (parsed from the backend reply). */
data class ChatReply(
    val text: String,
    val provider: String,
    val model: String,
    val runStatus: String
)

private const val CONNECT_TIMEOUT_MS = 10_000
private const val READ_TIMEOUT_MS = 45_000

class BackendException(
    val code: Int,
    val messageAr: String,
    cause: Throwable? = null
) : IOException(messageAr, cause)

internal fun Throwable.toBackendException(): BackendException = when (this) {
    is BackendException -> BackendException(
        code = this.code,
        messageAr = this.messageAr.ifBlank { "فشل الاتصال بالخادم الخلفي." },
        cause = this.cause
    )
    is IllegalArgumentException -> BackendException(0, "بيانات غير صالحة: ${message ?: "تحقق من المدخلات."}")
    else -> BackendException(0, "فشل الاتصال بالخادم الخلفي. تحقق من الشبكة وأعد المحاولة.", this)
}

internal fun normalizeBaseUrl(baseUrl: String): String = baseUrl.trim().trimEnd('/')

private fun HttpURLConnection.applyCommon(token: String) {
    connectTimeout = CONNECT_TIMEOUT_MS
    readTimeout = READ_TIMEOUT_MS
    setRequestProperty("Accept", "application/json")
    // Token travels in the Authorization header only (never in URL/query), and is never logged.
    if (token.isNotBlank()) {
        setRequestProperty("Authorization", "Bearer $token")
    }
}

private fun HttpURLConnection.executeBody(): String {
    val code = responseCode
    val stream = if (code in 200..299) inputStream else errorStream
    return try {
        val text = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
        if (code in 200..299) text else throw BackendException(
            code = code,
            messageAr = httpErrorMessage(code, text)
        )
    } finally {
        stream?.close()
    }
}

private fun httpErrorMessage(code: Int, body: String): String {
    val detail = runCatching {
        JSONObject(body)
            .optJSONObject("error")
            ?.optString("message")
            .orEmpty()
    }.getOrNull().orEmpty()
    return when (code) {
        400 -> "طلب غير صالح. راجع البيانات وأعد المحاولة."
        401 -> "الرخصة/التوكن غير صالحة. تحقق من بيانات الدخول وأعد المحاولة."
        403 -> "غير مصرح لك بهذا الإجراء."
        404 -> "النقطة المطلوبة غير موجودة على الخادم."
        408, 429 -> "الخادم مشغول أو تجاوزت معدل الطلبات. انتظر قليلاً وأعد المحاولة."
        in 500..599 -> "حدث خطأ داخلي في الخادم. أعد المحاولة لاحقاً."
        else -> if (detail.isNotEmpty()) detail else "فشل الطلب (HTTP $code)."
    }
}

private fun jsonString(value: String): String = JSONObject.quote(value)

private fun encodePath(value: String): String =
    URLEncoder.encode(value, Charsets.UTF_8.name())

/**
 * Minimal Nabdbot backend client built on `HttpURLConnection` + `org.json`.
 *
 * No new dependencies: Kotlin stdlib, `org.json`, and coroutines (transitively
 * available). All blocking I/O runs on [Dispatchers.IO] and every call is a
 * `suspend` returning [Result]. The token is only ever sent as an
 * `Authorization: Bearer` header and is never logged.
 */
object NabdbotApi {

    /** GET /healthz — backend liveness. Resolves with the raw response body. */
    suspend fun health(
        baseUrl: String,
        token: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            val conn = URL("${normalizeBaseUrl(baseUrl)}/healthz").openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "GET"
                conn.applyCommon(token)
                Result.success(conn.executeBody().ifEmpty { "ok" })
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /**
     * POST /v1/conversations — creates a conversation and returns its id.
     * The response must contain an `id` (or `conversation_id`) field.
     */
    suspend fun createConversation(
        baseUrl: String,
        token: String = "",
        mode: String = "discussion"
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            val conn = URL("${normalizeBaseUrl(baseUrl)}/v1/conversations").openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "POST"
                conn.doOutput = true
                conn.applyCommon(token)
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                val body = buildString {
                    append("{\"title\":")
                    append(jsonString("Nabdbot"))
                    append(",\"default_mode\":")
                    append(jsonString(mode))
                    append('}')
                }
                conn.outputStream.use { out ->
                    out.write(body.toByteArray(Charsets.UTF_8))
                }
                val json = JSONObject(conn.executeBody())
                val id = json.optString("id").ifEmpty { json.optString("conversation_id") }
                if (id.isBlank()) throw BackendException(0, "الخادم لم يُرجع معرّف محادثة.")
                Result.success(id)
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /**
     * GET /v1/conversations — authenticated endpoint used to verify the token.
     * Resolves with the raw response body.
     */
    suspend fun listConversations(
        baseUrl: String,
        token: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            val conn = URL("${normalizeBaseUrl(baseUrl)}/v1/conversations").openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "GET"
                conn.applyCommon(token)
                Result.success(conn.executeBody().ifEmpty { "{}" })
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /**
     * POST /v1/conversations/{id}/messages — sends a message and returns the
     * parsed [ChatReply]. [mode] is one of `discussion` / `execute`.
     */
    suspend fun sendMessage(
        baseUrl: String,
        token: String,
        conversationId: String,
        content: String,
        mode: String = "discussion",
        providerKey: String = ""
    ): Result<ChatReply> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val conn = URL(
                "${normalizeBaseUrl(baseUrl)}/v1/conversations/${encodePath(conversationId)}/messages"
            ).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "POST"
                conn.doOutput = true
                conn.applyCommon(token)
                val trimmedProviderKey = providerKey.trim()
                if (trimmedProviderKey.isNotEmpty()) {
                    conn.setRequestProperty("X-Provider-Key", trimmedProviderKey)
                }
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                val body = buildString {
                    append("{\"content\":")
                    append(jsonString(content))
                    append(",\"mode\":")
                    append(jsonString(mode))
                    append('}')
                }
                conn.outputStream.use { out ->
                    out.write(body.toByteArray(Charsets.UTF_8))
                }
                val json = JSONObject(conn.executeBody())
                val assistant = json.optJSONObject("assistant_message")
                val run = json.optJSONObject("run")
                Result.success(
                    ChatReply(
                        text = assistant?.optString("content").orEmpty(),
                        provider = assistant?.optString("provider").orEmpty()
                            .ifEmpty { run?.optString("provider").orEmpty() }
                            .ifEmpty { "unknown" },
                        model = assistant?.optString("model").orEmpty()
                            .ifEmpty { run?.optString("model").orEmpty() }
                            .ifEmpty { "unknown" },
                        runStatus = run?.optString("status").orEmpty().ifEmpty { "unknown" }
                    )
                )
            } finally {
                conn.disconnect()
            }
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    private fun requireValidBaseUrl(baseUrl: String) {
        if (normalizeBaseUrl(baseUrl).isEmpty()) {
            throw BackendException(0, "عنوان الخادم الخلفي غير مضبوط.")
        }
    }
}