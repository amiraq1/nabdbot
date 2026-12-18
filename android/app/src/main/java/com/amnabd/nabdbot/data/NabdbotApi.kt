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

/**
 * Backend transport/HTTP failure. [code] is 0 for connection-level errors.
 * [messageAr] is an Arabic user-facing message; the raw body is kept for logging
 * in diagnostics only and never contains the token (it is sent in a header).
 */
class BackendException(
    val code: Int,
    val messageAr: String,
    cause: Throwable? = null
) : IOException(messageAr, cause)

internal fun BackendException.friendly(): BackendException {
    val text = messageAr.ifBlank { "فشل الاتصال بالخادم الخلفي." }
    return BackendException(code, text, cause)
}

/** Any failure from a call is normalized into an Arabic-facing [BackendException]. */
internal fun Throwable.toBackendException(): BackendException = when (this) {
    is BackendException -> this.friendly()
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
    } catch (e: BackendException) {
        throw e
    } catch (e: IOException) {
        throw BackendException(0, "تعذّر الاتصال بالخادم الخلفي. تحقق من الشبكة وجرّب مرة أخرى.", e)
    } finally {
        stream?.close()
    }
}

private fun httpErrorMessage(code: Int, body: String): String {
    val detail = runCatching { JSONObject(body).optString("error") }.getOrNull().orEmpty()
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

    /** GET /health — backend liveness. Resolves with the raw response body. */
    suspend fun health(
        baseUrl: String,
        token: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            requireValidBaseUrl(baseUrl)
            val conn = URL("$baseUrl/health").openConnection() as HttpURLConnection.also {
                it.requestMethod = "GET"
                it.applyCommon(token)
            }
            try {
                conn.executeBody().ifEmpty { "ok" }
            } finally {
                conn.disconnect()
            }
        }.mapCatching { it.toBackendException() }
    }

    /**
     * POST /api/chat/conversations — creates a conversation and returns its id.
     * The response must contain an `id` (or `conversation_id`) field.
     */
    suspend fun createConversation(
        baseUrl: String,
        token: String = "",
        mode: String = "discussion"
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            requireValidBaseUrl(baseUrl)
            val conn = URL("$baseUrl/api/chat/conversations").openConnection() as HttpURLConnection.also {
                it.requestMethod = "POST"
                it.doOutput = true
                it.applyCommon(token)
                it.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                it.outputStream.use { out ->
                    out.write(jsonString("{\"mode\":${jsonString(mode)}}").toByteArray(Charsets.UTF_8))
                }
            }
            try {
                val json = JSONObject(conn.executeBody())
                val id = json.optString("id").ifEmpty { json.optString("conversation_id") }
                if (id.isBlank()) throw BackendException(0, "الخادم لم يُرجع معرّف محادثة.")
                id
            } finally {
                conn.disconnect()
            }
        }.mapCatching { it.toBackendException() }
    }

    /**
     * POST /api/chat/conversations/{id}/messages — sends a message and returns the
     * parsed [ChatReply]. [mode] is one of `discussion` / `execute`.
     */
    suspend fun sendMessage(
        baseUrl: String,
        token: String,
        conversationId: String,
        content: String,
        mode: String = "discussion"
    ): Result<ChatReply> = withContext(Dispatchers.IO) {
        runCatching {
            requireValidBaseUrl(baseUrl)
            require(conversationId.isNotBlank()) { BackendException(0, "معرّف المحادثة فارغ.") }
            val conn = URL(
                "$baseUrl/api/chat/conversations/${encodePath(conversationId)}/messages"
            ).openConnection() as HttpURLConnection.also {
                it.requestMethod = "POST"
                it.doOutput = true
                it.applyCommon(token)
                it.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                val body = buildString {
                    append("{\"content\":")
                    append(jsonString(content))
                    append(",\"mode\":")
                    append(jsonString(mode))
                    append('}')
                }
                it.outputStream.use { out ->
                    out.write(body.toByteArray(Charsets.UTF_8))
                }
            }
            try {
                val json = JSONObject(conn.executeBody())
                ChatReply(
                    text = json.optString("text").ifEmpty { json.optString("reply") },
                    provider = json.optString("provider").ifEmpty { "unknown" },
                    model = json.optString("model").ifEmpty { "unknown" },
                    runStatus = json.optString("run_status").ifEmpty { json.optString("status") }
                        .ifEmpty { "unknown" }
                )
            } finally {
                conn.disconnect()
            }
        }.mapCatching { it.toBackendException() }
    }

    private fun requireValidBaseUrl(baseUrl: String) {
        require(normalizeBaseUrl(baseUrl).isNotEmpty()) {
            BackendException(0, "عنوان الخادم الخلفي غير مضبوط.")
        }
    }
}
