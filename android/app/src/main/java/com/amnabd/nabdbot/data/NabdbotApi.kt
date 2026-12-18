package com.amnabd.nabdbot.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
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

/** A conversation summary returned by `GET /v1/conversations`. */
data class ConversationSummary(
    val id: String,
    val title: String,
    val defaultMode: String,
    val createdAt: String,
    val updatedAt: String
)

/** A stored conversation message returned by `GET /v1/conversations/{id}/messages`. */
data class ConversationMessage(
    val id: String,
    val role: String,
    val content: String,
    val provider: String?,
    val model: String?,
    val createdAt: String
)

private sealed interface SseEvent {
    data class Delta(val text: String) : SseEvent
    data class Completed(val provider: String, val model: String) : SseEvent
    data class Failed(val error: BackendException) : SseEvent
}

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

private fun JSONObject.optNullableString(name: String): String? =
    if (isNull(name)) null else optString(name).ifEmpty { null }

private fun parseConversation(json: JSONObject): ConversationSummary =
    ConversationSummary(
        id = json.optString("id"),
        title = json.optString("title").ifEmpty { "محادثة" },
        defaultMode = json.optString("default_mode").ifEmpty { "discussion" },
        createdAt = json.optString("created_at"),
        updatedAt = json.optString("updated_at")
    )

private fun parseConversationMessage(json: JSONObject): ConversationMessage =
    ConversationMessage(
        id = json.optString("id"),
        role = json.optString("role"),
        content = json.optString("content"),
        provider = json.optNullableString("provider"),
        model = json.optNullableString("model"),
        createdAt = json.optString("created_at")
    )

private fun parseSseEvent(eventType: String, data: String): SseEvent? {
    if (eventType == "heartbeat" || data.isBlank()) return null
    val json = runCatching { JSONObject(data) }.getOrNull() ?: return null
    return when (eventType) {
        "message.delta" -> {
            val text = json.optString("text")
            if (text.isEmpty()) null else SseEvent.Delta(text)
        }
        "run.completed" -> SseEvent.Completed(
            provider = json.optString("provider").ifEmpty { "unknown" },
            model = json.optString("model").ifEmpty { "unknown" }
        )
        "run.failed" -> SseEvent.Failed(
            BackendException(
                code = 0,
                messageAr = json.optString("message").ifEmpty { "فشل توليد الرد." }
            )
        )
        else -> null
    }
}

private fun issueStreamTicket(baseUrl: String, token: String, runId: String): String {
    val conn = URL(
        "${normalizeBaseUrl(baseUrl)}/v1/runs/${encodePath(runId)}/stream-ticket"
    ).openConnection() as HttpURLConnection
    try {
        conn.requestMethod = "POST"
        conn.applyCommon(token)
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
        conn.doOutput = true
        conn.setFixedLengthStreamingMode(0)
        conn.outputStream.use { }
        val json = JSONObject(conn.executeBody())
        val ticket = json.optString("ticket")
        if (ticket.isBlank()) {
            throw BackendException(0, "الخادم لم يُرجع تذكرة بث صالحة.")
        }
        return ticket
    } finally {
        conn.disconnect()
    }
}

/**
 * Reads `GET /v1/runs/{runId}/events` line by line using the one-time
 * `X-SSE-Ticket` header (never a query parameter). Invokes [onEvent] for each
 * relevant parsed event and returns after a terminal event.
 */
private fun readRunEventStream(
    baseUrl: String,
    token: String,
    runId: String,
    onEvent: (SseEvent) -> Unit
) {
    val ticket = issueStreamTicket(baseUrl, token, runId)
    val conn = URL(
        "${normalizeBaseUrl(baseUrl)}/v1/runs/${encodePath(runId)}/events"
    ).openConnection() as HttpURLConnection
    try {
        conn.requestMethod = "GET"
        conn.connectTimeout = CONNECT_TIMEOUT_MS
        conn.readTimeout = READ_TIMEOUT_MS
        conn.setRequestProperty("Accept", "text/event-stream")
        conn.setRequestProperty("X-SSE-Ticket", ticket)
        if (token.isNotBlank()) {
            conn.setRequestProperty("Authorization", "Bearer $token")
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            val body = conn.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
            throw BackendException(code, httpErrorMessage(code, body))
        }
        conn.inputStream.bufferedReader().use { reader ->
            var eventType: String? = null
            val data = StringBuilder()
            fun dispatch(): Boolean {
                val rawData = data.toString()
                val parsed = if (rawData.isNotBlank()) {
                    parseSseEvent(eventType.orEmpty(), rawData)
                } else {
                    null
                }
                eventType = null
                data.setLength(0)
                if (parsed != null) {
                    onEvent(parsed)
                    return parsed is SseEvent.Completed || parsed is SseEvent.Failed
                }
                return false
            }
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) {
                    if (dispatch()) break
                } else if (line.startsWith("event:")) {
                    eventType = line.removePrefix("event:").trim()
                } else if (line.startsWith("data:")) {
                    val chunk = line.removePrefix("data:").trim()
                    if (data.isNotEmpty()) data.append('\n')
                    data.append(chunk)
                }
            }
            dispatch()
        }
    } finally {
        conn.disconnect()
    }
}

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
     * Parses the conversation list (newest first, as returned by the backend).
     */
    suspend fun listConversations(
        baseUrl: String,
        token: String = ""
    ): Result<List<ConversationSummary>> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            val conn = URL("${normalizeBaseUrl(baseUrl)}/v1/conversations").openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "GET"
                conn.applyCommon(token)
                val json = JSONObject(conn.executeBody().ifEmpty { "{}" })
                val items = json.optJSONArray("items")
                val result = ArrayList<ConversationSummary>()
                if (items != null) {
                    for (index in 0 until items.length()) {
                        val item = items.optJSONObject(index) ?: continue
                        result.add(parseConversation(item))
                    }
                }
                Result.success(result)
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /** GET /v1/conversations/{id}/messages — loads stored conversation history. */
    suspend fun getMessages(
        baseUrl: String,
        token: String = "",
        conversationId: String
    ): Result<List<ConversationMessage>> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val conn = URL(
                "${normalizeBaseUrl(baseUrl)}/v1/conversations/${encodePath(conversationId)}/messages"
            ).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "GET"
                conn.applyCommon(token)
                val json = JSONObject(conn.executeBody().ifEmpty { "{}" })
                val items = json.optJSONArray("items")
                val result = ArrayList<ConversationMessage>()
                if (items != null) {
                    for (index in 0 until items.length()) {
                        val item = items.optJSONObject(index) ?: continue
                        result.add(parseConversationMessage(item))
                    }
                }
                Result.success(result)
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /** DELETE /v1/conversations/{id} — deletes a conversation. */
    suspend fun deleteConversation(
        baseUrl: String,
        token: String = "",
        conversationId: String
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            requireValidBaseUrl(baseUrl)
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val conn = URL(
                "${normalizeBaseUrl(baseUrl)}/v1/conversations/${encodePath(conversationId)}"
            ).openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "DELETE"
                conn.applyCommon(token)
                conn.executeBody()
                Result.success(Unit)
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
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

    /**
     * POST /v1/conversations/{id}/messages with `stream=true` — starts a
     * background stream and returns the new run id immediately.
     */
    suspend fun sendMessageStream(
        baseUrl: String,
        token: String,
        conversationId: String,
        content: String,
        mode: String = "discussion",
        providerKey: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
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
                    append(",\"stream\":true")
                    append('}')
                }
                conn.outputStream.use { out ->
                    out.write(body.toByteArray(Charsets.UTF_8))
                }
                val json = JSONObject(conn.executeBody())
                val runId = json.optJSONObject("run")?.optString("id").orEmpty()
                if (runId.isBlank()) {
                    throw BackendException(0, "الخادم لم يُرجع معرّف تشغيل.")
                }
                Result.success(runId)
            } finally {
                conn.disconnect()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e.toBackendException())
        }
    }

    /**
     * Streams run events until a terminal event using `X-SSE-Ticket`.
     * Callbacks are invoked in the caller's coroutine context (main thread in
     * Compose). Terminal events invoke either [onDone] or [onError], not both.
     */
    suspend fun streamEvents(
        baseUrl: String,
        token: String,
        runId: String,
        onDelta: (String) -> Unit,
        onDone: (provider: String, model: String) -> Unit,
        onError: (BackendException) -> Unit
    ) {
        val channel = Channel<SseEvent>(Channel.UNLIMITED)
        coroutineScope {
            val readerJob = launch(Dispatchers.IO) {
                try {
                    requireValidBaseUrl(baseUrl)
                    if (runId.isBlank()) throw BackendException(0, "معرّف التشغيل فارغ.")
                    readRunEventStream(baseUrl, token, runId) { event ->
                        channel.trySend(event)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    channel.trySend(SseEvent.Failed(e.toBackendException()))
                } finally {
                    channel.close()
                }
            }
            var settled = false
            try {
                for (event in channel) {
                    when (event) {
                        is SseEvent.Delta -> onDelta(event.text)
                        is SseEvent.Completed -> {
                            settled = true
                            onDone(event.provider, event.model)
                            break
                        }
                        is SseEvent.Failed -> {
                            settled = true
                            onError(event.error)
                            break
                        }
                    }
                }
                if (!settled) {
                    onError(BackendException(0, "انقطع اتصال البث قبل اكتمال الرد."))
                }
            } finally {
                readerJob.cancel()
            }
        }
    }

    private fun requireValidBaseUrl(baseUrl: String) {
        if (normalizeBaseUrl(baseUrl).isEmpty()) {
            throw BackendException(0, "عنوان الخادم الخلفي غير مضبوط.")
        }
    }
}