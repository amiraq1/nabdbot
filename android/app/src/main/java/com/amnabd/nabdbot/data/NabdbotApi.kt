package com.amnabd.nabdbot.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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

data class ConversationSummary(
    val id: String,
    val title: String,
    val defaultMode: String,
    val createdAt: String,
    val updatedAt: String
)

data class ConversationMessage(
    val id: String,
    val role: String,
    val content: String,
    val provider: String?,
    val model: String?,
    val createdAt: String
)

data class ApprovalItem(
    val id: String,
    val runId: String,
    val status: String,
    val toolName: String,
    val destination: String?,
    val summary: String,
    val actionHash: String,
    val expiresAt: String
)

data class ApprovalDecisionReply(
    val approvalId: String,
    val status: String,
    val queued: Boolean
)

data class MemoryItem(
    val id: String,
    val factText: String,
    val category: String?,
    val source: String,
    val status: String
)

data class OidcStartResponse(
    val authorizationUrl: String,
    val state: String,
    val expiresInSeconds: Long
)

data class OidcTokenResponse(
    val accessToken: String,
    val expiresInSeconds: Long,
    val refreshToken: String,
    val refreshExpiresAt: String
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
    val backendCode: String? = null
) : IOException(messageAr)

internal fun Throwable.toBackendException(): BackendException = when (this) {
    is BackendException -> BackendException(code, messageAr, backendCode)
    is IllegalArgumentException -> BackendException(0, "بيانات غير صالحة. تحقق من الإعدادات.")
    else -> BackendException(0, "فشل الاتصال بالخادم الخلفي. تحقق من الشبكة وأعد المحاولة.")
}

internal fun normalizeBaseUrl(baseUrl: String): String = baseUrl.trim().trimEnd('/')

private fun encodePath(value: String): String =
    URLEncoder.encode(value, Charsets.UTF_8.name()).replace("+", "%20")

private fun JSONObject.optNullableString(name: String): String? =
    if (isNull(name)) null else optString(name).ifEmpty { null }

private fun JSONObject.errorCode(): String? = runCatching {
    optJSONObject("error")?.optString("code")?.takeIf { it.isNotBlank() }
}.getOrNull()

private fun applyUpgradeResponse(body: String) {
    val parsedMinimum = runCatching {
        val json = JSONObject(body)
        if (json.has("min_version_code")) json.getLong("min_version_code")
        else json.optJSONObject("error")?.optLong("min_version_code", -1L)
    }.getOrNull()?.takeIf { it > 0L }
    val minimum = maxOf(
        parsedMinimum ?: 0L,
        com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toLong() + 1L
    )
    ApiSecurityPolicy.minimumVersionCode = maxOf(
        ApiSecurityPolicy.minimumVersionCode.takeIf { it != Long.MAX_VALUE } ?: 0L, minimum
    )
    ApiSecurityPolicy.hardUpgradeRequired = true
    ApiSecurityPolicy.onHardUpgradeMinimum?.invoke(ApiSecurityPolicy.minimumVersionCode)
    ApiSecurityPolicy.stateListener?.invoke()
}

/** Server-controlled messages are deliberately ignored so a malformed error cannot echo secrets. */
private fun httpErrorMessage(code: Int, apiCode: String?): String = when (apiCode) {
    "OIDC_REDIRECT_URI_REJECTED", "OIDC_REDIRECT_MISMATCH" ->
        "عنوان إعادة التوجيه غير مقبول لهذا الخادم."
    "OIDC_UNAVAILABLE" -> "تسجيل الدخول غير متاح مؤقتاً. أعد المحاولة لاحقاً."
    "OIDC_STATE_INVALID", "OIDC_PKCE_MISMATCH", "OIDC_PKCE_INVALID" ->
        "تعذّر التحقق من طلب تسجيل الدخول. ابدأ محاولة جديدة."
    "OIDC_ID_TOKEN_INVALID", "OIDC_EMAIL_UNVERIFIED" ->
        "تعذّر التحقق من حساب Google."
    "REFRESH_TOKEN_REUSE", "REFRESH_TOKEN_INVALID" -> "انتهت جلسة الدخول. سجّل الدخول مجدداً."
    "SESSION_LIMIT_REACHED" -> "وصل الحساب إلى الحد الأقصى للجلسات النشطة."
    "ACCOUNT_DELETED" -> "تم حذف الحساب ولا يمكن تسجيل الدخول بهذه الهوية."
    "APPROVAL_EXPIRED" -> "انتهت صلاحية طلب الموافقة."
    "APPROVAL_ALREADY_DECIDED", "APPROVAL_ALREADY_CONSUMED" -> "تم حسم طلب الموافقة مسبقاً."
    "APPROVAL_NOT_FOUND" -> "طلب الموافقة غير موجود."
    "MEMORY_NOT_FOUND" -> "عنصر الذاكرة غير موجود."
    "ACCOUNT_DELETION_CONFIRMATION_REQUIRED" -> "أدخل عبارة تأكيد حذف الحساب كما هي."
    "REQUEST_VALIDATION_ERROR" -> "الطلب غير صالح. راجع البيانات وأعد المحاولة."
    else -> when (code) {
        400, 422 -> "طلب غير صالح. راجع البيانات وأعد المحاولة."
        401 -> "انتهت جلسة الدخول أو لم تعد صالحة."
        403 -> "غير مصرح لك بهذا الإجراء."
        404 -> "النقطة المطلوبة غير موجودة على الخادم."
        408, 429 -> "الخادم مشغول أو تجاوزت معدل الطلبات. انتظر قليلاً وأعد المحاولة."
        in 500..599 -> "حدث خطأ داخلي في الخادم. أعد المحاولة لاحقاً."
        else -> "فشل الطلب (HTTP $code)."
    }
}

private fun executeRequest(
    baseUrl: String,
    path: String,
    method: String,
    bearerToken: String = "",
    body: String? = null,
    accept: String = "application/json",
    headers: Map<String, String> = emptyMap()
): String {
    ApiSecurityPolicy.requireRequest(method, path, body)
    requireValidBaseUrl(baseUrl)
    val connection = URL("${normalizeBaseUrl(baseUrl)}$path").openConnection() as HttpURLConnection
    try {
        connection.requestMethod = method
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.setRequestProperty("Accept", accept)
        connection.setRequestProperty("X-App-Version-Code", com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toString())
        if (bearerToken.isNotBlank()) {
            connection.setRequestProperty("Authorization", "Bearer $bearerToken")
        }
        headers.forEach { (key, value) -> connection.setRequestProperty(key, value) }
        if (body != null) {
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val status = connection.responseCode
        val stream = if (status in 200..299) connection.inputStream else connection.errorStream
        val response = try {
            stream?.bufferedReader()?.use { it.readText() }.orEmpty()
        } finally {
            stream?.close()
        }
        if (status !in 200..299) {
            if (status == 426) {
                applyUpgradeResponse(response)
            }
            val apiCode = runCatching { JSONObject(response).errorCode() }.getOrNull()
            throw BackendException(status, httpErrorMessage(status, apiCode), apiCode)
        }
        return response
    } finally {
        connection.disconnect()
    }
}

private fun requireValidBaseUrl(baseUrl: String) {
    val normalized = normalizeBaseUrl(baseUrl)
    if (normalized.isEmpty()) throw BackendException(0, "عنوان الخادم الخلفي غير مضبوط.")
    val parsed = runCatching { URL(normalized) }.getOrNull()
        ?: throw BackendException(0, "عنوان الخادم الخلفي غير صالح.")
    if (parsed.protocol !in setOf("http", "https") || parsed.host.isBlank()) {
        throw BackendException(0, "عنوان الخادم الخلفي غير صالح.")
    }
}

/**
 * REST client. Access tokens are sent only in Authorization headers. Auth request bodies and
 * tokens are never logged, interpolated into exceptions, or included in server-provided messages.
 */
object NabdbotApi {
    @Volatile private var sessionStore: SecureSessionStore? = null
    @Volatile private var unauthenticatedListener: (() -> Unit)? = null
    @Volatile private var sessionUpdatedListener: ((UserSession) -> Unit)? = null
    private val refreshMutex = Mutex()

    internal fun configureSessionStore(
        store: SecureSessionStore?,
        onUnauthenticated: () -> Unit = {},
        onSessionUpdated: (UserSession) -> Unit = {}
    ) {
        sessionStore = store
        unauthenticatedListener = onUnauthenticated
        sessionUpdatedListener = onSessionUpdated
    }

    /** GET /healthz — backend liveness; no refresh is needed for this public endpoint. */
    suspend fun health(baseUrl: String, token: String = ""): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                executeRequest(baseUrl, "/healthz", "GET", bearerToken = token).ifEmpty { "ok" }
            }.mapFailure()
        }

    /** POST /v1/auth/oidc/start using the backend's exact redirect_uri / PKCE schema. */
    suspend fun startOidc(
        baseUrl: String,
        redirectUri: String,
        codeChallenge: String
    ): Result<OidcStartResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().apply {
                put("redirect_uri", redirectUri)
                put("code_challenge", codeChallenge)
                put("code_challenge_method", "S256")
            }.toString()
            val response = JSONObject(
                executeRequest(baseUrl, "/v1/auth/oidc/start", "POST", body = body)
            )
            val authorizationUrl = response.optString("authorization_url")
            val state = response.optString("state")
            val expiresIn = response.optLong("expires_in", 0L)
            val authUrl = runCatching { URL(authorizationUrl) }.getOrNull()
            if (authUrl?.protocol != "https" || authUrl.host.isBlank() ||
                state.length !in 20..256 || expiresIn <= 0L
            ) {
                throw BackendException(0, "تعذّر بدء تسجيل الدخول بأمان.")
            }
            OidcStartResponse(authorizationUrl, state, expiresIn)
        }.mapFailure()
    }

    /** POST /v1/auth/oidc/exchange; the Google code is sent only in the JSON request body. */
    suspend fun exchangeOidc(
        baseUrl: String,
        code: String,
        state: String,
        codeVerifier: String,
        redirectUri: String,
        deviceId: String
    ): Result<OidcTokenResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val body = JSONObject().apply {
                put("code", code)
                put("state", state)
                put("code_verifier", codeVerifier)
                put("redirect_uri", redirectUri)
                put("device_id", deviceId)
            }.toString()
            val json = JSONObject(
                executeRequest(baseUrl, "/v1/auth/oidc/exchange", "POST", body = body)
            )
            parseTokenResponse(json)
        }.mapFailure()
    }

    /** POST /v1/auth/logout, using the refresh token as required by the backend contract. */
    suspend fun logout(baseUrl: String, refreshToken: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val body = JSONObject().put("refresh_token", refreshToken)
                    .put("all_sessions", false).toString()
                executeRequest(baseUrl, "/v1/auth/logout", "POST", body = body)
                Unit
            }.mapFailure()
        }

    suspend fun createConversation(
        baseUrl: String,
        token: String = "",
        mode: String = "discussion"
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (mode == "execute" && !ApiSecurityPolicy.executeAllowed)
                throw BackendException(0, "تنفيذ الأوامر متوقف مؤقتاً حتى تحديث بيان الأمان.")
            val body = JSONObject().put("title", "Nabdbot")
                .put("default_mode", mode).toString()
            val json = JSONObject(
                authenticatedRequest(baseUrl, token) { activeToken ->
                    executeRequest(baseUrl, "/v1/conversations", "POST", activeToken, body)
                }
            )
            json.optString("id").ifEmpty { json.optString("conversation_id") }
                .takeIf { it.isNotBlank() }
                ?: throw BackendException(0, "الخادم لم يُرجع معرّف محادثة.")
        }.mapFailure()
    }

    suspend fun listConversations(
        baseUrl: String,
        token: String = ""
    ): Result<List<ConversationSummary>> = withContext(Dispatchers.IO) {
        runCatching {
            val json = JSONObject(
                authenticatedRequest(baseUrl, token) { activeToken ->
                    executeRequest(baseUrl, "/v1/conversations", "GET", activeToken)
                }
            )
            val items = json.optJSONArray("items")
            buildList {
                if (items != null) for (index in 0 until items.length()) {
                    val item = items.optJSONObject(index) ?: continue
                    add(parseConversation(item))
                }
            }
        }.mapFailure()
    }

    suspend fun getMessages(
        baseUrl: String,
        token: String = "",
        conversationId: String
    ): Result<List<ConversationMessage>> = withContext(Dispatchers.IO) {
        runCatching {
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val json = JSONObject(
                authenticatedRequest(baseUrl, token) { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/conversations/${encodePath(conversationId)}/messages",
                        "GET",
                        activeToken
                    )
                }
            )
            val items = json.optJSONArray("items")
            buildList {
                if (items != null) for (index in 0 until items.length()) {
                    val item = items.optJSONObject(index) ?: continue
                    add(parseConversationMessage(item))
                }
            }
        }.mapFailure()
    }

    suspend fun deleteConversation(
        baseUrl: String,
        token: String = "",
        conversationId: String
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            authenticatedRequest(baseUrl, token) { activeToken ->
                executeRequest(
                    baseUrl,
                    "/v1/conversations/${encodePath(conversationId)}",
                    "DELETE",
                    activeToken
                )
            }
            Unit
        }.mapFailure()
    }

    suspend fun listApprovals(
        baseUrl: String,
        status: String = "pending",
        limit: Int = 50
    ): Result<List<ApprovalItem>> = withContext(Dispatchers.IO) {
        runCatching {
            require(status == "pending" || status == "recent")
            val json = JSONObject(
                authenticatedRequest(baseUrl, "") { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/approvals?status=$status&limit=${limit.coerceIn(1, 100)}",
                        "GET",
                        activeToken
                    )
                }
            )
            val items = json.optJSONArray("items")
            buildList {
                if (items != null) for (index in 0 until items.length()) {
                    val item = items.optJSONObject(index) ?: continue
                    add(
                        ApprovalItem(
                            id = item.optString("id"),
                            runId = item.optString("run_id"),
                            status = item.optString("status"),
                            toolName = item.optString("tool_name"),
                            destination = item.optNullableString("destination"),
                            summary = item.optJSONObject("summary")?.toString().orEmpty(),
                            actionHash = item.optString("action_hash"),
                            expiresAt = item.optString("expires_at")
                        )
                    )
                }
            }
        }.mapFailure()
    }

    suspend fun approveApproval(
        baseUrl: String,
        approvalId: String,
        actionHash: String
    ): Result<ApprovalDecisionReply> = decideApproval(baseUrl, approvalId, actionHash, "approve")

    suspend fun denyApproval(
        baseUrl: String,
        approvalId: String,
        actionHash: String
    ): Result<ApprovalDecisionReply> = decideApproval(baseUrl, approvalId, actionHash, "reject")

    private suspend fun decideApproval(
        baseUrl: String,
        approvalId: String,
        actionHash: String,
        decision: String
    ): Result<ApprovalDecisionReply> = withContext(Dispatchers.IO) {
        runCatching {
            if (decision == "approve" && !ApiSecurityPolicy.executeAllowed)
                throw BackendException(0, "الموافقة على التنفيذ متوقفة مؤقتاً حتى تحديث بيان الأمان.")
            require(approvalId.isNotBlank() && actionHash.matches(Regex("^[0-9a-f]{64}$")))
            val body = JSONObject().put("decision", decision).put("action_hash", actionHash).toString()
            val json = JSONObject(
                authenticatedRequest(baseUrl, "") { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/approvals/${encodePath(approvalId)}/decision",
                        "POST",
                        activeToken,
                        body
                    )
                }
            )
            ApprovalDecisionReply(
                approvalId = json.optString("approval_id"),
                status = json.optString("status"),
                queued = json.optBoolean("queued")
            )
        }.mapFailure()
    }

    suspend fun listMemories(baseUrl: String, limit: Int = 100): Result<List<MemoryItem>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val json = JSONObject(
                    authenticatedRequest(baseUrl, "") { activeToken ->
                        executeRequest(
                            baseUrl,
                            "/v1/memories?limit=${limit.coerceIn(1, 100)}",
                            "GET",
                            activeToken
                        )
                    }
                )
                val items = json.optJSONArray("items")
                buildList {
                    if (items != null) for (index in 0 until items.length()) {
                        val item = items.optJSONObject(index) ?: continue
                        add(
                            MemoryItem(
                                id = item.optString("id"),
                                factText = item.optString("fact_text"),
                                category = item.optNullableString("category"),
                                source = item.optString("source"),
                                status = item.optString("status")
                            )
                        )
                    }
                }
            }.mapFailure()
        }

    suspend fun deleteMemory(baseUrl: String, memoryId: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                require(memoryId.isNotBlank())
                authenticatedRequest(baseUrl, "") { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/memories/${encodePath(memoryId)}",
                        "DELETE",
                        activeToken
                    )
                }
                Unit
            }.mapFailure()
        }

    suspend fun deleteAccount(baseUrl: String, confirmation: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val body = JSONObject().put("confirmation", confirmation).toString()
                authenticatedRequest(baseUrl, "") { activeToken ->
                    executeRequest(baseUrl, "/v1/account", "DELETE", activeToken, body)
                }
                clearSessionAfterAccountDeletion()
                Unit
            }.mapFailure()
        }

    private fun clearSessionAfterAccountDeletion() {
        sessionStore?.clear()
        unauthenticatedListener?.invoke()
    }

    suspend fun sendMessage(
        baseUrl: String,
        token: String,
        conversationId: String,
        content: String,
        mode: String = "discussion",
        providerKey: String = ""
    ): Result<ChatReply> = withContext(Dispatchers.IO) {
        runCatching {
            if (mode == "execute" && !ApiSecurityPolicy.executeAllowed)
                throw BackendException(0, "تنفيذ الأوامر متوقف مؤقتاً حتى تحديث بيان الأمان.")
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val body = JSONObject().put("content", content).put("mode", mode).toString()
            val headers = providerKey.trim().takeIf { it.isNotEmpty() }
                ?.let { mapOf("X-Provider-Key" to it) }.orEmpty()
            val json = JSONObject(
                authenticatedRequest(baseUrl, token) { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/conversations/${encodePath(conversationId)}/messages",
                        "POST",
                        activeToken,
                        body,
                        headers = headers
                    )
                }
            )
            val assistant = json.optJSONObject("assistant_message")
            val run = json.optJSONObject("run")
            ChatReply(
                text = assistant?.optString("content").orEmpty(),
                provider = assistant?.optString("provider").orEmpty()
                    .ifEmpty { run?.optString("provider").orEmpty() }.ifEmpty { "unknown" },
                model = assistant?.optString("model").orEmpty()
                    .ifEmpty { run?.optString("model").orEmpty() }.ifEmpty { "unknown" },
                runStatus = run?.optString("status").orEmpty().ifEmpty { "unknown" }
            )
        }.mapFailure()
    }

    suspend fun sendMessageStream(
        baseUrl: String,
        token: String,
        conversationId: String,
        content: String,
        mode: String = "discussion",
        providerKey: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            if (mode == "execute" && !ApiSecurityPolicy.executeAllowed)
                throw BackendException(0, "تنفيذ الأوامر متوقف مؤقتاً حتى تحديث بيان الأمان.")
            if (conversationId.isBlank()) throw BackendException(0, "معرّف المحادثة فارغ.")
            val body = JSONObject().put("content", content).put("mode", mode)
                .put("stream", true).toString()
            val headers = providerKey.trim().takeIf { it.isNotEmpty() }
                ?.let { mapOf("X-Provider-Key" to it) }.orEmpty()
            val json = JSONObject(
                authenticatedRequest(baseUrl, token) { activeToken ->
                    executeRequest(
                        baseUrl,
                        "/v1/conversations/${encodePath(conversationId)}/messages",
                        "POST",
                        activeToken,
                        body,
                        headers = headers
                    )
                }
            )
            json.optJSONObject("run")?.optString("id")?.takeIf { it.isNotBlank() }
                ?: throw BackendException(0, "الخادم لم يُرجع معرّف تشغيل.")
        }.mapFailure()
    }

    /** Streams events with the one-time X-SSE-Ticket header and refreshes if either request is 401. */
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
                    if (runId.isBlank()) throw BackendException(0, "معرّف التشغيل فارغ.")
                    authenticatedRequest(baseUrl, token) { activeToken ->
                        readRunEventStream(baseUrl, activeToken, runId) { event ->
                            channel.trySend(event)
                        }
                        Unit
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
                if (!settled) onError(BackendException(0, "انقطع اتصال البث قبل اكتمال الرد."))
            } finally {
                readerJob.cancel()
            }
        }
    }

    private suspend fun <T> authenticatedRequest(
        baseUrl: String,
        originalToken: String,
        request: (accessToken: String) -> T
    ): T {
        val store = sessionStore
        val initialSession = store?.readSession()
        if (store == null) {
            return request(originalToken)
        }
        if (initialSession == null) {
            return try {
                request(originalToken)
            } catch (error: BackendException) {
                if (error.code == 401 || error.code == 403) invalidateSession(store)
                throw error
            }
        }
        val requestToken = if (originalToken == initialSession.accessToken) {
            originalToken
        } else {
            initialSession.accessToken
        }
        try {
            return request(requestToken)
        } catch (error: BackendException) {
            if (error.code == 403) {
                invalidateSession(store)
                throw error
            }
            if (error.code != 401) throw error
        }

        val refreshed = refreshMutex.withLock {
            val current = store.readSession()
            when {
                current == null -> null
                current.accessToken != requestToken -> current
                else -> runCatching { rotateSession(baseUrl, store, current) }
                    .getOrElse {
                        invalidateSession(store)
                        null
                    }
            }
        } ?: throw BackendException(401, "انتهت جلسة الدخول. سجّل الدخول مجدداً.")

        return try {
            request(refreshed.accessToken)
        } catch (error: BackendException) {
            if (error.code == 401 || error.code == 403) invalidateSession(store)
            throw error
        }
    }

    /** Must be called while holding [refreshMutex]; refresh token rotation is persisted atomically. */
    private fun rotateSession(
        baseUrl: String,
        store: SecureSessionStore,
        oldSession: UserSession
    ): UserSession {
        val body = JSONObject().put("refresh_token", oldSession.refreshToken).toString()
        val json = JSONObject(executeRequest(baseUrl, "/v1/auth/refresh", "POST", body = body))
        val response = parseTokenResponse(json)
        val rotated = oldSession.copy(
            accessToken = response.accessToken,
            refreshToken = response.refreshToken,
            expiresAtEpochMillis = System.currentTimeMillis() + response.expiresInSeconds * 1_000L,
            refreshExpiresAt = response.refreshExpiresAt
        )
        if (!store.saveSession(rotated)) throw BackendException(0, "تعذّر حفظ الجلسة الآمنة.")
        sessionUpdatedListener?.invoke(rotated)
        return rotated
    }

    private fun invalidateSession(store: SecureSessionStore) {
        store.clear()
        unauthenticatedListener?.invoke()
    }

    private fun readRunEventStream(
        baseUrl: String,
        token: String,
        runId: String,
        onEvent: (SseEvent) -> Unit
    ) {
        val ticket = executeRequest(
            baseUrl,
            "/v1/runs/${encodePath(runId)}/stream-ticket",
            "POST",
            bearerToken = token,
            body = ""
        ).let { JSONObject(it).optString("ticket") }
        if (ticket.isBlank()) throw BackendException(0, "الخادم لم يُرجع تذكرة بث صالحة.")
        val connection = URL(
            "${normalizeBaseUrl(baseUrl)}/v1/runs/${encodePath(runId)}/events"
        ).openConnection() as HttpURLConnection
        try {
            connection.requestMethod = "GET"
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.setRequestProperty("Accept", "text/event-stream")
            connection.setRequestProperty("X-App-Version-Code", com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toString())
            ApiSecurityPolicy.requireRequest("GET", "/v1/runs/${encodePath(runId)}/events")
            connection.setRequestProperty("X-SSE-Ticket", ticket)
            if (token.isNotBlank()) connection.setRequestProperty("Authorization", "Bearer $token")
            val status = connection.responseCode
            if (status !in 200..299) {
                val errorBody = connection.errorStream?.bufferedReader()?.use { it.readText() }.orEmpty()
                if (status == 426) applyUpgradeResponse(errorBody)
                val apiCode = runCatching { JSONObject(errorBody).errorCode() }.getOrNull()
                throw BackendException(status, httpErrorMessage(status, apiCode), apiCode)
            }
            connection.inputStream.bufferedReader().use { reader ->
                var eventType: String? = null
                val data = StringBuilder()
                fun dispatch(): Boolean {
                    val parsed = if (data.isNotBlank()) parseSseEvent(eventType.orEmpty(), data.toString()) else null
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
                    when {
                        line.isEmpty() -> if (dispatch()) break
                        line.startsWith("event:") -> eventType = line.removePrefix("event:").trim()
                        line.startsWith("data:") -> {
                            if (data.isNotEmpty()) data.append('\n')
                            data.append(line.removePrefix("data:").trim())
                        }
                    }
                }
                dispatch()
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun parseConversation(json: JSONObject) = ConversationSummary(
        id = json.optString("id"),
        title = json.optString("title").ifEmpty { "محادثة" },
        defaultMode = json.optString("default_mode").ifEmpty { "discussion" },
        createdAt = json.optString("created_at"),
        updatedAt = json.optString("updated_at")
    )

    private fun parseConversationMessage(json: JSONObject) = ConversationMessage(
        id = json.optString("id"),
        role = json.optString("role"),
        content = json.optString("content"),
        provider = json.optNullableString("provider"),
        model = json.optNullableString("model"),
        createdAt = json.optString("created_at")
    )

    private fun parseTokenResponse(json: JSONObject): OidcTokenResponse {
        val access = json.optString("access_token")
        val refresh = json.optString("refresh_token")
        val expiresIn = json.optLong("expires_in", 0L)
        val refreshExpiry = json.optString("refresh_expires_at")
        if (json.optString("token_type") != "Bearer" || access.isBlank() || refresh.isBlank() ||
            expiresIn <= 0L || refreshExpiry.isBlank()
        ) {
            throw BackendException(0, "استجابة تسجيل الدخول غير صالحة.")
        }
        return OidcTokenResponse(access, expiresIn, refresh, refreshExpiry)
    }

    private fun parseSseEvent(eventType: String, data: String): SseEvent? {
        if (eventType == "heartbeat" || data.isBlank()) return null
        val json = runCatching { JSONObject(data) }.getOrNull() ?: return null
        return when (eventType) {
            "message.delta" -> json.optString("text").takeIf { it.isNotEmpty() }?.let(SseEvent::Delta)
            "run.completed" -> SseEvent.Completed(
                json.optString("provider").ifEmpty { "unknown" },
                json.optString("model").ifEmpty { "unknown" }
            )
            "run.failed" -> SseEvent.Failed(
                BackendException(0, json.optString("message").ifEmpty { "فشل توليد الرد." })
            )
            else -> null
        }
    }
}

private fun <T> Result<T>.mapFailure(): Result<T> = fold(
    onSuccess = { Result.success(it) },
    onFailure = { Result.failure(it.toBackendException()) }
)
