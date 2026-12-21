package com.amnabd.nabdbot.data

import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class NabdbotApiTest {
    private data class CapturedRequest(
        val method: String,
        val rawPath: String,
        val rawQuery: String?,
        val authorization: String?,
        val sseTicket: String?,
        val providerKey: String?,
        val appVersionCode: String?,
        val body: String
    )

    private data class WireRequest(
        val method: String,
        val target: String,
        val headers: Map<String, String>,
        val body: String
    ) {
        fun capture(): CapturedRequest {
            val pathAndQuery = target.split('?', limit = 2)
            return CapturedRequest(
                method = method,
                rawPath = pathAndQuery[0],
                rawQuery = pathAndQuery.getOrNull(1),
                authorization = headers["authorization"],
                sseTicket = headers["x-sse-ticket"],
                providerKey = headers["x-provider-key"],
                appVersionCode = headers["x-app-version-code"],
                body = body
            )
        }
    }

    private lateinit var server: ServerSocket
    @Volatile private var accepting = true
    private lateinit var serverThread: Thread
    private val handlers = ConcurrentHashMap<String, (WireRequest, OutputStream) -> Unit>()
    private val requests = ConcurrentHashMap<String, CapturedRequest>()

    private val baseUrl: String
        get() = "http://127.0.0.1:${server.localPort}/"

    @Before
    fun startServer() {
        ApiSecurityPolicy.initialized = true
        ApiSecurityPolicy.minimumVersionCode = 0L
        ApiSecurityPolicy.executeAllowed = true
        ApiSecurityPolicy.hardUpgradeRequired = false
        ApiSecurityPolicy.onHardUpgradeMinimum = null
        ApiSecurityPolicy.stateListener = null
        server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        accepting = true
        serverThread = Thread {
            while (accepting) {
                try {
                    server.accept().use { socket -> serve(socket) }
                } catch (_: Exception) {
                    if (accepting) throw AssertionError("Local test HTTP server failed")
                }
            }
        }.apply {
            name = "nabdbot-api-test-server"
            isDaemon = true
            start()
        }
    }

    @After
    fun stopServer() {
        NabdbotApi.configureSessionStore(null)
        ApiSecurityPolicy.reset()
        ApiSecurityPolicy.minimumVersionCode = Long.MAX_VALUE
        ApiSecurityPolicy.onHardUpgradeMinimum = null
        ApiSecurityPolicy.stateListener = null
        accepting = false
        server.close()
        serverThread.join(2_000)
    }

    @Test
    fun sendMessageBuildsAuthenticatedRequestAndParsesReply() = runBlocking {
        val path = "/v1/conversations/conversation-1/messages"
        handlers[path] = { request, output ->
            requests[path] = request.capture()
            respond(
                output,
                200,
                """{"assistant_message":{"content":"hello","provider":"local","model":"m1"},"run":{"status":"completed"}}"""
            )
        }

        val reply = NabdbotApi.sendMessage(
            baseUrl = baseUrl,
            token = "dev-token",
            conversationId = "conversation-1",
            content = "hello \"world\"",
            mode = "discussion",
            providerKey = "  provider-secret  "
        ).getOrThrow()

        val request = requests.getValue(path)
        val body = JSONObject(request.body)
        assertEquals("POST", request.method)
        assertEquals("Bearer dev-token", request.authorization)
        assertEquals(com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toString(), request.appVersionCode)
        assertEquals("provider-secret", request.providerKey)
        assertEquals("hello \"world\"", body.getString("content"))
        assertEquals("discussion", body.getString("mode"))
        assertNull(request.rawQuery)
        assertEquals("hello", reply.text)
        assertEquals("local", reply.provider)
        assertEquals("m1", reply.model)
        assertEquals("completed", reply.runStatus)
    }

    @Test
    fun rateLimitResponseMapsToBackendExceptionWithoutReflectingServerBody() = runBlocking {
        val path = "/v1/conversations/conversation-1/messages"
        val submittedSecret = "private-refresh-token-value"
        handlers[path] = { request, output ->
            requests[path] = request.capture()
            respond(output, 429, """{"error":{"message":"$submittedSecret"}}""")
        }

        val result = NabdbotApi.sendMessage(
            baseUrl = baseUrl,
            token = "dev-token",
            conversationId = "conversation-1",
            content = "hello"
        )

        val error = result.exceptionOrNull() as BackendException
        assertEquals(429, error.code)
        assertFalse(error.message.orEmpty().contains(submittedSecret))
        assertTrue(error.messageAr.contains("معدل الطلبات"))
    }

    @Test
    fun oidcStartAndExchangeUseServerNonceAndIdTokenWithoutBrowserFields() = runBlocking {
        val startPath = "/v1/auth/oidc/start"
        val exchangePath = "/v1/auth/oidc/exchange"
        handlers[startPath] = { request, output ->
            requests[startPath] = request.capture()
            respond(
                output,
                201,
                """{"state":"server-state-value-123456","nonce":"server-nonce-value-abcdef","expires_in":300}"""
            )
        }
        handlers[exchangePath] = { request, output ->
            requests[exchangePath] = request.capture()
            respond(
                output,
                200,
                """{"token_type":"Bearer","access_token":"access-token","expires_in":900,"refresh_token":"refresh-token","refresh_expires_at":"2030-01-01T00:00:00Z"}"""
            )
        }

        val start = NabdbotApi.startOidc(baseUrl).getOrThrow()
        val idToken = "signed-google-id-token-secret"
        val tokens = NabdbotApi.exchangeOidc(
            baseUrl = baseUrl,
            idToken = idToken,
            state = start.state,
            deviceId = "test-device"
        ).getOrThrow()

        assertEquals("server-state-value-123456", start.state)
        assertEquals("server-nonce-value-abcdef", start.nonce)
        assertEquals(300L, start.expiresInSeconds)
        assertEquals("access-token", tokens.accessToken)
        val startRequest = requests.getValue(startPath)
        assertEquals("{}", startRequest.body)
        val exchangeBody = JSONObject(requests.getValue(exchangePath).body)
        assertEquals(idToken, exchangeBody.getString("id_token"))
        assertEquals(start.state, exchangeBody.getString("state"))
        assertEquals("test-device", exchangeBody.getString("device_id"))
        assertFalse(exchangeBody.has("code"))
        assertFalse(exchangeBody.has("code_verifier"))
        assertFalse(exchangeBody.has("redirect_uri"))
    }

    @Test
    fun oidcExchangeDoesNotReflectIdTokenFromValidationError() = runBlocking {
        val path = "/v1/auth/oidc/exchange"
        val idToken = "id-token-must-never-appear-in-errors"
        handlers[path] = { _, output ->
            respond(output, 422, """{"error":{"message":"$idToken"}}""")
        }

        val result = NabdbotApi.exchangeOidc(
            baseUrl = baseUrl,
            idToken = idToken,
            state = "server-state-value-123456",
            deviceId = "test-device"
        )

        assertFalse(result.exceptionOrNull()?.message.orEmpty().contains(idToken))
    }

    @Test
    fun streamEventsUsesTicketHeaderAndParsesDeltaAndCompletion() = runBlocking {
        val ticketPath = "/v1/runs/run-1/stream-ticket"
        val eventPath = "/v1/runs/run-1/events"
        handlers[ticketPath] = { request, output ->
            requests[ticketPath] = request.capture()
            respond(output, 201, """{"ticket":"one-time-ticket"}""")
        }
        handlers[eventPath] = { request, output ->
            requests[eventPath] = request.capture()
            respond(
                output,
                200,
                listOf(
                    "event: message.delta",
                    "data: {\"text\":\"hello\"}",
                    "",
                    "event: heartbeat",
                    "data: {\"run_id\":\"run-1\"}",
                    "",
                    "event: run.completed",
                    "data: {\"provider\":\"local\",\"model\":\"m1\"}",
                    "",
                    ""
                ).joinToString("\n"),
                contentType = "text/event-stream; charset=utf-8"
            )
        }

        val deltas = mutableListOf<String>()
        var completed: Pair<String, String>? = null
        var failure: BackendException? = null
        NabdbotApi.streamEvents(
            baseUrl = baseUrl,
            token = "dev-token",
            runId = "run-1",
            onDelta = deltas::add,
            onDone = { provider, model -> completed = provider to model },
            onError = { failure = it }
        )

        val ticketRequest = requests.getValue(ticketPath)
        val eventsRequest = requests.getValue(eventPath)
        assertEquals("POST", ticketRequest.method)
        assertEquals(com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toString(), ticketRequest.appVersionCode)
        assertEquals("Bearer dev-token", ticketRequest.authorization)
        assertEquals("GET", eventsRequest.method)
        assertEquals(com.amnabd.nabdbot.BuildConfig.VERSION_CODE.toString(), eventsRequest.appVersionCode)
        assertEquals("one-time-ticket", eventsRequest.sseTicket)
        assertEquals("Bearer dev-token", eventsRequest.authorization)
        assertNull(eventsRequest.rawQuery)
        assertFalse(eventsRequest.rawPath.contains("one-time-ticket"))
        assertEquals(listOf("hello"), deltas)
        assertEquals("local" to "m1", completed)
        assertNull(failure)
    }

    @Test
    fun baseUrlNormalizationAndInvalidInputAreReported() = runBlocking {
        assertEquals("https://api.example.test", normalizeBaseUrl("  https://api.example.test///  "))

        val result = NabdbotApi.health("  ", "token")

        val error = result.exceptionOrNull() as BackendException
        assertEquals(0, error.code)
        assertTrue(error.messageAr.contains("عنوان الخادم"))
    }

    @Test
    fun concurrent401ResponsesShareOneRefreshAndPersistRotatedTokens() = runBlocking {
        val store = makeSessionStore()
        val original = UserSession(
            accessToken = "old-access-token",
            refreshToken = "old-refresh-token-0123456789012345",
            expiresAtEpochMillis = 1_000L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "device-display-only"
        )
        assertTrue(store.saveSession(original))
        val updatedSession = AtomicReference<UserSession?>()
        NabdbotApi.configureSessionStore(store, onSessionUpdated = { updatedSession.set(it) })
        val refreshCount = AtomicInteger()
        val protectedCount = AtomicInteger()
        val path = "/v1/conversations"
        handlers[path] = { request, output ->
            val attempt = protectedCount.incrementAndGet()
            requests["protected-$attempt"] = request.capture()
            if (request.headers["authorization"] == "Bearer old-access-token") {
                respond(output, 401, """{"error":{"code":"ACCESS_TOKEN_INVALID","message":"safe"}}""")
            } else {
                respond(output, 200, """{"items":[]}""")
            }
        }
        handlers["/v1/auth/refresh"] = { request, output ->
            refreshCount.incrementAndGet()
            requests["refresh"] = request.capture()
            respond(
                output,
                200,
                """{"token_type":"Bearer","access_token":"rotated-access-token","expires_in":900,"refresh_token":"rotated-refresh-token-0123456789012345","refresh_expires_at":"2030-02-01T00:00:00Z"}"""
            )
        }

        val results = coroutineScope {
            listOf(
                async { NabdbotApi.listConversations(baseUrl, original.accessToken) },
                async { NabdbotApi.listConversations(baseUrl, original.accessToken) }
            ).map { it.await() }
        }

        assertTrue(results.all { it.isSuccess })
        assertEquals(1, refreshCount.get())
        assertEquals(4, protectedCount.get())
        assertEquals("old-refresh-token-0123456789012345", JSONObject(requests.getValue("refresh").body).getString("refresh_token"))
        val persisted = store.readSession() ?: throw AssertionError("rotated session missing")
        assertEquals("rotated-access-token", persisted.accessToken)
        assertEquals("rotated-refresh-token-0123456789012345", persisted.refreshToken)
        assertEquals(persisted, updatedSession.get())
        assertTrue(persisted.expiresAtEpochMillis > System.currentTimeMillis())
    }

    @Test
    fun failedRefreshWipesSessionAndEmitsUnauthenticatedEvent() = runBlocking {
        val store = makeSessionStore()
        val original = UserSession(
            accessToken = "old-access-token",
            refreshToken = "private-refresh-token-value-0123456789",
            expiresAtEpochMillis = 1_000L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "device-display-only"
        )
        assertTrue(store.saveSession(original))
        val unauthenticated = AtomicBoolean(false)
        NabdbotApi.configureSessionStore(
            store = store,
            onUnauthenticated = { unauthenticated.set(true) }
        )
        handlers["/v1/conversations"] = { _, output ->
            respond(output, 401, """{"error":{"code":"ACCESS_TOKEN_INVALID"}}""")
        }
        handlers["/v1/auth/refresh"] = { _, output ->
            respond(output, 401, """{"error":{"code":"REFRESH_TOKEN_INVALID"}}""")
        }

        val result = NabdbotApi.listConversations(baseUrl, original.accessToken)

        assertTrue(result.isFailure)
        assertNull(store.readSession())
        assertTrue(unauthenticated.get())
        assertFalse(result.exceptionOrNull()?.message.orEmpty().contains(original.refreshToken))
    }

    @Test
    fun reviewEndpointsUseAuthenticatedRequestsAndParseServerState() = runBlocking {
        val store = makeSessionStore()
        val session = UserSession(
            accessToken = "review-access-token",
            refreshToken = "review-refresh-token-0123456789012345",
            expiresAtEpochMillis = 9_999_999_999L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "review-device"
        )
        assertTrue(store.saveSession(session))
        NabdbotApi.configureSessionStore(store)
        val approvalPath = "/v1/approvals"
        handlers[approvalPath] = { request, output ->
            requests["approval-list"] = request.capture()
            respond(
                output,
                200,
                """{"items":[{"id":"approval-1","run_id":"run-1","status":"pending","tool_name":"send_email","destination":"team@example.test","summary":{"title":"Send"},"action_hash":"${"a".repeat(64)}","expires_at":"2030-01-01T00:05:00Z"}]}"""
            )
        }
        handlers["/v1/approvals/approval-1/decision"] = { request, output ->
            requests["approval-decision"] = request.capture()
            respond(output, 200, """{"approval_id":"approval-1","status":"approved","queued":true}""")
        }
        handlers["/v1/approvals/approval-2/decision"] = { request, output ->
            requests["approval-denial"] = request.capture()
            respond(output, 200, """{"approval_id":"approval-2","status":"rejected","queued":false}""")
        }
        handlers["/v1/memories"] = { request, output ->
            requests["memory-list"] = request.capture()
            respond(
                output,
                200,
                """{"items":[{"id":"memory-1","fact_text":"private fact","category":"preference","source":"user_explicit","status":"active"}]}"""
            )
        }
        handlers["/v1/memories/memory-1"] = { request, output ->
            requests["memory-delete"] = request.capture()
            respond(output, 204, "")
        }

        val approvals = NabdbotApi.listApprovals(baseUrl).getOrThrow()
        assertEquals("approval-1", approvals.single().id)
        assertEquals("a".repeat(64), approvals.single().actionHash)
        val decision = NabdbotApi.approveApproval(baseUrl, "approval-1", "a".repeat(64)).getOrThrow()
        assertTrue(decision.queued)
        val denial = NabdbotApi.denyApproval(baseUrl, "approval-2", "b".repeat(64)).getOrThrow()
        assertEquals("rejected", denial.status)
        assertFalse(denial.queued)
        val memories = NabdbotApi.listMemories(baseUrl).getOrThrow()
        assertEquals("private fact", memories.single().factText)
        assertTrue(NabdbotApi.deleteMemory(baseUrl, "memory-1").isSuccess)

        assertEquals("Bearer review-access-token", requests.getValue("approval-list").authorization)
        assertTrue(requests.getValue("approval-list").rawQuery.orEmpty().contains("status=pending"))
        val decisionBody = JSONObject(requests.getValue("approval-decision").body)
        assertEquals("approve", decisionBody.getString("decision"))
        assertEquals("a".repeat(64), decisionBody.getString("action_hash"))
        val denialBody = JSONObject(requests.getValue("approval-denial").body)
        assertEquals("reject", denialBody.getString("decision"))
        assertEquals("b".repeat(64), denialBody.getString("action_hash"))
        assertEquals("Bearer review-access-token", requests.getValue("memory-list").authorization)
        assertEquals("DELETE", requests.getValue("memory-delete").method)
    }

    @Test
    fun approvalListUsesSingleFlightRefreshAfter401() = runBlocking {
        val store = makeSessionStore()
        val original = UserSession(
            accessToken = "expired-review-access",
            refreshToken = "review-refresh-token-0123456789012345",
            expiresAtEpochMillis = 1_000L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "review-device"
        )
        assertTrue(store.saveSession(original))
        NabdbotApi.configureSessionStore(store)
        val refreshCount = AtomicInteger()
        val approvalsCount = AtomicInteger()
        handlers["/v1/approvals"] = { request, output ->
            requests["approval-${approvalsCount.incrementAndGet()}"] = request.capture()
            if (request.headers["authorization"] == "Bearer expired-review-access") {
                respond(output, 401, """{"error":{"code":"AUTH_SESSION_REVOKED"}}""")
            } else {
                respond(output, 200, """{"items":[]}""")
            }
        }
        handlers["/v1/auth/refresh"] = { request, output ->
            refreshCount.incrementAndGet()
            requests["review-refresh"] = request.capture()
            respond(
                output,
                200,
                """{"token_type":"Bearer","access_token":"fresh-review-access","expires_in":900,"refresh_token":"fresh-review-refresh-0123456789012345","refresh_expires_at":"2030-02-01T00:00:00Z"}"""
            )
        }

        assertTrue(NabdbotApi.listApprovals(baseUrl).getOrThrow().isEmpty())
        assertEquals(1, refreshCount.get())
        assertEquals("fresh-review-access", store.readSession()?.accessToken)
        assertEquals("Bearer fresh-review-access", requests.getValue("approval-2").authorization)
    }

    @Test
    fun successfulAccountDeletionWipesSessionAndSignalsOnboarding() = runBlocking {
        val store = makeSessionStore()
        val session = UserSession(
            accessToken = "delete-access",
            refreshToken = "delete-refresh-token-0123456789012345",
            expiresAtEpochMillis = 9_999_999_999L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "delete-device"
        )
        assertTrue(store.saveSession(session))
        val unauthenticated = AtomicBoolean(false)
        NabdbotApi.configureSessionStore(store, onUnauthenticated = { unauthenticated.set(true) })
        handlers["/v1/account"] = { request, output ->
            requests["account-delete"] = request.capture()
            respond(output, 200, """{"status":"deleted","deleted_at":"2030-01-01T00:00:00Z"}""")
        }

        assertTrue(NabdbotApi.deleteAccount(baseUrl, "DELETE MY ACCOUNT").isSuccess)
        assertNull(store.readSession())
        assertTrue(unauthenticated.get())
        assertEquals("DELETE", requests.getValue("account-delete").method)
        assertEquals("Bearer delete-access", requests.getValue("account-delete").authorization)
        assertEquals("DELETE MY ACCOUNT", JSONObject(requests.getValue("account-delete").body).getString("confirmation"))
    }

    @Test
    fun accountDeletionUnknownOutcomeKeepsSessionForRetry() = runBlocking {
        val store = makeSessionStore()
        val session = UserSession(
            accessToken = "delete-access",
            refreshToken = "delete-refresh-token-0123456789012345",
            expiresAtEpochMillis = 9_999_999_999L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "delete-device"
        )
        assertTrue(store.saveSession(session))
        val unauthenticated = AtomicBoolean(false)
        NabdbotApi.configureSessionStore(store, onUnauthenticated = { unauthenticated.set(true) })
        handlers["/v1/account"] = { _, output -> respond(output, 500, "{}") }

        val result = NabdbotApi.deleteAccount(baseUrl, "DELETE MY ACCOUNT")

        assertTrue(result.isFailure)
        assertEquals(session, store.readSession())
        assertFalse(unauthenticated.get())
    }

    @Test
    fun accountDeletionConnectionLossKeepsSessionForRetry() = runBlocking {
        val store = makeSessionStore()
        val session = UserSession(
            accessToken = "delete-access",
            refreshToken = "delete-refresh-token-0123456789012345",
            expiresAtEpochMillis = 9_999_999_999L,
            refreshExpiresAt = "2030-01-01T00:00:00Z",
            deviceId = "delete-device"
        )
        assertTrue(store.saveSession(session))
        val unauthenticated = AtomicBoolean(false)
        NabdbotApi.configureSessionStore(store, onUnauthenticated = { unauthenticated.set(true) })
        val unavailablePort = ServerSocket(0).use { it.localPort }

        val result = NabdbotApi.deleteAccount("http://127.0.0.1:$unavailablePort", "DELETE MY ACCOUNT")

        assertTrue(result.isFailure)
        assertEquals(0, (result.exceptionOrNull() as BackendException).code)
        assertEquals(session, store.readSession())
        assertFalse(unauthenticated.get())
    }

    private fun makeSessionStore(): SecureSessionStore = SecureSessionStore(
    storage = MemoryEncryptedSessionStorage(),
    cipher = TestSessionCipher()
)

    @Test
    fun structured426PersistsMinimumAndBlocksAllSubsequentServerRequests() = runBlocking {
        val path = "/v1/conversations"
        val requestCount = AtomicInteger()
        val persistedMinimum = AtomicReference<Long?>()
        ApiSecurityPolicy.onHardUpgradeMinimum = { persistedMinimum.set(it) }
        handlers[path] = { _, output ->
            requestCount.incrementAndGet()
            respond(output, 426, """{"error":{"code":"APP_VERSION_UPGRADE_REQUIRED"},"min_version_code":7}""")
        }

        val rejected = NabdbotApi.listConversations(baseUrl)
        assertEquals(426, (rejected.exceptionOrNull() as BackendException).code)
        assertTrue(ApiSecurityPolicy.hardUpgradeRequired)
        assertEquals(7L, ApiSecurityPolicy.minimumVersionCode)
        assertEquals(7L, persistedMinimum.get())

        assertTrue(NabdbotApi.listMemories(baseUrl).isFailure)
        assertTrue(NabdbotApi.deleteMemory(baseUrl, "memory-1").isFailure)
        assertEquals(1, requestCount.get())
    }

    private fun serve(socket: Socket) {
        socket.soTimeout = 5_000
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        val requestLine = readAsciiLine(input)
        if (requestLine.isBlank()) return
        val pieces = requestLine.split(' ')
        if (pieces.size < 2) return
        val headers = mutableMapOf<String, String>()
        while (true) {
            val line = readAsciiLine(input)
            if (line.isEmpty()) break
            val separator = line.indexOf(':')
            if (separator > 0) {
                headers[line.substring(0, separator).trim().lowercase()] =
                    line.substring(separator + 1).trim()
            }
        }
        val body = readRequestBody(input, headers)
        val request = WireRequest(pieces[0], pieces[1], headers, body)
        val path = pieces[1].substringBefore('?')
        val handler = handlers[path]
        if (handler == null) {
            respond(output, 404, "{}")
        } else {
            handler(request, output)
        }
        output.flush()
    }

    private fun readRequestBody(input: InputStream, headers: Map<String, String>): String {
        val bytes = if (headers["transfer-encoding"]?.equals("chunked", ignoreCase = true) == true) {
            readChunkedBody(input)
        } else {
            val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
            ByteArray(contentLength).also { body ->
                var offset = 0
                while (offset < body.size) {
                    val read = input.read(body, offset, body.size - offset)
                    if (read < 0) break
                    offset += read
                }
            }
        }
        return bytes.toString(StandardCharsets.UTF_8)
    }

    private fun readChunkedBody(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        while (true) {
            val size = readAsciiLine(input).substringBefore(';').trim().toInt(16)
            if (size == 0) {
                while (readAsciiLine(input).isNotEmpty()) Unit
                return output.toByteArray()
            }
            var remaining = size
            while (remaining > 0) {
                val chunk = ByteArray(remaining)
                val read = input.read(chunk)
                if (read < 0) return output.toByteArray()
                output.write(chunk, 0, read)
                remaining -= read
            }
            readAsciiLine(input)
        }
    }

    private fun readAsciiLine(input: InputStream): String {
        val bytes = ByteArrayOutputStream()
        while (true) {
            val next = input.read()
            if (next < 0 || next == '\n'.code) break
            if (next != '\r'.code) bytes.write(next)
        }
        return bytes.toString(StandardCharsets.US_ASCII.name())
    }

    private fun respond(
        output: OutputStream,
        status: Int,
        body: String,
        contentType: String = "application/json; charset=utf-8"
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val reason = when (status) {
            200 -> "OK"
            201 -> "Created"
            429 -> "Too Many Requests"
            else -> "Error"
        }
        val headers = "HTTP/1.1 $status $reason\r\n" +
            "Content-Type: $contentType\r\n" +
            "Content-Length: ${bytes.size}\r\n" +
            "Connection: close\r\n\r\n"
        output.write(headers.toByteArray(StandardCharsets.US_ASCII))
        output.write(bytes)
    }
}
