package com.amnabd.nabdbot.data

import kotlinx.coroutines.runBlocking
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

class NabdbotApiTest {
    private data class CapturedRequest(
        val method: String,
        val rawPath: String,
        val rawQuery: String?,
        val authorization: String?,
        val sseTicket: String?,
        val providerKey: String?,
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
        assertEquals("Bearer dev-token", ticketRequest.authorization)
        assertEquals("GET", eventsRequest.method)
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
