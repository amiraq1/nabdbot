package com.amnabd.nabdbot.ui.screens

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.BuildConfig
import com.amnabd.nabdbot.data.BackendException
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.ConversationSummary
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.data.UserSession
import com.amnabd.nabdbot.data.buildWebSearchUrl
import com.amnabd.nabdbot.data.extractExplicitWebSearchQuery
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID

private enum class ChatMode {
    DISCUSSION,
    EXECUTE
}

private data class ChatMessage(
    val id: String,
    val fromUser: Boolean,
    val text: String,
    val provider: String? = null,
    val model: String? = null,
    val streaming: Boolean = false
)

private val conversationDateFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")

private fun formatConversationDate(raw: String): String {
    val value = raw.trim()
    if (value.isEmpty()) return ""
    return runCatching {
        OffsetDateTime.parse(value).format(conversationDateFormatter)
    }.recoverCatching {
        Instant.parse(value).atOffset(ZoneOffset.UTC).format(conversationDateFormatter)
    }.getOrElse {
        value.replace('T', ' ').take(16)
    }
}

@Composable
fun ChatScreen(
    isRtl: Boolean,
    session: UserSession?,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val backendSettings = remember { BackendSettings(context) }
    val accessToken = session?.accessToken ?: if (BuildConfig.DEBUG) backendSettings.devToken else ""
    val developerProviderKey = if (BuildConfig.DEBUG) backendSettings.providerKey else ""
    val scope = rememberCoroutineScope()

    var mode by rememberSaveable { mutableStateOf(ChatMode.DISCUSSION) }
    var inputText by rememberSaveable { mutableStateOf("") }
    var messages by remember { mutableStateOf<List<ChatMessage>>(emptyList()) }
    var conversationId by remember { mutableStateOf<String?>(null) }
    var isSending by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var lastMessage by rememberSaveable { mutableStateOf<String?>(null) }
    var failedAssistantId by remember { mutableStateOf<String?>(null) }

    var isHistoryExpanded by rememberSaveable { mutableStateOf(false) }
    var conversations by remember { mutableStateOf<List<ConversationSummary>>(emptyList()) }
    var isLoadingConversations by remember { mutableStateOf(false) }
    var isLoadingMessages by remember { mutableStateOf(false) }
    var historyError by remember { mutableStateOf<String?>(null) }
    var deletingConversationId by remember { mutableStateOf<String?>(null) }

    val backendBaseUrl = backendSettings.baseUrl
    val isBackendConfigured = backendBaseUrl.isNotBlank()

    fun resetChat() {
        conversationId = null
        messages = emptyList()
        errorMessage = null
        lastMessage = null
        failedAssistantId = null
    }

    fun refreshConversations() {
        val baseUrl = backendBaseUrl
        if (baseUrl.isBlank() || isLoadingConversations) return
        scope.launch {
            isLoadingConversations = true
            val result = NabdbotApi.listConversations(baseUrl, accessToken)
            isLoadingConversations = false
            result.fold(
                onSuccess = { items ->
                    conversations = items
                    historyError = null
                },
                onFailure = { error ->
                    historyError = if (error is BackendException) {
                        error.messageAr
                    } else if (isRtl) {
                        "تعذّر تحميل المحادثات السابقة."
                    } else {
                        "Failed to load conversation history."
                    }
                }
            )
        }
    }

    fun selectConversation(conversation: ConversationSummary) {
        if (isSending || isLoadingMessages) return
        val baseUrl = backendBaseUrl
        if (baseUrl.isBlank()) return
        isLoadingMessages = true
        historyError = null
        errorMessage = null
        scope.launch {
            val result = NabdbotApi.getMessages(baseUrl, accessToken, conversation.id)
            isLoadingMessages = false
            result.fold(
                onSuccess = { items ->
                    conversationId = conversation.id
                    messages = items.map { item ->
                        ChatMessage(
                            id = item.id.ifBlank { UUID.randomUUID().toString() },
                            fromUser = item.role == "user",
                            text = item.content,
                            provider = item.provider,
                            model = item.model
                        )
                    }
                    lastMessage = null
                    failedAssistantId = null
                    errorMessage = null
                },
                onFailure = { error ->
                    historyError = if (error is BackendException) {
                        error.messageAr
                    } else if (isRtl) {
                        "تعذّر تحميل رسائل المحادثة."
                    } else {
                        "Failed to load conversation messages."
                    }
                }
            )
        }
    }

    fun deleteConversation(conversation: ConversationSummary) {
        if (isSending || deletingConversationId != null) return
        val baseUrl = backendBaseUrl
        if (baseUrl.isBlank()) return
        deletingConversationId = conversation.id
        historyError = null
        scope.launch {
            val result = NabdbotApi.deleteConversation(baseUrl, accessToken, conversation.id)
            deletingConversationId = null
            result.fold(
                onSuccess = {
                    conversations = conversations.filterNot { it.id == conversation.id }
                    if (conversationId == conversation.id) {
                        resetChat()
                    }
                },
                onFailure = { error ->
                    historyError = if (error is BackendException) {
                        error.messageAr
                    } else if (isRtl) {
                        "تعذّر حذف المحادثة."
                    } else {
                        "Failed to delete the conversation."
                    }
                }
            )
        }
    }

    fun startNewChat() {
        if (isSending) return
        resetChat()
        inputText = ""
    }

    fun send(text: String, appendUser: Boolean = true): Boolean {
        val trimmed = text.trim()
        if (trimmed.isEmpty() || isSending) return false

        val webSearchQuery = extractExplicitWebSearchQuery(trimmed)
        if (webSearchQuery != null) {
            val searchUrl = try {
                buildWebSearchUrl(webSearchQuery)
            } catch (_: IllegalArgumentException) {
                Toast.makeText(
                    context,
                    if (isRtl) "استعلام البحث أطول من الحد المسموح (512 حرفاً)."
                    else "Search query exceeds the 512-character limit.",
                    Toast.LENGTH_LONG
                ).show()
                return false
            }

            val requestId = UUID.randomUUID().toString()
            val replyId = "web-search-$requestId"
            if (appendUser) {
                messages = messages + ChatMessage(
                    id = "user-$requestId",
                    fromUser = true,
                    text = trimmed
                )
            }
            messages = messages + ChatMessage(
                id = replyId,
                fromUser = false,
                text = if (isRtl) {
                    "تم فتح DuckDuckGo للبحث عن: $webSearchQuery"
                } else {
                    "Opened DuckDuckGo to search for: $webSearchQuery"
                }
            )
            lastMessage = null
            failedAssistantId = null
            errorMessage = null
            try {
                context.startActivity(
                    Intent(Intent.ACTION_VIEW, Uri.parse(searchUrl))
                        .addCategory(Intent.CATEGORY_BROWSABLE)
                )
            } catch (_: ActivityNotFoundException) {
                val failureText = if (isRtl) {
                    "تعذّر فتح متصفح للبحث في DuckDuckGo."
                } else {
                    "Could not open a browser for DuckDuckGo search."
                }
                messages = messages.map { message ->
                    if (message.id == replyId) message.copy(text = failureText) else message
                }
                Toast.makeText(context, failureText, Toast.LENGTH_LONG).show()
            }
            return true
        }

        val baseUrl = backendBaseUrl
        if (baseUrl.isBlank()) {
            errorMessage = if (isRtl) {
                "عيّن عنوان الخادم الخلفي في الإعدادات (baseUrl) قبل الإرسال."
            } else {
                "Set the backend base URL in Settings before sending."
            }
            lastMessage = null
            return false
        }

        val token = accessToken
        val providerKey = developerProviderKey
        val sendMode = mode.name.lowercase()
        val requestId = UUID.randomUUID().toString()
        val assistantId = "assistant-$requestId"

        if (!appendUser) {
            failedAssistantId?.let { failedId ->
                messages = messages.filterNot { it.id == failedId }
            }
            failedAssistantId = null
        }
        if (appendUser) {
            messages = messages + ChatMessage(
                id = "user-$requestId",
                fromUser = true,
                text = trimmed
            )
        }
        messages = messages + ChatMessage(
            id = assistantId,
            fromUser = false,
            text = "",
            streaming = true
        )
        lastMessage = trimmed
        errorMessage = null
        isSending = true

        scope.launch {
            var terminal = false

            fun settleFailure(error: Throwable) {
                if (terminal) return
                terminal = true
                val failedText = when (error) {
                    is BackendException -> error.messageAr
                    else -> if (isRtl) "فشل إرسال الرسالة." else "Failed to send the message."
                }
                val assistant = messages.firstOrNull { it.id == assistantId }
                if (assistant != null && assistant.text.isNotBlank()) {
                    messages = messages.map { message ->
                        if (message.id == assistantId) message.copy(streaming = false) else message
                    }
                    failedAssistantId = assistantId
                } else {
                    messages = messages.filterNot { it.id == assistantId }
                }
                isSending = false
                errorMessage = failedText
            }

            var activeConversationId = conversationId
            if (activeConversationId.isNullOrBlank()) {
                val conversationResult = NabdbotApi.createConversation(
                    baseUrl = baseUrl,
                    token = token,
                    mode = sendMode
                )
                val createdId = conversationResult.getOrNull()
                if (conversationResult.isFailure || createdId.isNullOrBlank()) {
                    settleFailure(
                        conversationResult.exceptionOrNull()
                            ?: BackendException(0, "الخادم لم يُرجع معرّف محادثة.")
                    )
                    return@launch
                }
                activeConversationId = createdId
                conversationId = createdId
            }

            val streamStartResult = NabdbotApi.sendMessageStream(
                baseUrl = baseUrl,
                token = token,
                conversationId = activeConversationId,
                content = trimmed,
                mode = sendMode,
                providerKey = providerKey
            )
            val runId = streamStartResult.getOrNull()
            if (streamStartResult.isFailure || runId.isNullOrBlank()) {
                settleFailure(
                    streamStartResult.exceptionOrNull()
                        ?: BackendException(0, "الخادم لم يُرجع معرّف تشغيل.")
                )
                return@launch
            }

            val deltaBuffer = StringBuilder()
            try {
                NabdbotApi.streamEvents(
                    baseUrl = baseUrl,
                    token = token,
                    runId = runId,
                    onDelta = { delta ->
                        deltaBuffer.append(delta)
                        val updatedText = deltaBuffer.toString()
                        messages = messages.map { message ->
                            if (message.id == assistantId) {
                                message.copy(text = updatedText)
                            } else {
                                message
                            }
                        }
                    },
                    onDone = { provider, model ->
                        if (!terminal) {
                            terminal = true
                            val finalText = deltaBuffer.toString().ifBlank {
                                if (isRtl) "لا يوجد رد نصي." else "No text reply."
                            }
                            messages = messages.map { message ->
                                if (message.id == assistantId) {
                                    message.copy(
                                        text = finalText,
                                        provider = provider,
                                        model = model,
                                        streaming = false
                                    )
                                } else {
                                    message
                                }
                            }
                            isSending = false
                            errorMessage = null
                            failedAssistantId = null
                            refreshConversations()
                        }
                    },
                    onError = { error -> settleFailure(error) }
                )
            } catch (e: CancellationException) {
                isSending = false
                throw e
            } catch (e: Exception) {
                settleFailure(e)
            }
            if (!terminal) {
                settleFailure(BackendException(0, "انقطع اتصال البث قبل اكتمال الرد."))
            }
        }
        return true
    }

    fun retryLastSend() {
        val text = lastMessage ?: return
        if (isSending) return
        send(text, appendUser = false)
    }

    LaunchedEffect(mode, backendBaseUrl) {
        resetChat()
    }

    LaunchedEffect(backendBaseUrl, isBackendConfigured) {
        if (isBackendConfigured) {
            refreshConversations()
        } else {
            conversations = emptyList()
            historyError = null
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md)
    ) {
        Text(
            text = if (isRtl) "المحادثة والتنفيذ" else "Chat & Execute",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )

        Spacer(modifier = Modifier.height(NabdbotSpacing.md))

        ModeToggleRow(
            mode = mode,
            isRtl = isRtl,
            onModeChange = { mode = it }
        )

        Spacer(modifier = Modifier.height(NabdbotSpacing.sm))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
        ) {
            OutlinedButton(
                onClick = {
                    val expanded = !isHistoryExpanded
                    isHistoryExpanded = expanded
                    if (expanded) refreshConversations()
                },
                enabled = !isSending && !isLoadingMessages && isBackendConfigured,
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = NabdbotSpacing.minTouchTarget)
            ) {
                Icon(
                    imageVector = if (isHistoryExpanded) {
                        Icons.Rounded.ExpandLess
                    } else {
                        Icons.Rounded.ExpandMore
                    },
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(NabdbotSpacing.xs))
                Text(
                    text = if (isRtl) "السجل" else "History",
                    style = MaterialTheme.typography.labelLarge
                )
            }

            Button(
                onClick = { startNewChat() },
                enabled = !isSending && (
                    conversationId != null ||
                        messages.isNotEmpty() ||
                        errorMessage != null
                    ),
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = NabdbotSpacing.minTouchTarget)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(NabdbotSpacing.xs))
                Text(
                    text = if (isRtl) "محادثة جديدة" else "New chat",
                    style = MaterialTheme.typography.labelLarge
                )
            }
        }

        if (isHistoryExpanded) {
            Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
            HistoryPanel(
                conversations = conversations,
                activeConversationId = conversationId,
                isLoading = isLoadingConversations || isLoadingMessages,
                deletingConversationId = deletingConversationId,
                errorMessage = historyError,
                isRtl = isRtl,
                enabled = !isSending,
                onSelect = { selectConversation(it) },
                onDelete = { deleteConversation(it) },
                onRetry = { refreshConversations() }
            )
        }

        Spacer(modifier = Modifier.height(NabdbotSpacing.md))

        if (!isBackendConfigured) {
            SetupPromptCard(isRtl = isRtl)
            Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
        }

        if (errorMessage != null) {
            ErrorMessageCard(
                message = errorMessage.orEmpty(),
                isRtl = isRtl,
                onRetry = if (lastMessage != null) {
                    { retryLastSend() }
                } else {
                    null
                },
                modifier = Modifier.padding(vertical = NabdbotSpacing.sm)
            )
            Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
        }

        if (isSending || isLoadingMessages) {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = NabdbotSpacing.xs)
            )
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md),
            contentPadding = PaddingValues(vertical = NabdbotSpacing.xs)
        ) {
            items(messages, key = { it.id }) { message ->
                ChatBubble(
                    message = message,
                    isRtl = isRtl
                )
            }
        }

        Spacer(modifier = Modifier.height(NabdbotSpacing.sm))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
        ) {
            OutlinedTextField(
                value = inputText,
                onValueChange = { inputText = it },
                placeholder = {
                    Text(
                        text = if (isRtl) "اكتب رسالتك أو مهمتك..." else "Type a message or task...",
                        style = MaterialTheme.typography.bodyMedium
                    )
                },
                shape = RoundedCornerShape(24.dp),
                singleLine = true,
                enabled = !isSending,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = NabdbotSpacing.minTouchTarget)
            )
            FilledIconButton(
                onClick = {
                    val text = inputText
                    if (send(text)) {
                        inputText = ""
                    }
                },
                enabled = !isSending && inputText.isNotBlank(),
                colors = IconButtonDefaults.filledIconButtonColors(
                    containerColor = colorScheme.primary,
                    contentColor = colorScheme.onPrimary
                ),
                modifier = Modifier.size(NabdbotSpacing.minTouchTarget)
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Send,
                    contentDescription = if (isRtl) "إرسال" else "Send"
                )
            }
        }
    }
}

@Composable
private fun HistoryPanel(
    conversations: List<ConversationSummary>,
    activeConversationId: String?,
    isLoading: Boolean,
    deletingConversationId: String?,
    errorMessage: String?,
    isRtl: Boolean,
    enabled: Boolean,
    onSelect: (ConversationSummary) -> Unit,
    onDelete: (ConversationSummary) -> Unit,
    onRetry: () -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(NabdbotSpacing.sm),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = NabdbotSpacing.sm),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
            ) {
                Icon(
                    imageVector = Icons.Rounded.History,
                    contentDescription = null,
                    tint = colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = if (isRtl) "المحادثات السابقة" else "Conversation history",
                    style = MaterialTheme.typography.titleSmall,
                    color = colorScheme.onSurface
                )
            }

            if (isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            if (errorMessage != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = NabdbotSpacing.sm),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colorScheme.error,
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = onRetry) {
                        Text(
                            text = if (isRtl) "إعادة المحاولة" else "Retry",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                }
            }

            if (conversations.isEmpty()) {
                if (!isLoading) {
                    Text(
                        text = if (isRtl) "لا توجد محادثات محفوظة بعد." else "No saved conversations yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(
                            horizontal = NabdbotSpacing.sm,
                            vertical = NabdbotSpacing.sm
                        )
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 240.dp),
                    verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)
                ) {
                    items(conversations, key = { it.id }) { conversation ->
                        ConversationRow(
                            conversation = conversation,
                            isActive = conversation.id == activeConversationId,
                            isDeleting = conversation.id == deletingConversationId,
                            enabled = enabled && deletingConversationId == null,
                            isRtl = isRtl,
                            onSelect = { onSelect(conversation) },
                            onDelete = { onDelete(conversation) }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ConversationRow(
    conversation: ConversationSummary,
    isActive: Boolean,
    isDeleting: Boolean,
    enabled: Boolean,
    isRtl: Boolean,
    onSelect: () -> Unit,
    onDelete: () -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme
    val containerColor = if (isActive) colorScheme.primaryContainer else colorScheme.surfaceContainer
    val contentColor = if (isActive) colorScheme.onPrimaryContainer else colorScheme.onSurface
    val dateText = formatConversationDate(
        conversation.updatedAt.ifBlank { conversation.createdAt }
    )

    Surface(
        onClick = onSelect,
        enabled = enabled && !isDeleting,
        shape = MaterialTheme.shapes.medium,
        color = containerColor,
        contentColor = contentColor,
        modifier = Modifier
            .fillMaxWidth()
            .semantics { selected = isActive }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = NabdbotSpacing.md, vertical = NabdbotSpacing.sm),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = conversation.title.ifBlank { if (isRtl) "محادثة" else "Conversation" },
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (dateText.isNotBlank()) {
                    Text(
                        text = dateText,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (isActive) {
                            colorScheme.onPrimaryContainer
                        } else {
                            colorScheme.onSurfaceVariant
                        }
                    )
                }
            }
            if (isDeleting) {
                CircularProgressIndicator(
                    modifier = Modifier.size(24.dp),
                    strokeWidth = 2.dp
                )
            } else {
                IconButton(
                    onClick = onDelete,
                    enabled = enabled,
                    modifier = Modifier.size(NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Delete,
                        contentDescription = if (isRtl) "حذف المحادثة" else "Delete conversation",
                        tint = colorScheme.error
                    )
                }
            }
        }
    }
}

@Composable
private fun SetupPromptCard(isRtl: Boolean) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(NabdbotSpacing.lg),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
        ) {
            Icon(
                imageVector = Icons.Rounded.CloudOff,
                contentDescription = null,
                tint = colorScheme.onSecondaryContainer,
                modifier = Modifier.size(32.dp)
            )
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = if (isRtl) "تحقق من الإعدادات" else "Check your settings",
                    style = MaterialTheme.typography.titleSmall,
                    color = colorScheme.onSecondaryContainer
                )
                Text(
                    text = if (isRtl) {
                        "عيّن عنوان الخادم الخلفي (baseUrl) في الإعدادات (Settings) لإرسال الرسائل."
                    } else {
                        "Set the backend URL (baseUrl) in Settings (الإعدادات) before sending messages."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = colorScheme.onSecondaryContainer
                )
            }
        }
    }
}

@Composable
private fun ErrorMessageCard(
    message: String,
    isRtl: Boolean,
    onRetry: (() -> Unit)?,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = colorScheme.errorContainer,
        border = BorderStroke(1.dp, colorScheme.error),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(NabdbotSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
        ) {
            Text(
                text = if (isRtl) "تعذّر إرسال الرسالة." else "Could not send the message.",
                style = MaterialTheme.typography.titleSmall,
                color = colorScheme.onErrorContainer
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = colorScheme.onErrorContainer
            )
            if (onRetry != null) {
                Button(
                    onClick = onRetry,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.error,
                        contentColor = colorScheme.onError
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.Refresh, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "إعادة المحاولة" else "Retry",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }
}

@Composable
private fun ModeToggleRow(
    mode: ChatMode,
    isRtl: Boolean,
    onModeChange: (ChatMode) -> Unit
) {
    val colorScheme = MaterialTheme.colorScheme

    Surface(
        shape = RoundedCornerShape(999.dp),
        color = colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(NabdbotSpacing.xs),
            horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)
        ) {
            ModePillButton(
                label = if (isRtl) "نقاش" else "Discussion",
                icon = Icons.Rounded.Forum,
                selected = mode == ChatMode.DISCUSSION,
                onClick = { onModeChange(ChatMode.DISCUSSION) },
                modifier = Modifier.weight(1f)
            )
            ModePillButton(
                label = if (isRtl) "تنفيذ" else "Execute",
                icon = Icons.Rounded.PlayArrow,
                selected = mode == ChatMode.EXECUTE,
                onClick = { onModeChange(ChatMode.EXECUTE) },
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun ModePillButton(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(999.dp),
        color = if (selected) colorScheme.primaryContainer else colorScheme.surfaceContainer,
        contentColor = if (selected) colorScheme.onPrimaryContainer else colorScheme.onSurfaceVariant,
        modifier = modifier
            .heightIn(min = NabdbotSpacing.minTouchTarget)
            .semantics { this.selected = selected }
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.padding(horizontal = NabdbotSpacing.md, vertical = NabdbotSpacing.sm)
        ) {
            Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
            Text(text = label, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun ChatBubble(
    message: ChatMessage,
    isRtl: Boolean
) {
    val colorScheme = MaterialTheme.colorScheme
    val containerColor = if (message.fromUser) {
        colorScheme.primaryContainer
    } else {
        colorScheme.surfaceContainerLow
    }
    val contentColor = if (message.fromUser) {
        colorScheme.onPrimaryContainer
    } else {
        colorScheme.onSurface
    }
    val bubbleText = message.text.ifEmpty {
        if (message.streaming) "…" else ""
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = if (message.fromUser) Alignment.End else Alignment.Start,
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = containerColor,
            contentColor = contentColor,
            modifier = Modifier.fillMaxWidth(0.88f)
        ) {
            Text(
                text = bubbleText,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(NabdbotSpacing.lg)
            )
        }
        if (!message.fromUser) {
            val providerParts = listOfNotNull(message.provider, message.model)
                .filter { it.isNotBlank() }
            val label = when {
                message.streaming -> if (isRtl) "جارٍ الرد..." else "Streaming..."
                providerParts.isNotEmpty() -> providerParts.joinToString(" / ")
                else -> if (isRtl) "المحاكي" else "Assistant"
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = NabdbotSpacing.sm)
            )
        }
    }
}
