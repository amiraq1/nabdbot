package com.amnabd.nabdbot.ui.screens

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
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Forum
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.data.BackendException
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.ChatReply
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import kotlinx.coroutines.launch

private enum class ChatMode {
    DISCUSSION,
    EXECUTE
}

private data class ChatMessage(
    val id: String,
    val fromUser: Boolean,
    val text: String,
    val provider: String? = null,
    val model: String? = null
)

@Composable
fun ChatScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val backendSettings = remember { BackendSettings(context) }
    val scope = rememberCoroutineScope()

    var mode by rememberSaveable { mutableStateOf(ChatMode.DISCUSSION) }
    var inputText by rememberSaveable { mutableStateOf("") }
    var messages by remember { mutableStateOf<List<ChatMessage>>(emptyList()) }
    var conversationId by remember { mutableStateOf<String?>(null) }
    var isSending by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var lastMessage by rememberSaveable { mutableStateOf<String?>(null) }

    val backendBaseUrl = backendSettings.baseUrl
    val isBackendConfigured = backendBaseUrl.isNotBlank()

    LaunchedEffect(mode, backendBaseUrl) {
        conversationId = null
    }

    fun send(text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty() || isSending) return

        val requestId = java.util.UUID.randomUUID().toString()
        messages = messages + ChatMessage(
            id = requestId,
            fromUser = true,
            text = trimmed
        )
        lastMessage = trimmed
        errorMessage = null
        isSending = true

        val baseUrl = backendBaseUrl
        val token = backendSettings.devToken
        val providerKey = backendSettings.providerKey

        if (!isBackendConfigured) {
            isSending = false
            messages = messages.dropLast(1)
            errorMessage = if (isRtl) {
                "عيّن عنوان الخادم الخلفي في الإعدادات (baseUrl) قبل الإرسال."
            } else {
                "Set the backend base URL in Settings before sending."
            }
            return
        }

        scope.launch {
            val existingConversationId = conversationId
            val result: Result<ChatReply> = if (existingConversationId != null) {
                NabdbotApi.sendMessage(
                    baseUrl = baseUrl,
                    token = token,
                    conversationId = existingConversationId,
                    content = trimmed,
                    mode = mode.name.lowercase(),
                    providerKey = providerKey
                )
            } else {
                val conversationResult = NabdbotApi.createConversation(
                    baseUrl = baseUrl,
                    token = token,
                    mode = mode.name.lowercase()
                )
                val createdId = conversationResult.getOrNull()
                if (conversationResult.isSuccess && !createdId.isNullOrBlank()) {
                    conversationId = createdId
                    NabdbotApi.sendMessage(
                        baseUrl = baseUrl,
                        token = token,
                        conversationId = createdId,
                        content = trimmed,
                        mode = mode.name.lowercase(),
                        providerKey = providerKey
                    )
                } else {
                    Result.failure(
                        conversationResult.exceptionOrNull() ?: Exception("conversation failed")
                    )
                }
            }

            isSending = false
            result.fold(
                onSuccess = { reply: ChatReply ->
                    messages = messages + ChatMessage(
                        id = java.util.UUID.randomUUID().toString(),
                        fromUser = false,
                        text = reply.text.ifBlank { if (isRtl) "لا يوجد رد نصي." else "No text reply." },
                        provider = reply.provider,
                        model = reply.model
                    )
                },
                onFailure = { error ->
                    // Keep the user's message so "Retry" can resend the same payload.
                    errorMessage = if (error is BackendException) {
                        error.messageAr
                    } else {
                        if (isRtl) "فشل إرسال الرسالة." else "Failed to send the message."
                    }
                }
            )
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md)
    ) {
        // Header + Discussion / Execute mode toggle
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

        Spacer(modifier = Modifier.height(NabdbotSpacing.md))

        if (!isBackendConfigured) {
            SetupPromptCard(isRtl = isRtl)
            Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
        }

        if (errorMessage != null) {
            ErrorMessageCard(
                message = errorMessage.orEmpty(),
                isRtl = isRtl,
                onRetry = { lastMessage?.let(::send) },
                modifier = Modifier.padding(vertical = NabdbotSpacing.sm)
            )
            Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
        }

        if (isSending) {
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

        // Message input row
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
                    send(text)
                    inputText = ""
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
    onRetry: () -> Unit,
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
                text = message.text,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(NabdbotSpacing.lg)
            )
        }
        if (!message.fromUser) {
            Text(
                text = if (message.provider.isNullOrBlank() && message.model.isNullOrBlank()) {
                    if (isRtl) "المحاكي" else "Assistant"
                } else {
                    listOfNotNull(message.provider, message.model).joinToString(" / ")
                },
                style = MaterialTheme.typography.labelSmall,
                color = colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = NabdbotSpacing.sm)
            )
        }
    }
}