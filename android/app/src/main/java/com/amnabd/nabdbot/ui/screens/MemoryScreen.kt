package com.amnabd.nabdbot.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Psychology
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.MemoryItem
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import kotlinx.coroutines.launch

@Composable
fun MemoryScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val backendUrl = remember(context) { BackendSettings(context).baseUrl }
    val scope = rememberCoroutineScope()
    var memories by remember { mutableStateOf<List<MemoryItem>>(emptyList()) }
    var isLoading by remember { mutableStateOf(true) }
    var isDeleting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var successMessage by remember { mutableStateOf<String?>(null) }
    var memoryToDelete by remember { mutableStateOf<MemoryItem?>(null) }

    fun loadMemories() {
        scope.launch {
            isLoading = true
            errorMessage = null
            NabdbotApi.listMemories(backendUrl).fold(
                onSuccess = { memories = it },
                onFailure = { errorMessage = it.message ?: "Request failed." }
            )
            isLoading = false
        }
    }

    LaunchedEffect(backendUrl) { loadMemories() }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md),
        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
    ) {
        Text(
            text = if (isRtl) "مراجعة الذاكرة" else "Memory Review",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )
        Text(
            text = if (isRtl) "الحقائق المحفوظة في حسابك. حذف الحقيقة يعطّلها على الخادم." else "Facts stored for your account. Deleting a fact revokes it on the server.",
            style = MaterialTheme.typography.bodyMedium,
            color = colorScheme.onSurfaceVariant
        )

        when {
            isLoading -> Column(
                modifier = Modifier.fillMaxWidth().padding(NabdbotSpacing.xl),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
            ) {
                CircularProgressIndicator()
                Text(if (isRtl) "جارٍ تحميل الذاكرة..." else "Loading memory…")
            }
            errorMessage != null -> Surface(
                color = colorScheme.errorContainer,
                shape = MaterialTheme.shapes.large,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(NabdbotSpacing.lg),
                    verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Text(errorMessage.orEmpty(), color = colorScheme.onErrorContainer)
                    OutlinedButton(onClick = ::loadMemories, enabled = !isDeleting) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(if (isRtl) "إعادة المحاولة" else "Retry")
                    }
                }
            }
            memories.isEmpty() -> Surface(
                color = colorScheme.surfaceContainerLow,
                shape = MaterialTheme.shapes.large,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(NabdbotSpacing.xl),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Icon(Icons.Rounded.Psychology, contentDescription = null, tint = colorScheme.onSurfaceVariant)
                    Text(if (isRtl) "لا توجد حقائق محفوظة." else "No saved facts.")
                }
            }
            else -> LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
            ) {
                items(memories, key = { it.id }) { memory ->
                    Surface(
                        shape = MaterialTheme.shapes.extraLarge,
                        color = colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(NabdbotSpacing.lg),
                            verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
                        ) {
                            Text(memory.factText, style = MaterialTheme.typography.bodyLarge)
                            Row(horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)) {
                                Text(memory.category ?: memory.source, style = MaterialTheme.typography.labelSmall, color = colorScheme.onSurfaceVariant)
                                Text(memory.status, style = MaterialTheme.typography.labelSmall, color = colorScheme.onSurfaceVariant)
                            }
                            OutlinedButton(
                                onClick = { memoryToDelete = memory; errorMessage = null },
                                shape = RoundedCornerShape(999.dp),
                                enabled = !isDeleting,
                                modifier = Modifier.fillMaxWidth().heightIn(min = NabdbotSpacing.minTouchTarget)
                            ) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = colorScheme.error)
                                Spacer(Modifier.width(8.dp))
                                Text(if (isRtl) "حذف الحقيقة" else "Delete fact", color = colorScheme.error)
                            }
                        }
                    }
                }
            }
        }

        successMessage?.let { Text(it, color = colorScheme.primary) }
    }

    memoryToDelete?.let { memory ->
        AlertDialog(
            onDismissRequest = { if (!isDeleting) memoryToDelete = null },
            title = { Text(if (isRtl) "تأكيد حذف الذاكرة" else "Confirm memory deletion") },
            text = { Text(if (isRtl) "سيتم تعطيل هذه الحقيقة على الخادم. يمكنك إعادة المحاولة إذا تعذر تأكيد النتيجة." else "This fact will be disabled on the server. Retry if the result cannot be confirmed.") },
            confirmButton = {
                Button(
                    enabled = !isDeleting,
                    onClick = {
                        scope.launch {
                            isDeleting = true
                            errorMessage = null
                            NabdbotApi.deleteMemory(backendUrl, memory.id).fold(
                                onSuccess = {
                                    memories = memories.filterNot { it.id == memory.id }
                                    successMessage = if (isRtl) "تم تعطيل الحقيقة على الخادم." else "Fact revoked on the server."
                                    memoryToDelete = null
                                },
                                onFailure = { errorMessage = it.message ?: "Request failed." }
                            )
                            isDeleting = false
                        }
                    }
                ) { Text(if (isDeleting) { if (isRtl) "جارٍ الحذف..." else "Deleting…" } else { if (isRtl) "تأكيد الحذف" else "Delete" }) }
            },
            dismissButton = {
                TextButton(onClick = { memoryToDelete = null }, enabled = !isDeleting) {
                    Text(if (isRtl) "إلغاء" else "Cancel")
                }
            }
        )
    }
}
