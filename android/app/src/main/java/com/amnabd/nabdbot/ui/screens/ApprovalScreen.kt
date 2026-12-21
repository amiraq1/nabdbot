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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import com.amnabd.nabdbot.data.ApprovalItem
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme
import kotlinx.coroutines.launch

@Composable
fun ApprovalScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val context = LocalContext.current
    val backendUrl = remember(context) { BackendSettings(context).baseUrl }
    val scope = rememberCoroutineScope()
    var approvals by remember { mutableStateOf<List<ApprovalItem>>(emptyList()) }
    var isLoading by remember { mutableStateOf(true) }
    var isSubmitting by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var successMessage by remember { mutableStateOf<String?>(null) }
    var pendingDecision by remember { mutableStateOf<Pair<ApprovalItem, String>?>(null) }

    fun loadApprovals() {
        scope.launch {
            isLoading = true
            errorMessage = null
            NabdbotApi.listApprovals(backendUrl).fold(
                onSuccess = { approvals = it },
                onFailure = { errorMessage = it.message ?: "Request failed." }
            )
            isLoading = false
        }
    }

    LaunchedEffect(backendUrl) { loadApprovals() }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md),
        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
    ) {
        Text(
            text = if (isRtl) "طلبات الموافقة" else "Approvals",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )
        Text(
            text = if (isRtl) "راجع الطلبات المعلّقة واتخذ قراراً مرتبطاً ببصمة الإجراء." else "Review pending requests and decide against the server-bound action hash.",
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
                Text(if (isRtl) "جارٍ تحميل الطلبات..." else "Loading approvals…")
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
                    OutlinedButton(onClick = ::loadApprovals, enabled = !isSubmitting) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(if (isRtl) "إعادة المحاولة" else "Retry")
                    }
                }
            }
            approvals.isEmpty() -> Surface(
                color = colorScheme.surfaceContainerLow,
                shape = MaterialTheme.shapes.large,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = if (isRtl) "لا توجد طلبات معلّقة." else "No pending approvals.",
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.padding(NabdbotSpacing.xl)
                )
            }
            else -> LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
            ) {
                items(approvals, key = { it.id }) { approval ->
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
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Shield, contentDescription = null, tint = colorScheme.primary)
                                Spacer(Modifier.width(NabdbotSpacing.sm))
                                Text(approval.toolName, style = MaterialTheme.typography.titleMedium)
                            }
                            approval.destination?.takeIf { it.isNotBlank() }?.let {
                                Text(it, style = MaterialTheme.typography.bodyMedium, color = colorScheme.onSurfaceVariant)
                            }
                            if (approval.summary.isNotBlank() && approval.summary != "{}") {
                                Text(approval.summary, style = MaterialTheme.typography.bodySmall, color = colorScheme.onSurfaceVariant)
                            }
                            Text(
                                text = (if (isRtl) "تنتهي: " else "Expires: ") + approval.expiresAt,
                                style = MaterialTheme.typography.labelSmall,
                                color = colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)) {
                                Button(
                                    onClick = { pendingDecision = approval to "approve" },
                                    enabled = !isSubmitting,
                                    shape = RoundedCornerShape(999.dp),
                                    modifier = Modifier.weight(1f).heightIn(min = NabdbotSpacing.minTouchTarget)
                                ) {
                                    Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text(if (isRtl) "موافقة" else "Approve")
                                }
                                OutlinedButton(
                                    onClick = { pendingDecision = approval to "reject" },
                                    enabled = !isSubmitting,
                                    shape = RoundedCornerShape(999.dp),
                                    border = BorderStroke(1.dp, colorScheme.error),
                                    modifier = Modifier.weight(1f).heightIn(min = NabdbotSpacing.minTouchTarget)
                                ) {
                                    Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text(if (isRtl) "رفض" else "Deny", color = colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }

        successMessage?.let {
            Text(it, color = NabdbotTheme.extendedColors.success)
        }
    }

    pendingDecision?.let { (approval, decision) ->
        val isApprove = decision == "approve"
        AlertDialog(
            onDismissRequest = { if (!isSubmitting) pendingDecision = null },
            title = { Text(if (isApprove) { if (isRtl) "تأكيد الموافقة" else "Confirm approval" } else { if (isRtl) "تأكيد الرفض" else "Confirm denial" }) },
            text = { Text(if (isApprove) { if (isRtl) "ستُرسل الموافقة إلى الخادم لهذا الإجراء تحديداً." else "This approves this exact server-bound action." } else { if (isRtl) "سيُرفض هذا الإجراء نهائياً." else "This will reject this action." }) },
            confirmButton = {
                Button(
                    enabled = !isSubmitting,
                    onClick = {
                        scope.launch {
                            isSubmitting = true
                            errorMessage = null
                            val result = if (isApprove) {
                                NabdbotApi.approveApproval(backendUrl, approval.id, approval.actionHash)
                            } else {
                                NabdbotApi.denyApproval(backendUrl, approval.id, approval.actionHash)
                            }
                            result.fold(
                                onSuccess = {
                                    approvals = approvals.filterNot { item -> item.id == approval.id }
                                    successMessage = if (isRtl) "تم حفظ القرار على الخادم." else "Decision saved on the server."
                                    pendingDecision = null
                                },
                                onFailure = { errorMessage = it.message ?: "Request failed." }
                            )
                            isSubmitting = false
                        }
                    }
                ) { Text(if (isSubmitting) { if (isRtl) "جارٍ الحفظ..." else "Saving…" } else { if (isRtl) "تأكيد" else "Confirm" }) }
            },
            dismissButton = {
                TextButton(onClick = { pendingDecision = null }, enabled = !isSubmitting) {
                    Text(if (isRtl) "إلغاء" else "Cancel")
                }
            }
        )
    }
}
