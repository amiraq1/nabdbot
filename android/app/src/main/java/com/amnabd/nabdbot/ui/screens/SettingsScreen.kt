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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing

@Composable
fun SettingsScreen(
    isDarkTheme: Boolean,
    isRtl: Boolean,
    onToggleDarkTheme: (Boolean) -> Unit,
    onToggleRtl: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    var showDeleteDialog by remember { mutableStateOf(false) }
    var deleteRequestedInDemo by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.md),
        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.lg)
    ) {
        Text(
            text = if (isRtl) "الإعدادات" else "Settings",
            style = MaterialTheme.typography.headlineLarge,
            color = colorScheme.onBackground
        )

        // Account Card
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = colorScheme.surfaceContainerLow,
            border = BorderStroke(1.dp, colorScheme.outlineVariant),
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
                    imageVector = Icons.Rounded.AccountCircle,
                    contentDescription = null,
                    tint = colorScheme.primary,
                    modifier = Modifier.size(40.dp)
                )
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = if (isRtl) "حساب العرض التجريبي" else "Demo Account",
                        style = MaterialTheme.typography.titleMedium,
                        color = colorScheme.onSurface
                    )
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(
                            text = "demo.user@example.com",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = if (isRtl) "جلسة محلية — دون اتصال بالشبكة" else "Local session — offline demo",
                        style = MaterialTheme.typography.labelSmall,
                        color = colorScheme.secondary
                    )
                }
            }
        }

        // Theme & Language Card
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
                // Theme toggle
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.md),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.DarkMode,
                            contentDescription = null,
                            tint = colorScheme.primary
                        )
                        Column {
                            Text(
                                text = if (isRtl) "المظهر الداكن (الحبر العميق)" else "Deep Ink Dark Theme",
                                style = MaterialTheme.typography.titleMedium,
                                color = colorScheme.onSurface
                            )
                            Text(
                                text = if (isDarkTheme) {
                                    if (isRtl) "مفعّل (#0C1322)" else "Enabled (#0C1322)"
                                } else {
                                    if (isRtl) "المظهر الفاتح (#F9F9FF)" else "Light Alabaster (#F9F9FF)"
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Switch(
                        checked = isDarkTheme,
                        onCheckedChange = onToggleDarkTheme
                    )
                }

                // Language / RTL toggle
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.md),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Language,
                            contentDescription = null,
                            tint = colorScheme.secondary
                        )
                        Column {
                            Text(
                                text = if (isRtl) "العربية أولاً (RTL)" else "Arabic RTL-First",
                                style = MaterialTheme.typography.titleMedium,
                                color = colorScheme.onSurface
                            )
                            Text(
                                text = if (isRtl) "العربية — من اليمين إلى اليسار" else "English — Left-to-Right (LTR)",
                                style = MaterialTheme.typography.bodyMedium,
                                color = colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Switch(
                        checked = isRtl,
                        onCheckedChange = onToggleRtl
                    )
                }
            }
        }

        // Danger Zone Card (static, high-contrast, no blur/gradient)
        Surface(
            shape = MaterialTheme.shapes.extraLarge,
            color = colorScheme.errorContainer,
            border = BorderStroke(1.5.dp, colorScheme.error),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(NabdbotSpacing.lg),
                verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.md)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = colorScheme.onErrorContainer
                    )
                    Text(
                        text = if (isRtl) "منطقة الخطر" else "Danger Zone",
                        style = MaterialTheme.typography.titleMedium,
                        color = colorScheme.onErrorContainer
                    )
                }
                Text(
                    text = if (isRtl) {
                        "حذف الحساب يزيل جميع بيانات الجلسة والذاكرة والسجلات بشكل نهائي لا يمكن التراجع عنه."
                    } else {
                        "Deleting your account permanently removes all session data, memory facts, and logs."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = colorScheme.onErrorContainer
                )
                if (deleteRequestedInDemo) {
                    Text(
                        text = if (isRtl) {
                            "تم تأكيد محاكاة الحذف في الوضع التجريبي المحلي."
                        } else {
                            "Demo deletion confirmed locally."
                        },
                        style = MaterialTheme.typography.labelLarge,
                        color = colorScheme.onErrorContainer
                    )
                }
                Button(
                    onClick = { showDeleteDialog = true },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.error,
                        contentColor = colorScheme.onError
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(imageVector = Icons.Rounded.DeleteForever, contentDescription = null)
                    Spacer(modifier = Modifier.width(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) "حذف الحساب نهائياً" else "Delete Account Permanently",
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }
        }
    }

    if (showDeleteDialog) {
        AlertDialog(
            onDismissRequest = { showDeleteDialog = false },
            title = {
                Text(
                    text = if (isRtl) "تأكيد حذف الحساب" else "Confirm Account Deletion",
                    style = MaterialTheme.typography.titleLarge
                )
            },
            text = {
                Text(
                    text = if (isRtl) {
                        "هذا إجراء تجريبي محلي فقط ولا يتصل بأي خادم. هل تريد متابعة المحاكاة؟"
                    } else {
                        "This is a local demo simulation with no server connection. Continue simulation?"
                    },
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        deleteRequestedInDemo = true
                        showDeleteDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colorScheme.error,
                        contentColor = colorScheme.onError
                    )
                ) {
                    Text(text = if (isRtl) "حذف الحساب نهائياً" else "Delete Permanently")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteDialog = false }) {
                    Text(text = if (isRtl) "إلغاء" else "Cancel")
                }
            }
        )
    }
}
