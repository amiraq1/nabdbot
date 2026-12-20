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
import androidx.compose.material.icons.rounded.Cloud
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import com.amnabd.nabdbot.BuildConfig
import com.amnabd.nabdbot.data.BackendException
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.data.UserSession
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme

@Composable
fun SettingsScreen(
    isDarkTheme: Boolean,
    isRtl: Boolean,
    onToggleDarkTheme: (Boolean) -> Unit,
    onToggleRtl: (Boolean) -> Unit,
    session: UserSession?,
    onLogout: () -> Unit,
    onDeveloperSettingsChanged: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors
    val context = LocalContext.current
    val backendSettings = remember { BackendSettings(context) }
    var baseUrl by rememberSaveable { mutableStateOf(backendSettings.baseUrl) }
    var devToken by remember { mutableStateOf(backendSettings.devToken) }
    var providerKey by remember { mutableStateOf(backendSettings.providerKey) }
    var showToken by rememberSaveable { mutableStateOf(false) }
    var isSaving by rememberSaveable { mutableStateOf(false) }
    var isTesting by rememberSaveable { mutableStateOf(false) }
    var testResult by rememberSaveable { mutableStateOf<String?>(null) }
    var testResultIsError by rememberSaveable { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    // Refresh persisted values if another writer (e.g. process death/restore) changed them.
    LaunchedEffect(Unit) {
        val current = backendSettings.load()
        baseUrl = current.baseUrl
        devToken = current.devToken
        providerKey = current.providerKey
    }

    var showDeleteDialog by remember { mutableStateOf(false) }
    var deleteConfirmation by rememberSaveable { mutableStateOf("") }
    var isDeletingAccount by remember { mutableStateOf(false) }
    var deletionError by remember { mutableStateOf<String?>(null) }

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
                        text = session?.displayName?.takeIf { it.isNotBlank() }
                            ?: if (session != null) {
                                if (isRtl) "حساب Google" else "Google account"
                            } else {
                                if (isRtl) "جلسة مطوّر" else "Developer session"
                            },
                        style = MaterialTheme.typography.titleMedium,
                        color = colorScheme.onSurface
                    )
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Text(
                            text = session?.email.orEmpty().ifBlank {
                                if (isRtl) "جلسة تطوير محلية" else "Local development session"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = colorScheme.onSurfaceVariant
                        )
                    }
                    Text(
                        text = if (session != null) {
                            if (isRtl) "جلسة دخول آمنة" else "Secure signed-in session"
                        } else {
                            if (isRtl) "بيانات تطوير — وضع Debug فقط" else "Developer credentials — Debug only"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = colorScheme.secondary
                    )
                    if (session != null) {
                        TextButton(onClick = onLogout) {
                            Text(if (isRtl) "تسجيل الخروج" else "Log out")
                        }
                    }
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

        // Backend Connection Card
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
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Cloud,
                        contentDescription = null,
                        tint = colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Text(
                        text = if (isRtl) "خادم الخلفية" else "Backend",
                        style = MaterialTheme.typography.titleMedium,
                        color = colorScheme.onSurface
                    )
                }
                Text(
                    text = if (isRtl) {
                        "عنوان الخادم الخلفي. تُتاح بيانات المطوّر فقط في إصدارات Debug."
                    } else {
                        "Backend base URL. Developer credentials are available in Debug builds only."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colorScheme.onSurfaceVariant
                )

                OutlinedTextField(
                    value = baseUrl,
                    onValueChange = { baseUrl = it },
                    label = {
                        Text(
                            text = if (isRtl) "عنوان الخادم الخلفي (URL)" else "Backend URL"
                        )
                    },
                    placeholder = {
                        Text(
                            text = "https://api.example.com",
                            style = MaterialTheme.typography.bodySmall
                        )
                    },
                    supportingText = {
                        Text(
                            text = if (isRtl) "بادئة أساسية بدون شرطة مائلة في النهاية." else "Base URL without a trailing slash.",
                            style = MaterialTheme.typography.labelSmall,
                            color = colorScheme.onSurfaceVariant
                        )
                    },
                    singleLine = true,
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                )

                if (BuildConfig.DEBUG) {
                OutlinedTextField(
                    value = devToken,
                    onValueChange = { devToken = it },
                    label = {
                        Text(
                            text = if (isRtl) "رمز المطوّر" else "Dev Token"
                        )
                    },
                    singleLine = true,
                    visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = if (showToken) KeyboardType.Text else KeyboardType.Password
                    ),
                    trailingIcon = {
                        TextButton(onClick = { showToken = !showToken }) {
                            Text(
                                text = if (showToken) {
                                    if (isRtl) "إخفاء" else "Hide"
                                } else {
                                    if (isRtl) "إظهار" else "Show"
                                },
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    },
                    supportingText = {
                        Text(
                            text = if (isRtl) {
                                "يُخزَّن محلياً عبر SharedPreferences بدون تشفير — للتطوير فقط."
                            } else {
                                "Stored in plain, unencrypted SharedPreferences — dev-only."
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = colorScheme.onSurfaceVariant
                        )
                    },
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                )

                OutlinedTextField(
                    value = providerKey,
                    onValueChange = { providerKey = it },
                    label = {
                        Text(
                            text = if (isRtl) "مفتاح مزوّد الخدمة (اختياري)" else "Provider Key (optional)"
                        )
                    },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password
                    ),
                    supportingText = {
                        Text(
                            text = if (isRtl) {
                                "يُخزَّن محلياً عبر SharedPreferences بدون تشفير — للتطوير فقط. يُرسَل فقط مع طلبات الرسائل عبر X-Provider-Key ولا يُسجَّل أبداً. اتركه فارغاً لاستخدام افتراضي الخادم."
                            } else {
                                "Stored in plain, unencrypted SharedPreferences — dev-only. Sent only on message requests as X-Provider-Key and never logged. Leave blank to use the server default."
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = colorScheme.onSurfaceVariant
                        )
                    },
                    shape = MaterialTheme.shapes.medium,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)
                ) {
                    Button(
                        onClick = {
                            isSaving = true
                            val ok = backendSettings.save(baseUrl, devToken, providerKey)
                            isSaving = false
                            baseUrl = backendSettings.baseUrl
                            devToken = backendSettings.devToken
                            providerKey = backendSettings.providerKey
                            onDeveloperSettingsChanged()
                            testResult = if (ok) {
                                if (isRtl) "تم حفظ إعدادات الخادم." else "Backend settings saved."
                            } else {
                                if (isRtl) "تعذّر الحفظ: عنوان الخادم فارغ." else "Save failed: backend URL is empty."
                            }
                            testResultIsError = !ok
                        },
                        enabled = !isSaving && !isTesting,
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = NabdbotSpacing.minTouchTarget)
                    ) {
                        Text(
                            text = if (isRtl) "حفظ" else "Save",
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    OutlinedButton(
                        onClick = {
                            val url = baseUrl.trim().trimEnd('/')
                            val token = session?.accessToken
                                ?: if (BuildConfig.DEBUG) backendSettings.devToken else ""
                            if (url.isEmpty()) {
                                testResultIsError = true
                                testResult = if (isRtl) {
                                    "أدخل عنوان الخادم الخلفي أولاً."
                                } else {
                                    "Enter the backend URL first."
                                }
                                return@OutlinedButton
                            }
                            isTesting = true
                            testResult = null
                            scope.launch {
                                val healthResult = NabdbotApi.health(url, token)
                                val result: Result<Unit> = if (healthResult.isSuccess) {
                                    NabdbotApi.listConversations(url, token).map { }
                                } else {
                                    healthResult.map { }
                                }
                                isTesting = false
                                testResultIsError = result.isFailure
                                testResult = result.fold(
                                    onSuccess = {
                                        if (isRtl) {
                                            "الاتصال ناجح وتم التحقق من الرمز."
                                        } else {
                                            "Connection OK — token accepted."
                                        }
                                    },
                                    onFailure = { error ->
                                        val backendError = error as? BackendException
                                        val isAuthFailure = backendError != null &&
                                            (backendError.code == 401 || backendError.code == 403)
                                        val message = backendError?.messageAr
                                            ?: if (isRtl) {
                                                "فشل الاتصال بالخادم الخلفي."
                                            } else {
                                                "Failed to reach backend."
                                            }
                                        when {
                                            isAuthFailure && isRtl -> "فشل التحقق من الرمز: $message"
                                            isAuthFailure -> "Authentication failed: $message"
                                            isRtl -> "فشل الاتصال: $message"
                                            else -> "Connection failed: $message"
                                        }
                                    }
                                )
                            }
                        },
                        enabled = !isTesting,
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = NabdbotSpacing.minTouchTarget)
                    ) {
                        Text(
                            text = if (isTesting) {
                                if (isRtl) "جارٍ الاختبار..." else "Testing..."
                            } else {
                                if (isRtl) "اختبار الاتصال" else "Test Connection"
                            },
                            style = MaterialTheme.typography.labelLarge
                        )
                    }
                }

                val resultText = testResult
                if (resultText != null) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = if (testResultIsError) colorScheme.errorContainer else extendedColors.successContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = resultText,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (testResultIsError) colorScheme.onErrorContainer else extendedColors.onSuccessContainer,
                            modifier = Modifier.padding(NabdbotSpacing.md)
                        )
                    }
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
                        "حذف الحساب يزيل الذاكرة والموافقات والجلسات، ويُخفي هوية سجلات التدقيق المحتفظ بها."
                    } else {
                        "Deleting your account removes memories, approvals, sessions, and refresh tokens; retained audit records are anonymized."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = colorScheme.onErrorContainer
                )
                Button(
                    onClick = {
                        deleteConfirmation = ""
                        deletionError = null
                        showDeleteDialog = true
                    },
                    enabled = session != null && !isDeletingAccount,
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
            onDismissRequest = { if (!isDeletingAccount) showDeleteDialog = false },
            title = {
                Text(
                    text = if (isRtl) "تأكيد حذف الحساب" else "Confirm Account Deletion",
                    style = MaterialTheme.typography.titleLarge
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.sm)) {
                    Text(
                        text = if (isRtl) {
                            "سيُحذف الحساب من الخادم. اكتب DELETE MY ACCOUNT للمتابعة. عند انقطاع الاتصال، احتفظ بتسجيل الدخول وأعد المحاولة بعد التحقق."
                        } else {
                            "This deletes the account on the server. Type DELETE MY ACCOUNT to continue. If the connection is lost, your session stays intact so you can safely retry."
                        },
                        style = MaterialTheme.typography.bodyMedium
                    )
                    OutlinedTextField(
                        value = deleteConfirmation,
                        onValueChange = { deleteConfirmation = it },
                        label = { Text("DELETE MY ACCOUNT") },
                        singleLine = true,
                        enabled = !isDeletingAccount,
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (isDeletingAccount) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(NabdbotSpacing.sm))
                            Text(if (isRtl) "جارٍ حذف الحساب..." else "Deleting account…")
                        }
                    }
                    deletionError?.let {
                        Text(it, color = colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !isDeletingAccount && deleteConfirmation == "DELETE MY ACCOUNT",
                    onClick = {
                        isDeletingAccount = true
                        deletionError = null
                        scope.launch {
                            val result = NabdbotApi.deleteAccount(baseUrl.trim().trimEnd('/'), deleteConfirmation)
                            result.fold(
                                onSuccess = {
                                    showDeleteDialog = false
                                    deleteConfirmation = ""
                                },
                                onFailure = { error ->
                                    val backendError = error as? BackendException
                                    deletionError = if (backendError == null || backendError.code == 0 || backendError.code >= 500) {
                                        if (isRtl) "تعذّر تأكيد النتيجة بسبب الاتصال. لم تُمسح الجلسة؛ أعد المحاولة." else "Could not confirm the result because of a connection/server error. Your session was kept; retry deletion."
                                    } else {
                                        backendError.messageAr
                                    }
                                }
                            )
                            isDeletingAccount = false
                        }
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
