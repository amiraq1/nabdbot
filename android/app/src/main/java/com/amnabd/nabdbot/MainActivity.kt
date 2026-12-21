package com.amnabd.nabdbot

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.ChatBubbleOutline
import androidx.compose.material.icons.rounded.Psychology
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.amnabd.nabdbot.data.BackendSettings
import com.amnabd.nabdbot.data.NabdbotApi
import com.amnabd.nabdbot.data.OIDC_REDIRECT_URI
import com.amnabd.nabdbot.data.OidcCallbackException
import com.amnabd.nabdbot.data.OidcCallbackFailure
import com.amnabd.nabdbot.data.Pkce
import com.amnabd.nabdbot.data.PendingOidcFlow
import com.amnabd.nabdbot.data.SecureSessionStore
import com.amnabd.nabdbot.data.SecurityFloorStore
import com.amnabd.nabdbot.data.ApiSecurityPolicy
import com.amnabd.nabdbot.data.UserSession
import com.amnabd.nabdbot.data.validateAndClearOidcCallback
import com.amnabd.nabdbot.ui.screens.ApprovalScreen
import com.amnabd.nabdbot.ui.screens.ChatScreen
import com.amnabd.nabdbot.ui.screens.MemoryScreen
import com.amnabd.nabdbot.ui.screens.OnboardingScreen
import com.amnabd.nabdbot.ui.screens.SettingsScreen
import com.amnabd.nabdbot.ui.theme.NabdbotTheme
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.net.URI
import java.util.UUID

enum class NabdbotDestination(
    val labelAr: String,
    val labelEn: String,
    val icon: ImageVector
) {
    ONBOARDING("الترحيب", "Welcome", Icons.Rounded.AutoAwesome),
    CHAT("المحادثة", "Chat", Icons.Rounded.ChatBubbleOutline),
    APPROVAL("الموافقة", "Approval", Icons.Rounded.VerifiedUser),
    MEMORY("الذاكرة", "Memory", Icons.Rounded.Psychology),
    SETTINGS("الإعدادات", "Settings", Icons.Rounded.Settings)
}

class MainActivity : ComponentActivity() {
    private lateinit var secureSessionStore: SecureSessionStore
    private lateinit var backendSettings: BackendSettings
    private lateinit var securityFloorStore: SecurityFloorStore
    private val sessionState = mutableStateOf<UserSession?>(null)
    private val signInLoading = mutableStateOf(false)
    private val signInError = mutableStateOf<String?>(null)
    private val backendUrlState = mutableStateOf("")
    private val developerSettingsVersion = mutableIntStateOf(0)
    private val securityStateVersion = mutableIntStateOf(0)
    private var oidcStartJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        secureSessionStore = SecureSessionStore(this)
        backendSettings = BackendSettings(this)
        securityFloorStore = SecurityFloorStore(this)
        securityFloorStore.load()?.let { ApiSecurityPolicy.apply(it) } ?: ApiSecurityPolicy.reset()
        securityFloorStore.restoreHardUpgradeGate()
        ApiSecurityPolicy.stateListener = { runOnUiThread { securityStateVersion.intValue++ } }
        ApiSecurityPolicy.onHardUpgradeMinimum = securityFloorStore::recordHardUpgradeMinimum
        sessionState.value = secureSessionStore.readSession()
        backendUrlState.value = backendSettings.baseUrl
        NabdbotApi.configureSessionStore(
            store = secureSessionStore,
            onUnauthenticated = {
                runOnUiThread {
                    sessionState.value = null
                    signInLoading.value = false
                    signInError.value = "انتهت جلسة الدخول. سجّل الدخول مجدداً."
                }
            },
            onSessionUpdated = { rotatedSession ->
                runOnUiThread { sessionState.value = rotatedSession }
            }
        )
        setContent {
            // Observe changes from Settings and the activity-owned encrypted session store.
            developerSettingsVersion.intValue
            securityStateVersion.intValue
            NabdbotApp(
                session = sessionState.value,
                developerToken = backendSettings.devToken,
                isSigningIn = signInLoading.value,
                authError = signInError.value,
                backendUrl = backendUrlState.value,
                onSaveBackendUrl = ::saveBackendUrl,
                onGoogleSignIn = ::startOidcSignIn,
                onCancelSignIn = ::cancelOidcSignIn,
                onLogout = ::logout,
                onDeveloperSettingsChanged = { developerSettingsVersion.intValue++ },
                hardUpgradeRequired = ApiSecurityPolicy.hardUpgradeRequired,
                securityWarning = !ApiSecurityPolicy.initialized || ApiSecurityPolicy.floorAge == com.amnabd.nabdbot.data.FloorAge.EXPIRED,
                onUpdate = ::openUpdatePage
            )
        }
        handleAuthIntent(intent)
        lifecycleScope.launch {
            while (true) {
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    securityFloorStore.refresh(backendSettings.baseUrl)
                }
                kotlinx.coroutines.delay(6L * 60L * 60L * 1000L)
            }
        }
        lifecycleScope.launch {
            while (true) {
                ApiSecurityPolicy.refreshAge(securityFloorStore.load())
                kotlinx.coroutines.delay(1_000L)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleAuthIntent(intent)
    }

    private fun saveBackendUrl(value: String): Boolean {
        val url = value.trim().trimEnd('/')
        val parsed = runCatching { URI(url) }.getOrNull()
        if (parsed == null || parsed.host.isNullOrBlank() ||
            parsed.scheme !in if (BuildConfig.DEBUG) setOf("http", "https") else setOf("https")
        ) return false
        val saved = backendSettings.save(url, "", "")
        if (saved) backendUrlState.value = backendSettings.baseUrl
        return saved
    }

    private fun startOidcSignIn() {
        if (signInLoading.value) return
        val baseUrl = backendSettings.baseUrl
        if (baseUrl.isBlank()) {
            signInError.value = "أدخل عنوان الخادم الخلفي أولاً."
            return
        }
        oidcStartJob?.cancel()
        secureSessionStore.clearPendingFlow()
        signInLoading.value = true
        signInError.value = null
        oidcStartJob = lifecycleScope.launch {
            val verifier = runCatching { Pkce.createVerifier() }.getOrNull()
            if (verifier == null) {
                secureSessionStore.clearPendingFlow()
                signInLoading.value = false
                signInError.value = "تعذّر تجهيز تسجيل الدخول الآمن."
                return@launch
            }
            val startResult = NabdbotApi.startOidc(
                baseUrl = baseUrl,
                redirectUri = OIDC_REDIRECT_URI,
                codeChallenge = Pkce.challenge(verifier)
            )
            val start = startResult.getOrNull()
            if (start == null) {
                secureSessionStore.clearPendingFlow()
                signInLoading.value = false
                signInError.value = startResult.exceptionOrNull()?.message
                    ?: "تعذّر بدء تسجيل الدخول. أعد المحاولة."
                return@launch
            }
            if (!signInLoading.value) {
                secureSessionStore.clearPendingFlow()
                return@launch
            }
            val pending = PendingOidcFlow(
                state = start.state,
                codeVerifier = verifier,
                redirectUri = OIDC_REDIRECT_URI,
                expiresAtEpochMillis = System.currentTimeMillis() + start.expiresInSeconds * 1_000L
            )
            if (!secureSessionStore.savePendingFlow(pending)) {
                secureSessionStore.clearPendingFlow()
                signInLoading.value = false
                signInError.value = "تعذّر حفظ حالة تسجيل الدخول بأمان."
                return@launch
            }
            try {
                CustomTabsIntent.Builder().setShowTitle(true).build().launchUrl(
                    this@MainActivity,
                    Uri.parse(start.authorizationUrl)
                )
            } catch (_: Exception) {
                secureSessionStore.clearPendingFlow()
                signInLoading.value = false
                signInError.value = "تعذّر فتح المتصفح. تحقق من وجود متصفح وأعد المحاولة."
            }
        }
    }

    private fun cancelOidcSignIn() {
        oidcStartJob?.cancel()
        oidcStartJob = null
        secureSessionStore.clearPendingFlow()
        signInLoading.value = false
        signInError.value = "تم إلغاء تسجيل الدخول."
    }

    private fun handleAuthIntent(intent: Intent?) {
        val callbackUri = intent?.data ?: return
        if (callbackUri.scheme != URI(OIDC_REDIRECT_URI).scheme ||
            callbackUri.path != URI(OIDC_REDIRECT_URI).path
        ) return

        val pending = secureSessionStore.readPendingFlow()
        signInLoading.value = true
        signInError.value = null
        val callback = try {
            validateAndClearOidcCallback(
                rawCallback = callbackUri.toString(),
                pending = pending,
                clearPending = secureSessionStore::clearPendingFlow
            )
        } catch (error: OidcCallbackException) {
            signInLoading.value = false
            signInError.value = when (error.failure) {
                OidcCallbackFailure.CANCELLED -> "تم إلغاء تسجيل الدخول."
                OidcCallbackFailure.EXPIRED -> "انتهت صلاحية محاولة تسجيل الدخول. ابدأ من جديد."
                else -> "تعذّر التحقق من استجابة تسجيل الدخول. ابدأ من جديد."
            }
            return
        }
        val flow = pending ?: run {
            signInLoading.value = false
            signInError.value = "لا توجد محاولة تسجيل دخول معلّقة. ابدأ من جديد."
            return
        }
        lifecycleScope.launch {
            val deviceId = secureSessionStore.getOrCreateDeviceId()
            val exchange = NabdbotApi.exchangeOidc(
                baseUrl = backendSettings.baseUrl,
                code = callback.code,
                state = callback.state,
                codeVerifier = flow.codeVerifier,
                redirectUri = flow.redirectUri,
                deviceId = deviceId
            )
            val tokens = exchange.getOrNull()
            if (tokens == null) {
                signInLoading.value = false
                signInError.value = exchange.exceptionOrNull()?.message
                    ?: "تعذّر إكمال تسجيل الدخول. أعد المحاولة."
                return@launch
            }
            val session = UserSession(
                accessToken = tokens.accessToken,
                refreshToken = tokens.refreshToken,
                expiresAtEpochMillis = System.currentTimeMillis() + tokens.expiresInSeconds * 1_000L,
                refreshExpiresAt = tokens.refreshExpiresAt,
                deviceId = deviceId
            )
            if (!secureSessionStore.saveSession(session)) {
                secureSessionStore.clear()
                signInLoading.value = false
                signInError.value = "تعذّر حفظ الجلسة الآمنة على هذا الجهاز."
                return@launch
            }
            sessionState.value = session
            signInLoading.value = false
            signInError.value = null
        }
    }

    private fun logout() {
        val session = secureSessionStore.readSession()
        val baseUrl = backendSettings.baseUrl
        // Wipe first so logout is local and immediate even when the device is offline.
        secureSessionStore.clear()
        sessionState.value = null
        signInLoading.value = false
        signInError.value = null
        if (!ApiSecurityPolicy.hardUpgradeRequired && session != null && baseUrl.isNotBlank() && session.refreshToken.isNotBlank()) {
            lifecycleScope.launch {
                NabdbotApi.logout(baseUrl, session.refreshToken)
            }
        }
    }

    private fun openUpdatePage() {
        val listing = Uri.parse("https://play.google.com/store/apps/details?id=$packageName")
        try { startActivity(Intent(Intent.ACTION_VIEW, listing)) } catch (_: Exception) {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://play.google.com/store/search?q=nabdbot&c=apps")))
        }
    }
}

@Composable
fun NabdbotApp(
    session: UserSession?,
    developerToken: String,
    isSigningIn: Boolean,
    authError: String?,
    backendUrl: String,
    onSaveBackendUrl: (String) -> Boolean,
    onGoogleSignIn: () -> Unit,
    onCancelSignIn: () -> Unit,
    onLogout: () -> Unit,
    onDeveloperSettingsChanged: () -> Unit,
    hardUpgradeRequired: Boolean = false,
    securityWarning: Boolean = false,
    onUpdate: () -> Unit = {}
) {
    var isDarkTheme by rememberSaveable { mutableStateOf(false) }
    var isRtl by rememberSaveable { mutableStateOf(true) }
    val hasDevSession = isDeveloperCredentialEnabled(BuildConfig.DEBUG, developerToken)
    val isAuthenticated = session != null || hasDevSession
    var currentDestination by rememberSaveable {
        mutableStateOf(
            if (isAuthenticated) NabdbotDestination.CHAT else NabdbotDestination.ONBOARDING
        )
    }
    LaunchedEffect(isAuthenticated) {
        currentDestination = if (isAuthenticated) {
            if (currentDestination == NabdbotDestination.ONBOARDING) NabdbotDestination.CHAT
            else currentDestination
        } else {
            NabdbotDestination.ONBOARDING
        }
    }
    val visibleDestination = sessionGateDestination(isAuthenticated, currentDestination)

    NabdbotTheme(
        darkTheme = isDarkTheme,
        layoutDirection = if (isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        if (hardUpgradeRequired) {
            androidx.compose.foundation.layout.Column(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = androidx.compose.foundation.layout.Arrangement.Center,
                horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally
            ) {
                Text("يلزم تحديث التطبيق", style = MaterialTheme.typography.headlineMedium)
                Text("هذا الإصدار لم يعد مدعوماً. حدّث التطبيق للمتابعة.")
                androidx.compose.material3.Button(onClick = onUpdate) { Text("تحديث التطبيق") }
                androidx.compose.material3.TextButton(onClick = onLogout) { Text("تسجيل الخروج ومسح الجلسة محلياً") }
            }
            return@NabdbotTheme
        }
        if (!isAuthenticated) {
            androidx.compose.foundation.layout.Column(modifier = Modifier.fillMaxSize()) {
                SecurityWarningBanner(securityWarning)
                OnboardingScreen(
                isRtl = isRtl,
                initialBackendUrl = backendUrl,
                isSigningIn = isSigningIn,
                authError = authError,
                onSaveBackendUrl = onSaveBackendUrl,
                onGoogleSignIn = onGoogleSignIn,
                onCancelSignIn = onCancelSignIn,
                modifier = Modifier.weight(1f)
            )
            }
        } else {
            Scaffold(
                modifier = Modifier.fillMaxSize(),
                containerColor = MaterialTheme.colorScheme.background,
                bottomBar = {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        NabdbotDestination.entries
                            .filter { it != NabdbotDestination.ONBOARDING }
                            .forEach { destination ->
                                NavigationBarItem(
                                    selected = visibleDestination == destination,
                                    onClick = {
                                        currentDestination = sessionGateDestination(
                                            isAuthenticated,
                                            destination
                                        )
                                    },
                                    icon = {
                                        Icon(
                                            imageVector = destination.icon,
                                            contentDescription = if (isRtl) destination.labelAr else destination.labelEn
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = if (isRtl) destination.labelAr else destination.labelEn,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                )
                            }
                    }
                }
            ) { innerPadding ->
                androidx.compose.foundation.layout.Column(Modifier.fillMaxSize().padding(innerPadding)) {
                SecurityWarningBanner(securityWarning)
                val screenModifier = Modifier.fillMaxSize().weight(1f)
                when (visibleDestination) {
                    NabdbotDestination.ONBOARDING -> OnboardingScreen(
                        isRtl = isRtl,
                        initialBackendUrl = backendUrl,
                        isSigningIn = isSigningIn,
                        authError = authError,
                        onSaveBackendUrl = onSaveBackendUrl,
                        onGoogleSignIn = onGoogleSignIn,
                        onCancelSignIn = onCancelSignIn,
                        modifier = screenModifier
                    )
                    NabdbotDestination.CHAT -> ChatScreen(
                        isRtl = isRtl,
                        session = session,
                        modifier = screenModifier
                    )
                    NabdbotDestination.APPROVAL -> ApprovalScreen(
                        isRtl = isRtl,
                        modifier = screenModifier
                    )
                    NabdbotDestination.MEMORY -> MemoryScreen(
                        isRtl = isRtl,
                        modifier = screenModifier
                    )
                    NabdbotDestination.SETTINGS -> SettingsScreen(
                        isDarkTheme = isDarkTheme,
                        isRtl = isRtl,
                        onToggleDarkTheme = { isDarkTheme = it },
                        onToggleRtl = { isRtl = it },
                        session = session,
                        onLogout = onLogout,
                        onDeveloperSettingsChanged = onDeveloperSettingsChanged,
                        modifier = screenModifier
                    )
                }
                }
            }
        }
    }
}

@Composable
private fun SecurityWarningBanner(show: Boolean) {
    if (show) androidx.compose.material3.Surface(color = MaterialTheme.colorScheme.tertiaryContainer) {
        Text("بيان الأمان غير متاح أو انتهت مهلة التحقق؛ القراءة متاحة والتنفيذ متوقف.", modifier = Modifier.fillMaxWidth().padding(12.dp), color = MaterialTheme.colorScheme.onTertiaryContainer)
    }
}
