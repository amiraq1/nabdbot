package com.amnabd.nabdbot

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import com.amnabd.nabdbot.ui.screens.ApprovalScreen
import com.amnabd.nabdbot.ui.screens.ChatScreen
import com.amnabd.nabdbot.ui.screens.MemoryScreen
import com.amnabd.nabdbot.ui.screens.OnboardingScreen
import com.amnabd.nabdbot.ui.screens.SettingsScreen
import com.amnabd.nabdbot.ui.theme.NabdbotTheme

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
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContent {
            NabdbotApp()
        }
    }
}

@Composable
fun NabdbotApp() {
    var currentDestination by rememberSaveable { mutableStateOf(NabdbotDestination.ONBOARDING) }
    var isDarkTheme by rememberSaveable { mutableStateOf(false) }
    var isRtl by rememberSaveable { mutableStateOf(true) }

    NabdbotTheme(
        darkTheme = isDarkTheme,
        layoutDirection = if (isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                ) {
                    NabdbotDestination.entries.forEach { destination ->
                        val selected = currentDestination == destination
                        NavigationBarItem(
                            selected = selected,
                            onClick = { currentDestination = destination },
                            icon = {
                                Icon(
                                    imageVector = destination.icon,
                                    contentDescription = if (isRtl) destination.labelAr else destination.labelEn
                                )
                            },
                            label = {
                                Text(
                                    text = if (isRtl) destination.labelAr else destination.labelEn,
                                    style = MaterialTheme.typography.labelSmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        )
                    }
                }
            }
        ) { innerPadding ->
            val screenModifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)

            when (currentDestination) {
                NabdbotDestination.ONBOARDING -> OnboardingScreen(
                    isRtl = isRtl,
                    modifier = screenModifier
                )
                NabdbotDestination.CHAT -> ChatScreen(
                    isRtl = isRtl,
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
                    modifier = screenModifier
                )
            }
        }
    }
}
