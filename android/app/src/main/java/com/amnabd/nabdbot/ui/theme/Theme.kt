package com.amnabd.nabdbot.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Nabdbot Material 3 Expressive Pulse color palette (from docs/design/DESIGN.md).
 */
object NabdbotPalette {
    val PulseVivid = Color(0xFF2D3FE0)
    val PulseTeal = Color(0xFF00796B)

    // Light tokens
    val LightPrimary = Color(0xFF001BCA)
    val LightOnPrimary = Color(0xFFFFFFFF)
    val LightPrimaryContainer = Color(0xFF2D3FE0)
    val LightOnPrimaryContainer = Color(0xFFFFFFFF)
    val LightSecondary = Color(0xFF006B5E)
    val LightOnSecondary = Color(0xFFFFFFFF)
    val LightSecondaryContainer = Color(0xFF94F0DF)
    val LightOnSecondaryContainer = Color(0xFF003730)
    val LightTertiary = Color(0xFF5200B5)
    val LightOnTertiary = Color(0xFFFFFFFF)
    val LightTertiaryContainer = Color(0xFF6C22DD)
    val LightOnTertiaryContainer = Color(0xFFFFFFFF)
    val LightError = Color(0xFFBA1A1A)
    val LightOnError = Color(0xFFFFFFFF)
    val LightErrorContainer = Color(0xFFFFDAD5)
    val LightOnErrorContainer = Color(0xFF410002)
    val LightWarning = Color(0xFF9B4500)
    val LightOnWarning = Color(0xFFFFFFFF)
    val LightWarningContainer = Color(0xFFFFDBCA)
    val LightOnWarningContainer = Color(0xFF331200)
    val LightSuccess = Color(0xFF006D30)
    val LightOnSuccess = Color(0xFFFFFFFF)
    val LightSuccessContainer = Color(0xFF95F8A7)
    val LightOnSuccessContainer = Color(0xFF00210A)
    val LightBackground = Color(0xFFF9F9FF)
    val LightOnBackground = Color(0xFF141B2B)
    val LightSurface = Color(0xFFF9F9FF)
    val LightSurfaceDim = Color(0xFFD3DAEF)
    val LightSurfaceBright = Color(0xFFFFFFFF)
    val LightSurfaceContainerLowest = Color(0xFFFFFFFF)
    val LightSurfaceContainerLow = Color(0xFFF1F3FF)
    val LightSurfaceContainer = Color(0xFFE9EDFF)
    val LightSurfaceContainerHigh = Color(0xFFE1E8FD)
    val LightSurfaceContainerHighest = Color(0xFFDCE2F7)
    val LightOnSurface = Color(0xFF141B2B)
    val LightSurfaceVariant = Color(0xFFE1E1F5)
    val LightOnSurfaceVariant = Color(0xFF454655)
    val LightOutline = Color(0xFF5C5D6E)
    val LightOutlineVariant = Color(0xFFC5C5D8)
    val LightInverseSurface = Color(0xFF293040)
    val LightInverseOnSurface = Color(0xFFEDF0FF)
    val LightInversePrimary = Color(0xFFBDC2FF)

    // Dark tokens (Deep Ink)
    val DarkPrimary = Color(0xFFBDC2FF)
    val DarkOnPrimary = Color(0xFF00139F)
    val DarkPrimaryContainer = Color(0xFF2D3FE0)
    val DarkOnPrimaryContainer = Color(0xFFFFFFFF)
    val DarkSecondary = Color(0xFF7AD7C6)
    val DarkOnSecondary = Color(0xFF003730)
    val DarkSecondaryContainer = Color(0xFF005047)
    val DarkOnSecondaryContainer = Color(0xFFB5FFF0)
    val DarkTertiary = Color(0xFFD2BBFF)
    val DarkOnTertiary = Color(0xFF3F008E)
    val DarkTertiaryContainer = Color(0xFF6C22DD)
    val DarkOnTertiaryContainer = Color(0xFFFFFFFF)
    val DarkError = Color(0xFFFFB4AB)
    val DarkOnError = Color(0xFF690004)
    val DarkErrorContainer = Color(0xFF930009)
    val DarkOnErrorContainer = Color(0xFFFFDAD5)
    val DarkWarning = Color(0xFFFFB68E)
    val DarkOnWarning = Color(0xFF532200)
    val DarkWarningContainer = Color(0xFF763300)
    val DarkOnWarningContainer = Color(0xFFFFDBCA)
    val DarkSuccess = Color(0xFF79DB8D)
    val DarkOnSuccess = Color(0xFF003916)
    val DarkSuccessContainer = Color(0xFF005323)
    val DarkOnSuccessContainer = Color(0xFFC5FFCA)
    val DarkBackground = Color(0xFF0C1322)
    val DarkOnBackground = Color(0xFFDCE2F7)
    val DarkSurface = Color(0xFF0C1322)
    val DarkSurfaceDim = Color(0xFF070E1D)
    val DarkSurfaceBright = Color(0xFF323949)
    val DarkSurfaceContainerLowest = Color(0xFF070E1D)
    val DarkSurfaceContainerLow = Color(0xFF141B2B)
    val DarkSurfaceContainer = Color(0xFF191F2F)
    val DarkSurfaceContainerHigh = Color(0xFF232A3A)
    val DarkSurfaceContainerHighest = Color(0xFF2E3545)
    val DarkOnSurface = Color(0xFFDCE2F7)
    val DarkSurfaceVariant = Color(0xFF454655)
    val DarkOnSurfaceVariant = Color(0xFFC5C5D8)
    val DarkOutline = Color(0xFFA4ABBF)
    val DarkOutlineVariant = Color(0xFF454655)
    val DarkInverseSurface = Color(0xFFDCE2F7)
    val DarkInverseOnSurface = Color(0xFF141B2B)
    val DarkInversePrimary = Color(0xFF2D3FE0)
}

@Immutable
data class NabdbotExtendedColors(
    val pulseVivid: Color,
    val pulseTeal: Color,
    val warning: Color,
    val onWarning: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
    val success: Color,
    val onSuccess: Color,
    val successContainer: Color,
    val onSuccessContainer: Color
)

private val LightExtendedColors = NabdbotExtendedColors(
    pulseVivid = NabdbotPalette.PulseVivid,
    pulseTeal = NabdbotPalette.PulseTeal,
    warning = NabdbotPalette.LightWarning,
    onWarning = NabdbotPalette.LightOnWarning,
    warningContainer = NabdbotPalette.LightWarningContainer,
    onWarningContainer = NabdbotPalette.LightOnWarningContainer,
    success = NabdbotPalette.LightSuccess,
    onSuccess = NabdbotPalette.LightOnSuccess,
    successContainer = NabdbotPalette.LightSuccessContainer,
    onSuccessContainer = NabdbotPalette.LightOnSuccessContainer
)

private val DarkExtendedColors = NabdbotExtendedColors(
    pulseVivid = NabdbotPalette.PulseVivid,
    pulseTeal = NabdbotPalette.PulseTeal,
    warning = NabdbotPalette.DarkWarning,
    onWarning = NabdbotPalette.DarkOnWarning,
    warningContainer = NabdbotPalette.DarkWarningContainer,
    onWarningContainer = NabdbotPalette.DarkOnWarningContainer,
    success = NabdbotPalette.DarkSuccess,
    onSuccess = NabdbotPalette.DarkOnSuccess,
    successContainer = NabdbotPalette.DarkSuccessContainer,
    onSuccessContainer = NabdbotPalette.DarkOnSuccessContainer
)

val LocalNabdbotColors = staticCompositionLocalOf { LightExtendedColors }

private val LightColorScheme = lightColorScheme(
    primary = NabdbotPalette.LightPrimary,
    onPrimary = NabdbotPalette.LightOnPrimary,
    primaryContainer = NabdbotPalette.LightPrimaryContainer,
    onPrimaryContainer = NabdbotPalette.LightOnPrimaryContainer,
    secondary = NabdbotPalette.LightSecondary,
    onSecondary = NabdbotPalette.LightOnSecondary,
    secondaryContainer = NabdbotPalette.LightSecondaryContainer,
    onSecondaryContainer = NabdbotPalette.LightOnSecondaryContainer,
    tertiary = NabdbotPalette.LightTertiary,
    onTertiary = NabdbotPalette.LightOnTertiary,
    tertiaryContainer = NabdbotPalette.LightTertiaryContainer,
    onTertiaryContainer = NabdbotPalette.LightOnTertiaryContainer,
    error = NabdbotPalette.LightError,
    onError = NabdbotPalette.LightOnError,
    errorContainer = NabdbotPalette.LightErrorContainer,
    onErrorContainer = NabdbotPalette.LightOnErrorContainer,
    background = NabdbotPalette.LightBackground,
    onBackground = NabdbotPalette.LightOnBackground,
    surface = NabdbotPalette.LightSurface,
    onSurface = NabdbotPalette.LightOnSurface,
    surfaceVariant = NabdbotPalette.LightSurfaceVariant,
    onSurfaceVariant = NabdbotPalette.LightOnSurfaceVariant,
    outline = NabdbotPalette.LightOutline,
    outlineVariant = NabdbotPalette.LightOutlineVariant,
    inverseSurface = NabdbotPalette.LightInverseSurface,
    inverseOnSurface = NabdbotPalette.LightInverseOnSurface,
    inversePrimary = NabdbotPalette.LightInversePrimary,
    surfaceDim = NabdbotPalette.LightSurfaceDim,
    surfaceBright = NabdbotPalette.LightSurfaceBright,
    surfaceContainerLowest = NabdbotPalette.LightSurfaceContainerLowest,
    surfaceContainerLow = NabdbotPalette.LightSurfaceContainerLow,
    surfaceContainer = NabdbotPalette.LightSurfaceContainer,
    surfaceContainerHigh = NabdbotPalette.LightSurfaceContainerHigh,
    surfaceContainerHighest = NabdbotPalette.LightSurfaceContainerHighest
)

private val DarkColorScheme = darkColorScheme(
    primary = NabdbotPalette.DarkPrimary,
    onPrimary = NabdbotPalette.DarkOnPrimary,
    primaryContainer = NabdbotPalette.DarkPrimaryContainer,
    onPrimaryContainer = NabdbotPalette.DarkOnPrimaryContainer,
    secondary = NabdbotPalette.DarkSecondary,
    onSecondary = NabdbotPalette.DarkOnSecondary,
    secondaryContainer = NabdbotPalette.DarkSecondaryContainer,
    onSecondaryContainer = NabdbotPalette.DarkOnSecondaryContainer,
    tertiary = NabdbotPalette.DarkTertiary,
    onTertiary = NabdbotPalette.DarkOnTertiary,
    tertiaryContainer = NabdbotPalette.DarkTertiaryContainer,
    onTertiaryContainer = NabdbotPalette.DarkOnTertiaryContainer,
    error = NabdbotPalette.DarkError,
    onError = NabdbotPalette.DarkOnError,
    errorContainer = NabdbotPalette.DarkErrorContainer,
    onErrorContainer = NabdbotPalette.DarkOnErrorContainer,
    background = NabdbotPalette.DarkBackground,
    onBackground = NabdbotPalette.DarkOnBackground,
    surface = NabdbotPalette.DarkSurface,
    onSurface = NabdbotPalette.DarkOnSurface,
    surfaceVariant = NabdbotPalette.DarkSurfaceVariant,
    onSurfaceVariant = NabdbotPalette.DarkOnSurfaceVariant,
    outline = NabdbotPalette.DarkOutline,
    outlineVariant = NabdbotPalette.DarkOutlineVariant,
    inverseSurface = NabdbotPalette.DarkInverseSurface,
    inverseOnSurface = NabdbotPalette.DarkInverseOnSurface,
    inversePrimary = NabdbotPalette.DarkInversePrimary,
    surfaceDim = NabdbotPalette.DarkSurfaceDim,
    surfaceBright = NabdbotPalette.DarkSurfaceBright,
    surfaceContainerLowest = NabdbotPalette.DarkSurfaceContainerLowest,
    surfaceContainerLow = NabdbotPalette.DarkSurfaceContainerLow,
    surfaceContainer = NabdbotPalette.DarkSurfaceContainer,
    surfaceContainerHigh = NabdbotPalette.DarkSurfaceContainerHigh,
    surfaceContainerHighest = NabdbotPalette.DarkSurfaceContainerHighest
)

object NabdbotSpacing {
    val xs = 4.dp
    val sm = 8.dp
    val md = 12.dp
    val lg = 16.dp
    val xl = 24.dp
    val xxl = 32.dp
    val section = 28.dp
    val minTouchTarget = 48.dp
}

object NabdbotTextStyles {
    val monoMd = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontSize = 14.sp,
        fontWeight = FontWeight.SemiBold,
        lineHeight = 20.sp,
        letterSpacing = 0.sp,
        fontFeatureSettings = "tnum"
    )
    val monoSm = TextStyle(
        fontFamily = FontFamily.Monospace,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        lineHeight = 18.sp,
        letterSpacing = 0.sp,
        fontFeatureSettings = "tnum"
    )
}

private val NabdbotTypography = Typography(
    displayLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 30.sp,
        fontWeight = FontWeight.ExtraBold,
        lineHeight = 40.sp,
        letterSpacing = 0.sp
    ),
    headlineLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 24.sp,
        fontWeight = FontWeight.Bold,
        lineHeight = 34.sp,
        letterSpacing = 0.sp
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 22.sp,
        fontWeight = FontWeight.Bold,
        lineHeight = 32.sp,
        letterSpacing = 0.sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 20.sp,
        fontWeight = FontWeight.Bold,
        lineHeight = 28.sp,
        letterSpacing = 0.sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 17.sp,
        fontWeight = FontWeight.SemiBold,
        lineHeight = 26.sp,
        letterSpacing = 0.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 16.sp,
        fontWeight = FontWeight.Normal,
        lineHeight = 26.sp,
        letterSpacing = 0.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 15.sp,
        fontWeight = FontWeight.Normal,
        lineHeight = 24.sp,
        letterSpacing = 0.sp
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 15.sp,
        fontWeight = FontWeight.Bold,
        lineHeight = 22.sp,
        letterSpacing = 0.sp
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
        lineHeight = 18.sp,
        letterSpacing = 0.sp
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        lineHeight = 16.sp,
        letterSpacing = 0.sp
    )
)

private val NabdbotShapes = Shapes(
    extraSmall = RoundedCornerShape(6.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(24.dp)
)

object NabdbotTheme {
    val extendedColors: NabdbotExtendedColors
        @Composable
        get() = LocalNabdbotColors.current
}

@Composable
fun NabdbotTheme(
    darkTheme: Boolean = false,
    layoutDirection: LayoutDirection = LayoutDirection.Rtl,
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val extendedColors = if (darkTheme) DarkExtendedColors else LightExtendedColors

    CompositionLocalProvider(
        LocalNabdbotColors provides extendedColors,
        LocalLayoutDirection provides layoutDirection
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = NabdbotTypography,
            shapes = NabdbotShapes,
            content = content
        )
    }
}
