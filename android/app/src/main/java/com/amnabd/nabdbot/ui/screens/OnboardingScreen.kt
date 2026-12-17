package com.amnabd.nabdbot.ui.screens

import android.animation.ValueAnimator
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private val ArabicCapabilities = listOf(
    "«لخّص مستنداً طويلاً»",
    "«صُغ رسالة احترافية»",
    "«رتّب مهام يومك»",
    "«اشرح فكرة معقدة»"
)

private val EnglishCapabilities = listOf(
    "\"Summarize a long document\"",
    "\"Draft a professional message\"",
    "\"Organize your daily tasks\"",
    "\"Explain a complex idea\""
)

@Composable
fun OnboardingScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors
    val layoutDirection = LocalLayoutDirection.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val reduceMotion = remember { !ValueAnimator.areAnimatorsEnabled() }
    var isStarted by remember { mutableStateOf(false) }
    var hasPlayedIntro by rememberSaveable { mutableStateOf(false) }
    var capabilityIndex by remember { mutableIntStateOf(0) }

    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            isStarted = true
            try {
                while (true) {
                    delay(if (reduceMotion) 4000L else 3140L)
                    capabilityIndex = (capabilityIndex + 1) % ArabicCapabilities.size
                }
            } finally {
                isStarted = false
            }
        }
    }

    // One-time entrance animatables per onboarding-motion-spec.md
    val backdropAlpha = remember { Animatable(if (reduceMotion || hasPlayedIntro) 1f else 0f) }
    val orbScale = remember { Animatable(if (reduceMotion || hasPlayedIntro) 1f else 0.25f) }
    val orbAlpha = remember { Animatable(if (reduceMotion || hasPlayedIntro) 1f else 0f) }
    val orbOffsetY = remember { Animatable(if (reduceMotion || hasPlayedIntro) 0f else 48f) }
    val titleAlpha = remember { Animatable(if (reduceMotion || hasPlayedIntro) 1f else 0f) }
    val titleOffsetY = remember { Animatable(if (reduceMotion || hasPlayedIntro) 0f else 28f) }
    val ctaAlpha = remember { Animatable(if (reduceMotion || hasPlayedIntro) 1f else 0f) }
    val ctaOffsetY = remember { Animatable(if (reduceMotion || hasPlayedIntro) 0f else 20f) }

    LaunchedEffect(isStarted, reduceMotion) {
        if (!isStarted || hasPlayedIntro) return@LaunchedEffect
        if (reduceMotion) {
            backdropAlpha.snapTo(1f)
            orbScale.snapTo(1f)
            orbAlpha.snapTo(1f)
            orbOffsetY.snapTo(0f)
            titleAlpha.snapTo(1f)
            titleOffsetY.snapTo(0f)
            ctaAlpha.snapTo(1f)
            ctaOffsetY.snapTo(0f)
            hasPlayedIntro = true
            return@LaunchedEffect
        }

        launch {
            backdropAlpha.animateTo(
                targetValue = 1f,
                animationSpec = tween(750, easing = CubicBezierEasing(0.22f, 1f, 0.36f, 1f))
            )
        }
        launch {
            delay(120L)
            launch { orbAlpha.animateTo(1f, tween(300, easing = FastOutSlowInEasing)) }
            launch { orbScale.animateTo(1f, spring(dampingRatio = 0.72f, stiffness = 320f)) }
            launch { orbOffsetY.animateTo(0f, spring(dampingRatio = 0.72f, stiffness = 320f)) }
        }
        launch {
            delay(280L)
            launch { titleAlpha.animateTo(1f, tween(280)) }
            launch { titleOffsetY.animateTo(0f, spring(dampingRatio = 0.82f, stiffness = 420f)) }
        }
        launch {
            delay(480L)
            launch { ctaAlpha.animateTo(1f, tween(250)) }
            launch { ctaOffsetY.animateTo(0f, spring(dampingRatio = 0.80f, stiffness = 460f)) }
        }
        delay(950L)
        hasPlayedIntro = true
    }

    // Idle loops (active only while STARTED and reduceMotion is off)
    val infiniteTransition = rememberInfiniteTransition(label = "onboarding_idle")
    val idleBobState = infiniteTransition.animateFloat(
        initialValue = -6f,
        targetValue = 6f,
        animationSpec = infiniteRepeatable(
            animation = tween(2400, easing = CubicBezierEasing(0.37f, 0f, 0.63f, 1f)),
            repeatMode = RepeatMode.Reverse
        ),
        label = "bobbing"
    )
    val haloBreathState = infiniteTransition.animateFloat(
        initialValue = 0.97f,
        targetValue = 1.03f,
        animationSpec = infiniteRepeatable(
            animation = tween(2400, easing = CubicBezierEasing(0.37f, 0f, 0.63f, 1f)),
            repeatMode = RepeatMode.Reverse
        ),
        label = "halo"
    )
    val blinkCycleState = infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(3600),
            repeatMode = RepeatMode.Restart
        ),
        label = "blink"
    )

    val backdropBrush = remember(colorScheme.background, extendedColors.pulseVivid, extendedColors.pulseTeal) {
        Brush.verticalGradient(
            colors = listOf(
                colorScheme.background,
                extendedColors.pulseVivid.copy(alpha = 0.10f),
                extendedColors.pulseTeal.copy(alpha = 0.16f),
                colorScheme.background
            )
        )
    }

    val capabilities = if (isRtl) ArabicCapabilities else EnglishCapabilities
    val directionMultiplier = if (layoutDirection == LayoutDirection.Rtl) -1f else 1f

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(colorScheme.background)
    ) {
        // Bottom-up Pulse Backdrop Gradient
        Box(
            modifier = Modifier
                .fillMaxSize()
                .clearAndSetSemantics { }
                .graphicsLayer { alpha = backdropAlpha.value }
                .background(backdropBrush)
        )

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = NabdbotSpacing.lg, vertical = NabdbotSpacing.xl),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            // Capability Bubble above the Pulse Orb (>= 16.dp safety clearance)
            AnimatedContent(
                targetState = capabilities[capabilityIndex],
                transitionSpec = {
                    if (reduceMotion) {
                        fadeIn(tween(220)) togetherWith fadeOut(tween(180))
                    } else {
                        (fadeIn(tween(240)) + scaleIn(
                            initialScale = 0.86f,
                            animationSpec = spring(dampingRatio = 0.76f, stiffness = 500f)
                        )) togetherWith (fadeOut(tween(200)) + scaleOut(targetScale = 0.92f))
                    }
                },
                label = "capability_bubble"
            ) { bubbleText ->
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = colorScheme.surfaceContainerHigh,
                    tonalElevation = 0.dp,
                    modifier = Modifier.defaultMinSize(minHeight = 40.dp)
                ) {
                    Text(
                        text = bubbleText,
                        style = MaterialTheme.typography.labelLarge,
                        color = colorScheme.primary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 10.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(NabdbotSpacing.xl))

            // Pulse Orb Mascot drawn with Canvas (deferred state reads -> 0 recompositions/frame)
            val orbDescription = if (isRtl) "التميمة النبضية لنبض بوت" else "Nabdbot pulse orb"
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(180.dp)
                    .semantics { contentDescription = orbDescription }
                    .graphicsLayer {
                        val bobDp = if (isStarted && !reduceMotion) idleBobState.value else 0f
                        alpha = orbAlpha.value
                        scaleX = orbScale.value
                        scaleY = orbScale.value
                        translationY = (orbOffsetY.value + bobDp).dp.toPx()
                    }
            ) {
                PulseOrbCanvas(
                    pulseVivid = extendedColors.pulseVivid,
                    pulseTeal = extendedColors.pulseTeal,
                    surfaceBright = colorScheme.surfaceBright,
                    isAnimating = isStarted && !reduceMotion,
                    haloScaleState = haloBreathState,
                    blinkCycleState = blinkCycleState,
                    gazeOffsetX = if (reduceMotion) 0f else directionMultiplier * 2.5f
                )
            }

            Spacer(modifier = Modifier.height(NabdbotSpacing.section))

            // Title & Subtitle
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.graphicsLayer {
                    alpha = titleAlpha.value
                    translationY = titleOffsetY.value.dp.toPx()
                }
            ) {
                Text(
                    text = if (isRtl) "نبض بوت" else "Nabdbot",
                    style = MaterialTheme.typography.displayLarge,
                    color = colorScheme.onBackground,
                    textAlign = TextAlign.Center
                )
                Spacer(modifier = Modifier.height(NabdbotSpacing.sm))
                Text(
                    text = if (isRtl) {
                        "مساعدك التنفيذي العربي الموثوق — يناقش معك، يخطط بوضوح، وينفّذ فقط بعد موافقتك."
                    } else {
                        "Your trustworthy Arabic-first AI assistant — discusses, plans transparently, and acts only with your approval."
                    },
                    style = MaterialTheme.typography.bodyLarge,
                    color = colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(horizontal = NabdbotSpacing.sm)
                )
            }

            Spacer(modifier = Modifier.height(NabdbotSpacing.xl))

            // Google Sign-In Demo Button (intentionally disabled for offline scaffold)
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier
                    .fillMaxWidth()
                    .graphicsLayer {
                        alpha = ctaAlpha.value
                        translationY = ctaOffsetY.value.dp.toPx()
                    }
            ) {
                Button(
                    onClick = { },
                    enabled = false,
                    shape = RoundedCornerShape(999.dp),
                    contentPadding = PaddingValues(horizontal = 24.dp, vertical = 14.dp),
                    colors = ButtonDefaults.buttonColors(
                        disabledContainerColor = colorScheme.surfaceContainerHighest,
                        disabledContentColor = colorScheme.onSurfaceVariant
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = NabdbotSpacing.minTouchTarget)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.AccountCircle,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.size(NabdbotSpacing.sm))
                    Text(
                        text = if (isRtl) {
                            "تسجيل الدخول عبر Google (وضع العرض التجريبي معطّل)"
                        } else {
                            "Sign in with Google (Demo Disabled)"
                        },
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                Spacer(modifier = Modifier.height(NabdbotSpacing.md))

                Surface(
                    shape = MaterialTheme.shapes.large,
                    color = colorScheme.surfaceContainerLow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(NabdbotSpacing.lg),
                        verticalArrangement = Arrangement.spacedBy(NabdbotSpacing.xs)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Lock,
                            contentDescription = null,
                            tint = extendedColors.pulseTeal,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = if (isRtl) {
                                "الخصوصية والأمان: هذا الهيكل التجريبي يعمل محلياً دون شبكة أو أذونات أو أسرار. في النسخة الكاملة تُعالج بياناتك بشفافية، ولا يُنفّذ أي إجراء خارجي إلا بعد موافقتك الصريحة."
                            } else {
                                "Privacy & Security: This demo scaffold runs locally with zero network calls, zero permissions, and zero secrets. Sensitive actions always require explicit approval."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PulseOrbCanvas(
    pulseVivid: Color,
    pulseTeal: Color,
    surfaceBright: Color,
    isAnimating: Boolean,
    haloScaleState: State<Float>,
    blinkCycleState: State<Float>,
    gazeOffsetX: Float
) {
    val haloBrush = remember(pulseVivid, pulseTeal) {
        Brush.radialGradient(
            colors = listOf(
                pulseVivid.copy(alpha = 0.28f),
                pulseTeal.copy(alpha = 0.14f),
                Color.Transparent
            )
        )
    }
    val orbBrush = remember(pulseVivid, pulseTeal, surfaceBright) {
        Brush.radialGradient(
            colors = listOf(
                surfaceBright.copy(alpha = 0.92f),
                pulseVivid,
                pulseTeal
            )
        )
    }

    Canvas(modifier = Modifier.fillMaxSize()) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val baseRadius = size.minDimension * 0.34f
        val haloScale = if (isAnimating) haloScaleState.value else 1f
        val blinkScaleY = if (isAnimating && blinkCycleState.value in 0.92f..0.955f) 0.12f else 1f

        // Outer breathing halo
        drawCircle(
            brush = haloBrush,
            radius = (size.minDimension * 0.49f) * haloScale,
            center = center
        )

        // Core 3D-lit Pulse Orb
        drawCircle(
            brush = orbBrush,
            radius = baseRadius,
            center = center
        )

        // Expressive twin pulse eyes (white capsules with blink scaleY)
        val eyeWidth = baseRadius * 0.18f
        val eyeMaxHeight = baseRadius * 0.30f
        val eyeHeight = (eyeMaxHeight * blinkScaleY).coerceAtLeast(3f)
        val eyeSpacing = baseRadius * 0.34f
        val eyeCenterY = center.y - baseRadius * 0.06f
        val gazePx = gazeOffsetX.dp.toPx()

        val leftEyeTopLeft = Offset(
            x = center.x - eyeSpacing - eyeWidth / 2f + gazePx,
            y = eyeCenterY - eyeHeight / 2f
        )
        val rightEyeTopLeft = Offset(
            x = center.x + eyeSpacing - eyeWidth / 2f + gazePx,
            y = eyeCenterY - eyeHeight / 2f
        )
        val corner = CornerRadius(eyeWidth / 2f, eyeWidth / 2f)

        drawRoundRect(
            color = Color.White,
            topLeft = leftEyeTopLeft,
            size = Size(eyeWidth, eyeHeight),
            cornerRadius = corner
        )
        drawRoundRect(
            color = Color.White,
            topLeft = rightEyeTopLeft,
            size = Size(eyeWidth, eyeHeight),
            cornerRadius = corner
        )
    }
}
