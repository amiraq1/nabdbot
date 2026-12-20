package com.amnabd.nabdbot.ui.screens

import android.animation.ValueAnimator
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.foundation.layout.offset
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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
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
import com.amnabd.nabdbot.ui.theme.NabdbotPalette
import com.amnabd.nabdbot.ui.theme.NabdbotSpacing
import com.amnabd.nabdbot.ui.theme.NabdbotTheme
import kotlin.math.exp
import kotlin.math.hypot
import kotlin.random.Random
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

private val ArabicTicklePhrases = listOf(
    "أراك!",
    "مرحباً!",
    "أنا نبض",
    "هاها، دغدغة!"
)

private val EnglishTicklePhrases = listOf(
    "I see you!",
    "Hello!",
    "I'm Nabd",
    "Hehe, tickles!"
)

@Composable
fun OnboardingScreen(
    isRtl: Boolean,
    modifier: Modifier = Modifier,
    initialBackendUrl: String = "",
    isSigningIn: Boolean = false,
    authError: String? = null,
    onSaveBackendUrl: (String) -> Boolean = { false },
    onGoogleSignIn: () -> Unit = {},
    onCancelSignIn: () -> Unit = {}
) {
    val colorScheme = MaterialTheme.colorScheme
    val extendedColors = NabdbotTheme.extendedColors
    val layoutDirection = LocalLayoutDirection.current
    val lifecycleOwner = LocalLifecycleOwner.current

    val reduceMotion = remember { !ValueAnimator.areAnimatorsEnabled() }
    var isStarted by remember { mutableStateOf(false) }
    var hasPlayedIntro by rememberSaveable { mutableStateOf(false) }
    var capabilityIndex by remember { mutableIntStateOf(0) }
    var backendUrl by rememberSaveable(initialBackendUrl) { mutableStateOf(initialBackendUrl) }
    var isEditingBackendUrl by rememberSaveable(initialBackendUrl) {
        mutableStateOf(initialBackendUrl.isBlank())
    }
    var backendUrlMessage by rememberSaveable { mutableStateOf<String?>(null) }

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
    val idleBobState: State<Float>
    val haloBreathState: State<Float>
    if (reduceMotion) {
        idleBobState = remember { mutableFloatStateOf(0f) }
        haloBreathState = remember { mutableFloatStateOf(1f) }
    } else {
        val infiniteTransition = rememberInfiniteTransition(label = "onboarding_idle")
        idleBobState = infiniteTransition.animateFloat(
            initialValue = -6f,
            targetValue = 6f,
            animationSpec = infiniteRepeatable(
                animation = tween(2400, easing = CubicBezierEasing(0.37f, 0f, 0.63f, 1f)),
                repeatMode = RepeatMode.Reverse
            ),
            label = "bobbing"
        )
        haloBreathState = infiniteTransition.animateFloat(
            initialValue = 0.97f,
            targetValue = 1.03f,
            animationSpec = infiniteRepeatable(
                animation = tween(2400, easing = CubicBezierEasing(0.37f, 0f, 0.63f, 1f)),
                repeatMode = RepeatMode.Reverse
            ),
            label = "halo"
        )
    }

    // Nabd gaze creature state (deferred reads in Canvas/graphicsLayer -> 0 recompositions/frame)
    val density = LocalDensity.current
    val softGazeReachPx = remember(density) { with(density) { 56.dp.toPx() } }
    val rootCoordsState = remember { mutableStateOf<LayoutCoordinates?>(null) }
    val orbCenterInRootState = remember { mutableStateOf<Offset?>(null) }
    val pointerScreenPosState = remember { mutableStateOf<Offset?>(null) }
    val isTrackingPointerState = remember { mutableStateOf(false) }

    val idleWanderTargetX = remember { mutableFloatStateOf(0f) }
    val idleWanderTargetY = remember { mutableFloatStateOf(0f) }
    val gazeNormXState = remember { mutableFloatStateOf(0f) }
    val gazeNormYState = remember { mutableFloatStateOf(0f) }

    val idleBlinkAnim = remember { Animatable(0f) }
    val tickleBlinkAnim = remember { Animatable(0f) }
    val tickleOffsetY = remember { Animatable(0f) }
    val tickleScaleX = remember { Animatable(1f) }
    val tickleScaleY = remember { Animatable(1f) }

    var tickleCount by remember { mutableIntStateOf(0) }
    var speechIndex by remember { mutableIntStateOf(0) }
    var showSpeechBubble by remember { mutableStateOf(false) }

    val directionMultiplier = if (layoutDirection == LayoutDirection.Rtl) -1f else 1f

    // Reset transient creature states when lifecycle leaves STARTED
    LaunchedEffect(isStarted) {
        if (!isStarted) {
            isTrackingPointerState.value = false
            idleBlinkAnim.snapTo(0f)
            tickleBlinkAnim.snapTo(0f)
            tickleOffsetY.snapTo(0f)
            tickleScaleX.snapTo(1f)
            tickleScaleY.snapTo(1f)
        }
    }

    // Periodic blinking (disabled in reduceMotion or when paused)
    LaunchedEffect(isStarted, reduceMotion) {
        if (!isStarted || reduceMotion) {
            idleBlinkAnim.snapTo(0f)
            return@LaunchedEffect
        }
        while (true) {
            delay(Random.nextLong(2600L, 4600L))
            idleBlinkAnim.animateTo(1f, tween(85, easing = FastOutSlowInEasing))
            delay(35L)
            idleBlinkAnim.animateTo(0f, tween(135, easing = FastOutSlowInEasing))
            if (Random.nextFloat() < 0.22f) {
                delay(140L)
                idleBlinkAnim.animateTo(1f, tween(75, easing = FastOutSlowInEasing))
                delay(25L)
                idleBlinkAnim.animateTo(0f, tween(120, easing = FastOutSlowInEasing))
            }
        }
    }

    // Idle gaze wandering when pointer is not active
    LaunchedEffect(isStarted, reduceMotion) {
        if (!isStarted || reduceMotion) {
            idleWanderTargetX.floatValue = 0f
            idleWanderTargetY.floatValue = 0f
            return@LaunchedEffect
        }
        while (true) {
            delay(Random.nextLong(1700L, 3200L))
            if (!isTrackingPointerState.value) {
                if (Random.nextFloat() < 0.30f) {
                    idleWanderTargetX.floatValue = 0f
                    idleWanderTargetY.floatValue = 0f
                } else {
                    idleWanderTargetX.floatValue = (Random.nextFloat() * 2f - 1f) * 0.78f
                    idleWanderTargetY.floatValue = (Random.nextFloat() * 2f - 1f) * 0.50f
                }
            }
        }
    }

    // Brief glance toward capability bubble when it rotates
    LaunchedEffect(capabilityIndex, isStarted, reduceMotion) {
        if (isStarted && !reduceMotion && hasPlayedIntro && !isTrackingPointerState.value) {
            idleWanderTargetX.floatValue = directionMultiplier * 0.22f
            idleWanderTargetY.floatValue = -0.58f
        }
    }

    // Frame-synced smooth pupil tracking (zero recompositions/frame)
    LaunchedEffect(isStarted, reduceMotion, softGazeReachPx) {
        if (!isStarted || reduceMotion) {
            gazeNormXState.floatValue = 0f
            gazeNormYState.floatValue = 0f
            return@LaunchedEffect
        }
        var lastFrameNanos = 0L
        while (true) {
            withFrameNanos { frameNanos ->
                val dt = if (lastFrameNanos == 0L) {
                    0.016f
                } else {
                    ((frameNanos - lastFrameNanos) / 1_000_000_000f).coerceIn(0f, 0.05f)
                }
                lastFrameNanos = frameNanos

                val tracking = isTrackingPointerState.value
                val pointerPos = pointerScreenPosState.value
                val orbCenter = orbCenterInRootState.value

                val targetX: Float
                val targetY: Float
                if (tracking && pointerPos != null && orbCenter != null) {
                    val dx = pointerPos.x - orbCenter.x
                    val dy = pointerPos.y - orbCenter.y
                    val dist = hypot(dx, dy)
                    if (dist > 1f) {
                        val reach = (dist / (dist + softGazeReachPx)).coerceIn(0f, 1f)
                        targetX = (dx / dist) * reach
                        targetY = (dy / dist) * reach
                    } else {
                        targetX = 0f
                        targetY = 0f
                    }
                } else {
                    targetX = idleWanderTargetX.floatValue
                    targetY = idleWanderTargetY.floatValue
                }

                val speed = if (tracking) 16f else 4.5f
                val blend = 1f - exp(-speed * dt)
                gazeNormXState.floatValue += (targetX - gazeNormXState.floatValue) * blend
                gazeNormYState.floatValue += (targetY - gazeNormYState.floatValue) * blend
            }
        }
    }

    // Tickle reaction: squash + small jump + blink + timed speech bubble hide
    LaunchedEffect(tickleCount, reduceMotion) {
        if (tickleCount == 0) return@LaunchedEffect
        launch {
            delay(2400L)
            showSpeechBubble = false
        }
        if (reduceMotion) return@LaunchedEffect

        launch {
            tickleBlinkAnim.snapTo(0f)
            tickleBlinkAnim.animateTo(1f, tween(70, easing = FastOutSlowInEasing))
            delay(40L)
            tickleBlinkAnim.animateTo(0f, tween(130, easing = FastOutSlowInEasing))
        }

        // Anticipation squash
        launch { tickleScaleX.animateTo(1.14f, tween(65, easing = FastOutSlowInEasing)) }
        launch { tickleScaleY.animateTo(0.86f, tween(65, easing = FastOutSlowInEasing)) }
        launch { tickleOffsetY.animateTo(4f, tween(65, easing = FastOutSlowInEasing)) }
        delay(65L)

        // Small hop + stretch
        launch { tickleOffsetY.animateTo(-18f, spring(dampingRatio = 0.56f, stiffness = 520f)) }
        launch { tickleScaleX.animateTo(0.92f, spring(dampingRatio = 0.65f, stiffness = 540f)) }
        launch { tickleScaleY.animateTo(1.10f, spring(dampingRatio = 0.65f, stiffness = 540f)) }
        delay(110L)

        // Settle back
        launch { tickleOffsetY.animateTo(0f, spring(dampingRatio = 0.52f, stiffness = 360f)) }
        launch { tickleScaleX.animateTo(1f, spring(dampingRatio = 0.48f, stiffness = 380f)) }
        launch { tickleScaleY.animateTo(1f, spring(dampingRatio = 0.48f, stiffness = 380f)) }
    }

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
    val ticklePhrases = if (isRtl) ArabicTicklePhrases else EnglishTicklePhrases

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(colorScheme.background)
            .onGloballyPositioned { coords ->
                rootCoordsState.value = coords
            }
            .pointerInput(reduceMotion) {
                if (reduceMotion) return@pointerInput
                awaitPointerEventScope {
                    while (true) {
                        val event = awaitPointerEvent(PointerEventPass.Initial)
                        val activeChange = event.changes.firstOrNull { it.pressed }
                        if (activeChange != null) {
                            pointerScreenPosState.value = activeChange.position
                            isTrackingPointerState.value = true
                        } else {
                            isTrackingPointerState.value = false
                        }
                    }
                }
            }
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

            // Nabd Gaze Creature Mascot + Tickle Speech Bubble (deferred state reads -> 0 recompositions/frame)
            val orbDescription = if (isRtl) {
                "نبض، تميمة نبض بوت التفاعلية. اضغط للمداعبة"
            } else {
                "Nabd, interactive Nabdbot mascot. Tap to tickle"
            }
            val tickleActionLabel = if (isRtl) "دغدغة نبض" else "Tickle Nabd"
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(180.dp)
                        .onGloballyPositioned { creatureCoords ->
                            val rootCoords = rootCoordsState.value
                            if (rootCoords != null && rootCoords.isAttached && creatureCoords.isAttached) {
                                orbCenterInRootState.value = rootCoords.localPositionOf(
                                    sourceCoordinates = creatureCoords,
                                    relativeToSource = Offset(
                                        x = creatureCoords.size.width / 2f,
                                        y = creatureCoords.size.height / 2f
                                    )
                                )
                            }
                        }
                        .semantics(mergeDescendants = true) {
                            contentDescription = orbDescription
                        }
                        .clickable(
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                            role = Role.Button,
                            onClickLabel = tickleActionLabel
                        ) {
                            val nextCount = tickleCount + 1
                            tickleCount = nextCount
                            speechIndex = (nextCount - 1) % ticklePhrases.size
                            showSpeechBubble = true
                        }
                        .graphicsLayer {
                            val bobDp = if (isStarted && !reduceMotion) idleBobState.value else 0f
                            val hopDp = if (!reduceMotion) tickleOffsetY.value else 0f
                            val sqX = if (!reduceMotion) tickleScaleX.value else 1f
                            val sqY = if (!reduceMotion) tickleScaleY.value else 1f
                            alpha = orbAlpha.value
                            scaleX = orbScale.value * sqX
                            scaleY = orbScale.value * sqY
                            translationY = (orbOffsetY.value + bobDp + hopDp).dp.toPx()
                        }
                ) {
                    NabdGazeCreatureCanvas(
                        pulseVivid = extendedColors.pulseVivid,
                        pulseTeal = extendedColors.pulseTeal,
                        isAnimating = isStarted && !reduceMotion,
                        haloScaleState = haloBreathState,
                        idleBlinkState = idleBlinkAnim.asState(),
                        tickleBlinkState = tickleBlinkAnim.asState(),
                        gazeNormXState = gazeNormXState,
                        gazeNormYState = gazeNormYState
                    )
                }

                androidx.compose.animation.AnimatedVisibility(
                    visible = showSpeechBubble,
                    enter = if (reduceMotion) {
                        fadeIn(tween(180))
                    } else {
                        fadeIn(tween(160)) + scaleIn(
                            initialScale = 0.72f,
                            animationSpec = spring(dampingRatio = 0.62f, stiffness = 560f)
                        )
                    },
                    exit = if (reduceMotion) {
                        fadeOut(tween(150))
                    } else {
                        fadeOut(tween(160)) + scaleOut(targetScale = 0.85f)
                    },
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .offset(x = 76.dp, y = (-4).dp)
                ) {
                    NabdSpeechBubble(
                        phrase = ticklePhrases[speechIndex],
                        pulseTeal = extendedColors.pulseTeal,
                        reduceMotion = reduceMotion
                    )
                }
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

            // Production Google OIDC sign-in and backend endpoint configuration.
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier
                    .fillMaxWidth()
                    .graphicsLayer {
                        alpha = ctaAlpha.value
                        translationY = ctaOffsetY.value.dp.toPx()
                    }
            ) {
                if (isEditingBackendUrl) {
                    OutlinedTextField(
                        value = backendUrl,
                        onValueChange = { backendUrl = it },
                        label = { Text(if (isRtl) "عنوان الخادم الخلفي" else "Backend URL") },
                        placeholder = { Text("https://api.example.com") },
                        singleLine = true,
                        enabled = !isSigningIn,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth()
                    )
                    TextButton(
                        onClick = {
                            val saved = onSaveBackendUrl(backendUrl)
                            backendUrlMessage = if (saved) {
                                if (isRtl) "تم حفظ عنوان الخادم." else "Backend URL saved."
                            } else {
                                if (isRtl) "أدخل عنوان خادم صالحاً أولاً." else "Enter a valid backend URL first."
                            }
                            if (saved) isEditingBackendUrl = false
                        },
                        enabled = !isSigningIn
                    ) {
                        Text(if (isRtl) "حفظ عنوان الخادم" else "Save backend URL")
                    }
                } else {
                    TextButton(
                        onClick = { isEditingBackendUrl = true },
                        enabled = !isSigningIn
                    ) {
                        Text(if (isRtl) "تغيير عنوان الخادم" else "Change backend URL")
                    }
                }
                backendUrlMessage?.let { message ->
                    Text(
                        text = message,
                        color = if (backendUrl.isBlank()) colorScheme.error else colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                Button(
                    onClick = onGoogleSignIn,
                    enabled = !isSigningIn && backendUrl.isNotBlank(),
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
                    if (isSigningIn) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                            color = colorScheme.primary
                        )
                        Spacer(modifier = Modifier.size(NabdbotSpacing.sm))
                    } else {
                        Icon(
                            imageVector = Icons.Rounded.AccountCircle,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.size(NabdbotSpacing.sm))
                    }
                    Text(
                        text = if (isRtl) {
                            if (isSigningIn) "جارٍ فتح تسجيل الدخول..." else "تسجيل الدخول عبر Google"
                        } else {
                            if (isSigningIn) "Opening sign-in..." else "Sign in with Google"
                        },
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                if (isSigningIn) {
                    TextButton(onClick = onCancelSignIn) {
                        Text(if (isRtl) "إلغاء تسجيل الدخول" else "Cancel sign-in")
                    }
                }

                authError?.let { message ->
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = message,
                            color = colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(NabdbotSpacing.md)
                        )
                    }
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
                                "الخصوصية والأمان: تُدار جلسة الدخول عبر الخادم، وتُحفظ الرموز مشفّرة بمفتاح Android Keystore على هذا الجهاز."
                            } else {
                                "Privacy & Security: Sign-in is handled by the backend, and session tokens are encrypted with Android Keystore on this device."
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
private fun NabdSpeechBubble(
    phrase: String,
    pulseTeal: Color,
    reduceMotion: Boolean
) {
    val colorScheme = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(
            topStart = 18.dp,
            topEnd = 18.dp,
            bottomEnd = 18.dp,
            bottomStart = 4.dp
        ),
        color = colorScheme.secondaryContainer,
        border = BorderStroke(1.dp, pulseTeal.copy(alpha = 0.35f)),
        tonalElevation = 0.dp
    ) {
        AnimatedContent(
            targetState = phrase,
            transitionSpec = {
                if (reduceMotion) {
                    fadeIn(tween(150)) togetherWith fadeOut(tween(120))
                } else {
                    (fadeIn(tween(160)) + scaleIn(
                        initialScale = 0.86f,
                        animationSpec = spring(dampingRatio = 0.72f, stiffness = 540f)
                    )) togetherWith (fadeOut(tween(120)) + scaleOut(targetScale = 0.90f))
                }
            },
            label = "nabd_tickle_phrase"
        ) { currentPhrase ->
            Text(
                text = currentPhrase,
                style = MaterialTheme.typography.labelLarge,
                color = colorScheme.onSecondaryContainer,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
            )
        }
    }
}

@Composable
private fun NabdGazeCreatureCanvas(
    pulseVivid: Color,
    pulseTeal: Color,
    isAnimating: Boolean,
    haloScaleState: State<Float>,
    idleBlinkState: State<Float>,
    tickleBlinkState: State<Float>,
    gazeNormXState: State<Float>,
    gazeNormYState: State<Float>
) {
    val deepInk = NabdbotPalette.LightOnBackground
    val scleraColor = NabdbotPalette.LightSurfaceBright
    val eyelidColor = remember(pulseVivid, deepInk) { lerp(pulseVivid, deepInk, 0.32f) }
    val lidRimColor = remember(deepInk) { deepInk.copy(alpha = 0.82f) }
    val socketStrokeColor = remember(deepInk) { deepInk.copy(alpha = 0.28f) }

    val haloBrush = remember(pulseVivid, pulseTeal) {
        Brush.radialGradient(
            colors = listOf(
                pulseVivid.copy(alpha = 0.28f),
                pulseTeal.copy(alpha = 0.14f),
                Color.Transparent
            )
        )
    }
    val orbBrush = remember(pulseVivid, pulseTeal, deepInk) {
        Brush.radialGradient(
            colors = listOf(
                pulseVivid,
                lerp(pulseVivid, pulseTeal, 0.55f),
                lerp(pulseTeal, deepInk, 0.22f)
            )
        )
    }

    val eyePath = remember { Path() }
    val upperLidPath = remember { Path() }
    val lowerLidPath = remember { Path() }
    val lidRimPath = remember { Path() }

    Canvas(modifier = Modifier.fillMaxSize()) {
        val center = Offset(size.width / 2f, size.height / 2f)
        val baseRadius = size.minDimension * 0.34f
        val haloScale = if (isAnimating) haloScaleState.value else 1f
        val blinkProgress = if (isAnimating) {
            maxOf(idleBlinkState.value, tickleBlinkState.value).coerceIn(0f, 1f)
        } else {
            0f
        }
        val gazeX = if (isAnimating) gazeNormXState.value else 0f
        val gazeY = if (isAnimating) gazeNormYState.value else 0f

        // Outer breathing halo
        drawCircle(
            brush = haloBrush,
            radius = (size.minDimension * 0.49f) * haloScale,
            center = center
        )

        // Core 3D-lit Nabd orb body
        drawCircle(
            brush = orbBrush,
            radius = baseRadius,
            center = center
        )
        // Soft upper specular highlight for plump 3D feel
        drawCircle(
            color = scleraColor.copy(alpha = 0.22f),
            radius = baseRadius * 0.34f,
            center = Offset(center.x - baseRadius * 0.26f, center.y - baseRadius * 0.28f)
        )

        // Two big expressive heavy-lidded eyes tracking pointer / idle wander
        val eyeRadiusX = baseRadius * 0.34f
        val eyeRadiusY = baseRadius * 0.40f
        val eyeSpacing = baseRadius * 0.36f
        val eyeCenterY = center.y - baseRadius * 0.18f
        val rimStrokeWidth = 2.dp.toPx()
        val socketStrokeWidth = 1.2.dp.toPx()

        drawCreatureEye(
            eyeCenter = Offset(center.x - eyeSpacing, eyeCenterY),
            eyeRadiusX = eyeRadiusX,
            eyeRadiusY = eyeRadiusY,
            gazeNormX = gazeX,
            gazeNormY = gazeY,
            blinkProgress = blinkProgress,
            scleraColor = scleraColor,
            irisColor = pulseVivid,
            pupilColor = deepInk,
            eyelidColor = eyelidColor,
            lidRimColor = lidRimColor,
            socketStrokeColor = socketStrokeColor,
            rimStrokeWidth = rimStrokeWidth,
            socketStrokeWidth = socketStrokeWidth,
            eyePath = eyePath,
            upperLidPath = upperLidPath,
            lowerLidPath = lowerLidPath,
            lidRimPath = lidRimPath
        )

        drawCreatureEye(
            eyeCenter = Offset(center.x + eyeSpacing, eyeCenterY),
            eyeRadiusX = eyeRadiusX,
            eyeRadiusY = eyeRadiusY,
            gazeNormX = gazeX,
            gazeNormY = gazeY,
            blinkProgress = blinkProgress,
            scleraColor = scleraColor,
            irisColor = pulseVivid,
            pupilColor = deepInk,
            eyelidColor = eyelidColor,
            lidRimColor = lidRimColor,
            socketStrokeColor = socketStrokeColor,
            rimStrokeWidth = rimStrokeWidth,
            socketStrokeWidth = socketStrokeWidth,
            eyePath = eyePath,
            upperLidPath = upperLidPath,
            lowerLidPath = lowerLidPath,
            lidRimPath = lidRimPath
        )
    }
}

private fun DrawScope.drawCreatureEye(
    eyeCenter: Offset,
    eyeRadiusX: Float,
    eyeRadiusY: Float,
    gazeNormX: Float,
    gazeNormY: Float,
    blinkProgress: Float,
    scleraColor: Color,
    irisColor: Color,
    pupilColor: Color,
    eyelidColor: Color,
    lidRimColor: Color,
    socketStrokeColor: Color,
    rimStrokeWidth: Float,
    socketStrokeWidth: Float,
    eyePath: Path,
    upperLidPath: Path,
    lowerLidPath: Path,
    lidRimPath: Path
) {
    val eyeLeft = eyeCenter.x - eyeRadiusX
    val eyeTop = eyeCenter.y - eyeRadiusY
    val eyeRight = eyeCenter.x + eyeRadiusX
    val eyeBottom = eyeCenter.y + eyeRadiusY
    val eyeWidth = eyeRadiusX * 2f
    val eyeHeight = eyeRadiusY * 2f
    val eyeRect = Rect(eyeLeft, eyeTop, eyeRight, eyeBottom)

    eyePath.reset()
    eyePath.addOval(eyeRect)

    // Sclera base
    drawOval(
        color = scleraColor,
        topLeft = Offset(eyeLeft, eyeTop),
        size = Size(eyeWidth, eyeHeight)
    )

    clipPath(eyePath) {
        val irisRadius = eyeRadiusX * 0.56f
        val pupilRadius = eyeRadiusX * 0.42f
        val maxTravelX = (eyeRadiusX - irisRadius * 0.92f).coerceAtLeast(0f)
        val maxTravelY = (eyeRadiusY - irisRadius * 0.92f).coerceAtLeast(0f)

        // Slight downward bias in pupil center complements heavy upper lids
        val pupilCenter = Offset(
            x = eyeCenter.x + gazeNormX * maxTravelX,
            y = eyeCenter.y + eyeRadiusY * 0.08f + gazeNormY * maxTravelY
        )

        // Electric indigo iris rim + deep ink pupil + catchlight glint
        drawCircle(
            color = irisColor,
            radius = irisRadius,
            center = pupilCenter
        )
        drawCircle(
            color = pupilColor,
            radius = pupilRadius,
            center = pupilCenter
        )
        drawCircle(
            color = scleraColor.copy(alpha = 0.92f),
            radius = pupilRadius * 0.28f,
            center = Offset(
                x = pupilCenter.x - pupilRadius * 0.34f,
                y = pupilCenter.y - pupilRadius * 0.34f
            )
        )

        // Heavy upper eyelid (resting ~24% droop, closes smoothly to ~87% on blink)
        val upperLidBottomY = eyeTop + eyeHeight * (0.24f + 0.63f * blinkProgress)
        val upperSag = eyeHeight * (0.03f + 0.05f * blinkProgress)

        upperLidPath.reset()
        upperLidPath.moveTo(eyeLeft - 2f, eyeTop - 2f)
        upperLidPath.lineTo(eyeRight + 2f, eyeTop - 2f)
        upperLidPath.lineTo(eyeRight + 2f, upperLidBottomY)
        upperLidPath.quadraticTo(
            eyeCenter.x,
            upperLidBottomY + upperSag,
            eyeLeft - 2f,
            upperLidBottomY
        )
        upperLidPath.close()
        drawPath(path = upperLidPath, color = eyelidColor)

        lidRimPath.reset()
        lidRimPath.moveTo(eyeLeft - 2f, upperLidBottomY)
        lidRimPath.quadraticTo(
            eyeCenter.x,
            upperLidBottomY + upperSag,
            eyeRight + 2f,
            upperLidBottomY
        )
        drawPath(
            path = lidRimPath,
            color = lidRimColor,
            style = Stroke(width = rimStrokeWidth, cap = StrokeCap.Round, join = StrokeJoin.Round)
        )

        // Subtle heavy lower lid (resting ~7%, rises to ~15% on blink)
        val lowerLidTopY = eyeBottom - eyeHeight * (0.07f + 0.08f * blinkProgress)
        lowerLidPath.reset()
        lowerLidPath.moveTo(eyeLeft - 2f, eyeBottom + 2f)
        lowerLidPath.lineTo(eyeRight + 2f, eyeBottom + 2f)
        lowerLidPath.lineTo(eyeRight + 2f, lowerLidTopY)
        lowerLidPath.quadraticTo(
            eyeCenter.x,
            lowerLidTopY + eyeHeight * 0.02f,
            eyeLeft - 2f,
            lowerLidTopY
        )
        lowerLidPath.close()
        drawPath(path = lowerLidPath, color = eyelidColor.copy(alpha = 0.85f))
    }

    // Crisp subtle socket outline around the eye
    drawOval(
        color = socketStrokeColor,
        topLeft = Offset(eyeLeft, eyeTop),
        size = Size(eyeWidth, eyeHeight),
        style = Stroke(width = socketStrokeWidth)
    )
}
