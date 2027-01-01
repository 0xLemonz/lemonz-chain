package com.lemonz.cloudminer.ui.motion

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.OrbMood
import com.lemonz.cloudminer.ui.theme.CitrusColors
import kotlin.math.cos
import kotlin.math.sin

/** Per-mood animation description (duration / mode / whether it animates at all). */
private data class OrbAnimSpec(val durationMs: Int, val reverse: Boolean, val animate: Boolean)

private fun animSpecFor(mood: OrbMood): OrbAnimSpec = when (mood) {
    OrbMood.MINING -> OrbAnimSpec(MotionTokens.ORB_HEARTBEAT_MS, reverse = true, animate = true)
    OrbMood.LIVE -> OrbAnimSpec(MotionTokens.ORBIT_MS, reverse = true, animate = true)
    OrbMood.FINALIZING -> OrbAnimSpec(1_200, reverse = true, animate = true)
    OrbMood.OK, OrbMood.SLEEPING -> OrbAnimSpec(MotionTokens.ORB_BREATH_MS, reverse = true, animate = true)
    OrbMood.BOOTING, OrbMood.DEPLOYING -> OrbAnimSpec(MotionTokens.ORBIT_MS, reverse = false, animate = true)
    OrbMood.WARN -> OrbAnimSpec(1_600, reverse = true, animate = true)
    OrbMood.PAUSED, OrbMood.OFFLINE, OrbMood.ERROR -> OrbAnimSpec(0, reverse = false, animate = false)
}

/**
 * The live hero `ZK Eclipse` orb drawn entirely on Compose [Canvas] (blueprint §3.6) —
 * no bitmap, no Lottie, no external font.
 *
 * - **OK / LIVE / SLEEPING**: 4 s sine breathing (`1 → 1.03 → 1`; SLEEPING `0.96 ↔ 1.02`).
 * - **MINING**: lemon heartbeat (0.9 s) + orbiting particles.
 * - **FINALIZING**: cyan pulse (+ optional [progress] arc 5/7).
 * - **BOOTING / DEPLOYING**: 2.4 s rotation with a progress ring.
 * - **WARN**: amber pulse. **ERROR**: coral + one-shot 220 ms shake, then still.
 * - **PAUSED / OFFLINE**: static frame, no animation.
 * - **Block wave**: whenever [height] increases a 600 ms expanding lemon ring fires once.
 * - **Auto-stop**: every infinite animation runs only while [rememberActiveVisuals] is
 *   true (RESUMED and `ANIMATOR_DURATION_SCALE != 0`). Under reduced motion the orb
 *   draws one static frame. No blur modifier, no per-frame recomposition.
 */
@Composable
fun LemonzCoreOrb(
    mood: OrbMood,
    modifier: Modifier = Modifier,
    size: Dp = 180.dp,
    height: Long = 0L,
    progress: Float? = null,
) {
    val active = rememberActiveVisuals()
    val spec = animSpecFor(mood)

    val phase: Float = if (active && spec.animate) {
        val transition = rememberInfiniteTransition(label = "lemonzOrb")
        val value by transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = spec.durationMs, easing = LinearEasing),
                repeatMode = if (spec.reverse) RepeatMode.Reverse else RepeatMode.Restart,
            ),
            label = "orbPhase",
        )
        value
    } else {
        0.5f
    }

    // 600 ms lemon wave when the chain height increases (one-shot).
    val wave = remember { Animatable(0f) }
    var lastHeight by remember { mutableStateOf(height) }
    LaunchedEffect(height, active) {
        if (height > lastHeight && active) {
            wave.snapTo(0f)
            wave.animateTo(1f, tween(durationMillis = MotionTokens.BLOCK_WAVE_MS, easing = LinearEasing))
        }
        lastHeight = height
        if (!active) wave.snapTo(0f)
    }

    // 220 ms one-shot error shake; skipped under reduced motion.
    val shake = remember { Animatable(0f) }
    var lastMood by remember { mutableStateOf(mood) }
    LaunchedEffect(mood, active) {
        if (mood == OrbMood.ERROR && lastMood != OrbMood.ERROR && active) {
            shake.snapTo(0f)
            shake.animateTo(1f, tween(durationMillis = MotionTokens.ERROR_SHAKE_MS, easing = LinearEasing))
        }
        lastMood = mood
        if (!active) shake.snapTo(0f)
    }

    val ringColor = when (mood) {
        OrbMood.LIVE, OrbMood.OK -> CitrusColors.Mint
        OrbMood.MINING -> CitrusColors.Lemon
        OrbMood.FINALIZING -> CitrusColors.Cyan
        OrbMood.SLEEPING, OrbMood.PAUSED, OrbMood.BOOTING -> CitrusColors.Violet
        OrbMood.DEPLOYING -> CitrusColors.Lemon
        OrbMood.WARN -> CitrusColors.Amber
        OrbMood.ERROR -> CitrusColors.Coral
        OrbMood.OFFLINE -> CitrusColors.TextLow
    }
    val coreColors = when (mood) {
        OrbMood.ERROR -> listOf(CitrusColors.LemonLight, CitrusColors.Coral, CitrusColors.Coral.copy(alpha = 0.65f))
        OrbMood.OFFLINE -> listOf(CitrusColors.TextLow, CitrusColors.TextDisabled, CitrusColors.Glass3)
        OrbMood.PAUSED -> listOf(CitrusColors.Violet, CitrusColors.Violet.copy(alpha = 0.6f), CitrusColors.Glass3)
        OrbMood.SLEEPING -> listOf(CitrusColors.Violet, CitrusColors.LemonDeep.copy(alpha = 0.5f), CitrusColors.Glass3)
        else -> listOf(CitrusColors.LemonLight, CitrusColors.Lemon, CitrusColors.LemonDeep)
    }
    val breath = when (mood) {
        OrbMood.MINING -> 1f + 0.08f * phase
        OrbMood.OK -> 1f + 0.03f * phase
        OrbMood.SLEEPING -> 0.96f + 0.06f * phase
        OrbMood.LIVE -> 1f + 0.025f * phase
        OrbMood.FINALIZING -> 1f + 0.04f * phase
        OrbMood.WARN -> 1f + 0.03f * phase
        else -> 1f
    }
    val rotationDeg = when (mood) {
        OrbMood.BOOTING, OrbMood.DEPLOYING -> phase * 360f
        OrbMood.SLEEPING -> phase * 45f
        else -> 0f
    }
    val description = orbContentDescription(mood)

    Canvas(
        modifier = modifier
            .size(size)
            .graphicsLayer {
                translationX = sin(shake.value * 6f * Math.PI.toFloat()) * 6f * (1f - shake.value)
            }
            .semantics { contentDescription = description },
    ) {
        val r = this.size.minDimension / 2f
        val c = Offset(this.size.width / 2f, this.size.height / 2f)
        val ringRadius = r * 0.92f
        val coreRadius = r * 0.52f * breath

        // 1) aura
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(ringColor.copy(alpha = 0.28f), Color.Transparent),
                center = c,
                radius = r * 1.05f,
            ),
            radius = r * 1.05f,
            center = c,
        )

        // 2) lemon core
        drawCircle(
            brush = Brush.radialGradient(
                colors = coreColors,
                center = Offset(c.x - coreRadius * 0.25f, c.y - coreRadius * 0.3f),
                radius = coreRadius * 1.6f,
            ),
            radius = coreRadius,
            center = c,
        )

        // 3) outer ring
        drawCircle(
            color = ringColor.copy(alpha = 0.85f),
            radius = ringRadius,
            center = c,
            style = Stroke(width = r * 0.045f),
        )

        // 3b) optional progress arc (deploy wizard progress / finality ring)
        val p = progress
        if (p != null && p > 0f) {
            drawArc(
                color = ringColor,
                startAngle = -90f,
                sweepAngle = 360f * p.coerceIn(0f, 1f),
                useCenter = false,
                topLeft = Offset(c.x - ringRadius, c.y - ringRadius),
                size = Size(ringRadius * 2f, ringRadius * 2f),
                style = Stroke(width = r * 0.09f, cap = StrokeCap.Round),
            )
        }

        // 4) two decorative eclipse-leaf arcs that rotate with the mood
        rotate(degrees = rotationDeg, pivot = c) {
            val leafR = ringRadius * 0.68f
            drawArc(
                color = CitrusColors.Lemon.copy(alpha = 0.85f),
                startAngle = 200f,
                sweepAngle = 120f,
                useCenter = false,
                topLeft = Offset(c.x - leafR, c.y - leafR),
                size = Size(leafR * 2f, leafR * 2f),
                style = Stroke(width = r * 0.055f, cap = StrokeCap.Round),
            )
            drawArc(
                color = ringColor.copy(alpha = 0.7f),
                startAngle = 20f,
                sweepAngle = 120f,
                useCenter = false,
                topLeft = Offset(c.x - leafR, c.y - leafR),
                size = Size(leafR * 2f, leafR * 2f),
                style = Stroke(width = r * 0.055f, cap = StrokeCap.Round),
            )
        }

        // 5) three orbiting particles (no orbit when offline)
        if (mood != OrbMood.OFFLINE) {
            val orbitAngle = phase * 360f
            for (i in 0 until 3) {
                val a = Math.toRadians((orbitAngle + i * 120f).toDouble()).toFloat()
                val pr = ringRadius * (1.04f + 0.03f * i)
                drawCircle(
                    color = if (i % 2 == 0) CitrusColors.Lemon else CitrusColors.Mint,
                    radius = r * 0.035f,
                    center = Offset(c.x + cos(a) * pr, c.y + sin(a) * pr),
                )
            }
        }

        // 6) block wave — expanding lemon ring, 600 ms one-shot
        val w = wave.value
        if (w > 0f && w < 1f) {
            drawCircle(
                color = CitrusColors.Lemon.copy(alpha = (1f - w) * 0.55f),
                radius = ringRadius * (1f + 0.35f * w),
                center = c,
                style = Stroke(width = r * 0.035f * (1f - w) + 1f),
            )
        }
    }
}

private fun orbContentDescription(mood: OrbMood): String = when (mood) {
    OrbMood.BOOTING -> "هستهٔ زنجیره — در حال راه‌اندازی"
    OrbMood.DEPLOYING -> "هستهٔ زنجیره — در حال استقرار"
    OrbMood.LIVE -> "هستهٔ زنجیره — زنده"
    OrbMood.MINING -> "هستهٔ زنجیره — در حال ماین"
    OrbMood.FINALIZING -> "هستهٔ زنجیره — نهایی‌سازی"
    OrbMood.SLEEPING -> "هستهٔ زنجیره — خوابیده"
    OrbMood.PAUSED -> "هستهٔ زنجیره — متوقف"
    OrbMood.OK -> "هستهٔ زنجیره — سالم"
    OrbMood.WARN -> "هستهٔ زنجیره — هشدار"
    OrbMood.ERROR -> "هستهٔ زنجیره — خطا"
    OrbMood.OFFLINE -> "هستهٔ زنجیره — آفلاین"
}
