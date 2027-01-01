package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.clearAndSetSemantics
import com.lemonz.cloudminer.ui.motion.MotionTokens
import com.lemonz.cloudminer.ui.motion.rememberActiveVisuals
import com.lemonz.cloudminer.ui.theme.CitrusColors
import kotlin.math.sin

/**
 * Purely decorative Citrus Glass Dark backdrop (blueprint §3.5): two soft radial auras
 * (lemon top-end, mint bottom-start) + 36 deterministic stars with an optional slow
 * twinkle. No bitmap, no blur modifier, no per-frame recomposition.
 *
 * The twinkle only runs while [rememberActiveVisuals] is true (RESUMED and motion not
 * reduced); otherwise it draws one static frame (twinklePhase = 0.5).
 */
@Composable
fun NebulaBackdrop(modifier: Modifier = Modifier) {
    val active = rememberActiveVisuals()
    val twinklePhase: Float = if (active) {
        val transition = rememberInfiniteTransition(label = "nebulaTwinkle")
        val value by transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = MotionTokens.ORB_BREATH_MS, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "nebulaTwinklePhase",
        )
        value
    } else {
        0.5f
    }

    Canvas(modifier = modifier.clearAndSetSemantics { }) {
        // 1) lemon aura, top-end
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(CitrusColors.Lemon.copy(alpha = 0.10f), Color.Transparent),
                center = Offset(size.width * 0.90f, size.height * 0.04f),
                radius = size.maxDimension * 0.75f,
            ),
        )
        // 2) mint aura, bottom-start
        drawRect(
            brush = Brush.radialGradient(
                colors = listOf(CitrusColors.Mint.copy(alpha = 0.06f), Color.Transparent),
                center = Offset(size.width * 0.05f, size.height * 0.88f),
                radius = size.maxDimension * 0.70f,
            ),
        )
        // 3) 36 deterministic stars (golden-angle-ish seeded positions, no Random)
        for (i in 0 until 36) {
            val seed = (i + 1) * 12.9898f
            val fx = sin(seed) * 0.5f + 0.5f
            val fy = sin(seed * 1.7f + 0.6f) * 0.5f + 0.5f
            val wave = sin(twinklePhase * 6.2831855f + seed)
            val alpha = (0.10f + 0.10f * wave).coerceIn(0.04f, 0.22f)
            drawCircle(
                color = Color.White.copy(alpha = alpha),
                radius = 1.0f + (i % 3) * 0.45f,
                center = Offset(fx * size.width, fy * size.height),
            )
        }
    }
}
