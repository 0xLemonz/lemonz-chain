package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import com.lemonz.cloudminer.ui.motion.MotionTokens
import com.lemonz.cloudminer.ui.motion.rememberActiveVisuals
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Soft loading skeleton (blueprint §3.5): a slow 1.4 s shimmer over `Glass2`.
 * Under reduced motion or while paused it is a static skeleton (no infinite animation).
 */
@Composable
fun ShimmerBox(
    modifier: Modifier = Modifier,
    shape: Shape = CitrusShapes.tile,
) {
    val active = rememberActiveVisuals()
    val progress: Float = if (active) {
        val transition = rememberInfiniteTransition(label = "shimmer")
        val p by transition.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = MotionTokens.SHIMMER_MS, easing = LinearEasing),
                repeatMode = RepeatMode.Restart,
            ),
            label = "shimmerProgress",
        )
        p
    } else {
        0.5f
    }
    Box(
        modifier = modifier
            .clip(shape)
            .drawBehind {
                drawRect(color = CitrusColors.Glass2)
                if (active && size.width > 0f) {
                    val w = size.width
                    val x = -w + progress * (3f * w)
                    drawRect(
                        brush = Brush.linearGradient(
                            colors = listOf(Color.Transparent, Color.White.copy(alpha = 0.07f), Color.Transparent),
                            start = Offset(x, 0f),
                            end = Offset(x + w, size.height),
                        ),
                    )
                }
            },
    )
}
