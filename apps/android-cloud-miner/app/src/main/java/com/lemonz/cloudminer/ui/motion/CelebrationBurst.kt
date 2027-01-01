package com.lemonz.cloudminer.ui.motion

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import com.lemonz.cloudminer.ui.theme.CitrusColors
import kotlin.math.cos
import kotlin.math.sin

/**
 * One-shot celebration burst (lemon/mint particles, 900 ms) for a newly mined block or a
 * green deployment (blueprint §3.5 `ConfettiBurst` / §3.7).
 *
 * - Skipped entirely under reduced motion or while not RESUMED
 *   ([rememberActiveVisuals]); draws nothing when idle.
 * - 8 s cooldown so repeated 30 s/10 s polls cannot re-trigger it.
 * - At most [MotionTokens.MAX_PARTICLES] (20) deterministic particles; the animation
 *   value is read only inside the draw lambda (no recomposition per frame).
 *
 * Callers trigger it by changing [triggerKey] (e.g. the new block `height` or the deploy
 * completion counter). Haptics stay at the call site.
 */
@Composable
fun CelebrationBurst(
    triggerKey: Any?,
    modifier: Modifier = Modifier,
    colors: List<Color> = listOf(CitrusColors.Lemon, CitrusColors.Mint),
    count: Int = MotionTokens.MAX_PARTICLES,
) {
    val active = rememberActiveVisuals()
    val progress = remember { Animatable(0f) }
    var lastTrigger by remember { mutableStateOf(triggerKey) }
    var lastBurstAtMs by remember { mutableLongStateOf(0L) }

    LaunchedEffect(triggerKey, active) {
        if (triggerKey != lastTrigger) {
            lastTrigger = triggerKey
            val now = System.currentTimeMillis()
            if (active && now - lastBurstAtMs >= MotionTokens.CELEBRATE_COOLDOWN_MS) {
                lastBurstAtMs = now
                progress.snapTo(0f)
                progress.animateTo(
                    targetValue = 1f,
                    animationSpec = tween(durationMillis = MotionTokens.CELEBRATE_MS, easing = FastOutSlowInEasing),
                )
                progress.snapTo(0f)
            }
        }
    }

    Canvas(modifier = modifier.fillMaxSize()) {
        val p = progress.value
        if (p <= 0f || p >= 1f) return@Canvas
        val maxCount = count.coerceIn(0, MotionTokens.MAX_PARTICLES)
        if (maxCount == 0 || colors.isEmpty()) return@Canvas
        val center = Offset(size.width / 2f, size.height / 2f)
        val maxRadius = size.minDimension * 0.55f
        for (i in 0 until maxCount) {
            val seed = (i + 1) * 12.9898f
            val angle = (i.toFloat() / maxCount.toFloat()) * 6.2831855f + sin(seed) * 0.9f
            val jitter = 0.55f + 0.45f * (sin(seed * 1.7f) * 0.5f + 0.5f)
            val distance = maxRadius * jitter * p
            val pos = Offset(center.x + cos(angle) * distance, center.y + sin(angle) * distance)
            val alpha = (1f - p).coerceIn(0f, 1f)
            val radius = (size.minDimension * 0.018f) * (1f - p * 0.5f)
            drawCircle(
                color = colors[i % colors.size].copy(alpha = alpha),
                radius = radius.coerceAtLeast(1f),
                center = pos,
            )
        }
    }
}
