package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.motion.Springs
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.TechMetricStyle

/**
 * Finality progress ring (blueprint §3.5 `FinalityRing`): `finalized / height` as a mint
 * arc on a Glass3 track, with the numeric ratio in the centre (monospace + tnum).
 * Static under reduced motion (no infinite animation); the value animates with
 * [Springs.value] only when it changes.
 */
@Composable
fun FinalityRing(
    finalized: Long,
    height: Long,
    modifier: Modifier = Modifier,
    size: Dp = 124.dp,
    accent: androidx.compose.ui.graphics.Color = CitrusColors.Mint,
) {
    val target = if (height > 0L) (finalized.toFloat() / height.toFloat()).coerceIn(0f, 1f) else 0f
    val progress by animateFloatAsState(
        targetValue = target,
        animationSpec = Springs.value,
        label = "finalityRingProgress",
    )
    Box(modifier = modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val strokeWidth = this.size.minDimension * 0.09f
            val radius = this.size.minDimension / 2f - strokeWidth
            val center = Offset(this.size.width / 2f, this.size.height / 2f)
            drawCircle(
                color = CitrusColors.Glass3,
                radius = radius,
                center = center,
                style = Stroke(strokeWidth),
            )
            drawArc(
                color = accent,
                startAngle = -90f,
                sweepAngle = 360f * progress,
                useCenter = false,
                topLeft = Offset(center.x - radius, center.y - radius),
                size = Size(radius * 2f, radius * 2f),
                style = Stroke(strokeWidth, cap = StrokeCap.Round),
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            TechValue(
                value = "$finalized / $height",
                color = accent,
                style = TechMetricStyle,
                textAlign = TextAlign.Center,
                maxLines = 1,
            )
            Text(
                text = "نهایی‌شده",
                style = MaterialTheme.typography.labelLarge,
                color = CitrusColors.TextLow,
            )
        }
    }
}
