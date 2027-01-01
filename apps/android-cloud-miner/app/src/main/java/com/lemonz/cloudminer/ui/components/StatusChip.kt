package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.motion.MotionTokens
import com.lemonz.cloudminer.ui.motion.rememberActiveVisuals
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Status chip with an explicit dot (+ optional icon) AND text — status is never conveyed
 * by colour alone (accessibility, blueprint §3.2). The optional [pulsing] dot only
 * animates while the screen is RESUMED and motion is not reduced ([rememberActiveVisuals]).
 */
@Composable
fun StatusChip(
    text: String,
    tone: Color,
    modifier: Modifier = Modifier,
    icon: String? = null,
    pulsing: Boolean = false,
) {
    val active = rememberActiveVisuals()
    val pulseAlpha: Float = if (pulsing && active) {
        val transition = rememberInfiniteTransition(label = "statusChipPulse")
        val alpha by transition.animateFloat(
            initialValue = 0.45f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = MotionTokens.ORB_HEARTBEAT_MS, easing = LinearEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "statusChipDot",
        )
        alpha
    } else {
        1f
    }
    Surface(
        modifier = modifier,
        shape = CitrusShapes.chip,
        color = tone.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, tone.copy(alpha = 0.35f + 0.25f * pulseAlpha)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "\u25CF",
                style = MaterialTheme.typography.labelMedium,
                color = tone.copy(alpha = pulseAlpha),
            )
            if (!icon.isNullOrBlank()) {
                Spacer(Modifier.width(4.dp))
                Text(text = icon, style = MaterialTheme.typography.labelLarge, color = tone)
            }
            Spacer(Modifier.width(6.dp))
            Text(
                text = text,
                style = MaterialTheme.typography.labelLarge,
                color = tone,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
