package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

enum class GlowButtonVariant { PRIMARY, SECONDARY, GHOST, DANGER }

/**
 * The Citrus Glass Dark action button (blueprint §3.5): 52 dp minimum height, primary
 * LemonFlow gradient, glass secondary, coral danger, optional loading spinner and an
 * optional small LTR English hint line under the Persian label.
 */
@Composable
fun GlowButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    variant: GlowButtonVariant = GlowButtonVariant.PRIMARY,
    enabled: Boolean = true,
    loading: Boolean = false,
    enHint: String? = null,
    icon: ImageVector? = null,
) {
    val shape = CitrusShapes.pill
    val containerModifier = when (variant) {
        GlowButtonVariant.PRIMARY -> Modifier.background(Brush.linearGradient(CitrusColors.LemonFlow), shape)
        GlowButtonVariant.DANGER -> Modifier.background(Brush.linearGradient(CitrusColors.CoralEmber), shape)
        GlowButtonVariant.SECONDARY -> Modifier
            .background(CitrusColors.Glass2, shape)
            .border(1.dp, CitrusColors.HairlineStrong, shape)
        GlowButtonVariant.GHOST -> Modifier
    }
    val contentColor: Color = when (variant) {
        GlowButtonVariant.PRIMARY, GlowButtonVariant.DANGER -> CitrusColors.OnLemon
        GlowButtonVariant.SECONDARY -> CitrusColors.TextHi
        GlowButtonVariant.GHOST -> CitrusColors.Lemon
    }
    val contentAlpha = if (enabled && !loading) 1f else 0.45f
    Box(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .graphicsLayer { this.alpha = contentAlpha }
            .clip(shape)
            .then(containerModifier)
            .clickable(enabled = enabled && !loading, role = Role.Button, onClick = onClick)
            .padding(horizontal = 18.dp, vertical = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (loading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    color = contentColor,
                    strokeWidth = 2.dp,
                )
                Spacer(Modifier.width(8.dp))
            } else if (icon != null) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = contentColor,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = text,
                    style = MaterialTheme.typography.titleSmall,
                    color = contentColor,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    textAlign = TextAlign.Center,
                )
                if (!enHint.isNullOrBlank()) {
                    Text(
                        text = enHint,
                        style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                        color = contentColor.copy(alpha = 0.8f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
