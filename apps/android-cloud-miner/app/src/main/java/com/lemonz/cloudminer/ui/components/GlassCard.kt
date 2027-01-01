package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * The Citrus Glass Dark card: `#14171D` at 82% opacity, 1 dp white-8% hairline border,
 * 24 dp corners (blueprint §3.1 / §3.5). No heavy blur/shadow — safe inside scrolling
 * lists (`@sucuk #864`).
 *
 * @param accent optional tone for the border (e.g. Lemon/Mint/Coral highlights).
 * @param onClick when set the card becomes a single clickable target with `Role.Button`.
 */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    accent: Color? = null,
    onClick: (() -> Unit)? = null,
    contentPadding: PaddingValues = PaddingValues(16.dp),
    content: @Composable ColumnScope.() -> Unit,
) {
    val shape = CitrusShapes.card
    val borderColor = accent?.copy(alpha = 0.45f) ?: CitrusColors.Hairline
    val clickModifier = if (onClick != null) {
        Modifier
            .clip(shape)
            .clickable(role = Role.Button, onClick = onClick)
    } else {
        Modifier
    }
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .then(clickModifier),
        shape = shape,
        color = CitrusColors.Glass,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Column(
            modifier = Modifier.padding(contentPadding),
            content = content,
        )
    }
}
