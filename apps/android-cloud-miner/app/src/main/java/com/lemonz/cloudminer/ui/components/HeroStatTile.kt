package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.TechMetricStyle

/**
 * Bento metric tile for the Home / My Cloud Hero rows (blueprint §3.5 `MetricTile`).
 * The number is always a [TechValue] (LTR isolate + monospace + tabular numerals);
 * `supporting` carries a short secondary caption.
 */
@Composable
fun HeroStatTile(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    unit: String? = null,
    supporting: String? = null,
    tone: Color = CitrusColors.TextHi,
    icon: String? = null,
) {
    GlassCard(modifier = modifier, contentPadding = PaddingValues(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (!icon.isNullOrBlank()) {
                Text(icon, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.width(6.dp))
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = CitrusColors.TextLow,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.height(8.dp))
        TechValue(
            value = value,
            unit = unit,
            color = tone,
            style = TechMetricStyle,
            maxLines = 1,
        )
        if (!supporting.isNullOrBlank()) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = supporting,
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextMid,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}
