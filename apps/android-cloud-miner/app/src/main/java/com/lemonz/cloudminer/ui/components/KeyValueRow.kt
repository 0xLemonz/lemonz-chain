package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.needsStackedValue
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Central label/value row — the A-03 fix (blueprint §2.4 / §3.5), upgraded in Phase 21E.
 *
 * The old `DotRow` was a bare SpaceBetween row without `fillMaxWidth()`, `weight` or an
 * LTR isolate, so label and value glued together in RTL («0 LECAccrued», «yespins match»,
 * «trueok»). This layout is now the single implementation:
 *
 *  - **compact row** (short values): `fillMaxWidth()` + `label.weight(1f)` + `Spacer(12.dp)`
 *    + [TechValue] (LTR isolate, Monospace, tnum, `TextAlign.End`). The value never takes
 *    more than its own width, so the label keeps its whole text.
 *  - **stacked row** (wide values — URLs, 64-char hashes, long tokens/text; see
 *    [needsStackedValue], or forced with `stacked = true`): the label sits on its own
 *    full-width line and the complete LTR value goes below (`maxLines = 2`,
 *    `TextAlign.Start`). This is the Phase 21E fix for the deployment card where a long
 *    URL/hash squeezed «Node URL» into «Nod / e …» and wrapped `https://` onto a line of
 *    its own. The label is never broken or ellipsized.
 *
 * When [copyable] is true the value becomes a tappable copy target (copies [copyValue] or
 * the displayed value) with a small copy icon — used for hashes, URLs and addresses.
 *
 * `DotRow` in `Common.kt` delegates here so every legacy call site is fixed at once;
 * new screens must use [KeyValueRow] (alias [DetailRow]) instead of raw label/value rows.
 */
@Composable
fun KeyValueRow(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    valueColor: Color = CitrusColors.TextHi,
    unit: String? = null,
    emphasis: Boolean = false,
    copyable: Boolean = false,
    copyValue: String? = null,
    stacked: Boolean? = null,
) {
    val resolvedColor = if (emphasis) CitrusColors.Lemon else valueColor
    val useStacked = stacked ?: needsStackedValue(value)
    if (useStacked) {
        Column(
            modifier = modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = label,
                modifier = Modifier.fillMaxWidth(),
                style = MaterialTheme.typography.bodyMedium,
                color = CitrusColors.TextLow,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            if (copyable) {
                val context = LocalContext.current
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(CitrusShapes.chip)
                        .clickable(role = Role.Button) {
                            copyPlainText(context, label, copyValue ?: value)
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    TechValue(
                        value = value,
                        unit = unit,
                        color = resolvedColor,
                        modifier = Modifier.weight(1f),
                        textAlign = TextAlign.Start,
                        maxLines = 2,
                    )
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        imageVector = Icons.Filled.ContentCopy,
                        contentDescription = "کپی",
                        tint = CitrusColors.Lemon,
                        modifier = Modifier.size(14.dp),
                    )
                }
            } else {
                TechValue(
                    value = value,
                    unit = unit,
                    color = resolvedColor,
                    modifier = Modifier.fillMaxWidth(),
                    textAlign = TextAlign.Start,
                    maxLines = 2,
                )
            }
        }
    } else {
        Row(
            modifier = modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodyMedium,
                color = CitrusColors.TextLow,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.width(12.dp))
            if (copyable) {
                val context = LocalContext.current
                Row(
                    modifier = Modifier
                        .clip(CitrusShapes.chip)
                        .clickable(role = Role.Button) {
                            copyPlainText(context, label, copyValue ?: value)
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    TechValue(
                        value = value,
                        unit = unit,
                        color = resolvedColor,
                        textAlign = TextAlign.End,
                        maxLines = 2,
                    )
                    Spacer(Modifier.width(6.dp))
                    Icon(
                        imageVector = Icons.Filled.ContentCopy,
                        contentDescription = "کپی",
                        tint = CitrusColors.Lemon,
                        modifier = Modifier.size(14.dp),
                    )
                }
            } else {
                TechValue(
                    value = value,
                    unit = unit,
                    color = resolvedColor,
                    textAlign = TextAlign.End,
                    maxLines = 2,
                )
            }
        }
    }
}

/** Blueprint alias — same implementation, used by newer screens. */
@Composable
fun DetailRow(
    label: String,
    value: String,
    valueColor: Color = CitrusColors.TextHi,
    modifier: Modifier = Modifier,
    unit: String? = null,
    emphasis: Boolean = false,
    copyable: Boolean = false,
    copyValue: String? = null,
) {
    KeyValueRow(
        label = label,
        value = value,
        modifier = modifier,
        valueColor = valueColor,
        unit = unit,
        emphasis = emphasis,
        copyable = copyable,
        copyValue = copyValue,
    )
}
