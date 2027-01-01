package com.lemonz.cloudminer.ui.components

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import com.lemonz.cloudminer.core.techValue
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.TechTextStyle

/**
 * A single technical token (hash, address, URL, error code, number + Latin unit),
 * rendered exactly as the blueprint §2.4 requires:
 *
 *  - the value (plus optional unit and ellipsis) is wrapped in ONE Unicode LTR isolate
 *    `\u2066 … \u2069` via [techValue] — dangerous bidi controls in untrusted input are
 *    stripped BEFORE the isolate (ZWNJ is preserved);
 *  - `TextStyle.textDirection = TextDirection.Ltr` so the paragraph is LTR inside an RTL
 *    app;
 *  - `FontFamily.Monospace` + `fontFeatureSettings = "tnum"` so digits never jitter;
 *  - `TextAlign.End` (the value column edge) with ellipsis after one/two lines.
 */
@Composable
fun TechValue(
    value: String,
    modifier: Modifier = Modifier,
    unit: String? = null,
    color: Color = CitrusColors.TextHi,
    textAlign: TextAlign = TextAlign.End,
    maxLines: Int = 1,
    style: TextStyle = TechTextStyle,
    ellipsis: Boolean = false,
) {
    val effectiveStyle = style.copy(
        fontFamily = FontFamily.Monospace,
        fontFeatureSettings = "tnum",
        textDirection = TextDirection.Ltr,
        textAlign = textAlign,
    )
    Text(
        text = techValue(value, unit, ellipsis = ellipsis),
        modifier = modifier,
        color = color,
        style = effectiveStyle,
        maxLines = maxLines,
        overflow = TextOverflow.Ellipsis,
        softWrap = maxLines > 1,
    )
}
