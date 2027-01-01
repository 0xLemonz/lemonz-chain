package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * Calm inline notice (blueprint §3.5 `InlineNotice`): tinted glass strip with an optional
 * emoji/icon, title, body and action slot. Used for monitor banners, offline notices,
 * registry hints and confirmations — never a bright red full-screen alarm.
 */
@Composable
fun InlineNotice(
    title: String,
    body: String,
    tone: Color,
    modifier: Modifier = Modifier,
    icon: String? = null,
    action: (@Composable () -> Unit)? = null,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = tone.copy(alpha = 0.10f),
        border = BorderStroke(1.dp, tone.copy(alpha = 0.42f)),
    ) {
        Column(Modifier.fillMaxWidth().padding(14.dp)) {
            Row {
                if (!icon.isNullOrBlank()) {
                    Text(
                        text = icon,
                        style = MaterialTheme.typography.titleSmall,
                        color = tone,
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Column(Modifier.weight(1f)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        color = tone,
                        maxLines = 3,
                    )
                    if (body.isNotBlank()) {
                        Spacer(Modifier.width(2.dp))
                        Text(
                            text = body,
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextMid,
                        )
                    }
                }
            }
            if (action != null) {
                Spacer(Modifier.width(4.dp))
                BoxedAction { action() }
            }
        }
    }
}

@Composable
private fun BoxedAction(action: @Composable () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth().padding(top = 6.dp)) {
        action()
    }
}
