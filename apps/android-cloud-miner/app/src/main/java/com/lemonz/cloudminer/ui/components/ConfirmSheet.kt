package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * Two-step confirmation bottom sheet (blueprint §3.5 `ConfirmSheet`) used by every
 * destructive action: `Wipe deploy token now`, `Clear Clipboard`, `Revoke & Wipe`,
 * `Delete deployment` and the Classic Pool Mode opt-in.
 *
 * The confirm button stays disabled until the acknowledgement checkbox is ticked and,
 * when [requireWord] is set, the exact word is typed. Back / scrim tap dismisses.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConfirmSheet(
    title: String,
    body: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    danger: Boolean = false,
    requireAck: Boolean = true,
    ackText: String = "می‌دانم این کار برگشت‌پذیر نیست",
    requireWord: String? = null,
) {
    var ack by remember { mutableStateOf(!requireAck) }
    var typedWord by remember { mutableStateOf("") }
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val wordOk = requireWord == null || typedWord.trim().equals(requireWord, ignoreCase = true)
    val canConfirm = ack && wordOk
    val accent = if (danger) CitrusColors.Coral else CitrusColors.Lemon

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = CitrusColors.Glass2,
        contentColor = CitrusColors.TextHi,
    ) {
        Column(
            modifier = modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                color = accent,
            )
            Text(
                text = body,
                style = MaterialTheme.typography.bodyMedium,
                color = CitrusColors.TextMid,
            )
            if (requireWord != null) {
                Text(
                    text = "برای تأیید، عبارت زیر را دقیقاً تایپ کنید:",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
                TechValue(value = requireWord, color = CitrusColors.Lemon, style = MaterialTheme.typography.titleSmall, textAlign = androidx.compose.ui.text.style.TextAlign.Start, maxLines = 1)
                OutlinedTextField(
                    value = typedWord,
                    onValueChange = { typedWord = it.take(32) },
                    singleLine = true,
                    label = { Text("عبارت تأیید") },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            if (requireAck) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(value = ack, role = Role.Checkbox) { ack = !ack }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = ack, onCheckedChange = null)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = ackText,
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                GlowButton(
                    text = "انصراف",
                    onClick = onDismiss,
                    modifier = Modifier.weight(1f),
                    variant = GlowButtonVariant.SECONDARY,
                )
                GlowButton(
                    text = confirmLabel,
                    onClick = {
                        if (canConfirm) {
                            onConfirm()
                        }
                    },
                    enabled = canConfirm,
                    modifier = Modifier.weight(1f),
                    variant = if (danger) GlowButtonVariant.DANGER else GlowButtonVariant.PRIMARY,
                )
            }
        }
    }
}
