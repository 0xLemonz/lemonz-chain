package com.lemonz.cloudminer.feature.payouts

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.LecFormat
import com.lemonz.cloudminer.core.PAYOUT_STATE_FINALIZED_QC
import com.lemonz.cloudminer.core.PAYOUT_STATE_POW_UNFINALIZED
import com.lemonz.cloudminer.core.PayoutRecord
import com.lemonz.cloudminer.core.isolateLtrDisplay
import com.lemonz.cloudminer.core.stripDangerousBidi
import com.lemonz.cloudminer.feature.dashboard.MinerUiState
import com.lemonz.cloudminer.feature.dashboard.maskAddress
import com.lemonz.cloudminer.ui.components.Banner
import com.lemonz.cloudminer.ui.components.DotRow
import com.lemonz.cloudminer.ui.components.LecCard
import com.lemonz.cloudminer.ui.components.StatusPill
import com.lemonz.cloudminer.ui.theme.LecColors

@Composable
fun PayoutsScreen(
    state: MinerUiState,
    onChangeAddress: (String) -> Unit,
    onCancelAddressChange: () -> Unit,
    onRefresh: () -> Unit,
) {
    var newAddress by rememberSaveable { mutableStateOf("") }
    val status = state.status
    val device = status?.device

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(4.dp))
        Text("Shielded payouts", style = MaterialTheme.typography.headlineSmall)
        Text(
            "Payouts are zk-shielded to zu… addresses only, batched up to 8 actions per ActionBundle tx (ZIP-317 fee).",
            style = MaterialTheme.typography.bodySmall,
            color = LecColors.TextTertiary,
        )

        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Your payout address", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                DotRow("Current (effective)", device?.payoutAddress?.let { maskAddress(it) } ?: "—")
                DotRow("Registered", device?.payoutAddress?.let { maskAddress(it) } ?: "—")
                DotRow("Pending change", device?.pendingAddressChange?.newAddress?.let { maskAddress(it) } ?: "none", LecColors.Warning)
                device?.pendingAddressChange?.let {
                    DotRow("Pending effective at", it.effectiveAt.toString(), LecColors.Warning)
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "Changing the payout address starts a 24 h cooldown; until then the old address stays effective.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.TextTertiary,
                )
                if (device?.pendingAddressChange == null) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = newAddress,
                        onValueChange = { newAddress = stripDangerousBidi(it) },
                        label = { Text("New zu… address") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        isError = state.errorCode == "E-0401" || state.errorCode == "E-0804",
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = { onChangeAddress(newAddress.trim()) },
                        enabled = !state.busy && newAddress.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(containerColor = LecColors.Accent, contentColor = LecColors.OnAccent),
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Schedule address change (24 h cooldown)") }
                } else {
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onCancelAddressChange,
                        enabled = !state.busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Cancel pending change") }
                }
                if (state.errorCode != null) {
                    Spacer(Modifier.height(8.dp))
                    Banner(title = "Error ${state.errorCode}", body = state.errorMessage ?: "", color = LecColors.Warning)
                }
            }
        }

        state.lastFlush?.let { flush ->
            LecCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("Last batch flush", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    DotRow("Payout ID", isolateLtrDisplay(flush.payoutId.take(16) + "…"))
                    DotRow("TxID", isolateLtrDisplay(flush.txid.take(16) + "…"))
                    DotRow("Total / fee", "${LecFormat.lec(flush.totalLem)} / ${LecFormat.lec(flush.feeLem)}")
                    DotRow("Actions (padded)", "${flush.actionCount}")
                    flush.receipts.forEach { r ->
                        DotRow("Receipt · ${r.payoutAddress.take(10)}…${r.payoutAddress.takeLast(6)}", LecFormat.lec(r.amountLem))
                        DotRow("Pool signature", r.poolSignature.take(20) + "…")
                    }
                }
            }
        }

        Text("Payout history", style = MaterialTheme.typography.titleMedium)
        if (status?.payouts.isNullOrEmpty()) {
            Text("No payouts yet.", style = MaterialTheme.typography.bodySmall, color = LecColors.TextTertiary)
        }
        status?.payouts?.sortedByDescending { it.payoutId }?.forEach { p -> PayoutCard(p) }

        OutlinedButton(onClick = onRefresh, modifier = Modifier.fillMaxWidth()) { Text("Refresh") }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun PayoutCard(p: PayoutRecord) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Payout ${p.payoutId.take(12)}…", style = MaterialTheme.typography.titleMedium)
                StatusPill(
                    p.state,
                    when (p.state) {
                        PAYOUT_STATE_FINALIZED_QC -> LecColors.Success
                        PAYOUT_STATE_POW_UNFINALIZED -> LecColors.Warning
                        else -> LecColors.Info
                    },
                )
            }
            Spacer(Modifier.height(8.dp))
            DotRow("Amount", LecFormat.lec(p.totalLem))
            DotRow("Fee", LecFormat.lec(p.feeLem))
            DotRow("Actions", p.actionCount.toString())
            DotRow("Confirmations", p.confirmations.toString())
            DotRow("Finalized height", p.finalizedHeight?.toString() ?: "not yet (POW_UNFINALIZED)")
            DotRow("TxID", isolateLtrDisplay(p.txid.take(16) + "…" + p.txid.takeLast(6)))
            p.lines.forEach { line ->
                DotRow("→ ${isolateLtrDisplay(line.zuAddress.take(8) + "…" + line.zuAddress.takeLast(6))}", LecFormat.lec(line.amountLem))
            }
        }
    }
}
