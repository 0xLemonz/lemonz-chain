package com.lemonz.cloudminer.feature.leases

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
import com.lemonz.cloudminer.core.Lease
import com.lemonz.cloudminer.core.LeaseState
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.feature.dashboard.MinerUiState
import com.lemonz.cloudminer.ui.components.Banner
import com.lemonz.cloudminer.ui.components.DotRow
import com.lemonz.cloudminer.ui.components.LecCard
import com.lemonz.cloudminer.ui.components.StatTile
import com.lemonz.cloudminer.ui.components.StatusPill
import com.lemonz.cloudminer.ui.theme.LecColors

@Composable
fun LeasesScreen(
    state: MinerUiState,
    onStartLease: (String, Long, Long, Int) -> Unit,
    onStopLease: () -> Unit,
    onRefresh: () -> Unit,
) {
    val status = state.status
    var poolId by rememberSaveable { mutableStateOf("pool-eu-1") }
    var hpsText by rememberSaveable { mutableStateOf("100000000000") }
    var epochsText by rememberSaveable { mutableStateOf("2") }
    var feeBpsText by rememberSaveable { mutableStateOf((status?.poolFeeBps ?: 200).toString()) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(4.dp))
        Text("Cloud worker leases", style = MaterialTheme.typography.headlineSmall)
        Text(
            "A lease allocates real pool workers (cloud mining). Nothing is hashed on this phone.",
            style = MaterialTheme.typography.bodySmall,
            color = LecColors.TextTertiary,
        )

        if (status != null) {
            LecCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("Pool", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        StatTile("Workers busy", "${status.workersBusy}/${status.workersTotal}", modifier = Modifier.weight(1f))
                        StatTile("Pool hashrate", LecFormat.hps(status.poolHps), modifier = Modifier.weight(1f))
                    }
                    Spacer(Modifier.height(8.dp))
                    DotRow("Pool fee (max 500 bps)", "${status.poolFeeBps} bps")
                    DotRow("Min payout", LecFormat.lec(status.minPayoutLem))
                    DotRow("Height / epoch", "${status.height} / ${status.epoch}")
                    DotRow("Share verify avg", "${status.shareVerifyAvgMicros} µs")
                    DotRow("Active leases", status.activeLeases.toString())
                }
            }
        }

        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Request a lease", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(value = poolId, onValueChange = { poolId = sanitizeLabel(it, 64) }, label = { Text("worker_pool_id") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = hpsText, onValueChange = { hpsText = it.filter { c -> c.isDigit() } }, label = { Text("requested_hps (H/s)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = epochsText, onValueChange = { epochsText = it.filter { c -> c.isDigit() } }, label = { Text("duration_epochs") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = feeBpsText, onValueChange = { feeBpsText = it.filter { c -> c.isDigit() } }, label = { Text("ack_pool_fee_bps") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                Button(
                    onClick = {
                        onStartLease(
                            poolId.trim(),
                            hpsText.toLongOrNull() ?: 0L,
                            epochsText.toLongOrNull() ?: 0L,
                            feeBpsText.toIntOrNull() ?: -1,
                        )
                    },
                    enabled = !state.busy && (state.leaseState == LeaseState.READY || state.leaseState == LeaseState.LEASE_STOPPED),
                    colors = ButtonDefaults.buttonColors(containerColor = LecColors.Accent, contentColor = LecColors.OnAccent),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Request lease") }
                if (state.errorCode != null) {
                    Banner(title = "Error ${state.errorCode}", body = state.errorMessage ?: "", color = LecColors.Warning)
                }
            }
        }

        val lease = state.activeLease
        if (lease != null) {
            LeaseCard(lease)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onRefresh, modifier = Modifier.weight(1f)) { Text("Heartbeat / refresh") }
                OutlinedButton(
                    onClick = onStopLease,
                    enabled = !state.busy && lease.isLive,
                    modifier = Modifier.weight(1f),
                ) { Text("Stop lease") }
            }
        }

        val all = status?.device?.leases.orEmpty()
        if (all.size > 1) {
            Text("Lease history", style = MaterialTheme.typography.titleMedium)
            all.forEach { l -> LeaseCard(l) }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun LeaseCard(lease: Lease) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text("Lease ${lease.leaseId.take(16)}…", style = MaterialTheme.typography.titleMedium)
                StatusPill(
                    lease.status,
                    when (lease.status) {
                        "ACTIVE" -> LecColors.Success
                        "DEGRADED" -> LecColors.Warning
                        else -> LecColors.TextSecondary
                    },
                )
            }
            Spacer(Modifier.height(8.dp))
            DotRow("Pool", sanitizeLabel(lease.workerPoolId, 64))
            DotRow("Workers allocated", lease.allocatedWorkers.size.toString())
            DotRow("Requested / nominal", "${LecFormat.hps(lease.requestedHps)} → ${LecFormat.hps(lease.nominalHps)}")
            DotRow("Effective (5 min)", LecFormat.hps(lease.effectiveHps5m), LecColors.Accent)
            DotRow("Accepted / rejected shares", "${lease.acceptedShares} / ${lease.rejectedShares}")
            DotRow("Accrued (unpaid)", LecFormat.lec(lease.accruedLem), LecColors.Success)
            DotRow("Payout address", lease.payoutAddress.take(10) + "…" + lease.payoutAddress.takeLast(6))
            DotRow("Expires at", lease.expiresAt.toString())
        }
    }
}
