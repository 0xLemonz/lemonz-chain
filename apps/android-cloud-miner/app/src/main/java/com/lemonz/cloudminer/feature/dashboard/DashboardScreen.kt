package com.lemonz.cloudminer.feature.dashboard

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.R
import com.lemonz.cloudminer.core.LecFormat
import com.lemonz.cloudminer.core.LeaseState
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.isolateLtrDisplay
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.core.stripDangerousBidi
import com.lemonz.cloudminer.ui.components.Banner
import com.lemonz.cloudminer.ui.components.DotRow
import com.lemonz.cloudminer.ui.components.LecCard
import com.lemonz.cloudminer.ui.components.StatTile
import com.lemonz.cloudminer.ui.components.StatusPill
import com.lemonz.cloudminer.ui.theme.LecColors

/**
 * Dashboard — dark-first, token colors from Blueprint §8.1.
 * Shows share-derived live hashrate (never local PoW), lease status, and the
 * FINALIZED_QC vs POW_UNFINALIZED balance split with a shielded payout trigger.
 */
@Composable
fun DashboardScreen(
    state: MinerUiState,
    onConnect: () -> Unit,
    onAddressChanged: (String) -> Unit,
    onRefresh: () -> Unit,
    onRequestPayout: () -> Unit,
    onFlushPayouts: () -> Unit,
    onDismissMessage: () -> Unit,
) {
    val status = state.status
    val lease = state.activeLease
    val device = status?.device

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(
                    painter = painterResource(R.drawable.ic_zk_eclipse),
                    contentDescription = "ZK Eclipse logo",
                    modifier = Modifier.size(44.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column {
                    Text("Lemonz Cloud Miner", style = MaterialTheme.typography.headlineSmall)
                    Text(
                        "Control plane only — zero local PoW",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.TextTertiary,
                    )
                }
            }
            StatePill(state.leaseState)
        }

        if (state.transportBlockedCode != null) {
            Banner(
                title = "Transport blocked (fail-closed)",
                body = "${state.transportBlockedCode}: ${state.errorMessage ?: "no valid pin/config"}. " +
                    "No requests are sent until the signed pin manifest is refreshed.\n" +
                    "این تب به سرور pool (lec-pool) نیاز دارد که روی lec-edge پیش‌فرض میزبانی نمی‌شود؛ " +
                    "برای استقرار ابری/مانیتور زنده از تب Cloud (One-Tap) استفاده کنید.",
                color = LecColors.Danger,
            )
        }
        if (state.edgeLevel != LoadLevel.UNKNOWN || state.edgeQuota != null) {
            LecCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("Cloud-LEC edge load", style = MaterialTheme.typography.titleMedium)
                        StatusPill(
                            state.edgeLevel.wire.uppercase(),
                            when (state.edgeLevel) {
                                LoadLevel.OK -> LecColors.Success
                                LoadLevel.WARN -> LecColors.Warning
                                LoadLevel.LIMIT, LoadLevel.SHED -> LecColors.Danger
                                LoadLevel.UNKNOWN -> LecColors.TextTertiary
                            },
                        )
                    }
                    state.edgeQuota?.let { q ->
                        DotRow("Quota read / write / req", "${q.read}% / ${q.write}% / ${q.req}%")
                        DotRow("Quota resets at (unix)", q.reset.toString())
                    }
                    state.edgeFailoverUrl?.let { DotRow("Failover gateway", it, LecColors.Warning) }
                    if (state.edgeFailoverRejected) {
                        DotRow("Failover header", "rejected (not a strict https origin)", LecColors.Danger)
                    }
                    state.edgeNodeId?.let { DotRow("Edge node", sanitizeLabel(it, 32)) }
                    if (state.edgePollingStopped) {
                        Banner(
                            title = "Automatic polling stopped (limit/shed >=85%)",
                            body = "Polling resumes only when you press Refresh status, or after the edge load drops.",
                            color = LecColors.Warning,
                        )
                    }
                }
            }
        }
        if (state.leaseState == LeaseState.BLOCKED_AUTH) {
            Banner(
                title = "Authentication blocked",
                body = "${state.errorCode ?: "E-0701"}: ${state.errorMessage ?: "device key rejected"}",
                color = LecColors.Danger,
            )
        }
        if (state.leaseState == LeaseState.PAYOUT_UNKNOWN) {
            Banner(
                title = "Payout status unknown",
                body = "The last flush outcome could not be confirmed. Re-sync status before retrying — the app will not re-broadcast automatically.",
                color = LecColors.Warning,
            )
        }
        state.message?.let {
            Banner(title = "Status", body = it, color = LecColors.Info)
        }
        if (state.errorCode != null && state.transportBlockedCode == null && state.leaseState != LeaseState.BLOCKED_AUTH) {
            Banner(title = "Error ${state.errorCode}", body = state.errorMessage ?: "", color = LecColors.Warning)
        }

        if (state.leaseState == LeaseState.SIGNED_OUT || state.leaseState == LeaseState.BLOCKED_AUTH) {
            LecCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Shielded payout address (zu… only)", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Transparent tu… addresses are rejected (E-0401). The device signs its requests with an Android Keystore P-256 key.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.TextTertiary,
                    )
                    OutlinedTextField(
                        value = state.payoutAddressInput,
                        onValueChange = onAddressChanged,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("zu… address (devnet)") },
                        singleLine = true,
                        isError = state.errorCode == "E-0401" || state.errorCode == "E-0804",
                    )
                    Button(
                        onClick = onConnect,
                        enabled = !state.busy && state.payoutAddressInput.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(containerColor = LecColors.Accent, contentColor = LecColors.OnAccent),
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text(if (state.busy) "Signing…" else "Sign in / Register device") }
                }
            }
        }

        // ---- Live hashrate card -------------------------------------------------------
        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Effective hashrate (5 min, from accepted shares)", style = MaterialTheme.typography.labelMedium, color = LecColors.TextTertiary)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = LecFormat.hps(lease?.effectiveHps5m ?: 0L),
                    style = MaterialTheme.typography.displaySmall,
                    color = if ((lease?.effectiveHps5m ?: 0L) > 0L) LecColors.Accent else LecColors.TextSecondary,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = when (lease?.status) {
                        "ACTIVE" -> "Lease ${lease.leaseId.take(12)}… · ${lease.allocatedWorkers.size} cloud workers"
                        "DEGRADED" -> "Lease degraded — no accepted share for 3 poll periods"
                        "STOPPED" -> "Lease stopped"
                        "EXPIRED" -> "Lease expired"
                        null -> "No active lease"
                        else -> lease?.status ?: "No active lease"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.TextSecondary,
                )
                Spacer(Modifier.height(14.dp))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    StatTile("Accepted shares", (lease?.acceptedShares ?: 0L).toString(), modifier = Modifier.weight(1f))
                    StatTile("Rejected shares", (lease?.rejectedShares ?: 0L).toString(), valueColor = if ((lease?.rejectedShares ?: 0L) > 0) LecColors.Warning else LecColors.TextPrimary, modifier = Modifier.weight(1f))
                    StatTile("Pool blocks", (status?.blocksFound ?: 0L).toString(), modifier = Modifier.weight(1f))
                }
                if (lease != null) {
                    Spacer(Modifier.height(10.dp))
                    DotRow("Allocated nominal", LecFormat.hps(lease.nominalHps))
                    DotRow("Pool fee", "${lease.poolFeeBps} bps")
                    DotRow("Estimated LEC (estimate, not a promise)", LecFormat.lec(lease.estLecLem), LecColors.TextSecondary)
                    DotRow("Accrued (unpaid)", LecFormat.lec(lease.accruedLem), LecColors.Success)
                } else {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        "No accepted shares yet. Cloud workers produce shares; the phone never runs proof-of-work.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.TextTertiary,
                    )
                }
            }
        }

        // ---- Balance split: FINALIZED_QC vs POW_UNFINALIZED -----------------------------
        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Balance (finality split)", style = MaterialTheme.typography.titleMedium)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    StatTile(
                        label = "Finalized · FINALIZED_QC",
                        value = LecFormat.lec(status?.finalizedBalanceLem ?: 0L),
                        supporting = "BFT quorum certified",
                        valueColor = LecColors.Success,
                        modifier = Modifier.weight(1f),
                    )
                    StatTile(
                        label = "Unfinalized · POW_UNFINALIZED",
                        value = LecFormat.lec(status?.unfinalizedBalanceLem ?: 0L),
                        supporting = "PoW only — not spendable yet",
                        valueColor = LecColors.Warning,
                        modifier = Modifier.weight(1f),
                    )
                }
                DotRow("Accrued (unpaid)", LecFormat.lec(status?.accruedLem ?: 0L))
                DotRow("Pending payout (queued)", LecFormat.lec(status?.pendingPayoutLem ?: 0L))
                DotRow("Paid total", LecFormat.lec(status?.paidLem ?: 0L), LecColors.TextSecondary)
                DotRow("Minimum payout", LecFormat.lec(status?.minPayoutLem ?: 5_000_000L), LecColors.TextSecondary)
                DotRow("Effective payout address (sent to pool)", device?.payoutAddress?.let { maskAddress(it) } ?: "—")
                device?.pendingAddressChange?.let { pending ->
                    Banner(
                        title = "Address change pending (24 h cooldown)",
                        body = "${maskAddress(pending.newAddress)} becomes effective at ${pending.effectiveAt} (unix).",
                        color = LecColors.Warning,
                    )
                }
            }
        }

        Button(
            onClick = onRequestPayout,
            enabled = !state.busy && (state.leaseState == LeaseState.LEASE_ACTIVE || state.leaseState == LeaseState.LEASE_DEGRADED || state.leaseState == LeaseState.READY),
            colors = ButtonDefaults.buttonColors(containerColor = LecColors.Accent, contentColor = LecColors.OnAccent),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Request shielded payout → zu…") }

        OutlinedButton(
            onClick = onFlushPayouts,
            enabled = !state.busy && (state.leaseState == LeaseState.PAYOUT_QUEUED || state.leaseState == LeaseState.PAYOUT_BROADCAST),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Flush queued payouts (batched ≤ 8 actions)") }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onRefresh, modifier = Modifier.weight(1f)) { Text("Refresh status") }
            if (state.message != null || state.errorCode != null) {
                OutlinedButton(onClick = onDismissMessage, modifier = Modifier.weight(1f)) { Text("Dismiss") }
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun StatePill(state: LeaseState) {
    val (label, color) = when (state) {
        LeaseState.SIGNED_OUT -> "SIGNED_OUT" to LecColors.TextTertiary
        LeaseState.AUTHENTICATING -> "AUTHENTICATING" to LecColors.Info
        LeaseState.READY -> "READY" to LecColors.Info
        LeaseState.LEASE_REQUESTED -> "LEASE_REQUESTED" to LecColors.Info
        LeaseState.LEASE_ACTIVE -> "LEASE_ACTIVE" to LecColors.Success
        LeaseState.LEASE_DEGRADED -> "LEASE_DEGRADED" to LecColors.Warning
        LeaseState.LEASE_STOPPING -> "LEASE_STOPPING" to LecColors.Warning
        LeaseState.LEASE_STOPPED -> "LEASE_STOPPED" to LecColors.TextSecondary
        LeaseState.PAYOUT_QUEUED -> "PAYOUT_QUEUED" to LecColors.Info
        LeaseState.PAYOUT_BROADCAST -> "PAYOUT_BROADCAST" to LecColors.Warning
        LeaseState.PAID -> "PAID" to LecColors.Success
        LeaseState.PAYOUT_UNKNOWN -> "PAYOUT_UNKNOWN" to LecColors.Warning
        LeaseState.ADDRESS_CHANGE_PENDING -> "ADDRESS_CHANGE_PENDING" to LecColors.Warning
        LeaseState.BLOCKED_AUTH -> "BLOCKED_AUTH" to LecColors.Danger
        LeaseState.BLOCKED_TRANSPORT -> "BLOCKED_TRANSPORT" to LecColors.Danger
    }
    StatusPill(label, color)
}

/** Show only prefix + last 6 chars of an address (full value never rendered in logs). */
fun maskAddress(addr: String): String {
    val clean = stripDangerousBidi(addr)
    val masked = if (clean.length <= 16) clean else "${clean.take(10)}…${clean.takeLast(6)}"
    return isolateLtrDisplay(masked)
}

@Suppress("unused")
private val numericKeyboard = KeyboardOptions(keyboardType = KeyboardType.Number)
