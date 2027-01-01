package com.lemonz.cloudminer.feature.security

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.PinCheck
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.feature.dashboard.MinerUiState
import com.lemonz.cloudminer.ui.components.Banner
import com.lemonz.cloudminer.ui.components.DotRow
import com.lemonz.cloudminer.ui.components.LecCard
import com.lemonz.cloudminer.ui.theme.LecColors

@Composable
fun SecurityScreen(
    state: MinerUiState,
    pins: PinCheck?,
    pinCooldownActive: Boolean,
    pinCooldownUntil: Long,
    ohttpAvailable: Boolean,
    onRefreshPins: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(4.dp))
        Text("Security & transport", style = MaterialTheme.typography.headlineSmall)

        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Device identity", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                DotRow("Key scheme", "ECDSA P-256 (Android Keystore)")
                DotRow("Hardware security", state.securityLabel, if (state.securityLabel == "software (warning)") LecColors.Warning else LecColors.Success)
                DotRow("Device ID", state.deviceId)
                DotRow("Device key exportable", "never — non-exportable Keystore key")
                DotRow("Request signing", "BLAKE3 domain digest → ECDSA SHA-256 → 64-byte r||s")
                DotRow("Secret fields sent to pool", "none (spending_key/view_key/seed rejected)")
            }
        }

        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Pinned transport (dual SPKI · fail-closed)", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                DotRow("Pin manifest sequence", state.configSequence.toString())
                DotRow("Manifest valid until", state.configValidUntil.toString())
                when (pins) {
                    is PinCheck.Usable -> {
                        DotRow("Current pin epoch", pins.currentPin.epoch.toString(), LecColors.Success)
                        DotRow("Current pin SPKI", pins.currentPin.spkiSha256Hex.take(16) + "…")
                        DotRow("Next pin epoch", pins.nextPin?.epoch?.toString() ?: "none", LecColors.Info)
                        DotRow("Next pin SPKI", pins.nextPin?.spkiSha256Hex?.take(16)?.plus("…") ?: "—")
                        DotRow("Active pin count", pins.activePins.size.toString())
                        DotRow("Active HPKE config", pins.activeHpke?.configId?.toString() ?: "none")
                    }
                    is PinCheck.Blocked -> {
                        Banner("Transport blocked", "${pins.code}: ${pins.reason}", LecColors.Danger)
                    }
                    null -> DotRow("Pin manifest", "not loaded yet", LecColors.Warning)
                }
                DotRow(
                    "Next-pin 24 h cooldown",
                    if (pinCooldownActive) "active until $pinCooldownUntil" else "not pending",
                    if (pinCooldownActive) LecColors.Warning else LecColors.TextSecondary,
                )
                DotRow(
                    "OHTTP (HPKE · 16,384 B bucket)",
                    if (ohttpAvailable) "available (lec-mobile-ffi)" else "native FFI unavailable — pinned TLS only",
                    if (ohttpAvailable) LecColors.Success else LecColors.Warning,
                )
                DotRow("OHTTP relay !== gateway", "enforced (fail-closed E-0501)", LecColors.Success)
                DotRow(
                    "Edge load (X-LEC-Load)",
                    state.edgeLevel.wire,
                    when (state.edgeLevel) {
                        LoadLevel.OK -> LecColors.Success
                        LoadLevel.WARN -> LecColors.Warning
                        LoadLevel.LIMIT, LoadLevel.SHED -> LecColors.Danger
                        LoadLevel.UNKNOWN -> LecColors.TextTertiary
                    },
                )
                state.edgeQuota?.let { q ->
                    DotRow("Edge quota (read/write/req)", "${q.read}% / ${q.write}% / ${q.req}%")
                }
                state.edgeFailoverUrl?.let { DotRow("Failover gateway (signed)", it, LecColors.Warning) }
                if (state.edgeFailoverRejected) {
                    DotRow("Failover header", "rejected (not a strict https origin)", LecColors.Danger)
                }
                state.edgeNodeId?.let { DotRow("Edge node", sanitizeLabel(it, 32)) }
                state.edgeGenesis?.let { DotRow("Edge genesis", it.take(16) + "…") }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = onRefreshPins,
                    colors = ButtonDefaults.buttonColors(containerColor = LecColors.Accent, contentColor = LecColors.OnAccent),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Refresh signed pin manifest") }
            }
        }

        LecCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Privacy", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(8.dp))
                DotRow("Cookies", "never used (stateless auth)")
                DotRow("Client IP logging", "none (pool never reads peer IP)")
                DotRow("Analytics / Ad ID / FCM", "none")
                DotRow("Permissions", "INTERNET + ACCESS_NETWORK_STATE only")
                DotRow("Cleartext traffic", "blocked (network security config)")
                DotRow("User-installed CAs", "not trusted")
                DotRow("Backup", "disabled (device-bound identity)")
                DotRow("Screenshots / screen recording", "Screenshots allowed · token field masked by default", LecColors.Success)
                DotRow("Local proof-of-work", "none — cloud workers only")
            }
        }
        Spacer(Modifier.height(12.dp))
    }
}
