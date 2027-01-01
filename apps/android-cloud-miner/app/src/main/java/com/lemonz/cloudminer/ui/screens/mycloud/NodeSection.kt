package com.lemonz.cloudminer.ui.screens.mycloud

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.EdgeHeaders
import com.lemonz.cloudminer.core.LoadLevel
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.PeerSyncDisplayRules
import com.lemonz.cloudminer.core.PeerSyncTone
import com.lemonz.cloudminer.core.boolLabel
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.core.utcShort
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.FinalityRing
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.HeroStatTile
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.ShimmerBox
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.components.TechValue
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * `My Cloud → Node` segment (blueprint §2.3). Hero = finality ring + edge load + sync,
 * Bento = Height / Finalized / Epoch / Validators, Details = four collapsed accordions
 * carrying every raw `/v1/status` + `X-LEC-*` field. Also hosts `Quota Guard` and the
 * honest `Switch Node` (preferred-label only) control.
 */
@Composable
fun NodeSection(
    state: CloudUiState,
    snap: MonitorSnapshot,
    vm: CloudViewModel,
) {
    val node = snap.node
    val edge = snap.edge
    val loadWire = edge?.level?.wire?.uppercase() ?: "—"
    val loadTone = when (edge?.level) {
        LoadLevel.OK -> CitrusColors.Mint
        LoadLevel.WARN -> CitrusColors.Amber
        LoadLevel.LIMIT, LoadLevel.SHED -> CitrusColors.Coral
        else -> CitrusColors.TextLow
    }
    val syncText = when {
        node == null -> "—"
        node.syncHalted -> "HALTED"
        node.syncSyncing -> "SYNCING"
        else -> "IDLE"
    }
    val syncTone = if (node?.syncHalted == true) CitrusColors.Coral else CitrusColors.Mint
    // Phase 22A/23C — honest node-to-node peer sync state (`sync_state` + peer facts).
    val nodeSync = PeerSyncDisplayRules.display(node?.syncState)
    val nodeSyncTone = when (nodeSync.tone) {
        PeerSyncTone.OK -> CitrusColors.Mint
        PeerSyncTone.PROGRESS -> CitrusColors.Lemon
        PeerSyncTone.WARN -> CitrusColors.Amber
        PeerSyncTone.NEUTRAL -> CitrusColors.TextLow
    }
    val pollingText = when {
        snap.pollingStopped -> "STOPPED"
        snap.pollingIntervalMs <= 0L -> "—"
        else -> "every " + (snap.pollingIntervalMs / 1000L) + "s"
    }
    var nodeId by remember { mutableStateOf("") }
    var showAllFailover by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // ---- Hero ---------------------------------------------------------------
        GlassCard(accent = CitrusColors.Mint) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "نود Lemonz",
                        style = MaterialTheme.typography.titleMedium,
                        color = CitrusColors.TextHi,
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusChip(
                            text = "EDGE " + loadWire,
                            tone = loadTone,
                            pulsing = edge?.level == LoadLevel.WARN,
                        )
                        StatusChip(text = syncText, tone = syncTone)
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusChip(
                            text = if (node == null) "PEER …" else "PEER " + nodeSync.wire.uppercase(),
                            tone = nodeSyncTone,
                            pulsing = node != null && nodeSync.wire == PeerSyncDisplayRules.SYNCING,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    if (node != null) {
                        Text(
                            text = "نهایی‌سازی زنجیره",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                        Text(
                            text = "کورم: " + node.finalityQuorum.ifBlank { "—" },
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextMid,
                        )
                        Text(
                            text = "سینک همتاها: " + nodeSync.labelFa +
                                " · همتای سالم: ${node.peerCount ?: node.peersCount}" +
                                (node.lastSyncHeight?.let { " · ارتفاع آخرین سینک: $it" } ?: ""),
                            style = MaterialTheme.typography.bodySmall,
                            color = nodeSyncTone,
                        )
                    } else {
                        Text(
                            text = "در انتظار اولین پاسخ /v1/status…",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                    }
                }
                FinalityRing(
                    finalized = node?.finalizedHeight ?: 0L,
                    height = node?.height ?: 0L,
                )
            }
            if (node == null) {
                Spacer(Modifier.height(10.dp))
                ShimmerBox(modifier = Modifier.fillMaxWidth().height(14.dp))
                Spacer(Modifier.height(8.dp))
                ShimmerBox(modifier = Modifier.fillMaxWidth(0.7f).height(14.dp))
            }
        }

        // ---- Bento --------------------------------------------------------------
        if (node != null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                HeroStatTile(
                    label = "ارتفاع",
                    value = node.height.toString(),
                    supporting = if (snap.tip != null) "tip همگام" else "از نود",
                    tone = CitrusColors.Lemon,
                    modifier = Modifier.weight(1f),
                )
                HeroStatTile(
                    label = "نهایی‌شده",
                    value = node.finalizedHeight.toString(),
                    supporting = "FINALIZED_QC",
                    tone = CitrusColors.Mint,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                HeroStatTile(
                    label = "دور (Epoch)",
                    value = node.epoch.toString(),
                    tone = CitrusColors.Cyan,
                    modifier = Modifier.weight(1f),
                )
                HeroStatTile(
                    label = "ولیدیتورها",
                    value = node.validatorCount.toString(),
                    supporting = "همتایان: ${node.peerCount ?: node.peersCount}",
                    tone = CitrusColors.Cyan,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // ---- Quota Guard --------------------------------------------------------
        GlassCard(accent = if (edge?.level?.isShedOrLimit == true) CitrusColors.Coral else null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Quota Guard",
                    style = MaterialTheme.typography.titleSmall.copy(textDirection = TextDirection.Ltr),
                    color = CitrusColors.TextHi,
                    modifier = Modifier.weight(1f),
                )
                StatusChip(text = loadWire, tone = loadTone)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = "حفاظت سهمیهٔ لبه: زیر حد هشدار با فاصلهٔ عادی، از حد هشدار با backoff و از حد مجاز polling متوقف و failover بررسی می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("X-LEC-Load", loadWire, valueColor = loadTone)
            KeyValueRow("حد هشدار", loadWireSafePct(EdgeHeaders.LOAD_WARN_PCT), valueColor = CitrusColors.Amber)
            KeyValueRow("حد مجاز", loadWireSafePct(EdgeHeaders.LOAD_LIMIT_PCT), valueColor = CitrusColors.Coral)
            KeyValueRow(
                label = "polling",
                value = pollingText,
                valueColor = if (snap.pollingStopped) CitrusColors.Amber else CitrusColors.Mint,
            )
            KeyValueRow(
                label = "فاصلهٔ فعلی",
                value = if (snap.pollingIntervalMs > 0L) (snap.pollingIntervalMs / 1000L).toString() else "—",
                unit = "s",
            )
            Spacer(Modifier.height(8.dp))
            GlowButton(
                text = "تازه‌سازی همین حالا",
                onClick = { vm.refreshMonitorNow() },
                variant = GlowButtonVariant.SECONDARY,
                icon = Icons.Filled.Refresh,
            )
        }

        // ---- Switch Node (honest preferred-label only) -------------------------
        GlassCard {
            Text(
                text = "Switch Node",
                style = MaterialTheme.typography.titleSmall.copy(textDirection = TextDirection.Ltr),
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "این کنترل فقط یک «نود ترجیحی» روی همین گوشی ذخیره می‌کند و انتخاب خودکار failover یا آستانه‌های بار را تغییر نمی‌دهد — یک برچسب برای یادآوری است، نه جابه‌جایی واقعی ترافیک.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = nodeId,
                onValueChange = { nodeId = sanitizeLabel(it, 32) },
                label = { Text("node_id") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            GlowButton(
                text = "Switch Node",
                onClick = { vm.switchNode(nodeId) },
                enabled = nodeId.isNotBlank(),
                variant = GlowButtonVariant.SECONDARY,
            )
            if (state.persisted.preferredNodeId != null) {
                Spacer(Modifier.height(6.dp))
                KeyValueRow("نود ترجیحی فعلی", state.persisted.preferredNodeId)
            }
        }

        // ---- Details (only when the node has answered) -------------------------
        if (node != null) {
            GlowAccordion(
                title = "شبکه و اجماع",
                subtitle = "chain_id · network_id · finality · quorum",
                badge = "Details",
            ) {
                KeyValueRow("chain_id", node.chainId.ifBlank { "—" }, copyable = node.chainId.isNotBlank())
                KeyValueRow("network_id", node.networkId.ifBlank { "—" }, copyable = node.networkId.isNotBlank())
                KeyValueRow(
                    label = "circuit_version",
                    value = if (node.circuitVersion > 0) node.circuitVersion.toString() else "—",
                )
                KeyValueRow(
                    label = "tip hash",
                    value = snap.tip?.hash?.ifBlank { "—" } ?: "—",
                    valueColor = CitrusColors.Cyan,
                    copyable = !snap.tip?.hash.isNullOrBlank(),
                )
                KeyValueRow("finality_state", snap.tip?.finalityState?.ifBlank { "—" } ?: "—")
                KeyValueRow("qc_phase", node.qcPhase.ifBlank { "—" })
                KeyValueRow("finality model", node.finalityModel.ifBlank { "—" })
                KeyValueRow("quorum", node.finalityQuorum.ifBlank { "—" })
                KeyValueRow("validatorCount", node.validatorCount.toString())
                KeyValueRow("peersCount", node.peersCount.toString())
                KeyValueRow("public_tx_count", node.publicTxCount.toString())
                KeyValueRow("storage_backend", node.storageBackend.ifBlank { "—" })
                KeyValueRow(
                    label = "PQ capability",
                    value = if (node.pqCapability) "supported" else "unknown",
                    valueColor = if (node.pqCapability) CitrusColors.Mint else CitrusColors.TextLow,
                )
            }

            GlowAccordion(
                title = "همگام‌سازی، بار و سهمیه",
                subtitle = "sync · peer sync · load · solo quota · watchdog",
                badge = "Details",
            ) {
                // Phase 22A/23C — real node-to-node peer sync facts (`GET /v1/status`).
                KeyValueRow(
                    label = "peer sync_state",
                    value = nodeSync.wire + " · " + nodeSync.labelFa,
                    valueColor = nodeSyncTone,
                )
                KeyValueRow(
                    label = "peer_count (همتای سالم)",
                    value = (node.peerCount ?: node.peersCount).toString(),
                    valueColor = nodeSyncTone,
                )
                KeyValueRow(
                    label = "last_sync_height",
                    value = node.lastSyncHeight?.toString() ?: "—",
                )
                KeyValueRow(
                    label = "last_sync_peer",
                    value = node.lastSyncPeer.ifBlank { "—" },
                    copyable = node.lastSyncPeer.isNotBlank(),
                )
                node.lastSyncAt?.let { ts ->
                    KeyValueRow(
                        label = "last_sync_at",
                        value = utcShort(ts),
                        copyable = true,
                        copyValue = ts.toString(),
                    )
                }
                if (node.lastSyncError.isNotBlank()) {
                    KeyValueRow(
                        label = "last_sync_error",
                        value = sanitizeLabel(node.lastSyncError, 120),
                        valueColor = CitrusColors.Amber,
                    )
                }
                val syncFull = when {
                    node.syncHalted -> if (node.syncHaltReason.isNotBlank()) "halted: " + sanitizeLabel(node.syncHaltReason, 80) else "halted"
                    node.syncSyncing -> "syncing"
                    else -> "idle / live"
                }
                KeyValueRow(
                    label = "sync",
                    value = syncFull,
                    valueColor = if (node.syncHalted) CitrusColors.Coral else CitrusColors.Mint,
                )
                if (node.syncHaltReason.isNotBlank()) {
                    KeyValueRow("syncHaltReason", sanitizeLabel(node.syncHaltReason, 80), valueColor = CitrusColors.Coral)
                }
                KeyValueRow(
                    label = "loadState",
                    value = node.loadState.ifBlank { "—" },
                    valueColor = when (node.loadState) {
                        "ok" -> CitrusColors.Mint
                        "warn" -> CitrusColors.Amber
                        "limit", "shed" -> CitrusColors.Coral
                        else -> CitrusColors.TextHi
                    },
                )
                node.leaseCeilingRatio?.let { KeyValueRow("lease_ceiling_ratio", it.toString()) }
                node.soloPct?.let { KeyValueRow("soloPct", it.toString(), unit = "%") }
                if (node.soloCap > 0 || node.soloPct != null) {
                    KeyValueRow("soloReserved", node.soloReserved.toString())
                    KeyValueRow("soloCap", node.soloCap.toString())
                    KeyValueRow("soloMaxClients", node.soloMaxClients.toString())
                    KeyValueRow("soloMinIntervalS", node.soloMinIntervalS.toString(), unit = "s")
                }
                node.externalRatioPct?.let { KeyValueRow("Account usage (watchdog)", it.toString(), unit = "%") }
                if (node.externalRatioPct != null) {
                    KeyValueRow("watchdogSource", node.watchdogSource.ifBlank { "—" })
                }
            }

            GlowAccordion(
                title = "لبه، سهمیه و Failover",
                subtitle = "X-LEC-Quota · reset · X-LEC-Failover · log",
                badge = "Details",
            ) {
                val q = edge?.quota
                if (q != null) {
                    KeyValueRow("req", q.req.toString(), unit = "%")
                    KeyValueRow("read", q.read.toString(), unit = "%")
                    KeyValueRow("write", q.write.toString(), unit = "%")
                    q.soloPct?.let { KeyValueRow("solo ledger", it.toString(), unit = "%") }
                    KeyValueRow("reset", utcShort(q.reset), copyable = true, copyValue = q.reset.toString())
                } else {
                    Text(
                        text = "هنوز هدر X-LEC-Quota نرسیده است.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextLow,
                    )
                }
                KeyValueRow(
                    label = "polling",
                    value = pollingText,
                    valueColor = if (snap.pollingStopped) CitrusColors.Amber else CitrusColors.Mint,
                )
                edge?.failoverUrl?.let { url ->
                    KeyValueRow(
                        label = "X-LEC-Failover",
                        value = sanitizeLabel(url, 120),
                        valueColor = CitrusColors.Amber,
                        copyable = true,
                    )
                }
                edge?.nodeId?.let { nodeIdHeader -> KeyValueRow("X-LEC-Node", sanitizeLabel(nodeIdHeader, 48)) }
                edge?.genesis?.let { genesisHeader -> KeyValueRow("X-LEC-Genesis", sanitizeLabel(genesisHeader, 64), copyable = true) }
                edge?.cache?.let { cache -> KeyValueRow("X-LEC-Cache", sanitizeLabel(cache, 24)) }
                if (snap.failoverLog.isNotEmpty()) {
                    KeyValueRow("failover log", snap.failoverLog.size.toString(), unit = "line(s)")
                    val lines = if (showAllFailover) snap.failoverLog else snap.failoverLog.takeLast(3)
                    lines.forEach { line ->
                        TechValue(
                            value = sanitizeLabel(line, 160),
                            color = CitrusColors.TextMid,
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Start,
                            maxLines = 3,
                        )
                    }
                    if (snap.failoverLog.size > 3) {
                        TextButton(onClick = { showAllFailover = !showAllFailover }) {
                            Text(if (showAllFailover) "نمایش کمتر" else "نمایش همه")
                        }
                    }
                }
            }

            GlowAccordion(
                title = "ممیزی و کلیدها",
                subtitle = "genesis_hash · pvk_sha256",
                badge = "Details",
            ) {
                KeyValueRow(
                    label = "genesis_hash",
                    value = node.genesisHash.ifBlank { "—" },
                    valueColor = CitrusColors.Cyan,
                    copyable = node.genesisHash.isNotBlank(),
                )
                KeyValueRow(
                    label = "pvk_sha256",
                    value = node.pvkSha256.ifBlank { "—" },
                    valueColor = CitrusColors.Cyan,
                    copyable = node.pvkSha256.isNotBlank(),
                )
                if (snap.tip?.epoch != null) {
                    KeyValueRow("tip epoch", snap.tip!!.epoch.toString())
                }
                KeyValueRow("tip finalizedHeight", snap.tip?.finalizedHeight?.toString() ?: "—")
                KeyValueRow("pq_capability", boolLabel(node.pqCapability))
            }
        }

        Spacer(Modifier.height(20.dp))
    }
}

private fun loadWireSafePct(pct: Int): String = pct.toString() + "%"
