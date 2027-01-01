package com.lemonz.cloudminer.ui.screens.mycloud

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.ShieldedStatus
import com.lemonz.cloudminer.core.splitValueUnit
import com.lemonz.cloudminer.core.utcShort
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.HeroStatTile
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.ShimmerBox
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.components.TechValue
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.TechMetricStyle

/**
 * `My Cloud → Shield` segment (blueprint §2.3): MASP v3 / Shielded-Only pool stats from
 * the real `/v1/shielded/status` answer. For MINER-only roles (no node) it degrades
 * gracefully to the payout card + a neutral note — no invented numbers.
 */
@Composable
fun ShieldSection(
    state: CloudUiState,
    snap: MonitorSnapshot,
) {
    val role = state.persisted.role
    val node = snap.node
    val s = node?.shielded
    val hasNode = role?.hasNode == true
    val reconnectMode = state.persisted.deploy == null &&
        state.persisted.pins != null &&
        state.payoutAddress.isBlank() &&
        (!state.persisted.pins?.nodeUrl.isNullOrBlank() || !state.persisted.pins?.minerUrl.isNullOrBlank())

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!hasNode) {
            GlassCard(accent = CitrusColors.Lemon) {
                Text(
                    text = "آدرس پاداش",
                    style = MaterialTheme.typography.titleSmall,
                    color = CitrusColors.TextHi,
                )
                Spacer(Modifier.height(8.dp))
                if (reconnectMode) {
                    Text(
                        text = "این استقرار با اتصال به نود/ماینر موجود باز شده است؛ آدرس پاداش روی استقرار ثبت شده — روی این گوشی ذخیره نیست.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                } else if (state.payoutAddress.isBlank()) {
                    Text(
                        text = "آدرس پاداشی روی این گوشی ذخیره نشده است.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                } else {
                    KeyValueRow(
                        label = "آدرس پاداش (ماسک‌شده)",
                        value = PayoutAddressRules.mask(state.payoutAddress),
                        valueColor = CitrusColors.Lemon,
                        copyable = true,
                        copyValue = state.payoutAddress,
                    )
                }
            }
            GlassCard(accent = CitrusColors.Violet) {
                Text(
                    text = "آمار استخر MASP روی نود است",
                    style = MaterialTheme.typography.titleSmall,
                    color = CitrusColors.TextHi,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "برای دیدن آمار کامل استخر شیلد‌شده و درخت نوت‌ها، نود را هم دیپلوی کنید یا از اکسپلورر Lemonz ببینید.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
            }
            Spacer(Modifier.height(8.dp))
            return@Column
        }

        // ---- Hero ---------------------------------------------------------------
        val poolText = s?.shieldedPoolSupplyLem?.ifBlank { "—" } ?: "—"
        val poolParts = splitValueUnit(poolText)
        GlassCard(accent = CitrusColors.Lemon) {
            Text(
                text = "استخر شیلد‌شده (MASP v3)",
                style = MaterialTheme.typography.titleMedium,
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = poolParts.first,
                    style = TechMetricStyle,
                    color = CitrusColors.Lemon,
                )
                if (poolParts.second != null) {
                    Spacer(Modifier.weight(1f))
                    TechValue(
                        value = poolParts.second ?: "",
                        color = CitrusColors.TextMid,
                        style = MaterialTheme.typography.titleSmall,
                    )
                }
            }
            Spacer(Modifier.height(4.dp))
            Text(
                text = "shielded_pool_supply_lem",
                style = MaterialTheme.typography.labelSmall,
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.height(10.dp))
            if (s == null) {
                Text(
                    text = "در انتظار پاسخ /v1/shielded/status…",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
                Spacer(Modifier.height(8.dp))
                ShimmerBox(modifier = Modifier.fillMaxWidth().height(14.dp))
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusChip(
                        text = if (s.shieldedOnlyActive) "Shielded-Only فعال" else "Shielded-Only غیرفعال",
                        tone = if (s.shieldedOnlyActive) CitrusColors.Mint else CitrusColors.Amber,
                    )
                    StatusChip(
                        text = if (s.maspV3Enabled) "MASP v3 فعال" else "MASP v3 غیرفعال",
                        tone = if (s.maspV3Enabled) CitrusColors.Mint else CitrusColors.Amber,
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "ارتفاع فعال‌سازی",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextLow,
                    )
                    Spacer(Modifier.weight(1f))
                    TechValue(
                        value = s.shieldedOnlyHeight.toString(),
                        color = CitrusColors.TextHi,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        if (s != null) {
            // ---- Bento ----------------------------------------------------------
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                HeroStatTile(
                    label = "Shielded tx",
                    value = s.shieldedTxCount.toString(),
                    supporting = "در انتظار: ${s.shieldedPendingCount}",
                    tone = CitrusColors.Lemon,
                    modifier = Modifier.weight(1f),
                )
                HeroStatTile(
                    label = "MASP tx",
                    value = s.maspTxCount.toString(),
                    supporting = "در انتظار: ${s.maspPendingCount}",
                    tone = CitrusColors.Cyan,
                    modifier = Modifier.weight(1f),
                )
                HeroStatTile(
                    label = "Unshield tx",
                    value = s.unshieldTxCount.toString(),
                    supporting = "در انتظار: ${s.unshieldPendingCount}",
                    tone = CitrusColors.Mint,
                    modifier = Modifier.weight(1f),
                )
            }

            // ---- Details --------------------------------------------------------
            GlowAccordion(
                title = "استخر و درخت نوت",
                subtitle = "leaf_count · noteRoot · supply · turnstile",
                badge = "Details",
            ) {
                KeyValueRow("shielded_leaf_count", s.shieldedLeafCount.toString())
                KeyValueRow("shielded_note_tree_size", s.noteTreeSize.toString())
                KeyValueRow(
                    label = "noteRoot",
                    value = s.noteRoot.ifBlank { "—" },
                    valueColor = CitrusColors.Cyan,
                    copyable = s.noteRoot.isNotBlank(),
                )
                KeyValueRow("nullifierCount", s.nullifierCount.toString())
                KeyValueRow("validAnchorCount", s.validAnchorCount.toString())
                KeyValueRow("subtreeCount", s.subtreeCount.toString())
                KeyValueRow("shielded_mint_count", s.shieldedMintCount.toString())
                KeyValueRow("shielded_pending_mint_count", s.shieldedPendingMintCount.toString())
                KeyValueRow("total_shielded_lec_lem", s.totalShieldedLecLem.ifBlank { "—" })
                KeyValueRow("masp_lec_pool_lem", s.maspLecPoolLem.ifBlank { "—" })
                KeyValueRow("shielded_pool_supply_lem", s.shieldedPoolSupplyLem.ifBlank { "—" })
                s.turnstileOk?.let { ok ->
                    KeyValueRow(
                        label = "turnstile_ok",
                        value = if (ok) "true" else "false",
                        valueColor = if (ok) CitrusColors.Mint else CitrusColors.Coral,
                    )
                }
                if (s.ts > 0L) KeyValueRow("shielded status ts", utcShort(s.ts))
            }

            GlowAccordion(
                title = "شمارنده‌های تراکنش",
                subtitle = "masp · shielded · shield · unshield",
                badge = "Details",
            ) {
                KeyValueRow("masp_asset_count", s.maspAssetCount.toString())
                KeyValueRow("masp_pending_count", s.maspPendingCount.toString())
                KeyValueRow("masp_pending_includable", s.maspPendingIncludable.toString())
                KeyValueRow("masp_tx_count", s.maspTxCount.toString())
                KeyValueRow("masp_leaf_count", s.maspLeafCount.toString())
                KeyValueRow("shielded_tx_count", s.shieldedTxCount.toString())
                KeyValueRow("shielded_block_count", s.shieldedBlockCount.toString())
                KeyValueRow("shielded_last_height", s.shieldedLastHeight?.toString() ?: "—")
                KeyValueRow("shielded_pending_count", s.shieldedPendingCount.toString())
                KeyValueRow("shielded_pending_includable", s.shieldedPendingIncludable.toString())
                KeyValueRow("shield_tx_count", s.shieldTxCount.toString())
                KeyValueRow("shield_pending_count", s.shieldPendingCount.toString())
                KeyValueRow("unshield_tx_count", s.unshieldTxCount.toString())
                KeyValueRow("unshield_pending_count", s.unshieldPendingCount.toString())
            }

            GlowAccordion(
                title = "نسخه‌های مدار",
                subtitle = "circuits · shieldedCircuitVersion · maspCircuitVersion",
                badge = "Details",
            ) {
                KeyValueRow("activeVersions", s.activeVersions.ifBlank { "—" })
                KeyValueRow("shieldedCircuitVersion", s.shieldedCircuitVersion.toString())
                KeyValueRow("maspCircuitVersion", s.maspCircuitVersion.toString())
                KeyValueRow("shielded_only_active", if (s.shieldedOnlyActive) "true" else "false")
                KeyValueRow("masp_v3_enabled", if (s.maspV3Enabled) "true" else "false")
            }
        }

        Spacer(Modifier.height(20.dp))
    }
}
