package com.lemonz.cloudminer.ui.screens.mycloud

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.OrbMood
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.boolLabel
import com.lemonz.cloudminer.core.humanAgo
import com.lemonz.cloudminer.core.persianDigits
import com.lemonz.cloudminer.core.registryStateLabel
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.core.utcShort
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.HeroStatTile
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.ShimmerBox
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.components.TechValue
import com.lemonz.cloudminer.ui.motion.LemonzCoreOrb
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * `My Cloud → Miner` segment (blueprint §2.3). Hero = mining orb + honest block height,
 * Bento = Hashes/day · CPU guard · Peers · Probe, the tri-state Registry card (cold
 * isolate is a calm «آمادهٔ کرون بعدی», amber only for a real `registry_ok == false`),
 * the big Pause/Resume action, and three Details accordions with every `/status` field.
 */
@Composable
fun MinerSection(
    state: CloudUiState,
    snap: MonitorSnapshot,
    vm: CloudViewModel,
) {
    val m = snap.miner
    val role = state.persisted.role ?: CloudRole.MINER
    val paused = state.persisted.minerPaused
    val node = snap.node
    val tip = snap.tip
    val height = node?.height ?: tip?.height ?: 0L
    val registryOk = m?.registryOk
    val cooldownMs = vm.probeCooldownRemainingMs()
    val waitSec = (cooldownMs + 999L) / 1000L
    val canProbeNow = cooldownMs <= 0L
    val reconnectMode = state.persisted.deploy == null &&
        state.persisted.pins != null &&
        state.payoutAddress.isBlank() &&
        (!state.persisted.pins?.nodeUrl.isNullOrBlank() || !state.persisted.pins?.minerUrl.isNullOrBlank())
    val lastRefreshText = remember(m?.registryLastRefreshAt) {
        val at = m?.registryLastRefreshAt
        if (at != null && at > 0L) humanAgo(System.currentTimeMillis() / 1000L, at) else null
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // ---- Hero ---------------------------------------------------------------
        GlassCard(accent = if (paused) CitrusColors.Violet else CitrusColors.Lemon) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier.size(104.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    LemonzCoreOrb(
                        mood = if (paused) OrbMood.PAUSED else OrbMood.MINING,
                        size = 100.dp,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = if (paused) "متوقف (PAUSED)" else "ماینر ابری روشن · کرون هر دقیقه",
                        style = MaterialTheme.typography.titleMedium,
                        color = CitrusColors.TextHi,
                    )
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusChip(
                            text = if (paused) "PAUSED" else "ON",
                            tone = if (paused) CitrusColors.Amber else CitrusColors.Mint,
                            pulsing = !paused,
                        )
                        StatusChip(
                            text = if (m?.pinsMatch == true) "پین‌ها match" else "پین‌ها mismatch",
                            tone = if (m?.pinsMatch == true) CitrusColors.Mint else CitrusColors.Coral,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    if (height > 0L) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = "بلاک",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextMid,
                            )
                            Spacer(Modifier.width(5.dp))
                            TechValue(
                                value = "#$height",
                                color = CitrusColors.Lemon,
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (node != null) "روی زنجیره فعال است" else "از لبهٔ عمومی Lemonz",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextMid,
                            )
                        }
                    } else {
                        Text(
                            text = if (m == null) "در انتظار اولین پاسخ /status ماینر…" else "ارتفاع هنوز در دسترس نیست",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                    }
                }
            }
        }

        // ---- Bento --------------------------------------------------------------
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            HeroStatTile(
                label = "هش در روز",
                value = m?.hashesPerDay?.toString() ?: "—",
                supporting = "hashes/day",
                tone = CitrusColors.Lemon,
                modifier = Modifier.weight(1f),
            )
            HeroStatTile(
                label = "CPU guard",
                value = m?.cpuGuardMs?.toString() ?: "—",
                unit = if (m != null) "ms" else null,
                supporting = "سقف هر اجرا",
                tone = CitrusColors.Cyan,
                modifier = Modifier.weight(1f),
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            HeroStatTile(
                label = "همتایان سالم",
                value = if (registryOk == true) (m?.validPeerCards ?: 0).toString() else "—",
                supporting = when {
                    m == null -> "در انتظار پاسخ"
                    registryOk == true -> "کارت تأییدشده"
                    else -> "در انتظار probe"
                },
                tone = if (registryOk == true) CitrusColors.Mint else CitrusColors.Violet,
                modifier = Modifier.weight(1f),
            )
            if (m != null && (m.probeNode != null || m.probeRttMs != null || m.probeLoad != null)) {
                HeroStatTile(
                    label = "Probe",
                    value = m.probeRttMs?.toString() ?: "—",
                    unit = if (m.probeRttMs != null) "ms" else null,
                    supporting = if (m.probeLoad != null) "load " + m.probeLoad else "پاسخ probe",
                    tone = CitrusColors.Cyan,
                    modifier = Modifier.weight(1f),
                )
            } else {
                HeroStatTile(
                    label = "Probe",
                    value = "—",
                    supporting = "بدون probe هنوز",
                    tone = CitrusColors.TextLow,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // ---- Registry card (tri-state, honest cold-isolate) --------------------
        if (m == null) {
                GlassCard {
                    Text(
                        text = "وضعیت Registry",
                        style = MaterialTheme.typography.titleSmall,
                        color = CitrusColors.TextHi,
                    )
                    Spacer(Modifier.height(8.dp))
                    ShimmerBox(modifier = Modifier.fillMaxWidth().height(14.dp))
                    Spacer(Modifier.height(8.dp))
                    ShimmerBox(modifier = Modifier.fillMaxWidth(0.72f).height(14.dp))
                }
            } else if (m.registryOk == true) {
                GlassCard(accent = CitrusColors.Mint) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Registry تأیید شد",
                            style = MaterialTheme.typography.titleSmall,
                            color = CitrusColors.TextHi,
                            modifier = Modifier.weight(1f),
                        )
                        StatusChip(text = "VERIFIED", tone = CitrusColors.Mint, icon = "✓")
                    }
                    Spacer(Modifier.height(8.dp))
                    KeyValueRow("کارت سالم", m.validPeerCards.toString())
                    if (lastRefreshText != null) {
                        KeyValueRow("آخرین بررسی", lastRefreshText)
                    }
                    if (m.registryProbeSupported) {
                        Spacer(Modifier.height(8.dp))
                        GlowButton(
                            text = "بررسی همین حالا",
                            onClick = { vm.probeRegistry() },
                            enabled = canProbeNow,
                            variant = GlowButtonVariant.SECONDARY,
                        )
                        if (!canProbeNow) {
                            Text(
                                text = "بررسی بعدی تا " + persianDigits(waitSec.toString()) + " ثانیهٔ دیگر",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextLow,
                            )
                        }
                    }
                }
            } else if (m.registryOk == null) {
                // Cold isolate: neutral Violet, NEVER an amber warning (A-04).
                GlassCard(accent = CitrusColors.Violet) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "آمادهٔ کرون بعدی",
                            style = MaterialTheme.typography.titleSmall,
                            color = CitrusColors.TextHi,
                            modifier = Modifier.weight(1f),
                        )
                        StatusChip(
                            text = if (m.registryNote == "cold-isolate") "cold-isolate" else "unknown",
                            tone = CitrusColors.Violet,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "این isolate تازه است و هنوز registry را نخوانده — ماینر کرون کارت‌های خودش را مستقل می‌گیرد؛ این عدد فقط گزارش همین درخواست است.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                    if (height > 0L) {
                        Spacer(Modifier.height(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = "بلاک",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextMid,
                            )
                            Spacer(Modifier.width(5.dp))
                            TechValue(
                                value = "#$height",
                                color = CitrusColors.Lemon,
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = "روی زنجیره فعال است",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextMid,
                            )
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    if (m.registryProbeSupported) {
                        GlowButton(
                            text = "بررسی همین حالا",
                            onClick = { vm.probeRegistry() },
                            enabled = canProbeNow,
                            variant = GlowButtonVariant.PRIMARY,
                        )
                        if (!canProbeNow) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "بررسی بعدی تا " + persianDigits(waitSec.toString()) + " ثانیهٔ دیگر",
                                style = MaterialTheme.typography.bodySmall,
                                color = CitrusColors.TextLow,
                            )
                        }
                    } else {
                        Text(
                            text = "ورکر شما نسخهٔ قبل است — برای probe دوباره استقرار بزنید (Rerun deploy).",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                        Spacer(Modifier.height(6.dp))
                        GlowButton(
                            text = "بررسی همین حالا",
                            onClick = {},
                            enabled = false,
                            variant = GlowButtonVariant.SECONDARY,
                        )
                    }
                }
            } else {
                // Real registry failure: amber, with the real error + retry affordance.
                GlassCard(accent = CitrusColors.Amber) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Registry پاسخ نداد",
                            style = MaterialTheme.typography.titleSmall,
                            color = CitrusColors.TextHi,
                            modifier = Modifier.weight(1f),
                        )
                        StatusChip(text = "FAILED", tone = CitrusColors.Amber, icon = "!")
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "کرون بعدی خودش دوباره تلاش می‌کند؛ ماینر تا آن موقع با کارت‌های معتبر خودش ادامه می‌دهد.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                    m.registryLastError?.takeIf { it.isNotBlank() }?.let { err ->
                        Spacer(Modifier.height(6.dp))
                        KeyValueRow(
                            label = "registry_last_error",
                            value = sanitizeLabel(err, 120),
                            valueColor = CitrusColors.Coral,
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    GlowButton(
                        text = "بررسی همین حالا",
                        onClick = { vm.probeRegistry() },
                        enabled = m.registryProbeSupported && canProbeNow,
                        variant = GlowButtonVariant.SECONDARY,
                    )
                    if (!m.registryProbeSupported) {
                        Text(
                            text = "ورکر شما نسخهٔ قبل است — برای probe دوباره استقرار بزنید (Rerun deploy).",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                    } else if (!canProbeNow) {
                        Text(
                            text = "بررسی بعدی تا " + persianDigits(waitSec.toString()) + " ثانیهٔ دیگر",
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextLow,
                        )
                    }
                }
            }

        // ---- Big Pause/Resume action -------------------------------------------
        if (role.hasMiner) {
            GlassCard {
                GlowButton(
                    text = if (paused) "ماینر متوقف است — روشن کردن دوباره" else "ماینر روشن است — توقف موقت",
                    onClick = { vm.toggleMinerPause() },
                    variant = if (paused) GlowButtonVariant.PRIMARY else GlowButtonVariant.SECONDARY,
                    enHint = if (paused) "Resume Miner (ON)" else "Pause Miner (PAUSED)",
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "تغییر Cron تا ۱۵ دقیقه propagate می‌شود؛ برای Pause/Resume توکن رمزشده لازم است. بدون توکن، وضعیت فقط نمایش داده می‌شود.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
        }

        // ---- Details ------------------------------------------------------------
        if (m != null) {
            GlowAccordion(
                title = "سلامت کارت‌های Peer",
                subtitle = "registry_ok · card_source · valid_peer_cards",
                badge = "Details",
            ) {
                KeyValueRow("registry_configured", boolLabel(m.registryConfigured))
                KeyValueRow("registry_url_valid", boolLabel(m.registryUrlValid))
                KeyValueRow(
                    label = "registry_ok",
                    value = registryStateLabel(m.registryOk, m.registryKnown),
                    valueColor = when (m.registryOk) {
                        true -> CitrusColors.Mint
                        false -> CitrusColors.Amber
                        null -> CitrusColors.Violet
                    },
                )
                KeyValueRow("registry_cached_cards", m.registryCachedCards.toString())
                KeyValueRow("peers_json_cards", m.peersJsonCards.toString())
                KeyValueRow("registry_refresh_due", boolLabel(m.registryRefreshDue))
                KeyValueRow("registry_rollback_rejected", boolLabel(m.registryRollbackRejected))
                m.registryLastRefreshAt?.let { KeyValueRow("registry_last_refresh_at", utcShort(it)) }
                m.registryLastAttemptAt?.let { KeyValueRow("registry_last_attempt_at", utcShort(it)) }
                m.registryLastError?.takeIf { it.isNotBlank() }?.let {
                    KeyValueRow("registry_last_error", sanitizeLabel(it, 120), valueColor = CitrusColors.Coral)
                }
                KeyValueRow("total_peer_cards", m.totalPeerCards.toString())
                KeyValueRow(
                    label = "valid_peer_cards",
                    value = m.validPeerCards.toString(),
                    valueColor = if (m.validPeerCards > 0) CitrusColors.Mint else CitrusColors.Amber,
                )
                KeyValueRow("expired_peer_cards", m.expiredPeerCards.toString())
                KeyValueRow("invalid_peer_cards", m.invalidPeerCards.toString())
                m.nearestCardValidUntil?.let { KeyValueRow("nearest_card_valid_until", utcShort(it)) }
                m.cardValidUntil?.let { KeyValueRow("card_valid_until", utcShort(it)) }
                KeyValueRow(
                    label = "cards_expired",
                    value = boolLabel(m.cardsExpired),
                    valueColor = if (m.cardsExpired) CitrusColors.Coral else CitrusColors.TextHi,
                )
                KeyValueRow("card_source", m.cardSource.ifBlank { "—" })
            }

            GlowAccordion(
                title = "پیکربندی و پین‌ها",
                subtitle = "ok · cron · pins · payout · genesis",
                badge = "Details",
            ) {
                KeyValueRow(
                    label = "ok",
                    value = boolLabel(m.ok),
                    valueColor = if (m.ok) CitrusColors.Mint else CitrusColors.Coral,
                )
                KeyValueRow("role", m.role.ifBlank { "—" })
                KeyValueRow("mode / regime", m.mode.ifBlank { "—" } + " / " + m.regime.ifBlank { "—" })
                KeyValueRow("alarm_boost", boolLabel(m.alarmBoost))
                KeyValueRow("cron", m.cron.ifBlank { "—" })
                KeyValueRow("hashes_per_invocation", m.hashesPerInvocation.toString())
                KeyValueRow("hashes_per_day", m.hashesPerDay.toString())
                KeyValueRow("cpu_guard_ms", m.cpuGuardMs.toString(), unit = "ms")
                KeyValueRow("ticks_per_day", m.ticksPerDay.toString())
                KeyValueRow("peers", m.peersCount.toString())
                KeyValueRow("alarm_boost_ms", m.alarmBoostMs.toString(), unit = "ms")
                KeyValueRow("alarm_boost_max_per_day", m.alarmBoostMaxPerDay.toString())
                KeyValueRow(
                    label = "پین‌ها match",
                    value = if (m.pinsMatch) "yes" else "NO — fail-closed",
                    valueColor = if (m.pinsMatch) CitrusColors.Mint else CitrusColors.Coral,
                )
                KeyValueRow("pins_configured", boolLabel(m.pinsConfigured))
                m.pinsError?.takeIf { it.isNotBlank() }?.let {
                    KeyValueRow("pins_error", sanitizeLabel(it, 120), valueColor = CitrusColors.Amber)
                }
                KeyValueRow("seed_configured", boolLabel(m.seedConfigured))
                KeyValueRow("payout_address_configured", boolLabel(m.payoutAddressConfigured))
                KeyValueRow(
                    label = "payout_is_placeholder",
                    value = boolLabel(m.payoutIsPlaceholder),
                    valueColor = if (m.payoutIsPlaceholder) CitrusColors.Amber else CitrusColors.TextHi,
                )
                KeyValueRow("probe_timeout_ms", m.probeTimeoutMs.toString(), unit = "ms")
                if (m.probeNode != null) {
                    KeyValueRow("probe node", sanitizeLabel(m.probeNode, 64), copyable = true)
                    KeyValueRow("probe load", sanitizeLabel(m.probeLoad ?: "—", 32))
                    KeyValueRow("probe rtt", m.probeRttMs?.toString() ?: "—", unit = if (m.probeRttMs != null) "ms" else null)
                }
                if (m.height > 0L) KeyValueRow("height", m.height.toString())
                if (m.circuitVersion > 0) KeyValueRow("circuit_version", m.circuitVersion.toString())
                if (m.genesisHash.isNotBlank()) {
                    KeyValueRow("genesis_hash", m.genesisHash, valueColor = CitrusColors.Cyan, copyable = true)
                }
                if (m.pvkSha256.isNotBlank()) {
                    KeyValueRow("pvk_sha256", m.pvkSha256, valueColor = CitrusColors.Cyan, copyable = true)
                }
                if (m.ts > 0L) KeyValueRow("status ts", utcShort(m.ts))
            }

            GlowAccordion(
                title = "پاداش",
                subtitle = "Shielded payout address",
                badge = "Details",
            ) {
                if (reconnectMode) {
                    Text(
                        text = "این استقرار با اتصال به نود/ماینر موجود باز شده است؛ آدرس پاداش روی استقرار ثبت شده — روی این گوشی ذخیره نیست.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                } else if (state.payoutAddress.isBlank()) {
                    Text(
                        text = "آدرس پاداشی روی این گوشی ذخیره نشده است. برای تنظیم، از «خزانه و امنیت» یا جادوگر استقرار استفاده کنید.",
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
                    KeyValueRow(
                        label = "اعتبار آدرس",
                        value = if (PayoutAddressRules.isValid(state.payoutAddress)) "valid" else "invalid",
                        valueColor = if (PayoutAddressRules.isValid(state.payoutAddress)) CitrusColors.Mint else CitrusColors.Amber,
                    )
                }
            }
        }

        Spacer(Modifier.height(20.dp))
    }
}
