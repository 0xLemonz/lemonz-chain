package com.lemonz.cloudminer.ui.screens.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.HeadlineTone
import com.lemonz.cloudminer.core.HomeHeadlineKey
import com.lemonz.cloudminer.core.MyCloudSection
import com.lemonz.cloudminer.core.OrbStage
import com.lemonz.cloudminer.core.PeerSyncDisplayRules
import com.lemonz.cloudminer.core.PeerSyncTone
import com.lemonz.cloudminer.core.homeHeadlineFa
import com.lemonz.cloudminer.core.homeHeadlineFor
import com.lemonz.cloudminer.core.humanAgo
import com.lemonz.cloudminer.core.isBundleOutdated
import com.lemonz.cloudminer.core.orbMoodFor
import com.lemonz.cloudminer.core.registryStateLabel
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.HeroStatTile
import com.lemonz.cloudminer.ui.components.InlineNotice
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.components.TechValue
import com.lemonz.cloudminer.ui.motion.CelebrationBurst
import com.lemonz.cloudminer.ui.motion.LemonzCoreOrb
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * Tab 1 — `Home` (blueprint §2.3): live ZK Eclipse orb, honest headline, Bento tiles for
 * Height / Finalized / Validators / Status, and short miner + node summaries that deep
 * link into the matching `My Cloud` segment. Every number is real snapshot data; missing
 * values render as «—», never as an invented figure.
 */
@Composable
fun HomeScreen(
    state: CloudUiState,
    stage: CloudStage.LiveMonitorDashboard,
    vm: CloudViewModel,
    onOpenSection: (MyCloudSection) -> Unit,
    onOpenVault: () -> Unit,
) {
    val snap = stage.snapshot
    val role = state.persisted.role ?: CloudRole.MINER
    val node = snap.node
    val tip = snap.tip
    val miner = snap.miner
    val height = node?.height ?: tip?.height ?: 0L
    val finalized = node?.finalizedHeight ?: tip?.finalizedHeight ?: 0L
    val offline = state.offline
    val paused = state.persisted.minerPaused
    val errorCode = snap.errorCode
    val registryOk = miner?.registryOk
    val finalizing = tip?.finalityState == "FINALIZING" || node?.qcPhase?.equals("finalizing", ignoreCase = true) == true
    // Phase 23C — one-tap bundle drift + honest peer-sync display.
    val bundleOutdated = isBundleOutdated(state.persisted.pins?.bundleSha256, BuildConfig.ONE_TAP_BUNDLE_SHA256)
    val nodeSync = PeerSyncDisplayRules.display(node?.syncState)
    val nodeSyncTone = when (nodeSync.tone) {
        PeerSyncTone.OK -> CitrusColors.Mint
        PeerSyncTone.PROGRESS -> CitrusColors.Lemon
        PeerSyncTone.WARN -> CitrusColors.Amber
        PeerSyncTone.NEUTRAL -> CitrusColors.TextLow
    }

    val mood = orbMoodFor(
        stage = OrbStage.MONITOR,
        hasMiner = role.hasMiner,
        hasNode = role.hasNode,
        offline = offline,
        paused = paused,
        errorCode = errorCode,
        height = height,
        finalizing = finalizing,
        registryOk = registryOk,
    )
    val headline = homeHeadlineFor(
        offline = offline,
        errorCode = errorCode,
        paused = paused,
        hasMiner = role.hasMiner,
        registryOk = registryOk,
        height = height,
    )
    val headlineColor = when (headline.tone) {
        HeadlineTone.OK -> CitrusColors.Mint
        HeadlineTone.WARN -> CitrusColors.Amber
        HeadlineTone.ERROR -> CitrusColors.Coral
        HeadlineTone.NEUTRAL -> CitrusColors.TextHi
    }
    val liveText = when {
        snap.pollingStopped -> "STOPPED"
        offline -> "OFFLINE"
        else -> "LIVE"
    }
    val liveTone = when {
        snap.pollingStopped -> CitrusColors.Amber
        offline -> CitrusColors.Coral
        else -> CitrusColors.Mint
    }
    val lastPollText = remember(snap.lastPollAtMs) {
        if (snap.lastPollAtMs > 0L) humanAgo(System.currentTimeMillis() / 1000L, snap.lastPollAtMs / 1000L) else "—"
    }
    val headlineText = if (headline.key == HomeHeadlineKey.READY_FOR_NEXT_CRON) {
        "آمادهٔ کرون بعدی"
    } else {
        homeHeadlineFa(headline.key)
    }
    val heightSource = when {
        node != null -> "از نود"
        tip != null -> "از لبهٔ عمومی Lemonz"
        else -> "در انتظار پاسخ"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "Lemonz Cloud",
                    style = MaterialTheme.typography.titleLarge,
                    color = CitrusColors.TextHi,
                )
                Text(
                    text = "مرکز کنترل یک‌لمسی",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
            StatusChip(text = liveText, tone = liveTone, pulsing = liveText == "LIVE")
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusChip(text = "One-Tap", tone = CitrusColors.Lemon, icon = "🍋")
            StatusChip(text = role.name, tone = CitrusColors.Cyan)
            if (role.hasMiner) {
                StatusChip(
                    text = if (paused) "PAUSED" else "ON",
                    tone = if (paused) CitrusColors.Amber else CitrusColors.Mint,
                )
            }
        }

        // Hero — live ZK Eclipse orb with the one-shot celebration on a new block height.
        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            Box(
                modifier = Modifier
                    .size(232.dp)
                    .background(Brush.radialGradient(CitrusColors.CitrusAura), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                CelebrationBurst(
                    triggerKey = height,
                    modifier = Modifier.matchParentSize(),
                )
                LemonzCoreOrb(mood = mood, size = 188.dp, height = height)
            }
        }

        Text(
            text = headlineText,
            style = MaterialTheme.typography.titleMedium,
            color = headlineColor,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        if (height > 0L) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "بلاک",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CitrusColors.TextMid,
                )
                Spacer(Modifier.width(6.dp))
                TechValue(
                    value = "#$height",
                    color = CitrusColors.Lemon,
                    style = MaterialTheme.typography.titleSmall,
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = "روی زنجیره فعال است",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CitrusColors.TextMid,
                )
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "آخرین پاسخ:",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = lastPollText,
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
        }

        // Banners (calm, honest, never an alarming red wall).
        // Phase 23C — outdated one-tap bundle on the deployed Worker: one-tap update via the
        // existing idempotent Rerun deploy (no data or keys are wiped).
        if (bundleOutdated) {
            InlineNotice(
                title = "آپدیت جدید نود و ماینر موجوده (شامل سینک خودکار نودها)",
                body = "باندل روی استقرار تو از این نسخهٔ اپ قدیمی‌تره. با «آپدیت با Rerun deploy» همان نود و ماینر به‌صورت idempotent دوباره آپلود می‌شن؛ دادهٔ نود (Durable Object) حفظ می‌شه و کلیدها و بذرهای Worker دوباره ساخته نمی‌شن.",
                tone = CitrusColors.Lemon,
                icon = "⬆️",
                action = {
                    GlowButton(
                        text = "آپدیت با Rerun deploy",
                        onClick = { vm.rerunDeploy() },
                        variant = GlowButtonVariant.PRIMARY,
                        enHint = "Update with Rerun deploy (idempotent)",
                    )
                },
            )
        }
        if (offline) {
            InlineNotice(
                title = "آفلاین",
                body = "آخرین وضعیت ذخیره‌شده نمایش داده می‌شود؛ اتصال که برگردد خودکار تازه می‌شود.",
                tone = CitrusColors.Amber,
                icon = "📡",
            )
        }
        if (errorCode != null) {
            InlineNotice(
                title = "خطای مانیتور · $errorCode",
                body = snap.banner ?: CloudErrorCodes.actionHint(errorCode),
                tone = CitrusColors.Coral,
                icon = "⚠️",
            )
        } else if (snap.banner != null) {
            InlineNotice(
                title = "مانیتور",
                body = snap.banner,
                tone = CitrusColors.Cyan,
                icon = "ℹ️",
            )
        }
        val message = state.message
        if (message != null) {
            InlineNotice(
                title = "پیام",
                body = message,
                tone = CitrusColors.Cyan,
                action = {
                    TextButton(onClick = { vm.clearMessage() }) {
                        Text("باشه")
                    }
                },
            )
        }

        // Bento row 1: Height + Finalized
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            HeroStatTile(
                label = "ارتفاع",
                value = if (height > 0L) height.toString() else "—",
                supporting = heightSource,
                tone = CitrusColors.Lemon,
                modifier = Modifier.weight(1f),
            )
            HeroStatTile(
                label = "نهایی‌شده",
                value = if (finalized > 0L) finalized.toString() else "—",
                supporting = if (node?.finalityQuorum?.isNotBlank() == true) "کورم نهایی‌سازی" else "بلاک‌های نهایی",
                tone = CitrusColors.Mint,
                modifier = Modifier.weight(1f),
            )
        }
        // Bento row 2: Validators + Status
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            HeroStatTile(
                label = "ولیدیتورها",
                value = node?.validatorCount?.toString() ?: "—",
                supporting = if (node != null) "همتایان: ${node.peerCount ?: node.peersCount}" else "نقش بدون نود",
                tone = CitrusColors.Cyan,
                modifier = Modifier.weight(1f),
            )
            HeroStatTile(
                label = "وضعیت",
                value = liveText,
                supporting = "آخرین پاسخ",
                tone = liveTone,
                modifier = Modifier.weight(1f),
            )
        }

        // Miner summary → taps straight into My Cloud → Miner
        if (role.hasMiner) {
            GlassCard(
                accent = CitrusColors.Lemon,
                onClick = { onOpenSection(MyCloudSection.MINER) },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "🌱 ماینر ابری",
                        style = MaterialTheme.typography.titleSmall,
                        color = CitrusColors.TextHi,
                        modifier = Modifier.weight(1f),
                    )
                    StatusChip(
                        text = if (paused) "PAUSED" else "ON",
                        tone = if (paused) CitrusColors.Amber else CitrusColors.Mint,
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (miner == null) {
                    Text(
                        text = "در انتظار اولین پاسخ /status ماینر…",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextLow,
                    )
                } else {
                    KeyValueRow("هش در روز", miner.hashesPerDay.toString())
                    KeyValueRow(
                        label = "پین‌ها",
                        value = if (miner.pinsMatch) "match" else "mismatch",
                        valueColor = if (miner.pinsMatch) CitrusColors.Mint else CitrusColors.Coral,
                    )
                    KeyValueRow(
                        label = "Registry",
                        value = registryStateLabel(miner.registryOk, miner.registryKnown),
                        valueColor = when (miner.registryOk) {
                            true -> CitrusColors.Mint
                            false -> CitrusColors.Amber
                            null -> CitrusColors.Violet
                        },
                    )
                }
            }
        }

        // Node summary → taps straight into My Cloud → Node
        if (role.hasNode) {
            GlassCard(
                accent = CitrusColors.Mint,
                onClick = { onOpenSection(MyCloudSection.NODE) },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "🌐 نود Lemonz",
                        style = MaterialTheme.typography.titleSmall,
                        color = CitrusColors.TextHi,
                        modifier = Modifier.weight(1f),
                    )
                    StatusChip(
                        text = if (node == null) "…" else if (node.syncHalted) "HALTED" else "LIVE",
                        tone = if (node?.syncHalted == true) CitrusColors.Coral else CitrusColors.Mint,
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (node == null) {
                    Text(
                        text = "در انتظار اولین پاسخ /v1/status…",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextLow,
                    )
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        StatusChip(
                            text = if (node == null) "PEER …" else "PEER " + nodeSync.wire.uppercase(),
                            tone = nodeSyncTone,
                            pulsing = node != null && nodeSync.wire == PeerSyncDisplayRules.SYNCING,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    KeyValueRow("ارتفاع نود", node.height.toString())
                    KeyValueRow("نهایی‌شده", node.finalizedHeight.toString())
                    KeyValueRow(
                        label = "ذخیره‌سازی",
                        value = node.storageBackend.ifBlank { "—" },
                    )
                    // Phase 22A/23C — honest peer-sync facts from `/v1/status`.
                    KeyValueRow(
                        label = "سینک همتاها",
                        value = nodeSync.labelFa,
                        valueColor = nodeSyncTone,
                    )
                    KeyValueRow(
                        label = "همتاهای سالم",
                        value = (node.peerCount ?: node.peersCount).toString(),
                    )
                    node.lastSyncHeight?.let { KeyValueRow("آخرین ارتفاع سینک", it.toString()) }
                }
            }
        }

        // Quick actions
        GlassCard {
            Text(
                text = "اکشن‌های سریع",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                GlowButton(
                    text = "تازه‌سازی همین حالا",
                    onClick = { vm.refreshMonitorNow() },
                    variant = GlowButtonVariant.SECONDARY,
                    icon = Icons.Filled.Refresh,
                )
                if (role.hasMiner) {
                    GlowButton(
                        text = if (paused) "ادامهٔ ماینر" else "توقف موقت ماینر",
                        onClick = { vm.toggleMinerPause() },
                        variant = if (paused) GlowButtonVariant.PRIMARY else GlowButtonVariant.SECONDARY,
                        enHint = if (paused) "Resume Miner" else "Pause Miner",
                    )
                    if (registryOk == null && miner != null) {
                        GlowButton(
                            text = "بررسی همین حالا (Registry)",
                            onClick = { vm.probeRegistry() },
                            variant = GlowButtonVariant.SECONDARY,
                        )
                    }
                }
                if (role.hasNode) {
                    GlowButton(
                        text = "جزئیات نود و سهمیه",
                        onClick = { onOpenSection(MyCloudSection.NODE) },
                        variant = GlowButtonVariant.SECONDARY,
                    )
                }
                GlowButton(
                    text = "خزانه و امنیت",
                    onClick = onOpenVault,
                    variant = GlowButtonVariant.GHOST,
                )
            }
        }

        Spacer(Modifier.height(20.dp))
    }
}
