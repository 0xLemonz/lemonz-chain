package com.lemonz.cloudminer.ui.screens.vault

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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.EdgeHeaders
import com.lemonz.cloudminer.core.LegacyPoolGate
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.utcShort
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.ConfirmSheet
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.InlineNotice
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.theme.CitrusColors

private enum class VaultConfirm { WIPE_TOKEN, CLEAR_CLIPBOARD, REVOKE_WIPE, DELETE_DEPLOYMENT }

/**
 * Tab 3 — `Vault & Security` (blueprint §2.3): payout/vault card, One-Tap security facts
 * (SPKI pinning on the three cloud hosts, Keystore storage, screenshots allowed), the
 * deployed endpoints, Management (`Switch deployment`, `Rerun deploy`), Danger Zone with
 * a two-step [ConfirmSheet] for every destructive button, and `Advanced: Classic Pool
 * Mode` (off by default; enabling is a separate explicit opt-in).
 */
@Composable
fun VaultSecurityScreen(
    state: CloudUiState,
    stage: CloudStage.LiveMonitorDashboard,
    vm: CloudViewModel,
    legacyGate: LegacyPoolGate,
    onOpenLegacyPool: () -> Unit,
) {
    val snap = stage.snapshot
    val persisted = state.persisted
    val role = persisted.role
    val pins = persisted.pins
    val hasMiner = role?.hasMiner == true
    val hasNode = role?.hasNode == true
    val reconnectMode = persisted.deploy == null && pins != null &&
        (!pins.nodeUrl.isNullOrBlank() || !pins.minerUrl.isNullOrBlank())
    val pinCount = BuildConfig.BOOTSTRAP_SPKI_PINS.split(',').count { it.isNotBlank() }
    var confirm by remember { mutableStateOf<VaultConfirm?>(null) }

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
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "خزانه و امنیت",
                    style = MaterialTheme.typography.titleLarge,
                    color = CitrusColors.TextHi,
                )
                Text(
                    text = "دارایی، توکن و کنترل‌های حساس",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
            StatusChip(
                text = if (persisted.deployTokenPresent) "TOKEN SAVED" else "TOKEN WIPED",
                tone = if (persisted.deployTokenPresent) CitrusColors.Mint else CitrusColors.Violet,
            )
        }

        // ---- Payout / Vault ----------------------------------------------------
        GlassCard(accent = CitrusColors.Lemon) {
            Text(
                text = "آدرس پاداش",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(8.dp))
            when {
                !hasMiner -> Text(
                    text = "این نقش آدرس پاداش ندارد.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
                reconnectMode && state.payoutAddress.isBlank() -> Text(
                    text = "این استقرار با اتصال به نود/ماینر موجود باز شده است؛ آدرس پاداش روی استقرار ثبت شده — روی این گوشی ذخیره نیست.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
                state.payoutAddress.isBlank() -> Text(
                    text = "آدرس پاداشی روی این گوشی ذخیره نشده است.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
                else -> {
                    KeyValueRow(
                        label = "نشانی ماسک‌شده",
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

        // ---- One-Tap Security --------------------------------------------------
        GlassCard(accent = CitrusColors.Cyan) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
            ) {
                Text(
                    text = "امنیت One-Tap",
                    style = MaterialTheme.typography.titleSmall,
                    color = CitrusColors.TextHi,
                    modifier = Modifier.weight(1f),
                )
                StatusChip(text = state.securityLabel, tone = CitrusColors.Mint, icon = "🔐")
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = "اسکرین‌شات آزاد · فیلد توکن masked — فقط با زدن Show نمایش داده می‌شود؛ هیچ WebView، آنالیتیکس یا FCM در اپ نیست.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextMid,
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("ذخیرهٔ توکن", "Android Keystore · AES-256-GCM")
            KeyValueRow(
                label = "وضعیت توکن استقرار",
                value = if (persisted.deployTokenPresent) "present" else "wiped",
                valueColor = if (persisted.deployTokenPresent) CitrusColors.Mint else CitrusColors.Violet,
            )
            KeyValueRow("مجوزها", "INTERNET + ACCESS_NETWORK_STATE")
            KeyValueRow("cleartext", "false")
            KeyValueRow("بکاپ", "disabled")
            KeyValueRow("Keystore", state.securityLabel)
        }

        GlassCard(accent = CitrusColors.Mint) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
            ) {
                Text(
                    text = "SPKI Pinning · 3 pins",
                    style = MaterialTheme.typography.titleSmall,
                    color = CitrusColors.TextHi,
                    modifier = Modifier.weight(1f),
                )
                StatusChip(text = "hostname-aware", tone = CitrusColors.Mint, icon = "✓")
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = "اعتبارسنجی زنجیره با hostname-aware (X509TrustManagerExtensions) و مقایسهٔ ثابت‌زمان SPKI SHA-256؛ سه دامنهٔ مجاز با trust سیستم و cleartext=false.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextMid,
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("api.cloudflare.com", "pinned", valueColor = CitrusColors.Mint)
            KeyValueRow("api.supabase.com", "pinned", valueColor = CitrusColors.Mint)
            KeyValueRow("*.workers.dev", "pinned", valueColor = CitrusColors.Mint)
            KeyValueRow(
                label = "Bootstrap SPKI pins",
                value = if (pinCount > 0) pinCount.toString() else "0",
                valueColor = if (pinCount > 0) CitrusColors.Mint else CitrusColors.TextLow,
            )
            if (pinCount == 0) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "پین‌های Bootstrap در این بیلد تنظیم نشده‌اند؛ One-Tap از trust سیستم + hostname-aware استفاده می‌کند و حالت Classic Pool به پین‌های زمان بیلد نیاز دارد.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
        }

        // ---- Deployment --------------------------------------------------------
        GlassCard {
            Text(
                text = "استقرار",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("نقش", role?.wire ?: "—")
            if (hasNode) {
                KeyValueRow(
                    label = "Node URL",
                    value = pins?.nodeUrl?.ifBlank { "—" } ?: "—",
                    valueColor = CitrusColors.Cyan,
                    copyable = !pins?.nodeUrl.isNullOrBlank(),
                )
            }
            if (hasMiner) {
                KeyValueRow(
                    label = "Miner URL",
                    value = pins?.minerUrl?.ifBlank { "—" } ?: "—",
                    valueColor = CitrusColors.Cyan,
                    copyable = !pins?.minerUrl.isNullOrBlank(),
                )
            }
            if (!pins?.bundleSha256.isNullOrBlank()) {
                KeyValueRow("Bundle SHA-256", pins!!.bundleSha256, copyable = true)
            }
            if ((pins?.recordedAtMs ?: 0L) > 0L) {
                KeyValueRow("recordedAt", utcShort(pins!!.recordedAtMs / 1000L))
            }
            persisted.preferredNodeId?.let { KeyValueRow("preferredNodeId", it) }
            KeyValueRow("پیمایش Polling", if (snap.pollingStopped) "STOPPED" else if (state.offline) "OFFLINE" else "LIVE")
            KeyValueRow(
                label = "آستانه‌های لبه",
                value = "ok < " + EdgeHeaders.LOAD_WARN_PCT + "% · limit ≥ " + EdgeHeaders.LOAD_LIMIT_PCT + "%",
            )
            snap.budget?.let { budget ->
                Spacer(Modifier.height(4.dp))
                Text(
                    text = budget.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
                Text(
                    text = "وعدهٔ درآمد یا هش‌ریت بالا نیست؛ مصرف روی حساب رایگان خودتان است.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
        }

        // ---- Manage ------------------------------------------------------------
        GlassCard {
            Text(
                text = "مدیریت استقرار",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.TextHi,
            )
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                GlowButton(
                    text = "تغییر/تنظیم مجدد / Switch deployment",
                    onClick = { vm.switchDeployment() },
                    variant = GlowButtonVariant.SECONDARY,
                )
                if (persisted.deploy != null) {
                    GlowButton(
                        text = "Rerun deploy (idempotent)",
                        onClick = { vm.rerunDeploy() },
                        variant = GlowButtonVariant.SECONDARY,
                    )
                }
                if (persisted.deployTokenPresent) {
                    GlowButton(
                        text = "Wipe deploy token now",
                        onClick = { confirm = VaultConfirm.WIPE_TOKEN },
                        variant = GlowButtonVariant.SECONDARY,
                        enHint = "monitor stays token-free",
                    )
                } else {
                    Text(
                        text = "توکن دیپلوی پاک شده است؛ Rotate/Delete/Pause نیازمند ورود مجدد توکن است. برای حذف دستی: Workers & Pages → حذف Worker.",
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextLow,
                    )
                }
                GlowButton(
                    text = "Clear Clipboard",
                    onClick = { confirm = VaultConfirm.CLEAR_CLIPBOARD },
                    variant = GlowButtonVariant.SECONDARY,
                )
            }
        }

        // ---- Danger Zone -------------------------------------------------------
        GlassCard(accent = CitrusColors.Coral) {
            Text(
                text = "منطقهٔ خطر",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.Coral,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Revoke & Wipe: توکن محلی فوراً پاک می‌شود (ciphertext + Keystore + حافظه) و صفحهٔ Revoke کلودفلر باز می‌شود.\n" +
                    "۱) https://dash.cloudflare.com/profile/api-tokens — توکن را پیدا و Revoke کنید.\n" +
                    "۲) https://supabase.com/dashboard/account/tokens — در صورت استفاده، PAT را Revoke کنید.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextMid,
            )
            Spacer(Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                GlowButton(
                    text = "Revoke & Wipe",
                    onClick = { confirm = VaultConfirm.REVOKE_WIPE },
                    variant = GlowButtonVariant.DANGER,
                )
                GlowButton(
                    text = "Delete deployment",
                    onClick = { confirm = VaultConfirm.DELETE_DEPLOYMENT },
                    enabled = persisted.deployTokenPresent,
                    variant = GlowButtonVariant.DANGER,
                    enHint = "DELETE lec-node + lec-cloud-miner",
                )
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = "مانیتور بی‌توکن کار می‌کند: فقط /v1/tip، /v1/status، /v1/shielded/status و /status عمومی خوانده می‌شوند.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
        }

        // ---- Advanced: Classic Pool Mode --------------------------------------
        LegacyPoolSection(
            state = state,
            legacyGate = legacyGate,
            vm = vm,
            onOpenLegacyPool = onOpenLegacyPool,
        )

        AboutCard()
        Spacer(Modifier.height(20.dp))
    }

    // ---- Two-step confirmation sheets -----------------------------------------
    when (confirm) {
        VaultConfirm.WIPE_TOKEN -> ConfirmSheet(
            title = "Wipe deploy token now",
            body = "توکن رمزشدهٔ استقرار از ciphertext + Android Keystore + حافظه پاک می‌شود. مانیتور بی‌توکن به کار خود ادامه می‌دهد، اما Pause/Resume، Delete و Rerun تا ورود دوبارهٔ توکن در دسترس نیستند.",
            confirmLabel = "Wipe deploy token now",
            onConfirm = {
                confirm = null
                vm.wipeDeployToken()
            },
            onDismiss = { confirm = null },
            danger = true,
            requireAck = true,
            ackText = "می‌دانم توکن استقرار برای همیشه از این گوشی حذف می‌شود.",
        )
        VaultConfirm.CLEAR_CLIPBOARD -> ConfirmSheet(
            title = "Clear Clipboard",
            body = "محتوای کلیپ‌بورد گوشی پاک می‌شود تا توکن یا آدرس کپی‌شده در اپ‌های دیگر باقی نماند.",
            confirmLabel = "Clear Clipboard",
            onConfirm = {
                confirm = null
                vm.clearClipboard()
            },
            onDismiss = { confirm = null },
            danger = false,
            requireAck = false,
        )
        VaultConfirm.REVOKE_WIPE -> ConfirmSheet(
            title = "Revoke & Wipe",
            body = "توکن محلی فوراً پاک می‌شود و با تأیید، صفحهٔ Revoke کلودفلر (و در صورت نیاز Supabase) در مرورگر باز می‌شود. برای توقف کامل ماینر، توکن را در داشبورد کلودفلر هم Revoke یا حذف کنید.",
            confirmLabel = "Revoke & Wipe",
            onConfirm = {
                confirm = null
                vm.revokeAndWipe()
            },
            onDismiss = { confirm = null },
            danger = true,
            requireAck = true,
            ackText = "می‌دانم توکن محلی پاک و صفحهٔ Revoke باز می‌شود و این کار برگشت‌پذیر نیست.",
            requireWord = "REVOKE",
        )
        VaultConfirm.DELETE_DEPLOYMENT -> ConfirmSheet(
            title = "Delete deployment",
            body = "دو Worker با نام‌های lec-node و lec-cloud-miner از حساب Cloudflare شما حذف می‌شوند. ماینر و نود متوقف خواهند شد و آرشیو Durable Object هم از دسترس خارج می‌شود.",
            confirmLabel = "Delete deployment",
            onConfirm = {
                confirm = null
                vm.deleteDeployment()
            },
            onDismiss = { confirm = null },
            danger = true,
            requireAck = true,
            ackText = "می‌دانم Workerها از حساب من حذف می‌شوند و این کار برگشت‌پذیر نیست.",
            requireWord = "DELETE",
        )
        null -> Unit
    }
}
