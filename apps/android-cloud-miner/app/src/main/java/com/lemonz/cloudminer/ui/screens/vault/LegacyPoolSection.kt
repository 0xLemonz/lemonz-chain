package com.lemonz.cloudminer.ui.screens.vault

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.LegacyPoolGate
import com.lemonz.cloudminer.core.LegacyTab
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.ConfirmSheet
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.InlineNotice
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.theme.CitrusColors

private fun legacyTabLabelFa(tab: LegacyTab): String = when (tab) {
    LegacyTab.DASHBOARD -> "داشبورد"
    LegacyTab.LEASES -> "قراردادهای اجاره (Leases)"
    LegacyTab.PAYOUTS -> "پرداخت‌ها (Payouts)"
    LegacyTab.SECURITY -> "امنیت و ترنسپورت (Security)"
}

/**
 * `Vault & Security → Advanced` — the ONLY door to the legacy `lec-pool` world
 * (blueprint §2.2 / §6.2). Off by default; enabling requires the explicit two-step
 * [ConfirmSheet] acknowledgement ([com.lemonz.cloudminer.core.LEGACY_POOL_ACK_VERSION]).
 * While it is off, no `MinerViewModel`, no `lec-pool` request and no red E-0510/E-0202
 * banner is created anywhere in the app (fixes A-02).
 */
@Composable
fun LegacyPoolSection(
    state: CloudUiState,
    legacyGate: LegacyPoolGate,
    vm: CloudViewModel,
    onOpenLegacyPool: () -> Unit,
) {
    val active = legacyGate.isActive()
    var confirmEnable by remember { mutableStateOf(false) }

    GlowAccordion(
        title = "پیشرفته / Advanced",
        subtitle = "Classic Pool Mode (lec-pool)",
        badge = if (active) "ON" else "OFF",
        defaultExpanded = active,
    ) {
        Text(
            text = "حالت Classic Pool برای کاربران پیشرفته است و به سرور جداگانهٔ lec-pool نیاز دارد که روی استک پیش‌فرض lec-edge میزبانی نمی‌شود. تا وقتی خودتان آن را فعال نکنید، هیچ صفحه، هیچ درخواست شبکه و هیچ خطای قرمز lec-pool دیده نمی‌شود.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextMid,
        )
        Spacer(Modifier.height(4.dp))
        if (!active) {
            Text(
                text = "Classic Pool Mode خاموش است (پیش‌فرض).",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.height(8.dp))
            GlowButton(
                text = "فعال‌سازی حالت Pool (پیشرفته)",
                onClick = { confirmEnable = true },
                variant = GlowButtonVariant.SECONDARY,
                enHint = "Enable Classic Pool Mode",
            )
        } else {
            InlineNotice(
                title = "حالت Classic Pool فعال است",
                body = "چهار صفحهٔ قدیمی lec-pool فقط از همین‌جا باز می‌شوند. با خاموش کردن این کلید، همه چیز به حالت One-Tap برمی‌گردد.",
                tone = CitrusColors.Amber,
                icon = "⚡",
            )
            Spacer(Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                LegacyTab.entries.forEach { tab ->
                    KeyValueRow(
                        label = legacyTabLabelFa(tab),
                        value = tab.wire,
                        valueColor = CitrusColors.TextMid,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                GlowButton(
                    text = "ورود به Classic Pool Mode",
                    onClick = onOpenLegacyPool,
                    variant = GlowButtonVariant.PRIMARY,
                    enHint = "Open lec-pool dashboard",
                )
                GlowButton(
                    text = "خاموش کردن Classic Pool Mode",
                    onClick = { vm.disableLegacyPool() },
                    variant = GlowButtonVariant.SECONDARY,
                )
            }
        }
    }

    if (confirmEnable) {
        ConfirmSheet(
            title = "فعال‌سازی Classic Pool Mode",
            body = "این حالت مسیر قدیمی lec-pool را باز می‌کند که به سرور pool جداگانه نیاز دارد؛ روی lec-edge پیش‌فرض ممکن است خطای پیکربندی پین ببینید. فقط اگر سرور pool معتبر دارید آن را روشن کنید.",
            confirmLabel = "فعال‌سازی حالت Pool",
            onConfirm = {
                confirmEnable = false
                vm.enableLegacyPool()
            },
            onDismiss = { confirmEnable = false },
            danger = false,
            requireAck = true,
            ackText = "می‌دانم این حالت پیشرفته است و به سرور lec-pool جدا نیاز دارد.",
        )
    }
}
