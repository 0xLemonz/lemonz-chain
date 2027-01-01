package com.lemonz.cloudminer.feature.cloud

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.runtime.CompositionLocalProvider
import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudCredentialSanitizer
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.EdgeHeaders
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.RiskText
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import com.lemonz.cloudminer.core.StepRecord
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.TokenMode
import com.lemonz.cloudminer.core.isolateLtrDisplay
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.ui.components.Banner
import com.lemonz.cloudminer.ui.components.DotRow
import com.lemonz.cloudminer.ui.components.LecCard
import com.lemonz.cloudminer.ui.components.StatTile
import com.lemonz.cloudminer.ui.components.StatusPill
import com.lemonz.cloudminer.ui.theme.LecColors

/**
 * Cloud-LEC One-Tap Deploy flow (Blueprint §7.2–§7.5).
 *
 * RTL-friendly (Persian + English copy side by side), dark obsidian/citrine palette.
 * The token text field is deliberately `remember` (NOT saveable): nothing
 * token-shaped can enter saved instance state (S-13).
 */
@Composable
fun CloudFlow(vm: CloudViewModel, onOpenAdvanced: (() -> Unit)? = null) {
    val state by vm.ui.collectAsStateWithLifecycle()
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> vm.onScreenResumed()
                Lifecycle.Event.ON_PAUSE -> vm.onScreenPaused()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        // Switching back to the Cloud tab re-composes this screen while the Activity is
        // already RESUMED (no new ON_RESUME event arrives), so resume explicitly here —
        // otherwise a monitor paused by onDispose()/ON_PAUSE would never restart polling.
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            vm.onScreenResumed()
        }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            vm.onScreenPaused()
        }
    }

    // Token text lives here (NOT in saveable state, S-13) so it survives a failed
    // verification (e.g. E-0701 / offline) and is wiped only once the flow leaves the
    // TokenEntry stage — i.e. after TokenVerified succeeds.
    var tokenText by remember { mutableStateOf("") }
    val stage = state.stage
    LaunchedEffect(stage) {
        if (stage !is CloudStage.TokenEntry) tokenText = ""
    }
    val interceptBack = stage is CloudStage.RiskWarning || stage is CloudStage.TokenEntry ||
        stage is CloudStage.ArchiveStage || stage is CloudStage.LiveDeployWizard
    BackHandler(enabled = interceptBack) { vm.goBack() }

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Spacer(Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("Cloud-LEC One-Tap", style = MaterialTheme.typography.headlineSmall)
                    Text(
                        "استقرار یک‌لمسی روی حساب اختصاصی خودتان · کلید فقط همین گوشی",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.TextTertiary,
                    )
                }
                StatusPill(
                    if (state.offline) "Offline · Keystore: ${state.securityLabel}" else "Keystore: ${state.securityLabel}",
                    if (state.offline) LecColors.Warning else LecColors.Accent,
                )
            }
            if (onOpenAdvanced != null) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = onOpenAdvanced) {
                        Text("پیشرفته / Advanced", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
            state.message?.let { msg ->
                Banner(title = "Cloud", body = msg, color = LecColors.Info)
            }
            when (stage) {
                CloudStage.Loading -> Text("در حال بارگذاری… / Loading…", color = LecColors.TextSecondary)
                CloudStage.RoleSelect -> RoleSelectScreen(vm, state.payoutAddress)
                is CloudStage.RiskWarning -> RiskWarningScreen(stage, vm)
                is CloudStage.TokenEntry -> TokenEntryScreen(stage, vm, tokenText) { tokenText = it }
                is CloudStage.ArchiveStage -> ArchiveStageScreen(stage, vm, state.payoutAddress, state.persisted.role)
                is CloudStage.LiveDeployWizard -> DeployWizardScreen(stage, state, vm)
                is CloudStage.LiveMonitorDashboard -> MonitorDashboardScreen(stage, state, vm)
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun RoleSelectScreen(vm: CloudViewModel, payoutAddress: String) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("چه کاری می‌خواهید انجام دهید؟", style = MaterialTheme.typography.titleMedium)
            Text("Choose what this one-tap deploy should run:", color = LecColors.TextSecondary)
            RoleButton("⛏️ I'm a miner — ماینر ابری (Cron، ۹۶ هش/دقیقه)", CloudRole.MINER, vm)
            RoleButton("🛰️ I'm a node — نود داوطلب + آرشیو", CloudRole.NODE, vm)
            RoleButton("⚡ I'm both — نود + ماینر روی یک حساب", CloudRole.BOTH, vm)
        }
    }
    PayoutAddressCard(payoutAddress, vm)
    ReconnectCard(vm)
}

/**
 * "Reconnect existing deployment" — opens the live token-free monitor for an already
 * deployed node/miner using only its `https://….workers.dev` origin(s). No API token
 * and no re-deploy. Role is derived from which URL(s) are filled.
 */
@Composable
private fun ReconnectCard(vm: CloudViewModel) {
    var nodeUrl by remember { mutableStateOf("") }
    var minerUrl by remember { mutableStateOf("") }
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("اتصال به نود/ماینر موجود / Reconnect existing deployment", style = MaterialTheme.typography.titleMedium)
            Text(
                "اگر قبلاً نود یا ماینر را جای دیگری دیپلوی کرده‌اید، فقط لینک https://….workers.dev آن را اینجا بگذارید؛ " +
                    "بدون API Token و بدون استقرار دوباره، داشبورد زنده باز می‌شود. فقط یکی یا هر دو را پر کنید.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextSecondary,
            )
            OutlinedTextField(
                value = nodeUrl,
                onValueChange = { nodeUrl = it.take(200) },
                label = { Text("Node URL (اختیاری) — https://lec-node.<sub>.workers.dev") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = minerUrl,
                onValueChange = { minerUrl = it.take(200) },
                label = { Text("Miner URL (اختیاری) — https://lec-cloud-miner.<sub>.workers.dev") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = { vm.reconnectExisting(nodeUrl, minerUrl) },
                enabled = nodeUrl.isNotBlank() || minerUrl.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = LecColors.Accent,
                    contentColor = LecColors.OnAccent,
                ),
            ) { Text("اتصال و نمایش داشبورد / Connect & monitor") }
        }
    }
}

/**
 * Shielded payout address input (shared by role select, archive step and deploy wizard).
 * Sanitizes + persists on every edit via [CloudViewModel.updatePayoutAddress], and shows
 * live validation against the live MASP wallet codec (`zu21…` / `zuot1…`, testnet 0x54).
 */
@Composable
private fun PayoutAddressCard(address: String, vm: CloudViewModel) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("آدرس پاداش ماینر / Miner payout address", style = MaterialTheme.typography.titleMedium)
            Text(
                PayoutAddressRules.LABEL_FA + " — از صفحهٔ Receive کیف‌پول Lemonz کپی کنید",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextSecondary,
            )
            OutlinedTextField(
                value = address,
                onValueChange = { vm.updatePayoutAddress(it) },
                label = { Text(PayoutAddressRules.LABEL_EN) },
                placeholder = { Text("zu21… یا zuot1…") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            if (address.isBlank()) {
                Text(
                    "برای نقش ماینر/هر دو لازم است؛ بدون آن مرحلهٔ ۳ (BUNDLE) با E-0401 متوقف می‌شود.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.Warning,
                )
            } else {
                when (val v = PayoutAddressRules.validate(address)) {
                    is ShieldedAddressValidator.Result.Valid ->
                        Text(
                            "آدرس معتبر است ✓ (${v.format} · network 0x${v.networkId.toString(16)})",
                            style = MaterialTheme.typography.bodySmall,
                            color = LecColors.Success,
                        )
                    is ShieldedAddressValidator.Result.Invalid ->
                        Text(
                            PayoutAddressRules.errorText(v),
                            style = MaterialTheme.typography.bodySmall,
                            color = LecColors.Danger,
                        )
                }
            }
            if (address.isNotBlank()) {
                TextButton(onClick = { vm.clearPayoutAddress() }) { Text("پاک کردن آدرس پاداش / Clear payout address") }
            }
        }
    }
}

@Composable
private fun RoleButton(label: String, role: CloudRole, vm: CloudViewModel) {
    Button(
        onClick = { vm.selectRole(role) },
        modifier = Modifier.fillMaxWidth(),
        colors = ButtonDefaults.buttonColors(
            containerColor = LecColors.Surface2,
            contentColor = LecColors.TextPrimary,
        ),
    ) { Text(label, modifier = Modifier.fillMaxWidth()) }
}

@Composable
private fun RiskWarningScreen(stage: CloudStage.RiskWarning, vm: CloudViewModel) {
    BackButton(onClick = { vm.goBack() })
    Banner(
        title = RiskText.TITLE_FA + "  ·  " + RiskText.TITLE_EN,
        body = "این صفحه را کامل بخوانید؛ بدون تیک «موافقم» ورود توکن ممکن نیست.",
        color = LecColors.Danger,
    )
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(RiskText.TITLE_FA, style = MaterialTheme.typography.titleMedium, color = LecColors.Danger)
            Text(RiskText.TITLE_EN, style = MaterialTheme.typography.titleSmall, color = LecColors.Danger)
            Text("فارسی:", style = MaterialTheme.typography.labelMedium, color = LecColors.TextTertiary)
            RiskText.BODY_FA.forEach { line ->
                Text("• $line", style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
            }
            Text("English:", style = MaterialTheme.typography.labelMedium, color = LecColors.TextTertiary)
            RiskText.BODY_EN.forEach { line ->
                Text("• $line", style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
            }
            Surface(
                color = LecColors.Danger.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, LecColors.Danger.copy(alpha = 0.6f)),
                shape = MaterialTheme.shapes.medium,
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(RiskText.TOS_NOTICE_FA, style = MaterialTheme.typography.bodyMedium, color = LecColors.Danger)
                    Text(RiskText.TOS_NOTICE_EN, style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
                }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .toggleable(value = stage.agreed, role = Role.Checkbox) { vm.toggleAgree() },
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(checked = stage.agreed, onCheckedChange = null)
                Spacer(Modifier.width(8.dp))
                Text(
                    "${RiskText.AGREE_LABEL_FA} / ${RiskText.AGREE_LABEL_EN}",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = { vm.acceptRisk() },
                    enabled = stage.agreed,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = LecColors.Accent,
                        contentColor = LecColors.OnAccent,
                    ),
                ) {
                    Text("${RiskText.AGREE_BUTTON_FA} / ${RiskText.AGREE_BUTTON_EN}")
                }
                OutlinedButton(onClick = { vm.declineRisk() }) { Text("Cancel / انصراف") }
            }
        }
    }
}

@Composable
private fun TokenEntryScreen(
    stage: CloudStage.TokenEntry,
    vm: CloudViewModel,
    tokenText: String,
    onTokenChange: (String) -> Unit,
) {
    var showToken by remember { mutableStateOf(false) }
    var manualAccountId by remember { mutableStateOf("") }
    var projectRef by remember { mutableStateOf("") }
    val isCloudflare = stage.provider == CloudProvider.CLOUDFLARE

    val providerLabel = if (isCloudflare) "Cloudflare" else "Supabase"
    BackButton(onClick = { vm.goBack() })
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("${providerLabel} token", style = MaterialTheme.typography.titleMedium)
            Text(
                if (isCloudflare) {
                    "فقط API Token (بدون ایمیل/پسورد و بدون Global API Key). هر دو نوع پشتیبانی می‌شوند: " +
                        "User API Token (cfut_… یا توکن ۴۰ کاراکتری، /user/tokens/verify) و " +
                        "Account-owned API Token (cfat_…، /accounts/{account_id}/tokens/verify) — در هر دو حالت Scoped و Broad. " +
                        "بسازید: My Profile → API Tokens → Create Token (dash.cloudflare.com/profile/api-tokens). " +
                        "Scoped★ پیشنهادی: Account → Workers Scripts → Edit + Account Settings → Read."
                } else {
                    "Supabase Personal Access Token با پیشوند sbp_fc… (اسکوپ‌شده، پیشنهادی). " +
                        "سقف پروژه Free: ۲ پروژه. بسازید: supabase.com/dashboard/account/tokens"
                },
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextSecondary,
            )

            // Scoped (default) vs Full-access (red, double confirm) — provider-specific copy.
            // For Cloudflare this is ONLY about API Token permissions: the Global API Key
            // is explicitly NOT accepted in either mode.
            ModeRow(
                selected = stage.mode == TokenMode.SCOPED_RECOMMENDED,
                label = if (isCloudflare) {
                    "Scoped API Token · Safer (Recommended) ★"
                } else {
                    "Scoped token sbp_fc… · Safer (Recommended) ★"
                },
                color = LecColors.Success,
                onClick = { vm.setTokenMode(TokenMode.SCOPED_RECOMMENDED) },
            )
            ModeRow(
                selected = stage.mode == TokenMode.FULL_ACCESS_ACK,
                label = if (isCloudflare) {
                    "Broad-permission API Token (Not recommended)"
                } else {
                    "Legacy full-access token sbp_… (Not recommended)"
                },
                color = LecColors.Danger,
                onClick = { vm.setTokenMode(TokenMode.FULL_ACCESS_ACK) },
            )
            if (stage.mode == TokenMode.FULL_ACCESS_ACK) {
                Surface(
                    color = LecColors.Danger.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, LecColors.Danger.copy(alpha = 0.6f)),
                    shape = MaterialTheme.shapes.medium,
                ) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            if (isCloudflare) {
                                "⚠️ این حالت فقط برای API Token با مجوزهای گسترده است، نه Global API Key. " +
                                    "این اپ Global API Key (کلید ۳۷ رقمی هگز در My Profile → API Keys) را نمی‌پذیرد؛ " +
                                    "فقط API Token از My Profile → API Tokens → Create Token را قبول می‌کند. " +
                                    "هر دو نوع User و Account-owned در حالت Broad هم کار می‌کنند. / " +
                                    "Broad-permission API Token only — NOT the Global API Key (rejected). " +
                                    "Both User and Account-owned API Tokens work in Broad mode too."
                            } else {
                                "⚠️ توکن قدیمی sbp_ به کل حساب دسترسی دارد؛ “Not recommended” — توکن scoped sbp_fc… ترجیح داده می‌شود. / " +
                                    "Legacy sbp_ token gives control over the whole account. “Not recommended” — prefer Scoped."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = LecColors.Danger,
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .toggleable(value = stage.fullAccessAck, role = Role.Checkbox) {
                                    vm.setFullAccessAck(!stage.fullAccessAck)
                                },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = stage.fullAccessAck,
                                onCheckedChange = null,
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                if (isCloudflare) {
                                    "I understand this API Token has broad permissions; use a dedicated account. / " +
                                        "می‌دانم این توکن دسترسی گسترده دارد و از حساب اختصاصی استفاده می‌کنم."
                                } else {
                                    "I understand legacy sbp_ grants full-account access; use a dedicated account. / " +
                                        "می‌دانم توکن قدیمی به کل حساب دسترسی دارد."
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }

            if (isCloudflare) {
                OutlinedTextField(
                    value = manualAccountId,
                    // Normalize while typing/pasting: strips invisible/RTL chars, spaces and
                    // lowercases so an UPPERCASE Account ID no longer fails validation.
                    onValueChange = { manualAccountId = CloudCredentialSanitizer.sanitizeAccountId(it).take(32) },
                    label = { Text("Account ID (32 hex) — required for Account-owned tokens (cfat_…) or if /accounts returned 403") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                OutlinedTextField(
                    value = projectRef,
                    onValueChange = { projectRef = CloudCredentialSanitizer.sanitizeProjectRef(it).take(20) },
                    label = { Text("Project ref (optional — default: first ACTIVE_HEALTHY)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            OutlinedTextField(
                value = tokenText,
                // Strip whitespace/NBSP/newlines/invisible RTL marks and `Bearer ` on paste.
                onValueChange = { onTokenChange(CloudCredentialSanitizer.sanitizeToken(it).take(200)) },
                label = { Text("Token (never logged, never saved in plaintext)") },
                singleLine = true,
                visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = if (showToken) KeyboardType.Ascii else KeyboardType.Password,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { showToken = !showToken }) {
                    Text(if (showToken) "Hide" else "Show")
                }
                // Manual clear — the token is NEVER cleared automatically on Verify; it
                // stays in the field after E-0701/offline so the user can fix and retry.
                OutlinedButton(onClick = { onTokenChange("") }, enabled = tokenText.isNotEmpty()) {
                    Text("Clear Token")
                }
            }
            // Always available on the token screen: the token is usually pasted from
            // the clipboard, so the wipe button must remain reachable after the field
            // has been cleared (previously it disappeared once the field was empty).
            OutlinedButton(onClick = { vm.clearClipboard() }, modifier = Modifier.fillMaxWidth()) {
                Text("Clear Clipboard")
            }

            stage.errorCode?.let { code ->
                Banner(
                    title = "Error $code",
                    body = (stage.errorMessage ?: CloudErrorCodes.actionHint(code)),
                    color = LecColors.Danger,
                )
            }

            val verifyEnabled = !stage.verifying && tokenText.isNotBlank() &&
                (stage.mode == TokenMode.SCOPED_RECOMMENDED || stage.fullAccessAck)
            Button(
                onClick = {
                    // Keep the token in the field until TokenVerified changes the stage.
                    vm.submitToken(tokenText, manualAccountId, projectRef)
                },
                enabled = verifyEnabled,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = LecColors.Accent,
                    contentColor = LecColors.OnAccent,
                ),
            ) { Text(if (stage.verifying) "Verifying…" else "Verify & save on this device (encrypted)") }

            Text(
                "پس از Verify موفق، توکن با AES-256-GCM در Android Keystore رمز می‌شود و متن خام از حافظه پاک می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
            Text(
                "اسکرین‌شات در همهٔ صفحات آزاد است؛ فیلد توکن به‌صورت پیش‌فرض نقطه‌ای/مخفی است تا در اسکرین‌شات تصادفی کلید دیده نشود — فقط با زدن Show نمایش داده می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
        }
    }
}

/** RTL-aware Back button shown in onboarding headers (one step back, never exits the app). */
@Composable
private fun BackButton(onClick: () -> Unit) {
    OutlinedButton(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Icon(
            Icons.AutoMirrored.Filled.ArrowBack,
            contentDescription = "Back / بازگشت",
            modifier = Modifier.size(18.dp),
        )
        Spacer(Modifier.width(6.dp))
        Text("بازگشت / Back")
    }
}

@Composable
private fun ModeRow(selected: Boolean, label: String, color: Color, onClick: () -> Unit) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = selected, role = Role.RadioButton) { onClick() },
        color = if (selected) color.copy(alpha = 0.16f) else LecColors.Surface2,
        border = BorderStroke(1.dp, if (selected) color else LecColors.BorderSubtle),
        shape = MaterialTheme.shapes.medium,
    ) {
        Text(
            text = (if (selected) "● " else "○ ") + label,
            color = if (selected) color else LecColors.TextSecondary,
            modifier = Modifier.padding(12.dp),
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
private fun ArchiveStageScreen(
    stage: CloudStage.ArchiveStage,
    vm: CloudViewModel,
    payoutAddress: String,
    role: CloudRole?,
) {
    BackButton(onClick = { vm.goBack() })
    if (role?.hasMiner == true) {
        PayoutAddressCard(payoutAddress, vm)
    }
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("آرشیو نود کجا باشد؟ / Node archive backend", style = MaterialTheme.typography.titleMedium)
            ArchiveButton(
                "PureCF (پیشنهادی) — Durable Object، بدون سرویس بیرونی",
                "رایگان، بدون pause؛ بهترین برای آرشیو چندساله.",
                stage.choice == ArchiveChoice.PURE_CF,
                { vm.selectArchive(ArchiveChoice.PURE_CF) },
            )
            ArchiveButton(
                "Supabase Free — نیازمند توکن Supabase",
                "ظرفیت ۵۰۰MB (~۱٫۹ سال)؛ یک هفته بی‌فعالیتی pause می‌شود.",
                stage.choice == ArchiveChoice.SUPABASE,
                { vm.selectArchive(ArchiveChoice.SUPABASE) },
            )
            ArchiveButton(
                "Neon (دستی) — به‌زودی / coming soon",
                "در این نسخه فعال نیست: ورودی DATABASE_URL و مهاجرت Neon در جادوگر وجود ندارد.",
                false,
                {},
                enabled = false,
            )
        }
    }
}

@Composable
private fun ArchiveButton(
    title: String,
    subtitle: String,
    selected: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = selected, enabled = enabled, role = Role.RadioButton) { onClick() },
        color = if (selected) LecColors.Accent.copy(alpha = 0.12f) else LecColors.Surface2,
        border = BorderStroke(1.dp, if (selected) LecColors.Accent else LecColors.BorderSubtle),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                (if (selected) "● " else "○ ") + title,
                style = MaterialTheme.typography.bodyMedium,
                color = if (enabled) LecColors.TextPrimary else LecColors.TextTertiary,
            )
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = LecColors.TextTertiary)
        }
    }
}

@Composable
private fun DeployWizardScreen(stage: CloudStage.LiveDeployWizard, state: CloudUiState, vm: CloudViewModel) {
    if (stage.plan.role.hasMiner) {
        val failedPayout = stage.steps.any { rec ->
            val st = rec.state
            st is StepState.FAILED && (st.code == "E-0401" || st.code == "E-0804")
        }
        if (failedPayout) {
            Banner(
                title = "آدرس پاداش ماینر",
                body = "مرحلهٔ استقرار به آدرس پاداش معتبر نیاز دارد — آدرس zu21… یا zuot1… را در کادر زیر پیست کنید و «Retry step 3» را بزنید.",
                color = LecColors.Warning,
            )
        }
        PayoutAddressCard(state.payoutAddress, vm)
    }
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Live Deploy Wizard", style = MaterialTheme.typography.titleMedium)
                StatusPill(
                    if (stage.running) "RUNNING" else if (stage.resumable) "RESUMABLE" else "READY",
                    if (stage.running) LecColors.Accent else LecColors.Info,
                )
            }
            // Always present: while the deploy is running goBack() refuses with a calm
            // banner instead of abandoning a half-finished deployment.
            BackButton(onClick = { vm.goBack() })
            Text(
                "plan: ${stage.plan.id} · steps 1..${stage.steps.size} · هر گام idempotent است و بعد از خطا فقط همان گام تکرار می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
            stage.steps.forEachIndexed { index, rec ->
                StepRow(index, rec, stage.running, vm)
            }
            if (stage.steps.all { it.state is StepState.DONE }) {
                if (state.persisted.deploy?.completed != true && !stage.running) {
                    // Recovered after a restart between the final step and DeployFinished:
                    // give the user an explicit way out of the wizard into the monitor.
                    Text(
                        "همه گام‌ها موفق — برای ورود به داشبورد زنده ادامه دهید.",
                        color = LecColors.Success,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Button(
                        onClick = { vm.finishCompletedDeploy() },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = LecColors.Accent,
                            contentColor = LecColors.OnAccent,
                        ),
                    ) { Text("ورود به داشبورد / Continue to dashboard") }
                } else {
                    Text(
                        "همه گام‌ها موفق — در حال ورود به داشبورد زنده…",
                        color = LecColors.Success,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            } else if (!stage.running) {
                val failedRec = stage.steps.firstOrNull { it.state is StepState.FAILED }
                val failedState = failedRec?.state as? StepState.FAILED
                if (failedState != null && !failedState.retryable) {
                    // Never show a dead "Resume" button that the state machine rejects:
                    // explain how to recover instead (Back → fix input / re-enter token).
                    Text(
                        "این خطا قابل Retry نیست (${failedState.code}) — با دکمهٔ «بازگشت / Back» برگردید، ورودی/توکن را اصلاح کنید و دوباره استقرار را شروع کنید.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.Danger,
                    )
                } else {
                    Button(
                        onClick = {
                            val idx = stage.steps.indexOfFirst { it.state is StepState.FAILED }
                            if (idx >= 0) vm.retryStep(idx) else vm.startDeploy()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = LecColors.Accent,
                            contentColor = LecColors.OnAccent,
                        ),
                    ) {
                        val failedIdx = stage.steps.indexOfFirst { it.state is StepState.FAILED }
                        val label = if (failedIdx >= 0) {
                            "تلاش دوباره برای گام ${stage.steps[failedIdx].step.number} / Retry step ${stage.steps[failedIdx].step.number}"
                        } else if (stage.resumable) "ادامهٔ استقرار / Resume deploy" else "شروع استقرار / Start deploy"
                        Text(label)
                    }
                }
            }
            Text(
                "یادداشت: تغییرات Cron و زیردامنه تا ۱۵ دقیقه propagate می‌شوند.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
        }
    }
}

@Composable
private fun StepRow(index: Int, rec: StepRecord, running: Boolean, vm: CloudViewModel) {
    val state = rec.state
    val (icon, color) = when (state) {
        StepState.PENDING -> "○" to LecColors.TextTertiary
        StepState.RUNNING -> "◉" to LecColors.Accent
        is StepState.DONE -> "✓" to LecColors.Success
        is StepState.FAILED -> "✕" to LecColors.Danger
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = LecColors.Surface2,
        border = BorderStroke(1.dp, if (state is StepState.FAILED) LecColors.Danger else LecColors.BorderSubtle),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("$icon ${rec.step.number}. ${rec.step.title}", color = color, fontWeight = FontWeight.SemiBold)
            }
            when (state) {
                is StepState.DONE -> if (state.detail.isNotBlank()) {
                    Text(state.detail, style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
                }
                is StepState.FAILED -> {
                    Text(
                        "${state.code} — ${state.message.ifBlank { CloudErrorCodes.actionHint(state.code) }}",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.Danger,
                    )
                    if (state.retryable) {
                        OutlinedButton(
                            onClick = { vm.retryStep(index) },
                            enabled = !running,
                        ) { Text("Retry step ${rec.step.number}") }
                    } else {
                        Text("این خطا قابل Retry نیست.", style = MaterialTheme.typography.labelMedium, color = LecColors.TextTertiary)
                    }
                }
                else -> Unit
            }
        }
    }
}

@Composable
private fun MonitorDashboardScreen(
    stage: CloudStage.LiveMonitorDashboard,
    state: CloudUiState,
    vm: CloudViewModel,
) {
    val snap = stage.snapshot
    val role = state.persisted.role ?: CloudRole.MINER

    if (snap.errorCode != null) {
        Banner(
            title = "Monitor ${snap.errorCode}",
            body = snap.banner ?: CloudErrorCodes.actionHint(snap.errorCode),
            color = if (snap.errorCode == CloudErrorCodes.E_0703) LecColors.Danger else LecColors.Warning,
        )
    } else if (snap.banner != null) {
        Banner(title = "Monitor", body = snap.banner, color = LecColors.Info)
    }

    // Role-scoped dashboard (#13098): MINER sees only real miner data (+ payout/polling),
    // NODE sees only real node/shielded data, BOTH sees both. Every value below is parsed
    // from real `/v1/status`, `/v1/shielded/status`, `/v1/tip` and `/status` answers — a
    // missing field renders as `—`, never as an invented number.
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Live Monitor · ${role.label}", style = MaterialTheme.typography.titleMedium)
                StatusPill(
                    when {
                        snap.pollingStopped -> "STOPPED"
                        state.offline -> "OFFLINE"
                        else -> "LIVE"
                    },
                    when {
                        snap.pollingStopped -> LecColors.Danger
                        state.offline -> LecColors.Warning
                        else -> LecColors.Success
                    },
                )
            }
            DotRow("role", "${role.wire} · token-free public polling")
            if (role.hasMiner) {
                DotRow(
                    "Payout address (masked)",
                    isolateLtrDisplay(PayoutAddressRules.mask(state.payoutAddress)),
                )
                DotRow(
                    "Payout address configured",
                    if (PayoutAddressRules.isValid(state.payoutAddress)) "valid ✓" else "missing / invalid",
                    if (PayoutAddressRules.isValid(state.payoutAddress)) LecColors.Success else LecColors.Warning,
                )
            }
            if (snap.preferredNodeId != null) DotRow("preferred node", sanitizeLabel(snap.preferredNodeId, 32))
            DotRow(
                "last poll",
                if (snap.lastPollAtMs > 0L) unixMsText(snap.lastPollAtMs) else "—",
            )
            OutlinedButton(onClick = { vm.switchDeployment() }, modifier = Modifier.fillMaxWidth()) {
                Text("تغییر/تنظیم مجدد / Switch deployment")
            }
        }
    }

    if (role.hasNode) {
        NodeStatusCard(snap)
        ShieldedStatusCard(snap)
    }
    if (role.hasMiner) {
        MinerStatusCard(snap, state)
    }
    QuotaPollingCard(snap, role)
    DeployedEndpointsCard(state, role)
    BudgetCard(snap)
    ActionsCard(state, role, snap, vm)
    DangerZoneCard(state, snap, vm)
    Text(
        "Deploy steps: ${DeployStep.entries.joinToString(" → ") { it.number.toString() + "." + it.id }}",
        style = MaterialTheme.typography.bodySmall,
        color = LecColors.TextTertiary,
    )
}

@Composable
private fun NodeStatusCard(snap: MonitorSnapshot) {
    val node = snap.node
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Node Status", style = MaterialTheme.typography.titleMedium)
                val edge = snap.edge
                StatusPill(
                    edge?.level?.wire?.uppercase() ?: "…",
                    when (edge?.level?.wire) {
                        "ok" -> LecColors.Success
                        "warn" -> LecColors.Warning
                        "limit", "shed" -> LecColors.Danger
                        else -> LecColors.TextTertiary
                    },
                )
            }
            if (node == null) {
                Text("در انتظار اولین پاسخ /v1/status…", color = LecColors.TextTertiary)
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    StatTile("Height", node.height.toString())
                    StatTile("Finalized", node.finalizedHeight.toString())
                    StatTile("Epoch", node.epoch.toString())
                }
                DotRow("qc_phase", node.qcPhase.ifBlank { "—" })
                snap.tip?.let { tip ->
                    DotRow("tip hash", isolateLtrDisplay(tip.hash.take(16) + "…"))
                    DotRow("finality_state", tip.finalityState.ifBlank { "—" })
                }
                DotRow("chain_id / network_id", "${node.chainId.ifBlank { "—" }} / ${node.networkId.ifBlank { "—" }}")
                DotRow("circuit_version", if (node.circuitVersion > 0) node.circuitVersion.toString() else "—")
                if (node.finalityModel.isNotBlank()) {
                    DotRow("finality", "${node.finalityModel} · quorum ${node.finalityQuorum.ifBlank { "—" }}")
                }
                DotRow("validators / peers", "${node.validatorCount} / ${node.peersCount}")
                DotRow("public_tx_count", node.publicTxCount.toString())
                DotRow("storage_backend", node.storageBackend.ifBlank { "—" })
                DotRow("PQ capability", if (node.pqCapability) "supported" else "unknown")
                val syncText = when {
                    node.syncHalted -> "halted${if (node.syncHaltReason.isNotBlank()) " (${node.syncHaltReason})" else ""}"
                    node.syncSyncing -> "syncing"
                    else -> "idle / live"
                }
                DotRow("sync", syncText, if (node.syncHalted) LecColors.Danger else LecColors.TextPrimary)
                node.leaseCeilingRatio?.let { DotRow("lease_ceiling_ratio", it.toString()) }
                if (node.loadState.isNotBlank()) {
                    DotRow(
                        "node load state",
                        node.loadState,
                        when (node.loadState) {
                            "ok" -> LecColors.Success
                            "warn" -> LecColors.Warning
                            "limit", "shed" -> LecColors.Danger
                            else -> LecColors.TextPrimary
                        },
                    )
                }
                if (node.soloCap > 0 || node.soloPct != null) {
                    DotRow(
                        "solo quota",
                        "pct ${node.soloPct ?: "—"}% · reserved ${node.soloReserved}/${node.soloCap} · " +
                            "max_clients ${node.soloMaxClients} · min_interval_s ${node.soloMinIntervalS}",
                    )
                }
                if (node.externalRatioPct != null) {
                    DotRow("Account usage (watchdog)", "${node.externalRatioPct}% · source ${node.watchdogSource}")
                }
                if (node.genesisHash.isNotBlank()) DotRow("genesis_hash", isolateLtrDisplay(node.genesisHash.take(16) + "…"))
                if (node.pvkSha256.isNotBlank()) DotRow("pvk_sha256", isolateLtrDisplay(node.pvkSha256.take(16) + "…"))
            }
        }
    }
}

@Composable
private fun ShieldedStatusCard(snap: MonitorSnapshot) {
    val s = snap.node?.shielded
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Shielded / MASP v3 (transactions & pool)", style = MaterialTheme.typography.titleMedium)
            if (s == null) {
                Text("در انتظار پاسخ /v1/shielded/status…", color = LecColors.TextTertiary)
            } else {
                DotRow("shielded_only_active", if (s.shieldedOnlyActive) "yes (height ${s.shieldedOnlyHeight})" else "no",
                    if (s.shieldedOnlyActive) LecColors.Success else LecColors.Warning)
                DotRow("masp_v3_enabled", if (s.maspV3Enabled) "yes" else "no",
                    if (s.maspV3Enabled) LecColors.Success else LecColors.Warning)
                DotRow(
                    "circuits",
                    "active [${s.activeVersions.ifBlank { "—" }}] · shielded v${s.shieldedCircuitVersion} · masp v${s.maspCircuitVersion}",
                )
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    StatTile("Shielded tx", s.shieldedTxCount.toString(), "pending ${s.shieldedPendingCount}")
                    StatTile("MASP tx", s.maspTxCount.toString(), "pending ${s.maspPendingCount}")
                    StatTile("Unshield tx", s.unshieldTxCount.toString(), "pending ${s.unshieldPendingCount}")
                }
                DotRow("masp_asset_count", s.maspAssetCount.toString())
                DotRow("masp_pending_count", "${s.maspPendingCount} (includable ${s.maspPendingIncludable})")
                DotRow("masp_tx_count / masp_leaf_count", "${s.maspTxCount} / ${s.maspLeafCount}")
                DotRow("shielded_tx_count / block_count", "${s.shieldedTxCount} / ${s.shieldedBlockCount}")
                DotRow("shielded_last_height", s.shieldedLastHeight?.toString() ?: "—")
                DotRow("shielded_pending_count", "${s.shieldedPendingCount} (includable ${s.shieldedPendingIncludable})")
                DotRow("shielded_leaf_count", s.shieldedLeafCount.toString())
                DotRow("shielded_mint_count", "${s.shieldedMintCount} (pending ${s.shieldedPendingMintCount})")
                DotRow("shield_tx_count / pending", "${s.shieldTxCount} / ${s.shieldPendingCount}")
                DotRow("unshield_tx_count / pending", "${s.unshieldTxCount} / ${s.unshieldPendingCount}")
                DotRow("shielded_note_tree_size", s.noteTreeSize.toString())
                if (s.noteRoot.isNotBlank()) DotRow("shielded_note_root", isolateLtrDisplay(s.noteRoot.take(16) + "…"))
                DotRow("nullifiers / valid anchors / subtrees", "${s.nullifierCount} / ${s.validAnchorCount} / ${s.subtreeCount}")
                DotRow("shielded_pool_supply_lem", s.shieldedPoolSupplyLem.ifBlank { "—" })
                DotRow("total_shielded_lec_lem", s.totalShieldedLecLem.ifBlank { "—" })
                DotRow("masp_lec_pool_lem", s.maspLecPoolLem.ifBlank { "—" })
                s.turnstileOk?.let { ok ->
                    DotRow("turnstile_ok", ok.toString(), if (ok) LecColors.Success else LecColors.Danger)
                }
                if (s.ts > 0L) DotRow("shielded status ts", unixSecText(s.ts))
            }
        }
    }
}

@Composable
private fun MinerStatusCard(snap: MonitorSnapshot, state: CloudUiState) {
    val m = snap.miner
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Miner Status", style = MaterialTheme.typography.titleMedium)
                StatusPill(
                    if (state.persisted.minerPaused) "PAUSED" else "ON",
                    if (state.persisted.minerPaused) LecColors.Warning else LecColors.Success,
                )
            }
            DotRow("payout address (masked)", isolateLtrDisplay(PayoutAddressRules.mask(state.payoutAddress)))
            if (m == null) {
                Text("در انتظار اولین پاسخ /status ماینر…", color = LecColors.TextTertiary)
            } else {
                DotRow("ok", m.ok.toString(), if (m.ok) LecColors.Success else LecColors.Danger)
                DotRow("role / mode", "${m.role.ifBlank { "—" }} / ${m.mode.ifBlank { m.regime }}")
                DotRow("alarm_boost", m.alarmBoost.toString())
                DotRow("cron", m.cron.ifBlank { "—" })
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    StatTile("hashes/invocation", m.hashesPerInvocation.toString())
                    StatTile("CPU guard", "${m.cpuGuardMs} ms")
                    StatTile("peers", m.peersCount.toString())
                }
                DotRow("ticks_per_day / hashes_per_day", "${m.ticksPerDay} / ${m.hashesPerDay}")
                DotRow("alarm_boost_ms / max_per_day", "${m.alarmBoostMs} / ${m.alarmBoostMaxPerDay}")
                DotRow("pins match", if (m.pinsMatch) "yes" else "NO — fail-closed", if (m.pinsMatch) LecColors.Success else LecColors.Danger)
                DotRow("pins_configured / seed_configured", "${m.pinsConfigured} / ${m.seedConfigured}")
                DotRow(
                    "payout_address_configured",
                    if (m.payoutAddressConfigured && !m.payoutIsPlaceholder) "yes" else "placeholder / missing",
                    if (m.payoutAddressConfigured && !m.payoutIsPlaceholder) LecColors.Success else LecColors.Warning,
                )
                DotRow("card_source", m.cardSource.ifBlank { "—" })
                DotRow("registry_configured / url_valid", "${m.registryConfigured} / ${m.registryUrlValid}")
                DotRow("registry_ok", m.registryOk.toString(), if (m.registryOk) LecColors.Success else LecColors.Warning)
                DotRow("registry_cached_cards", "${m.registryCachedCards} (peers_json_cards ${m.peersJsonCards})")
                DotRow("registry_refresh_due / rollback_rejected", "${m.registryRefreshDue} / ${m.registryRollbackRejected}")
                m.registryLastRefreshAt?.let { DotRow("registry_last_refresh_at", unixSecText(it)) }
                m.registryLastAttemptAt?.let { DotRow("registry_last_attempt_at", unixSecText(it)) }
                m.registryLastError?.takeIf { it.isNotBlank() }?.let {
                    DotRow("registry_last_error", sanitizeLabel(it, 120), LecColors.Danger)
                }
                DotRow("total_peer_cards", m.totalPeerCards.toString())
                DotRow("valid_peer_cards", m.validPeerCards.toString(), if (m.validPeerCards > 0) LecColors.Success else LecColors.Warning)
                DotRow("expired_peer_cards / invalid_peer_cards", "${m.expiredPeerCards} / ${m.invalidPeerCards}")
                m.nearestCardValidUntil?.let { DotRow("nearest_card_valid_until", unixSecText(it)) }
                m.cardValidUntil?.let { DotRow("card_valid_until", unixSecText(it)) }
                DotRow("cards_expired", m.cardsExpired.toString(), if (m.cardsExpired) LecColors.Danger else LecColors.TextPrimary)
                m.probeNode?.let { DotRow("probe node", "$it · ${m.probeLoad ?: "?"} · ${m.probeRttMs ?: "?"} ms") }
                if (m.probeTimeoutMs > 0) DotRow("probe_timeout_ms", m.probeTimeoutMs.toString())
                if (m.height > 0L) DotRow("height", m.height.toString())
                if (m.circuitVersion > 0) DotRow("circuit_version", m.circuitVersion.toString())
                if (m.genesisHash.isNotBlank()) DotRow("genesis_hash", isolateLtrDisplay(m.genesisHash.take(16) + "…"))
                if (m.pvkSha256.isNotBlank()) DotRow("pvk_sha256", isolateLtrDisplay(m.pvkSha256.take(16) + "…"))
                if (m.ts > 0L) DotRow("status ts", unixSecText(m.ts))
                if (m.peersCount == 0) {
                    Text(
                        "هیچ PeerCard سالمی پیدا نشد؛ ماینر تا رسیدن registry کار نمی‌کند (PEERS_REGISTRY_URL را چک کنید).",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.Warning,
                    )
                }
            }
        }
    }
}

@Composable
private fun QuotaPollingCard(snap: MonitorSnapshot, role: CloudRole) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Quota / Load · Polling", style = MaterialTheme.typography.titleMedium)
            if (role.hasNode) {
                val q = snap.edge?.quota
                if (q != null) {
                    DotRow("req / read / write", "${q.req}% / ${q.read}% / ${q.write}%")
                    q.soloPct?.let { DotRow("solo ledger", "$it%") }
                    DotRow("reset (unix UTC)", q.reset.toString())
                } else {
                    Text("هنوز هدر X-LEC-Quota نرسیده / no quota header yet", color = LecColors.TextTertiary)
                }
            } else {
                DotRow("quota", "— (miner-only: no node polled)")
            }
            DotRow(
                "polling",
                when {
                    snap.pollingStopped -> "STOPPED"
                    snap.pollingIntervalMs <= 0L -> "—"
                    else -> "every ${snap.pollingIntervalMs / 1000}s"
                },
                if (snap.pollingStopped) LecColors.Warning else LecColors.Success,
            )
            snap.edge?.failoverUrl?.let { DotRow("X-LEC-Failover", it, LecColors.Warning) }
            if (snap.failoverLog.isNotEmpty()) {
                DotRow("failover log", "${snap.failoverLog.size} line(s)")
                snap.failoverLog.takeLast(3).forEach { line ->
                    Text("• $line", style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
                }
            }
        }
    }
}

@Composable
private fun DeployedEndpointsCard(state: CloudUiState, role: CloudRole) {
    val pins = state.persisted.pins ?: return
    val nodeUrl = pins.nodeUrl?.takeIf { it.isNotBlank() && role.hasNode }
    val minerUrl = pins.minerUrl?.takeIf { it.isNotBlank() && role.hasMiner }
    if (nodeUrl == null && minerUrl == null) return
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Deployed endpoints", style = MaterialTheme.typography.titleMedium)
            nodeUrl?.let { DotRow("Node", isolateLtrDisplay(it)) }
            minerUrl?.let { DotRow("Miner", isolateLtrDisplay(it)) }
            if (pins.bundleSha256.isNotBlank()) DotRow("Bundle", isolateLtrDisplay(pins.bundleSha256.take(16) + "…"))
        }
    }
}

@Composable
private fun BudgetCard(snap: MonitorSnapshot) {
    val b = snap.budget ?: return
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Budget (honest ceiling)", style = MaterialTheme.typography.titleMedium)
            Text(b.summary, style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
            Text(
                "وعدهٔ درآمد یا هش‌ریت بالا نیست؛ مصرف روی حساب رایگان خودتان است.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
        }
    }
}

@Composable
private fun ActionsCard(state: CloudUiState, role: CloudRole, snap: MonitorSnapshot, vm: CloudViewModel) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Actions", style = MaterialTheme.typography.titleMedium)
            if (role.hasMiner) {
                Button(
                    onClick = { vm.toggleMinerPause() },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (state.persisted.minerPaused) LecColors.Success else LecColors.Warning,
                        contentColor = LecColors.OnAccent,
                    ),
                ) {
                    Text(
                        if (state.persisted.minerPaused) "Cloud Miner: PAUSED → Resume (ON)"
                        else "Cloud Miner: ON → Pause (PAUSED)",
                    )
                }
                Text(
                    "تغییر Cron تا ۱۵ دقیقه propagate می‌شود؛ برای Pause/Resume توکن لازم است.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.TextTertiary,
                )
            }
            if (role.hasNode) {
                var nodeId by remember { mutableStateOf("") }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = nodeId,
                        onValueChange = { nodeId = it.take(32) },
                        label = { Text("Switch Node (node_id)") },
                        singleLine = true,
                        modifier = Modifier.width(190.dp),
                    )
                    OutlinedButton(onClick = { vm.switchNode(nodeId) }, enabled = nodeId.isNotBlank()) {
                        Text("Switch Node")
                    }
                }
            }
            OutlinedButton(onClick = { vm.wipeDeployToken() }, modifier = Modifier.fillMaxWidth()) {
                Text("Wipe deploy token now (monitor stays token-free)")
            }
            OutlinedButton(onClick = { vm.clearClipboard() }, modifier = Modifier.fillMaxWidth()) {
                Text("Clear Clipboard")
            }
            if (state.persisted.deployTokenPresent && snap.errorCode == null) {
                Text(
                    "token present — deploy actions (Pause/Delete/Rerun) are available",
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.TextTertiary,
                )
            }
        }
    }
}

@Composable
private fun DangerZoneCard(state: CloudUiState, snap: MonitorSnapshot, vm: CloudViewModel) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Danger Zone", style = MaterialTheme.typography.titleMedium, color = LecColors.Danger)
            Text(
                "Revoke & Wipe: توکن محلی فوراً پاک می‌شود (ciphertext + Keystore + حافظه) و صفحهٔ Revoke کلودفلر باز می‌شود.\n" +
                    "1) https://dash.cloudflare.com/profile/api-tokens — توکن را پیدا و Revoke کنید.\n" +
                    "2) https://supabase.com/dashboard/account/tokens — در صورت استفاده، PAT را Revoke کنید.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextSecondary,
            )
            Button(
                onClick = { vm.revokeAndWipe() },
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = LecColors.Danger,
                    contentColor = LecColors.OnAccent,
                ),
            ) { Text("Revoke & Wipe") }
            OutlinedButton(
                onClick = { vm.deleteDeployment() },
                modifier = Modifier.fillMaxWidth(),
                enabled = state.persisted.deployTokenPresent,
            ) { Text("Delete deployment (DELETE lec-node + lec-cloud-miner)") }
            if (!state.persisted.deployTokenPresent) {
                Text(
                    "توکن دیپلوی پاک شده است؛ Rotate/Delete/Pause نیازمند ورود مجدد توکن است. برای حذف دستی: Workers & Pages → حذف Worker.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LecColors.TextTertiary,
                )
            }
            if (state.persisted.deploy != null) {
                OutlinedButton(onClick = { vm.rerunDeploy() }, modifier = Modifier.fillMaxWidth()) {
                    Text("Rerun deploy (idempotent)")
                }
            }
            Text(
                "مانیتور بی‌توکن کار می‌کند: فقط /v1/tip، /v1/status، /v1/shielded/status و /status عمومی خوانده می‌شوند.",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
            // keep EdgeHeaders referenced for header documentation helpers
            Text(
                "Edge thresholds: ok < ${EdgeHeaders.LOAD_WARN_PCT}% · warn ≥ ${EdgeHeaders.LOAD_WARN_PCT}% · limit ≥ ${EdgeHeaders.LOAD_LIMIT_PCT}%",
                style = MaterialTheme.typography.bodySmall,
                color = LecColors.TextTertiary,
            )
        }
    }
}

/** Unix-seconds field → ISO instant text (UTC) or `—`. */
private fun unixSecText(sec: Long?): String {
    if (sec == null || sec <= 0L) return "—"
    return try {
        java.time.Instant.ofEpochSecond(sec).toString()
    } catch (_: Exception) {
        sec.toString()
    }
}

/** Unix-millis field → ISO instant text (UTC) or `—`. */
private fun unixMsText(ms: Long?): String {
    if (ms == null || ms <= 0L) return "—"
    return try {
        java.time.Instant.ofEpochMilli(ms).toString()
    } catch (_: Exception) {
        ms.toString()
    }
}
