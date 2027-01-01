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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
import com.lemonz.cloudminer.core.RiskText
import com.lemonz.cloudminer.core.StepRecord
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.TokenMode
import com.lemonz.cloudminer.core.isolateLtrDisplay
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
                CloudStage.RoleSelect -> RoleSelectScreen(vm)
                is CloudStage.RiskWarning -> RiskWarningScreen(stage, vm)
                is CloudStage.TokenEntry -> TokenEntryScreen(stage, vm, tokenText) { tokenText = it }
                is CloudStage.ArchiveStage -> ArchiveStageScreen(stage, vm)
                is CloudStage.LiveDeployWizard -> DeployWizardScreen(stage, state, vm)
                is CloudStage.LiveMonitorDashboard -> MonitorDashboardScreen(stage, state, vm)
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun RoleSelectScreen(vm: CloudViewModel) {
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("چه کاری می‌خواهید انجام دهید؟", style = MaterialTheme.typography.titleMedium)
            Text("Choose what this one-tap deploy should run:", color = LecColors.TextSecondary)
            RoleButton("⛏️ I'm a miner — ماینر ابری (Cron، ۹۶ هش/دقیقه)", CloudRole.MINER, vm)
            RoleButton("🛰️ I'm a node — نود داوطلب + آرشیو", CloudRole.NODE, vm)
            RoleButton("⚡ I'm both — نود + ماینر روی یک حساب", CloudRole.BOTH, vm)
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
                "برای امنیت کلیدها، اسکرین‌شات در این برنامه قفل است (FLAG_SECURE).",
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
private fun ArchiveStageScreen(stage: CloudStage.ArchiveStage, vm: CloudViewModel) {
    BackButton(onClick = { vm.goBack() })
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
                "plan: ${stage.plan.id} · steps 1..7 · هر گام idempotent است و بعد از خطا فقط همان گام تکرار می‌شود.",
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
                    Text(if (stage.resumable) "ادامهٔ استقرار / Resume deploy" else "شروع استقرار / Start deploy")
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

    if (role.hasNode) {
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
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    StatTile("Height", (snap.node?.height ?: snap.tip?.height ?: 0L).toString())
                    StatTile("Finalized", (snap.node?.finalizedHeight ?: snap.tip?.finalizedHeight ?: 0L).toString())
                    StatTile("Epoch", (snap.node?.epoch ?: snap.tip?.epoch ?: 0L).toString())
                }
                val qc = snap.node?.qcPhase?.ifBlank { snap.tip?.qcPhase } ?: ""
                if (qc.isNotBlank()) DotRow("qc_phase", qc)
                DotRow("PQ capability", if (snap.node?.pqCapability == true) "supported" else "unknown")
                snap.node?.storageBackend?.takeIf { it.isNotBlank() }?.let { DotRow("storage", it) }
                snap.node?.let {
                    if (it.externalRatioPct != null) {
                        DotRow("Account usage (watchdog)", "${it.externalRatioPct}% · source ${it.watchdogSource}")
                    }
                }
            }
        }
    }

    // Quota / Load card (token-free: X-LEC-Load / X-LEC-Quota headers)
    LecCard(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Quota / Load", style = MaterialTheme.typography.titleMedium)
            val q = snap.edge?.quota
            if (q != null) {
                DotRow("req / read / write", "${q.req}% / ${q.read}% / ${q.write}%")
                q.soloPct?.let { DotRow("solo ledger", "$it%") }
                DotRow("reset (unix UTC)", q.reset.toString())
            } else {
                Text("هنوز هدر X-LEC-Quota نرسیده / no quota header yet", color = LecColors.TextTertiary)
            }
            DotRow(
                "polling",
                when {
                    state.offline -> "OFFLINE — retrying every 15s"
                    snap.pollingStopped -> "STOPPED"
                    else -> "every ${snap.pollingIntervalMs / 1000}s"
                },
                if (state.offline || snap.pollingStopped) LecColors.Warning else LecColors.Success,
            )
            snap.edge?.failoverUrl?.let { DotRow("X-LEC-Failover", it, LecColors.Warning) }
            snap.failoverLog.takeLast(3).forEach { line ->
                Text("• $line", style = MaterialTheme.typography.bodySmall, color = LecColors.TextSecondary)
            }
        }
    }

    if (role.hasMiner) {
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
                val m = snap.miner
                if (m != null) {
                    DotRow("regime", m.regime)
                    DotRow("hashes / invocation", m.hashesPerInvocation.toString())
                    DotRow("CPU guard", "${m.cpuGuardMs} ms (cap 10 ms)")
                    DotRow("pins match", if (m.pinsMatch) "yes" else "NO — fail-closed", if (m.pinsMatch) LecColors.Success else LecColors.Danger)
                    DotRow("peers", m.peersCount.toString())
                    m.probeNode?.let { DotRow("probe node", "${it} · ${m.probeLoad ?: "?"} · ${m.probeRttMs ?: "?"} ms") }
                } else {
                    Text("در انتظار اولین /status ماینر…", color = LecColors.TextTertiary)
                }
                if (m != null && m.peersCount == 0) {
                    Text(
                        "هیچ PeerCard سالمی پیدا نشد؛ ماینر تا رسیدن registry کار نمی‌کند (PEERS_REGISTRY_URL را چک کنید).",
                        style = MaterialTheme.typography.bodySmall,
                        color = LecColors.Warning,
                    )
                }
            }
        }
    }

    state.persisted.pins?.let { pins ->
        if (!pins.nodeUrl.isNullOrBlank() || !pins.minerUrl.isNullOrBlank()) {
            LecCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Deployed endpoints", style = MaterialTheme.typography.titleMedium)
                    pins.nodeUrl?.takeIf { it.isNotBlank() }?.let { DotRow("Node", isolateLtrDisplay(it)) }
                    pins.minerUrl?.takeIf { it.isNotBlank() }?.let { DotRow("Miner", isolateLtrDisplay(it)) }
                    DotRow("Bundle", isolateLtrDisplay(pins.bundleSha256.take(16) + "…"))
                }
            }
        }
    }

    snap.budget?.let { b ->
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

    // Actions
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
            OutlinedButton(onClick = { vm.wipeDeployToken() }, modifier = Modifier.fillMaxWidth()) {
                Text("Wipe deploy token now (monitor stays token-free)")
            }
            OutlinedButton(onClick = { vm.clearClipboard() }, modifier = Modifier.fillMaxWidth()) {
                Text("Clear Clipboard")
            }
        }
    }

    // Danger zone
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
                "مانیتور بی‌توکن کار می‌کند: فقط /v1/tip، /v1/status و /status عمومی خوانده می‌شوند.",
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
    Text(
        "Deploy steps: ${DeployStep.entries.joinToString(" → ") { it.number.toString() + "." + it.id }}",
        style = MaterialTheme.typography.bodySmall,
        color = LecColors.TextTertiary,
    )
}
