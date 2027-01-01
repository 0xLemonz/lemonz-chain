package com.lemonz.cloudminer.feature.cloud

import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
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
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudCredentialSanitizer
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.RiskText
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import com.lemonz.cloudminer.core.StepRecord
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.TokenMode
import com.lemonz.cloudminer.core.persianDigits
import com.lemonz.cloudminer.core.sanitizeLabel
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.GlowAccordion
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.InlineNotice
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.components.ShimmerBox
import com.lemonz.cloudminer.ui.components.TechValue
import com.lemonz.cloudminer.ui.motion.CelebrationBurst
import com.lemonz.cloudminer.ui.motion.LemonzCoreOrb
import com.lemonz.cloudminer.ui.motion.Springs
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Cloud-LEC One-Tap Deploy flow, rebuilt for Phase 21C in the `Citrus Glass Dark` design
 * (blueprint §2.3 onboarding + §6.2):
 *
 *  - capsule progress bar at the top + visible Back button + real [BackHandler]
 *    (mid-deploy Back is refused with a calm banner by `CloudViewModel.goBack()`);
 *  - three large icon role cards (`⚡ Miner / 🌐 Node / 👑 Both`) with scale + haptics;
 *  - masked token entry (plain `remember` only, never saved instance state, S-13),
 *    Show/Clear Token/Clear Clipboard kept always reachable, exact error guidance;
 *  - live 7-step deploy stepper with a one-shot [CelebrationBurst] when the final step
 *    turns green.
 *
 * The token text field is deliberately `remember` (NOT saveable): nothing token-shaped
 * can enter saved instance state (S-13).
 */
@Composable
fun CloudFlow(vm: CloudViewModel, modifier: Modifier = Modifier) {
    val state by vm.ui.collectAsStateWithLifecycle()
    // AppShell owns the Activity lifecycle observer; when the onboarding flow mounts again
    // (e.g. after Switch deployment) resume the cloud VM explicitly while RESUMED.
    LaunchedEffect(Unit) { vm.onScreenResumed() }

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

    val step = when (stage) {
        CloudStage.RoleSelect -> 1
        is CloudStage.RiskWarning -> 2
        is CloudStage.TokenEntry -> 3
        is CloudStage.ArchiveStage -> 4
        is CloudStage.LiveDeployWizard -> 5
        else -> 1
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Spacer(Modifier.height(6.dp))

        // ---- Capsule progress bar ---------------------------------------------
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "Cloud-LEC One-Tap",
                    style = MaterialTheme.typography.titleLarge,
                    color = CitrusColors.TextHi,
                )
                Text(
                    text = "استقرار یک‌لمسی روی حساب اختصاصی خودتان · کلید فقط همین گوشی",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
            StatusChip(
                text = if (state.offline) "OFFLINE" else "Keystore: " + state.securityLabel,
                tone = if (state.offline) CitrusColors.Amber else CitrusColors.Mint,
                icon = if (state.offline) "📡" else "🔐",
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for (i in 1..5) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(5.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(
                            if (i <= step) Brush.linearGradient(CitrusColors.LemonFlow) else Brush.linearGradient(listOf(CitrusColors.Glass3, CitrusColors.Glass3)),
                        ),
                )
            }
        }
        Text(
            text = "گام " + persianDigits(step.toString()) + " از ۵",
            style = MaterialTheme.typography.labelLarge,
            color = CitrusColors.TextLow,
        )

        if (interceptBack) {
            BackButton(onClick = { vm.goBack() })
        }

        if (state.offline) {
            InlineNotice(
                title = "آفلاین",
                body = "اتصال اینترنت برقرار نیست؛ تا وصل شدن دوباره ممکن است Verify یا استقرار خطای شبکه بدهد.",
                tone = CitrusColors.Amber,
                icon = "📡",
            )
        }
        val message = state.message
        if (message != null) {
            InlineNotice(
                title = "Cloud",
                body = message,
                tone = CitrusColors.Cyan,
                icon = "ℹ️",
                action = {
                    OutlinedButton(onClick = { vm.clearMessage() }) { Text("باشه") }
                },
            )
        }

        when (stage) {
            CloudStage.Loading -> {
                GlassCard {
                    Text(
                        text = "در حال بارگذاری…",
                        style = MaterialTheme.typography.bodyMedium,
                        color = CitrusColors.TextMid,
                    )
                    Spacer(Modifier.height(10.dp))
                    ShimmerBox(modifier = Modifier.fillMaxWidth().height(16.dp))
                    Spacer(Modifier.height(8.dp))
                    ShimmerBox(modifier = Modifier.fillMaxWidth(0.7f).height(16.dp))
                }
            }
            CloudStage.RoleSelect -> RoleSelectScreen(vm, state.payoutAddress)
            is CloudStage.RiskWarning -> RiskWarningScreen(stage, vm)
            is CloudStage.TokenEntry -> TokenEntryScreen(stage, vm, tokenText) { tokenText = it }
            is CloudStage.ArchiveStage -> ArchiveStageScreen(stage, vm, state.payoutAddress, state.persisted.role)
            is CloudStage.LiveDeployWizard -> DeployWizardScreen(stage, state, vm)
            is CloudStage.LiveMonitorDashboard -> Text(
                text = "در حال ورود به داشبورد زنده…",
                style = MaterialTheme.typography.bodyMedium,
                color = CitrusColors.TextMid,
            )
        }
        Spacer(Modifier.height(20.dp))
    }
}

/** RTL-aware Back button shown in onboarding headers (one step back, never exits the app). */
@Composable
private fun BackButton(onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = CitrusShapes.pill,
        border = BorderStroke(1.dp, CitrusColors.HairlineStrong),
    ) {
        Icon(
            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
            contentDescription = "Back / بازگشت",
            modifier = Modifier.size(18.dp),
            tint = CitrusColors.TextHi,
        )
        Spacer(Modifier.width(6.dp))
        Text(
            text = "بازگشت / Back",
            color = CitrusColors.TextHi,
        )
    }
}

// ─────────────────────────────── Role select ───────────────────────────────

@Composable
private fun RoleSelectScreen(vm: CloudViewModel, payoutAddress: String) {
    // payoutAddress is intentionally NOT shown here: a NODE-only user has no payout
    // address, and the card appears in the wizard/archive step only when the chosen role
    // actually has a miner (A-08). The parameter stays for the existing call signature.
    var showReconnect by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(
            modifier = Modifier.fillMaxWidth(),
            contentAlignment = Alignment.Center,
        ) {
            LemonzCoreOrb(mood = com.lemonz.cloudminer.core.OrbMood.BOOTING, size = 128.dp)
        }
        Text(
            text = "چه کاری می‌خواهید انجام دهید؟",
            style = MaterialTheme.typography.titleLarge,
            color = CitrusColors.TextHi,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        Text(
            text = "یک نقش انتخاب کنید؛ همه‌چیز روی حساب Cloudflare خودتان و رمزگذاری‌شده روی همین گوشی اجرا می‌شود.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextLow,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        RoleCard(
            emoji = "⚡",
            titleFa = "ماینر ابری",
            tag = "MINER",
            subtitleFa = "کرون هر دقیقه · حداکثر ۹۶ هش در دقیقه · فقط با حساب خودتان",
            role = CloudRole.MINER,
            accent = CitrusColors.Lemon,
            vm = vm,
        )
        RoleCard(
            emoji = "🌐",
            titleFa = "نود",
            tag = "NODE",
            subtitleFa = "زنجیره + آرشیو Durable Object",
            role = CloudRole.NODE,
            accent = CitrusColors.Cyan,
            vm = vm,
        )
        RoleCard(
            emoji = "👑",
            titleFa = "هر دو",
            tag = "BOTH",
            subtitleFa = "نود + ماینر روی یک حساب",
            role = CloudRole.BOTH,
            accent = CitrusColors.Mint,
            vm = vm,
        )
        Spacer(Modifier.height(2.dp))
        GlowButton(
            text = "قبلاً دیپلوی کرده‌اید؟ اتصال به استقرار موجود",
            onClick = { showReconnect = true },
            variant = GlowButtonVariant.SECONDARY,
            enHint = "Reconnect existing deployment",
        )
        if (payoutAddress.isNotBlank()) {
            Text(
                text = "آدرس پاداش ذخیره‌شده روی این گوشی موجود است و در گام استقرار استفاده می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextLow,
            )
        }
    }

    if (showReconnect) {
        ReconnectModal(vm = vm, onDismiss = { showReconnect = false })
    }
}

@Composable
private fun RoleCard(
    emoji: String,
    titleFa: String,
    tag: String,
    subtitleFa: String,
    role: CloudRole,
    accent: Color,
    vm: CloudViewModel,
) {
    val haptics = LocalHapticFeedback.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 1.02f else 1f,
        animationSpec = Springs.press,
        label = "roleCardScale",
    )
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .graphicsLayer {
                scaleX = scale
                scaleY = scale
            }
            .clip(CitrusShapes.card)
            .clickable(
                interactionSource = interaction,
                indication = null,
                role = Role.Button,
            ) {
                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                vm.selectRole(role)
            },
    ) {
        GlassCard(accent = accent, contentPadding = androidx.compose.foundation.layout.PaddingValues(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(50.dp)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(text = emoji, fontSize = 26.sp)
                }
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = titleFa,
                            style = MaterialTheme.typography.titleMedium,
                            color = CitrusColors.TextHi,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = tag,
                            style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                            color = accent,
                        )
                    }
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = subtitleFa,
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ReconnectModal(vm: CloudViewModel, onDismiss: () -> Unit) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = CitrusColors.Glass2,
        contentColor = CitrusColors.TextHi,
    ) {
        ReconnectCard(vm, onDismiss)
    }
}

/**
 * "Reconnect existing deployment" — opens the live token-free monitor for an already
 * deployed node/miner using only its `https://….workers.dev` origin(s). No API token
 * and no re-deploy. Role is derived from which URL(s) are filled.
 */
@Composable
private fun ReconnectCard(vm: CloudViewModel, onConnected: () -> Unit) {
    var nodeUrl by remember { mutableStateOf("") }
    var minerUrl by remember { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp)
            .padding(bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = "اتصال به نود/ماینر موجود",
            style = MaterialTheme.typography.titleLarge,
            color = CitrusColors.TextHi,
        )
        Text(
            text = "اگر قبلاً نود یا ماینر را جای دیگری دیپلوی کرده‌اید، فقط لینک https://….workers.dev آن را اینجا بگذارید؛ بدون API Token و بدون استقرار دوباره، داشبورد زنده باز می‌شود. فقط یکی یا هر دو را پر کنید.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextMid,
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
        GlowButton(
            text = "اتصال و نمایش داشبورد",
            onClick = {
                vm.reconnectExisting(nodeUrl, minerUrl)
                onConnected()
            },
            enabled = nodeUrl.isNotBlank() || minerUrl.isNotBlank(),
            enHint = "Connect & monitor",
        )
    }
}

/**
 * Shielded payout address input (shared by archive step and deploy wizard).
 * Sanitizes + persists on every edit via [CloudViewModel.updatePayoutAddress], and shows
 * live validation against the live MASP wallet codec (`zu21…` / `zuot1…`, testnet 0x54).
 */
@Composable
private fun PayoutAddressCard(address: String, vm: CloudViewModel) {
    GlassCard(accent = CitrusColors.Lemon) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "آدرس پاداش ماینر",
                style = MaterialTheme.typography.titleSmall,
                color = CitrusColors.TextHi,
                modifier = Modifier.weight(1f),
            )
            StatusChip(
                text = if (PayoutAddressRules.isValid(address)) "VALID" else "REQUIRED",
                tone = if (PayoutAddressRules.isValid(address)) CitrusColors.Mint else CitrusColors.Amber,
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = PayoutAddressRules.LABEL_FA + " — از صفحهٔ Receive کیف‌پول Lemonz کپی کنید",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextMid,
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = address,
            onValueChange = { vm.updatePayoutAddress(it) },
            label = { Text(PayoutAddressRules.LABEL_EN) },
            placeholder = { Text("zu21… یا zuot1…") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(6.dp))
        if (address.isBlank()) {
            Text(
                text = "برای نقش ماینر/هر دو لازم است؛ بدون آن مرحلهٔ ۳ (BUNDLE) با E-0401 متوقف می‌شود.",
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.Amber,
            )
        } else {
            when (val v = PayoutAddressRules.validate(address)) {
                is ShieldedAddressValidator.Result.Valid -> Text(
                    text = "آدرس معتبر است ✓ — " + v.format + " · network 0x" + v.networkId.toString(16),
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.Mint,
                )
                is ShieldedAddressValidator.Result.Invalid -> Text(
                    text = PayoutAddressRules.errorText(v),
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.Coral,
                )
            }
        }
        if (address.isNotBlank()) {
            OutlinedButton(onClick = { vm.clearPayoutAddress() }) {
                Text("پاک کردن آدرس پاداش / Clear payout address")
            }
        }
    }
}

// ─────────────────────────────── Risk warning ───────────────────────────────

@Composable
private fun RiskWarningScreen(stage: CloudStage.RiskWarning, vm: CloudViewModel) {
    GlassCard(accent = CitrusColors.Coral) {
        Text(
            text = RiskText.TITLE_FA,
            style = MaterialTheme.typography.titleMedium,
            color = CitrusColors.Coral,
        )
        Text(
            text = RiskText.TITLE_EN,
            style = MaterialTheme.typography.titleSmall.copy(textDirection = TextDirection.Ltr),
            color = CitrusColors.Coral,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "این صفحه را کامل بخوانید؛ بدون تیک «موافقم» ورود توکن ممکن نیست.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextMid,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "فارسی:",
            style = MaterialTheme.typography.labelLarge,
            color = CitrusColors.TextLow,
        )
        RiskText.BODY_FA.forEach { line ->
            Text(
                text = "• " + line,
                style = MaterialTheme.typography.bodySmall,
                color = CitrusColors.TextMid,
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = "English:",
            style = MaterialTheme.typography.labelLarge.copy(textDirection = TextDirection.Ltr),
            color = CitrusColors.TextLow,
        )
        RiskText.BODY_EN.forEach { line ->
            Text(
                text = "• " + line,
                style = MaterialTheme.typography.bodySmall.copy(textDirection = TextDirection.Ltr),
                color = CitrusColors.TextMid,
            )
        }
        Spacer(Modifier.height(8.dp))
        Surface(
            color = CitrusColors.Coral.copy(alpha = 0.12f),
            border = BorderStroke(1.dp, CitrusColors.Coral.copy(alpha = 0.55f)),
            shape = RoundedCornerShape(16.dp),
        ) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = RiskText.TOS_NOTICE_FA,
                    style = MaterialTheme.typography.bodyMedium,
                    color = CitrusColors.Coral,
                )
                Text(
                    text = RiskText.TOS_NOTICE_EN,
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextMid,
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .toggleable(value = stage.agreed, role = Role.Checkbox) { vm.toggleAgree() }
                .padding(vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(checked = stage.agreed, onCheckedChange = null)
            Spacer(Modifier.width(8.dp))
            Text(
                text = RiskText.AGREE_LABEL_FA,
                style = MaterialTheme.typography.bodyMedium,
                color = CitrusColors.TextHi,
                modifier = Modifier.weight(1f),
            )
        }
        Spacer(Modifier.height(8.dp))
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            GlowButton(
                text = RiskText.AGREE_BUTTON_FA,
                onClick = { vm.acceptRisk() },
                enabled = stage.agreed,
                enHint = RiskText.AGREE_BUTTON_EN,
            )
            GlowButton(
                text = "انصراف",
                onClick = { vm.declineRisk() },
                variant = GlowButtonVariant.SECONDARY,
                enHint = "Cancel",
            )
        }
    }
}

// ─────────────────────────────── Token entry ───────────────────────────────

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

    GlassCard(accent = CitrusColors.Lemon) {
        Text(
            text = providerLabel + " token",
            style = MaterialTheme.typography.titleMedium,
            color = CitrusColors.TextHi,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = if (isCloudflare) {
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
            color = CitrusColors.TextMid,
        )
        Spacer(Modifier.height(10.dp))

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
            color = CitrusColors.Mint,
            onClick = { vm.setTokenMode(TokenMode.SCOPED_RECOMMENDED) },
        )
        Spacer(Modifier.height(6.dp))
        ModeRow(
            selected = stage.mode == TokenMode.FULL_ACCESS_ACK,
            label = if (isCloudflare) {
                "Broad-permission API Token (Not recommended)"
            } else {
                "Legacy full-access token sbp_… (Not recommended)"
            },
            color = CitrusColors.Coral,
            onClick = { vm.setTokenMode(TokenMode.FULL_ACCESS_ACK) },
        )
        if (stage.mode == TokenMode.FULL_ACCESS_ACK) {
            Spacer(Modifier.height(8.dp))
            Surface(
                color = CitrusColors.Coral.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, CitrusColors.Coral.copy(alpha = 0.55f)),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = if (isCloudflare) {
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
                        color = CitrusColors.Coral,
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .toggleable(value = stage.fullAccessAck, role = Role.Checkbox) {
                                vm.setFullAccessAck(!stage.fullAccessAck)
                            },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = stage.fullAccessAck, onCheckedChange = null)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isCloudflare) {
                                "I understand this API Token has broad permissions; use a dedicated account. / " +
                                    "می‌دانم این توکن دسترسی گسترده دارد و از حساب اختصاصی استفاده می‌کنم."
                            } else {
                                "I understand legacy sbp_ grants full-account access; use a dedicated account. / " +
                                    "می‌دانم توکن قدیمی به کل حساب دسترسی دارد."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = CitrusColors.TextMid,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(10.dp))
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
        Spacer(Modifier.height(8.dp))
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
        Spacer(Modifier.height(8.dp))
        // Always available on the token screen: the token is usually pasted from the
        // clipboard, so the wipe button must remain reachable after the field clears.
        OutlinedButton(onClick = { vm.clearClipboard() }, modifier = Modifier.fillMaxWidth()) {
            Text("Clear Clipboard")
        }

        Spacer(Modifier.height(8.dp))
        GlowAccordion(
            title = "پیشرفته (برای توکن‌های Account-owned / خطای 403)",
            subtitle = if (isCloudflare) "Account ID (32 hex)" else "Project ref (optional)",
        ) {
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
        }

        stage.errorCode?.let { code ->
            Spacer(Modifier.height(8.dp))
            InlineNotice(
                title = "Error $code",
                body = stage.errorMessage ?: CloudErrorCodes.actionHint(code),
                tone = CitrusColors.Coral,
                icon = "⚠️",
            )
        }

        Spacer(Modifier.height(10.dp))
        val verifyEnabled = !stage.verifying && tokenText.isNotBlank() &&
            (stage.mode == TokenMode.SCOPED_RECOMMENDED || stage.fullAccessAck)
        GlowButton(
            text = if (stage.verifying) "در حال تأیید…" else "Verify & save on this device (encrypted)",
            onClick = { vm.submitToken(tokenText, manualAccountId, projectRef) },
            enabled = verifyEnabled,
            loading = stage.verifying,
        )

        Spacer(Modifier.height(8.dp))
        Text(
            text = "پس از Verify موفق، توکن با AES-256-GCM در Android Keystore رمز می‌شود و متن خام از حافظه پاک می‌شود.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextLow,
        )
        Text(
            text = "اسکرین‌شات در همهٔ صفحات آزاد است؛ فیلد توکن به‌صورت پیش‌فرض نقطه‌ای/مخفی است تا در اسکرین‌شات تصادفی کلید دیده نشود — فقط با زدن Show نمایش داده می‌شود.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextLow,
        )
    }
}

@Composable
private fun ModeRow(selected: Boolean, label: String, color: Color, onClick: () -> Unit) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = selected, role = Role.RadioButton) { onClick() },
        color = if (selected) color.copy(alpha = 0.14f) else CitrusColors.Glass2,
        border = BorderStroke(1.dp, if (selected) color else CitrusColors.Hairline),
        shape = RoundedCornerShape(16.dp),
    ) {
        Text(
            text = (if (selected) "● " else "○ ") + label,
            color = if (selected) color else CitrusColors.TextMid,
            modifier = Modifier.padding(12.dp),
            style = MaterialTheme.typography.bodyMedium.copy(textDirection = TextDirection.Ltr),
        )
    }
}

// ─────────────────────────────── Archive stage ───────────────────────────────

@Composable
private fun ArchiveStageScreen(
    stage: CloudStage.ArchiveStage,
    vm: CloudViewModel,
    payoutAddress: String,
    role: CloudRole?,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (role?.hasMiner == true) {
            PayoutAddressCard(payoutAddress, vm)
        }
        GlassCard(accent = CitrusColors.Cyan) {
            Text(
                text = "آرشیو نود کجا باشد؟",
                style = MaterialTheme.typography.titleMedium,
                color = CitrusColors.TextHi,
            )
            Text(
                text = "Node archive backend",
                style = MaterialTheme.typography.labelLarge.copy(textDirection = TextDirection.Ltr),
                color = CitrusColors.TextLow,
            )
            Spacer(Modifier.height(8.dp))
            ArchiveButton(
                emoji = "🍋",
                title = "PureCF (پیشنهادی) — Durable Object، بدون سرویس بیرونی",
                subtitle = "رایگان، بدون pause؛ بهترین برای آرشیو چندساله.",
                selected = stage.choice == ArchiveChoice.PURE_CF,
                onClick = { vm.selectArchive(ArchiveChoice.PURE_CF) },
            )
            Spacer(Modifier.height(8.dp))
            ArchiveButton(
                emoji = "🐘",
                title = "Supabase Free — نیازمند توکن Supabase",
                subtitle = "ظرفیت ۵۰۰MB (~۱٫۹ سال)؛ یک هفته بی‌فعالیتی pause می‌شود.",
                selected = stage.choice == ArchiveChoice.SUPABASE,
                onClick = { vm.selectArchive(ArchiveChoice.SUPABASE) },
            )
            Spacer(Modifier.height(8.dp))
            ArchiveButton(
                emoji = "🚧",
                title = "Neon (دستی) — به‌زودی",
                subtitle = "در این نسخه فعال نیست: ورودی DATABASE_URL و مهاجرت Neon در جادوگر وجود ندارد.",
                selected = false,
                onClick = {},
                enabled = false,
            )
        }
    }
}

@Composable
private fun ArchiveButton(
    emoji: String,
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
        color = if (selected) CitrusColors.Lemon.copy(alpha = 0.12f) else CitrusColors.Glass2,
        border = BorderStroke(1.dp, if (selected) CitrusColors.Lemon else CitrusColors.Hairline),
        shape = RoundedCornerShape(18.dp),
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(CitrusColors.Glass3),
                contentAlignment = Alignment.Center,
            ) {
                Text(text = emoji, fontSize = 18.sp)
            }
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    text = (if (selected) "● " else "○ ") + title,
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (enabled) CitrusColors.TextHi else CitrusColors.TextLow,
                )
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = CitrusColors.TextLow)
            }
        }
    }
}

// ─────────────────────────────── Deploy wizard ───────────────────────────────

private fun deployStepTitleFa(step: DeployStep): String = when (step) {
    DeployStep.TOKEN -> "تأیید توکن و حساب"
    DeployStep.SUBDOMAIN -> "زیردامنهٔ workers.dev"
    DeployStep.BUNDLE -> "بررسی باندل و کلیدها"
    DeployStep.MIGRATE -> "مهاجرت Supabase و قرارداد"
    DeployStep.UPLOAD -> "آپلود ورکرها"
    DeployStep.CONFIGURE -> "Secret، زیردامنه و زمان‌بندی"
    DeployStep.VERIFY -> "سلامت‌سنجی و تأیید پین"
}

@Composable
private fun DeployWizardScreen(stage: CloudStage.LiveDeployWizard, state: CloudUiState, vm: CloudViewModel) {
    val haptics = LocalHapticFeedback.current
    val allDone = stage.steps.all { it.state is StepState.DONE }
    var greenTick by remember { mutableIntStateOf(0) }
    LaunchedEffect(allDone) {
        if (allDone) {
            greenTick += 1
            haptics.performHapticFeedback(HapticFeedbackType.LongPress)
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        if (stage.plan.role.hasMiner) {
            val failedPayout = stage.steps.any { rec ->
                val st = rec.state
                st is StepState.FAILED && (st.code == "E-0401" || st.code == "E-0804")
            }
            if (failedPayout) {
                InlineNotice(
                    title = "آدرس پاداش ماینر",
                    body = "مرحلهٔ استقرار به آدرس پاداش معتبر نیاز دارد — آدرس zu21… یا zuot1… را در کادر زیر پیست کنید و «Retry step 3» را بزنید.",
                    tone = CitrusColors.Amber,
                    icon = "⚠️",
                )
            }
            PayoutAddressCard(state.payoutAddress, vm)
        }

        Box(modifier = Modifier.fillMaxWidth()) {
            GlassCard(accent = if (allDone) CitrusColors.Mint else CitrusColors.Lemon) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "جادوگر استقرار زنده",
                        style = MaterialTheme.typography.titleMedium,
                        color = CitrusColors.TextHi,
                        modifier = Modifier.weight(1f),
                    )
                    StatusChip(
                        text = when {
                            stage.running -> "RUNNING"
                            stage.resumable -> "RESUMABLE"
                            allDone -> "DONE"
                            else -> "READY"
                        },
                        tone = when {
                            stage.running -> CitrusColors.Lemon
                            allDone -> CitrusColors.Mint
                            else -> CitrusColors.Cyan
                        },
                        pulsing = stage.running,
                    )
                }
                Spacer(Modifier.height(8.dp))
                KeyValueRow("plan", stage.plan.id)
                KeyValueRow("steps", stage.steps.size.toString())
                Text(
                    text = "هر گام idempotent است و بعد از خطا فقط همان گام تکرار می‌شود. تغییرات Cron و زیردامنه تا ۱۵ دقیقه propagate می‌شوند.",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
                Spacer(Modifier.height(10.dp))
                stage.steps.forEachIndexed { index, rec ->
                    StepRow(index, rec, stage.running, vm)
                    if (index != stage.steps.lastIndex) {
                        Box(
                            modifier = Modifier
                                .padding(start = 15.dp)
                                .width(2.dp)
                                .height(12.dp)
                                .background(CitrusColors.Hairline),
                        )
                    }
                }
            }
            CelebrationBurst(
                triggerKey = greenTick,
                modifier = Modifier.matchParentSize(),
            )
        }

        when {
            allDone -> {
                if (state.persisted.deploy?.completed != true && !stage.running) {
                    // Recovered after a restart between the final step and DeployFinished:
                    // give the user an explicit way out of the wizard into the monitor.
                    GlassCard(accent = CitrusColors.Mint) {
                        Text(
                            text = "همه گام‌ها موفق — برای ورود به داشبورد زنده ادامه دهید.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = CitrusColors.Mint,
                        )
                        Spacer(Modifier.height(10.dp))
                        GlowButton(
                            text = "ورود به داشبورد",
                            onClick = { vm.finishCompletedDeploy() },
                            enHint = "Continue to dashboard",
                        )
                    }
                } else {
                    InlineNotice(
                        title = "همه گام‌ها موفق",
                        body = "در حال ورود به داشبورد زنده…",
                        tone = CitrusColors.Mint,
                        icon = "✨",
                    )
                }
            }
            !stage.running -> {
                val failedRec = stage.steps.firstOrNull { it.state is StepState.FAILED }
                val failedState = failedRec?.state as? StepState.FAILED
                if (failedState != null && !failedState.retryable) {
                    // Never show a dead "Resume" button that the state machine rejects:
                    // explain how to recover instead (Back → fix input / re-enter token).
                    InlineNotice(
                        title = "خطای غیرقابل Retry · " + failedState.code,
                        body = "این خطا قابل Retry نیست — با دکمهٔ «بازگشت / Back» برگردید، ورودی/توکن را اصلاح کنید و دوباره استقرار را شروع کنید.",
                        tone = CitrusColors.Coral,
                        icon = "✕",
                    )
                } else {
                    val failedIdx = stage.steps.indexOfFirst { it.state is StepState.FAILED }
                    val label = if (failedIdx >= 0) {
                        "تلاش دوباره برای گام " + persianDigits(stage.steps[failedIdx].step.number.toString()) + " / Retry step " + stage.steps[failedIdx].step.number
                    } else if (stage.resumable) "ادامهٔ استقرار / Resume deploy" else "شروع استقرار / Start deploy"
                    GlowButton(
                        text = label,
                        onClick = {
                            if (failedIdx >= 0) vm.retryStep(failedIdx) else vm.startDeploy()
                        },
                    )
                }
            }
            else -> {
                InlineNotice(
                    title = "استقرار در حال اجراست",
                    body = "صبر کنید گام فعلی تمام شود؛ رفتن به صفحهٔ قبل تا پایان گام ممکن نیست.",
                    tone = CitrusColors.Cyan,
                    icon = "⏳",
                )
            }
        }
    }
}

@Composable
private fun StepRow(index: Int, rec: StepRecord, running: Boolean, vm: CloudViewModel) {
    val state = rec.state
    val tone: Color = when (state) {
        StepState.PENDING -> CitrusColors.TextLow
        StepState.RUNNING -> CitrusColors.Lemon
        is StepState.DONE -> CitrusColors.Mint
        is StepState.FAILED -> CitrusColors.Coral
    }
    val symbol = when (state) {
        StepState.PENDING -> "○"
        StepState.RUNNING -> "◉"
        is StepState.DONE -> "✓"
        is StepState.FAILED -> "✕"
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = CitrusColors.Glass2,
        border = BorderStroke(1.dp, if (state is StepState.FAILED) CitrusColors.Coral else CitrusColors.Hairline),
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(32.dp)
                        .clip(CircleShape)
                        .background(tone.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = symbol,
                        color = tone,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        text = persianDigits(rec.step.number.toString()) + ". " + deployStepTitleFa(rec.step),
                        style = MaterialTheme.typography.titleSmall,
                        color = tone,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = rec.step.id,
                        style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                        color = CitrusColors.TextLow,
                    )
                }
            }
            when (state) {
                is StepState.DONE -> if (state.detail.isNotBlank()) {
                    TechValue(
                        value = sanitizeLabel(state.detail, 180),
                        color = CitrusColors.TextMid,
                        style = MaterialTheme.typography.bodySmall,
                        textAlign = TextAlign.Start,
                        maxLines = 3,
                    )
                }
                is StepState.FAILED -> {
                    Text(
                        text = state.code,
                        style = MaterialTheme.typography.labelLarge.copy(textDirection = TextDirection.Ltr),
                        color = CitrusColors.Coral,
                    )
                    Text(
                        text = sanitizeLabel(state.message.ifBlank { CloudErrorCodes.actionHint(state.code) }, 200),
                        style = MaterialTheme.typography.bodySmall,
                        color = CitrusColors.TextMid,
                    )
                    if (state.retryable) {
                        OutlinedButton(
                            onClick = { vm.retryStep(index) },
                            enabled = !running,
                        ) {
                            Text("Retry step " + rec.step.number)
                        }
                    } else {
                        Text(
                            text = "این خطا قابل Retry نیست.",
                            style = MaterialTheme.typography.labelMedium,
                            color = CitrusColors.TextLow,
                        )
                    }
                }
                else -> Unit
            }
        }
    }
}
