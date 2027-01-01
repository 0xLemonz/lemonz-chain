package com.lemonz.cloudminer.core

/** Version of the risk acknowledgement text; bumping it re-arms the `Agree` gate. */
const val RISK_ACK_VERSION: String = "p7.1"

/**
 * Exact user-facing risk notice (Blueprint §7.2). Every bullet is mandatory on the
 * RiskWarning screen; both FA and EN must be shown and the ToS sentence is verbatim.
 */
object RiskText {
    const val TITLE_FA: String = "⚠️ از اکانت اصلی خود استفاده نکنید!"
    const val TITLE_EN: String = "⚠️ Do NOT use your primary account."
    const val TOS_NOTICE_FA: String =
        "مسئولیت پایبندی به شرایط استفادهٔ (ToS) کلودفلر/سوپابیس دربارهٔ اجرای PoW روی پلن رایگان بر عهدهٔ کاربر است."
    const val TOS_NOTICE_EN: String =
        "You are responsible for complying with the Cloudflare/Supabase Terms of Service regarding running PoW on the free plan."
    const val AGREE_LABEL_FA: String = "می‌فهمم و با ریسک‌ها موافقم"
    const val AGREE_LABEL_EN: String = "I understand and agree"
    const val AGREE_BUTTON_FA: String = "موافقم و ادامه می‌دهم"
    const val AGREE_BUTTON_EN: String = "Agree & Continue"

    val BODY_FA: List<String> = listOf(
        "یک حساب Cloudflare رایگان (و در صورت نیاز Supabase) جداگانه و فقط برای این کار بسازید؛ سقف‌های روزانه در سطح حساب مشترک‌اند.",
        "توکن شما فقط روی همین گوشی (Android Keystore) ذخیره می‌شود — نه سرور ما، نه لاگ، نه بکاپ. اپ مستقیم با api.cloudflare.com / api.supabase.com صحبت می‌کند.",
        "سقف واقعی Workers Free ۱۰ میلی‌ثانیه CPU در هر اجرا است؛ ماینر ابری در هر دقیقه حداکثر ۹۶ هش انجام می‌دهد — وعدهٔ درآمد یا هش‌ریت بالا نیست.",
        "ماینینگ ابری اختیاری است و بار آن روی حساب خودتان است؛ کلودفلر می‌تواند مصرف را محدود یا حساب را تعلیق کند.",
        TOS_NOTICE_FA,
        "برای توقف فوری: دکمهٔ «Revoke & Wipe» در داشبورد و «حذف استقرار» Workerها را از حساب شما حذف می‌کند.",
        "Supabase Free پس از یک هفته بی‌فعالیتی pause می‌شود؛ ظرفیت DB آن ۵۰۰MB است و برای آرشیو چندساله PureCF/Neon بهتر است.",
        "توکن را در هیچ‌جا (چت/عکس/یادداشت) به اشتراک نگذارید — پس از چسباندن اینجا فقط در همین اپ رمز می‌شود.",
    )

    val BODY_EN: List<String> = listOf(
        "Create a separate, dedicated free Cloudflare account (and Supabase if needed); daily limits are shared across every product on the account.",
        "Your token is stored only on this phone (Android Keystore) — never on our servers, logs, or backups. The app talks directly to api.cloudflare.com / api.supabase.com.",
        "Workers Free allows 10 ms CPU per invocation; the cloud miner does at most 96 hashes per minute and never promises revenue or high hashrate.",
        "Cloud mining is optional and runs on your own account; Cloudflare may limit usage or suspend an account for abnormal load.",
        TOS_NOTICE_EN,
        "Immediate stop: the dashboard's Revoke & Wipe button wipes the local token, and Delete deployment removes the Workers from your account.",
        "Supabase Free pauses after one week of inactivity; its DB is 500 MB and PureCF/Neon are better for multi-year archives.",
        "Never share the token anywhere (chat/photo/notes) — once pasted here it is encrypted only inside this app.",
    )
}

/** Screens of the Cloud-LEC onboarding flow (Blueprint §7.1). */
sealed interface CloudStage {
    data object Loading : CloudStage
    data object RoleSelect : CloudStage
    data class RiskWarning(val agreed: Boolean = false) : CloudStage
    data class TokenEntry(
        val provider: CloudProvider = CloudProvider.CLOUDFLARE,
        val mode: TokenMode = TokenMode.SCOPED_RECOMMENDED,
        val fullAccessAck: Boolean = false,
        val verifying: Boolean = false,
        val errorCode: String? = null,
        val errorMessage: String? = null,
        val fingerprint: TokenFingerprint? = null,
    ) : CloudStage
    data class ArchiveStage(val choice: ArchiveChoice = ArchiveChoice.PURE_CF) : CloudStage
    data class LiveDeployWizard(
        val plan: DeployPlan,
        val steps: List<StepRecord>,
        val running: Boolean = false,
        val resumable: Boolean = false,
    ) : CloudStage
    data class LiveMonitorDashboard(val snapshot: MonitorSnapshot) : CloudStage
}

/** Input events for [OnboardingStateMachine]. */
sealed interface CloudEvent {
    data class Loaded(val persisted: OnboardingPersisted) : CloudEvent
    data class SelectRole(val role: CloudRole) : CloudEvent
    data object ToggleAgree : CloudEvent
    data class AcceptRisk(val nowMs: Long) : CloudEvent
    data object DeclineRisk : CloudEvent
    data class OpenToken(val provider: CloudProvider) : CloudEvent
    data class SetTokenMode(val mode: TokenMode) : CloudEvent
    data class SetFullAccessAck(val acknowledged: Boolean) : CloudEvent
    data object SubmitToken : CloudEvent
    data class TokenVerified(val fingerprint: TokenFingerprint) : CloudEvent
    data class TokenFailed(val code: String, val message: String = "") : CloudEvent
    data class SelectArchive(val choice: ArchiveChoice) : CloudEvent
    data object StartDeploy : CloudEvent
    data class StepUpdated(val index: Int, val state: StepState) : CloudEvent
    data class RetryStep(val index: Int) : CloudEvent
    data class DeployFinished(val pins: DeployedPins) : CloudEvent
    data object OpenMonitor : CloudEvent
    data object RerunDeploy : CloudEvent

    /** Reconnect to an existing node/miner deployment by its workers.dev origin(s) — no token. */
    data class ReconnectExisting(val nodeUrl: String = "", val minerUrl: String = "") : CloudEvent

    /** Monitor dashboard → role screen ("تغییر/تنظیم مجدد / Switch deployment"). */
    data object SwitchDeployment : CloudEvent
    data class WipeDeployToken(val nowMs: Long) : CloudEvent
    data class ConfirmWipeAndRevoke(val nowMs: Long) : CloudEvent
    data class DeleteDeployment(val confirmed: Boolean = true) : CloudEvent
    data class RotateToken(val fingerprint: TokenFingerprint) : CloudEvent
    /** Phase 21C (A-15) — keep [OnboardingPersisted.deployTokenPresent] in sync with TokenStore. */
    data class SetDeployTokenPresent(val present: Boolean) : CloudEvent
    /** Phase 21C — explicit two-step opt-in for `Classic Pool Mode (lec-pool)` (default OFF). */
    data class SetLegacyPool(val enabled: Boolean, val ackVersion: String? = null) : CloudEvent
    data class ToggleMinerPause(val nowMs: Long) : CloudEvent
    data class SwitchNode(val nodeId: String) : CloudEvent
    data object ClearClipboard : CloudEvent
    data class MonitorUpdated(val snapshot: MonitorSnapshot) : CloudEvent
    data object OnPause : CloudEvent
    data object OnResume : CloudEvent

    /** System/visible Back: step one screen backwards in the onboarding flow. */
    data object Back : CloudEvent
}

/**
 * Deterministic, pure onboarding state machine (Blueprint §7.1).
 *
 * Hard invariants (tested by `OnboardingStateMachineTest`):
 * * INV-1 / S-01: no `TokenEntry`, `ArchiveStage` or `LiveDeployWizard` can be reached
 *   unless `riskAck.version == RISK_ACK_VERSION && acceptedAtMs != null`.
 * * INV-2: the state never carries a raw token — only [TokenFingerprint].
 * * INV-3: `FULL_ACCESS_ACK` requires `fullAccessAck == true` before submit is enabled.
 * * INV-4: steps are idempotent; `RetryStep` only retries a retryable FAILED step; resume
 *   continues from the first non-DONE step stored in [DeployRecord].
 * * INV-5: `ConfirmWipeAndRevoke` atomically clears the token flag and persists `wiped`.
 * * INV-7: `DeployFinished` refuses to enter the monitor unless the Supabase contract
 *   check step finished with [DeployService.CONTRACT_OK_DETAIL].
 */
class OnboardingStateMachine(
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    var stage: CloudStage = CloudStage.Loading
        private set

    var persisted: OnboardingPersisted = OnboardingPersisted()
        private set

    var paused: Boolean = false
        private set

    /** Reason string of the last rejected event (null when the event was applied). */
    var lastRejected: String? = null
        private set

    var clipboardClearRequested: Boolean = false
        private set

    var revokeRequested: Boolean = false
        private set

    var deleteDeploymentRequested: Boolean = false
        private set

    /** Callback invoked after every persisted-state change (ViewModel persists it). */
    var onPersist: ((OnboardingPersisted) -> Unit)? = null

    // ---- guards ---------------------------------------------------------------------

    fun riskAccepted(): Boolean {
        val ack = persisted.riskAck ?: return false
        return ack.version == RISK_ACK_VERSION && ack.acceptedAtMs > 0L
    }

    /** True only when the risk gate has been explicitly accepted for the current text. */
    fun canEnterTokenEntry(): Boolean = riskAccepted()

    /** INV-3: Submit is enabled only for Scoped tokens or acknowledged Full-Access tokens. */
    fun submitEnabled(): Boolean {
        val s = stage as? CloudStage.TokenEntry ?: return false
        if (!canEnterTokenEntry()) return false
        return s.mode == TokenMode.SCOPED_RECOMMENDED || s.fullAccessAck
    }

    fun snapshotOrNull(): MonitorSnapshot? = (stage as? CloudStage.LiveMonitorDashboard)?.snapshot

    /** True when Back can move to the previous onboarding screen (not while deploying). */
    fun canGoBack(): Boolean = when (val s = stage) {
        is CloudStage.RiskWarning -> true
        is CloudStage.TokenEntry -> true
        is CloudStage.ArchiveStage -> true
        is CloudStage.LiveDeployWizard -> !s.running
        else -> false
    }

    // ---- transitions ----------------------------------------------------------------

    fun dispatch(event: CloudEvent): CloudStage {
        lastRejected = null
        when (event) {
            is CloudEvent.Loaded -> onLoaded(event.persisted)
            is CloudEvent.SelectRole -> onSelectRole(event.role)
            CloudEvent.ToggleAgree -> onToggleAgree()
            is CloudEvent.AcceptRisk -> onAcceptRisk(event.nowMs)
            CloudEvent.DeclineRisk -> onDeclineRisk()
            is CloudEvent.OpenToken -> onOpenToken(event.provider)
            is CloudEvent.SetTokenMode -> onSetTokenMode(event.mode)
            is CloudEvent.SetFullAccessAck -> onSetFullAccessAck(event.acknowledged)
            CloudEvent.SubmitToken -> onSubmitToken()
            is CloudEvent.TokenVerified -> onTokenVerified(event.fingerprint)
            is CloudEvent.TokenFailed -> onTokenFailed(event.code, event.message)
            is CloudEvent.SelectArchive -> onSelectArchive(event.choice)
            CloudEvent.StartDeploy -> onStartDeploy()
            is CloudEvent.StepUpdated -> onStepUpdated(event.index, event.state)
            is CloudEvent.RetryStep -> onRetryStep(event.index)
            is CloudEvent.DeployFinished -> onDeployFinished(event.pins)
            CloudEvent.OpenMonitor -> onOpenMonitor()
            CloudEvent.RerunDeploy -> onRerunDeploy()
            is CloudEvent.ReconnectExisting -> onReconnectExisting(event.nodeUrl, event.minerUrl)
            CloudEvent.SwitchDeployment -> onSwitchDeployment()
            is CloudEvent.WipeDeployToken -> onWipeDeployToken()
            is CloudEvent.ConfirmWipeAndRevoke -> onConfirmWipeAndRevoke()
            is CloudEvent.DeleteDeployment -> onDeleteDeployment(event.confirmed)
            is CloudEvent.RotateToken -> onRotateToken(event.fingerprint)
            is CloudEvent.SetDeployTokenPresent -> onSetDeployTokenPresent(event.present)
            is CloudEvent.SetLegacyPool -> onSetLegacyPool(event.enabled, event.ackVersion)
            is CloudEvent.ToggleMinerPause -> onToggleMinerPause()
            is CloudEvent.SwitchNode -> onSwitchNode(event.nodeId)
            CloudEvent.ClearClipboard -> {
                clipboardClearRequested = true
            }
            is CloudEvent.MonitorUpdated -> onMonitorUpdated(event.snapshot)
            CloudEvent.OnPause -> onPause()
            CloudEvent.OnResume -> {
                paused = false
            }
            CloudEvent.Back -> onBack()
        }
        return stage
    }

    private fun reject(reason: String) {
        lastRejected = reason
    }

    private fun save(p: OnboardingPersisted) {
        persisted = p
        onPersist?.invoke(p)
    }

    private fun onLoaded(p: OnboardingPersisted) {
        paused = false
        persisted = p
        stage = when {
            p.role == null -> CloudStage.RoleSelect
            // Token-free reconnect monitor survives restarts even without a risk ack
            // (no token / no deploy / no mining runs on the user's account).
            p.deploy == null && hasReconnectUrls(p.pins) -> CloudStage.LiveMonitorDashboard(baseSnapshot(p))
            !riskAccepted() -> CloudStage.RoleSelect
            p.deploy != null && p.deploy!!.completed -> CloudStage.LiveMonitorDashboard(baseSnapshot(p))
            p.deploy != null -> {
                val rec = p.deploy!!
                val plan = DeployPlan(rec.planId, rec.role, rec.archive, rec.steps.map { it.step })
                CloudStage.LiveDeployWizard(plan, rec.steps, running = false, resumable = true)
            }
            else -> CloudStage.TokenEntry(CloudProvider.CLOUDFLARE, TokenMode.SCOPED_RECOMMENDED)
        }
    }

    private fun hasReconnectUrls(pins: DeployedPins?): Boolean =
        pins != null && (!pins.nodeUrl.isNullOrBlank() || !pins.minerUrl.isNullOrBlank())

    private fun baseSnapshot(p: OnboardingPersisted): MonitorSnapshot = MonitorSnapshot(
        minerPaused = p.minerPaused,
        deployTokenPresent = p.deployTokenPresent,
        preferredNodeId = p.preferredNodeId,
        budget = CloudBudget.estimate(p.role ?: CloudRole.MINER, p.alarmBoost),
    )

    private fun onSelectRole(role: CloudRole) {
        if (stage !is CloudStage.RoleSelect) {
            reject("role_select_expected")
            return
        }
        val changed = persisted.role != null && persisted.role != role
        val updated = persisted.copy(
            role = role,
            // Archive backend only applies to a node/both deploy (MINER never has a node
            // archive, so a previously saved SUPABASE choice must not force a Supabase
            // token on a miner-only deploy).
            archive = if (role.hasNode) persisted.archive else ArchiveChoice.PURE_CF,
            deploy = if (changed) null else persisted.deploy,
            pins = if (changed) null else persisted.pins,
        )
        save(updated)
        stage = if (!riskAccepted()) {
            CloudStage.RiskWarning(agreed = false)
        } else {
            CloudStage.TokenEntry(CloudProvider.CLOUDFLARE, TokenMode.SCOPED_RECOMMENDED)
        }
    }

    private fun onToggleAgree() {
        val s = stage as? CloudStage.RiskWarning ?: run { reject("risk_warning_expected"); return }
        stage = s.copy(agreed = !s.agreed)
    }

    private fun onAcceptRisk(nowMs: Long) {
        val s = stage as? CloudStage.RiskWarning ?: run { reject("risk_warning_expected"); return }
        if (!s.agreed) {
            reject("agree_required")
            return
        }
        val ack = RiskAck(version = RISK_ACK_VERSION, acceptedAtMs = nowMs)
        save(persisted.copy(riskAck = ack))
        stage = CloudStage.TokenEntry(CloudProvider.CLOUDFLARE, TokenMode.SCOPED_RECOMMENDED)
    }

    private fun onDeclineRisk() {
        if (stage !is CloudStage.RiskWarning) {
            reject("risk_warning_expected")
            return
        }
        save(persisted.copy(role = null))
        stage = CloudStage.RoleSelect
    }

    /**
     * One-step Back navigation mirroring the onboarding stack:
     * RoleSelect ← RiskWarning ← TokenEntry(Cloudflare)
     * ArchiveStage ← TokenEntry(Supabase)
     * TokenEntry(Cloudflare) ← ArchiveStage
     * ArchiveStage / TokenEntry(Cloudflare, miner) ← LiveDeployWizard (when not running)
     */
    private fun onBack() {
        when (val s = stage) {
            is CloudStage.RiskWarning -> {
                save(persisted.copy(role = null))
                stage = CloudStage.RoleSelect
            }
            is CloudStage.TokenEntry -> {
                stage = when (s.provider) {
                    CloudProvider.SUPABASE -> CloudStage.ArchiveStage(persisted.archive)
                    CloudProvider.CLOUDFLARE -> CloudStage.RiskWarning(agreed = riskAccepted())
                }
            }
            is CloudStage.ArchiveStage -> {
                stage = CloudStage.TokenEntry(CloudProvider.CLOUDFLARE, TokenMode.SCOPED_RECOMMENDED)
            }
            is CloudStage.LiveDeployWizard -> {
                if (s.running) {
                    reject("deploy_running")
                    return
                }
                val role = persisted.role ?: s.plan.role
                stage = if (role.hasNode) {
                    CloudStage.ArchiveStage(persisted.archive)
                } else {
                    CloudStage.TokenEntry(CloudProvider.CLOUDFLARE, TokenMode.SCOPED_RECOMMENDED)
                }
            }
            else -> reject("back_not_available")
        }
    }

    private fun onOpenToken(provider: CloudProvider) {
        // S-01 hard gate: the risk acknowledgement is checked before any token screen.
        if (!canEnterTokenEntry()) {
            reject("risk_ack_required")
            return
        }
        val allowed = when (provider) {
            CloudProvider.CLOUDFLARE -> stage is CloudStage.ArchiveStage || stage is CloudStage.TokenEntry
            CloudProvider.SUPABASE -> stage is CloudStage.ArchiveStage || stage is CloudStage.TokenEntry
        }
        if (!allowed) {
            reject("token_entry_not_allowed_here")
            return
        }
        stage = CloudStage.TokenEntry(provider, TokenMode.SCOPED_RECOMMENDED)
    }

    private fun onSetTokenMode(mode: TokenMode) {
        val s = stage as? CloudStage.TokenEntry ?: run { reject("token_entry_expected"); return }
        // Switching mode always clears the previous acknowledgement (double-confirm).
        stage = s.copy(mode = mode, fullAccessAck = false, errorCode = null, errorMessage = null)
    }

    private fun onSetFullAccessAck(acknowledged: Boolean) {
        val s = stage as? CloudStage.TokenEntry ?: run { reject("token_entry_expected"); return }
        stage = s.copy(fullAccessAck = if (s.mode == TokenMode.FULL_ACCESS_ACK) acknowledged else false)
    }

    private fun onSubmitToken() {
        val s = stage as? CloudStage.TokenEntry ?: run { reject("token_entry_expected"); return }
        if (!canEnterTokenEntry()) {
            reject("risk_ack_required")
            stage = CloudStage.RoleSelect
            return
        }
        if (s.mode == TokenMode.FULL_ACCESS_ACK && !s.fullAccessAck) {
            reject("full_access_ack_required")
            return
        }
        stage = s.copy(verifying = true, errorCode = null, errorMessage = null)
    }

    private fun onTokenFailed(code: String, message: String) {
        val s = stage as? CloudStage.TokenEntry ?: run { reject("token_entry_expected"); return }
        stage = s.copy(
            verifying = false,
            errorCode = code,
            errorMessage = CloudRedactor.redact(message),
        )
    }

    private fun onTokenVerified(fp: TokenFingerprint) {
        val s = stage as? CloudStage.TokenEntry ?: run { reject("token_entry_expected"); return }
        if (!canEnterTokenEntry()) {
            reject("risk_ack_required")
            stage = CloudStage.RoleSelect
            return
        }
        if (fp.provider != s.provider) {
            reject("provider_mismatch")
            return
        }
        val role = persisted.role ?: run { reject("role_missing"); stage = CloudStage.RoleSelect; return }

        when (fp.provider) {
            CloudProvider.CLOUDFLARE -> {
                if (fp.status != "active" || fp.accountId.isNullOrBlank()) {
                    onTokenFailed(CloudErrorCodes.E_0701, "Cloudflare token is not active or no account was selected")
                    return
                }
            }
            CloudProvider.SUPABASE -> {
                if (fp.legacyFullAccess && (s.mode != TokenMode.FULL_ACCESS_ACK || !s.fullAccessAck)) {
                    onTokenFailed(
                        CloudErrorCodes.E_0701,
                        "Legacy sbp_ token grants full account access — switch to Full-Access and confirm / " +
                            "توکن قدیمی sbp_ به کل حساب دسترسی دارد — حالت Full-access را انتخاب و تیک تأیید را بزنید",
                    )
                    return
                }
                if (fp.status != "ACTIVE_HEALTHY" || fp.projectRef.isNullOrBlank()) {
                    onTokenFailed(CloudErrorCodes.E_0701, "Supabase project is not ACTIVE_HEALTHY")
                    return
                }
            }
        }

        val updated = persisted.copy(
            accountId = if (fp.provider == CloudProvider.CLOUDFLARE) fp.accountId else persisted.accountId,
            supabaseProjectRef = if (fp.provider == CloudProvider.SUPABASE) fp.projectRef else persisted.supabaseProjectRef,
        )
        save(updated)

        if (fp.provider == CloudProvider.CLOUDFLARE && role != CloudRole.MINER) {
            stage = CloudStage.ArchiveStage(updated.archive)
            return
        }
        startFreshPlan(role, updated.archive, updated.alarmBoost)
    }

    private fun onSelectArchive(choice: ArchiveChoice) {
        if (stage !is CloudStage.ArchiveStage) {
            reject("archive_stage_expected")
            return
        }
        val role = persisted.role ?: run { reject("role_missing"); stage = CloudStage.RoleSelect; return }
        if (!canEnterTokenEntry()) {
            reject("risk_ack_required")
            stage = CloudStage.RoleSelect
            return
        }
        // Neon (manual DATABASE_URL paste) has no end-to-end support in the one-tap
        // deployer (no DATABASE_URL input, no migration step), so selecting it would
        // produce a node with LEC_STORAGE=neon and no connection string. Fail closed
        // instead of shipping a hollow path; the UI shows it as "coming soon".
        if (choice == ArchiveChoice.NEON_MANUAL) {
            reject("archive_neon_manual_unavailable")
            return
        }
        save(persisted.copy(archive = choice))
        if (choice == ArchiveChoice.SUPABASE) {
            stage = CloudStage.TokenEntry(CloudProvider.SUPABASE, TokenMode.SCOPED_RECOMMENDED)
            return
        }
        startFreshPlan(role, choice, persisted.alarmBoost)
    }

    private fun startFreshPlan(role: CloudRole, archive: ArchiveChoice, alarmBoost: Boolean) {
        val effectiveArchive = if (role.hasNode) archive else ArchiveChoice.PURE_CF
        val plan = DeployPlan.forRole(role, effectiveArchive, alarmBoost)
        val record = DeployRecord.empty(plan, clock())
        save(persisted.copy(archive = effectiveArchive, deploy = record))
        stage = CloudStage.LiveDeployWizard(plan, record.steps, running = false, resumable = false)
    }

    private fun onStartDeploy() {
        val w = stage as? CloudStage.LiveDeployWizard ?: run { reject("wizard_expected"); return }
        if (w.running) {
            reject("already_running")
            return
        }
        if (w.steps.all { it.state is StepState.DONE }) {
            reject("nothing_to_run")
            return
        }
        stage = w.copy(running = true)
    }

    private fun onStepUpdated(index: Int, state: StepState) {
        val w = stage as? CloudStage.LiveDeployWizard ?: run { reject("wizard_expected"); return }
        if (index !in w.steps.indices) {
            reject("step_index_out_of_range")
            return
        }
        if (w.steps[index].state is StepState.DONE && state !is StepState.DONE) {
            reject("done_step_is_immutable")
            return
        }
        val steps = w.steps.toMutableList()
        steps[index] = steps[index].copy(state = state)
        val failed = (state as? StepState.FAILED)?.let { w.steps[index].step }
        val record = persisted.deploy?.let { rec ->
            rec.copy(
                steps = steps,
                completed = rec.completed,
                failedStep = failed,
                updatedAtMs = clock(),
            )
        }
        if (record != null) save(persisted.copy(deploy = record))
        stage = w.copy(
            steps = steps,
            running = if (state is StepState.FAILED) false else w.running,
        )
    }

    private fun onRetryStep(index: Int) {
        val w = stage as? CloudStage.LiveDeployWizard ?: run { reject("wizard_expected"); return }
        if (index !in w.steps.indices) {
            reject("step_index_out_of_range")
            return
        }
        val failed = w.steps[index].state as? StepState.FAILED ?: run { reject("step_not_failed"); return }
        if (!failed.retryable) {
            reject("step_not_retryable")
            return
        }
        val steps = w.steps.toMutableList()
        steps[index] = steps[index].copy(state = StepState.RUNNING)
        persisted.deploy?.let { rec ->
            save(persisted.copy(deploy = rec.copy(steps = steps, failedStep = null, updatedAtMs = clock())))
        }
        stage = w.copy(steps = steps, running = true)
    }

    private fun onDeployFinished(pins: DeployedPins) {
        val w = stage as? CloudStage.LiveDeployWizard ?: run { reject("wizard_expected"); return }
        if (!w.steps.all { it.state is StepState.DONE }) {
            reject("steps_incomplete")
            return
        }
        // INV-7 / E-0702: a Supabase-backed node never reaches the monitor without a
        // passing contract check recorded on the MIGRATE step.
        if (w.plan.archive == ArchiveChoice.SUPABASE && w.plan.steps.contains(DeployStep.MIGRATE)) {
            val migrate = w.steps.firstOrNull { it.step == DeployStep.MIGRATE }
            val detail = (migrate?.state as? StepState.DONE)?.detail
            if (detail != DeployService.CONTRACT_OK_DETAIL) {
                val steps = w.steps.toMutableList()
                val idx = steps.indexOfFirst { it.step == DeployStep.MIGRATE }
                if (idx >= 0) {
                    steps[idx] = steps[idx].copy(
                        state = StepState.FAILED(
                            code = CloudErrorCodes.E_0702,
                            retryable = true,
                            message = "lec_storage_contract_check() has not passed — deploy cannot finish",
                        ),
                    )
                }
                persisted.deploy?.let { rec ->
                    save(persisted.copy(deploy = rec.copy(steps = steps, completed = false, updatedAtMs = clock())))
                }
                stage = w.copy(steps = steps, running = false)
                reject("contract_check_required")
                return
            }
        }
        val rec = persisted.deploy?.copy(completed = true, failedStep = null, updatedAtMs = clock())
        val updated = persisted.copy(deploy = rec, pins = pins, deployTokenPresent = persisted.deployTokenPresent)
        save(updated)
        stage = CloudStage.LiveMonitorDashboard(baseSnapshot(updated))
    }

    private fun onOpenMonitor() {
        val w = stage as? CloudStage.LiveDeployWizard ?: run { reject("wizard_expected"); return }
        val rec = persisted.deploy
        if (rec == null || !rec.completed || !w.steps.all { it.state is StepState.DONE }) {
            reject("deploy_not_finished")
            return
        }
        stage = CloudStage.LiveMonitorDashboard(baseSnapshot(persisted))
    }

    private fun onRerunDeploy() {
        if (stage !is CloudStage.LiveMonitorDashboard) {
            reject("monitor_expected")
            return
        }
        val rec = persisted.deploy ?: run { reject("deploy_missing"); return }
        val plan = DeployPlan(rec.planId, rec.role, rec.archive, rec.steps.map { it.step })
        val fresh = DeployRecord.empty(plan, clock())
        save(persisted.copy(deploy = fresh))
        stage = CloudStage.LiveDeployWizard(plan, fresh.steps, running = false, resumable = false)
    }

    /**
     * Reconnect to an existing deployment from the first screen — token-free monitor only.
     * Validated again here (defense in depth) with [ReconnectRules]: only `https://…workers.dev`.
     */
    private fun onReconnectExisting(nodeUrlInput: String, minerUrlInput: String) {
        if (stage !is CloudStage.RoleSelect) {
            reject("role_select_expected")
            return
        }
        when (val r = ReconnectRules.validate(nodeUrlInput, minerUrlInput)) {
            is ReconnectRules.Result.Invalid -> {
                lastRejected = "reconnect_invalid:${r.message}"
                return
            }
            is ReconnectRules.Result.Ok -> {
                val pins = DeployedPins(
                    genesisHash = "",
                    pvkSha256 = "",
                    circuitVersion = 0,
                    nodeId = null,
                    nodeUrl = r.nodeUrl,
                    minerUrl = r.minerUrl,
                    bundleSha256 = "",
                    recordedAtMs = clock(),
                )
                val updated = persisted.copy(
                    role = r.role,
                    deploy = null,
                    pins = pins,
                    minerPaused = false,
                    deployTokenPresent = false,
                )
                save(updated)
                stage = CloudStage.LiveMonitorDashboard(baseSnapshot(updated))
            }
        }
    }

    /**
     * Leaves the monitor dashboard and returns to the first screen (switch deployment /
     * redeploy). Phase 21C (A-15): the encrypted deploy token is KEPT in TokenStore for a
     * one-tap re-deploy, so [OnboardingPersisted.deployTokenPresent] is preserved here
     * instead of being forced to false; the ViewModel re-syncs it against
     * `TokenStore.hasDeployToken()` with [CloudEvent.SetDeployTokenPresent].
     */
    private fun onSwitchDeployment() {
        if (stage !is CloudStage.LiveMonitorDashboard) {
            reject("monitor_expected")
            return
        }
        save(
            persisted.copy(
                role = null,
                deploy = null,
                pins = null,
                minerPaused = false,
                preferredNodeId = null,
            ),
        )
        stage = CloudStage.RoleSelect
    }

    private fun onSetDeployTokenPresent(present: Boolean) {
        if (persisted.deployTokenPresent != present) {
            save(persisted.copy(deployTokenPresent = present))
        }
        val m = stage as? CloudStage.LiveMonitorDashboard ?: return
        stage = CloudStage.LiveMonitorDashboard(m.snapshot.copy(deployTokenPresent = present))
    }

    private fun onSetLegacyPool(enabled: Boolean, ackVersion: String?) {
        if (enabled) {
            if (ackVersion != LEGACY_POOL_ACK_VERSION) {
                reject("legacy_ack_required")
                return
            }
            save(persisted.copy(legacyPoolEnabled = true, legacyPoolAckVersion = ackVersion))
        } else {
            save(persisted.copy(legacyPoolEnabled = false, legacyPoolAckVersion = null))
        }
    }

    private fun onWipeDeployToken() {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        save(persisted.copy(deployTokenPresent = false))
        stage = CloudStage.LiveMonitorDashboard(
            m.snapshot.copy(
                deployTokenPresent = false,
                banner = "Deploy token wiped — monitor keeps running token-free",
            ),
        )
    }

    private fun onConfirmWipeAndRevoke() {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        val rec = persisted.deploy?.copy(wiped = true, updatedAtMs = clock())
        save(persisted.copy(deployTokenPresent = false, deploy = rec, role = null, minerPaused = false))
        revokeRequested = true
        stage = CloudStage.RoleSelect
    }

    private fun onDeleteDeployment(confirmed: Boolean) {
        if (stage !is CloudStage.LiveMonitorDashboard) {
            reject("monitor_expected")
            return
        }
        if (!persisted.deployTokenPresent) {
            reject("token_required")
            return
        }
        if (!confirmed) {
            reject("confirmation_required")
            return
        }
        save(persisted.copy(deploy = null, pins = null, minerPaused = false))
        deleteDeploymentRequested = true
        val m = stage as? CloudStage.LiveMonitorDashboard
        stage = CloudStage.LiveMonitorDashboard(
            (m?.snapshot ?: MonitorSnapshot()).copy(
                deployTokenPresent = persisted.deployTokenPresent,
                minerPaused = false,
                banner = "Deployment deleted — Workers removed from your account",
            ),
        )
    }

    private fun onRotateToken(fp: TokenFingerprint) {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        if (fp.status != "active") {
            reject("token_not_active")
            return
        }
        save(persisted.copy(deployTokenPresent = true))
        stage = CloudStage.LiveMonitorDashboard(
            m.snapshot.copy(deployTokenPresent = true, banner = "Token rotated"),
        )
    }

    private fun onToggleMinerPause() {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        val role = persisted.role ?: run { reject("role_missing"); return }
        if (!role.hasMiner) {
            reject("miner_not_enabled")
            return
        }
        if (!persisted.deployTokenPresent) {
            reject("token_required")
            return
        }
        val next = !persisted.minerPaused
        save(persisted.copy(minerPaused = next))
        stage = CloudStage.LiveMonitorDashboard(
            m.snapshot.copy(
                minerPaused = next,
                banner = if (next) {
                    "Cloud Miner: PAUSED — cron changes propagate within 15 minutes"
                } else {
                    "Cloud Miner: ON — cron changes propagate within 15 minutes"
                },
            ),
        )
    }

    private fun onSwitchNode(nodeId: String) {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        if (nodeId.isBlank()) {
            reject("node_id_required")
            return
        }
        save(persisted.copy(preferredNodeId = nodeId))
        stage = CloudStage.LiveMonitorDashboard(
            m.snapshot.copy(preferredNodeId = nodeId, banner = "Preferred node: $nodeId (failover unchanged)"),
        )
    }

    private fun onMonitorUpdated(snapshot: MonitorSnapshot) {
        val m = stage as? CloudStage.LiveMonitorDashboard ?: run { reject("monitor_expected"); return }
        stage = CloudStage.LiveMonitorDashboard(
            snapshot.copy(
                deployTokenPresent = persisted.deployTokenPresent,
                minerPaused = persisted.minerPaused,
                preferredNodeId = persisted.preferredNodeId,
                budget = snapshot.budget ?: m.snapshot.budget,
            ),
        )
    }

    private fun onPause() {
        paused = true
        val s = stage
        if (s is CloudStage.TokenEntry && s.verifying) {
            stage = s.copy(verifying = false)
        }
    }
}
