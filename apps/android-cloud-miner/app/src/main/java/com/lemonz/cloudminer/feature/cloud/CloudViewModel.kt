package com.lemonz.cloudminer.feature.cloud

import android.app.Application
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.core.AndroidKeystoreSecretBoxCipher
import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudApiException
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudBudget
import com.lemonz.cloudminer.core.CloudCredentialMessages
import com.lemonz.cloudminer.core.CloudCredentialSanitizer
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudEvent
import com.lemonz.cloudminer.core.CloudHostAllowlist
import com.lemonz.cloudminer.core.CloudMonitor
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudSecret
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.CloudflareApi
import com.lemonz.cloudminer.core.DeployContext
import com.lemonz.cloudminer.core.DeployRecord
import com.lemonz.cloudminer.core.DeploySeedStore
import com.lemonz.cloudminer.core.DeployService
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.DeployedPins
import com.lemonz.cloudminer.core.EncryptedConfigStore
import com.lemonz.cloudminer.core.FileSecretStorage
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.LEGACY_POOL_ACK_VERSION
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.OneTapBundle
import com.lemonz.cloudminer.core.OneTapBundles
import com.lemonz.cloudminer.core.OnboardingPersisted
import com.lemonz.cloudminer.core.OnboardingStateMachine
import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.ReconnectRules
import com.lemonz.cloudminer.core.RegistryProbeGate
import com.lemonz.cloudminer.core.RiskAck
import com.lemonz.cloudminer.core.StepRecord
import com.lemonz.cloudminer.core.StepState
import com.lemonz.cloudminer.core.SupabaseApi
import com.lemonz.cloudminer.core.TokenStore
import com.lemonz.cloudminer.core.TokenFingerprint
import com.lemonz.cloudminer.core.TokenMode
import com.lemonz.cloudminer.core.AndroidCloudHttpTransport
import com.lemonz.cloudminer.core.CloudRedactor
import com.lemonz.cloudminer.core.boolOrNull
import com.lemonz.cloudminer.core.fieldOrNull
import com.lemonz.cloudminer.core.longOrNull
import com.lemonz.cloudminer.core.persianDigits
import com.lemonz.cloudminer.core.strOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * UI state of the Cloud-LEC onboarding flow. It **never** holds a raw token, a
 * `service_role` key or a seed — only the state machine's stage (which carries a
 * non-secret [TokenFingerprint] at most) and non-secret persisted fields.
 */
data class CloudUiState(
    val stage: CloudStage = CloudStage.Loading,
    val persisted: OnboardingPersisted = OnboardingPersisted(),
    val paused: Boolean = false,
    val busy: Boolean = false,
    val message: String? = null,
    val securityLabel: String = "…",
    val clipboardClearRequested: Boolean = false,
    val offline: Boolean = false,
    /** Sanitized shielded payout address persisted in [EncryptedConfigStore] (never empty by accident). */
    val payoutAddress: String = "",
)

/**
 * Bridge between Compose, [OnboardingStateMachine], [DeployService], [TokenStore] and
 * the token-free [CloudMonitor].
 *
 * * Tokens enter only as a `String` from the (non-saveable) text field, are converted to
 *   a `CharArray` immediately, verified, encrypted into [TokenStore] and zeroized in
 *   `finally`. Nothing token-shaped ever reaches `StateFlow`/saved instance state/files.
 * * Polling runs only while the screen is resumed; no background service exists.
 * * The monitor keeps working after `Wipe deploy token` (token-free endpoints only).
 */
class CloudViewModel(app: Application) : AndroidViewModel(app) {
    private val appContext: Application = app

    private val transport = CloudApiTransport(AndroidCloudHttpTransport())
    private val cf = CloudflareApi(transport)
    private val sb = SupabaseApi(transport)
    private val tokenStore = TokenStore(
        box = KeystoreSecretBox(AndroidKeystoreSecretBoxCipher(app)),
        storage = FileSecretStorage(File(app.noBackupFilesDir, TokenStore.DIR_NAME)),
    )
    // Phase 25C (P1-2) — encrypted per-deployment seeds so "Rerun deploy" reuses the same
    // NODE_KEY / NODE_SIGNING_KEY / validator master seed / faucet rate secret / MINER_SEED
    // / MINER_ID instead of regenerating and overwriting the live Worker's keys.
    private val seedStore = DeploySeedStore(
        box = KeystoreSecretBox(AndroidKeystoreSecretBoxCipher(app)),
        storage = FileSecretStorage(File(app.noBackupFilesDir, DeploySeedStore.DIR_NAME)),
    )
    private val payoutStore = EncryptedConfigStore(app)
    private val stateFile = File(app.filesDir, STATE_FILE_NAME)

    private val machine = OnboardingStateMachine().apply {
        onPersist = { persist(it) }
    }

    private val _ui = MutableStateFlow(CloudUiState())
    val ui: StateFlow<CloudUiState> = _ui.asStateFlow()

    private var deployJob: Job? = null
    private var pollJob: Job? = null
    private var verifyJob: Job? = null
    private var probeJob: Job? = null
    private var cachedBundle: OneTapBundle? = null
    private val registryProbeGate = RegistryProbeGate()

    init {
        val loaded = loadPersisted()
        val tokenPresent = tokenStore.hasDeployToken()
        machine.dispatch(CloudEvent.Loaded(loaded.copy(deployTokenPresent = tokenPresent)))
        publish(message = null)
    }

    // ---- helpers --------------------------------------------------------------------

    private fun publish(message: String? = _ui.value.message) {
        val stage = machine.stage
        // A-15: keep the non-secret token flag aligned with TokenStore (cheap check: the
        // ciphertext file existence). Only outside the deploy wizard / token entry / monitor
        // where the machine already owns the authoritative flag.
        if (stage !is CloudStage.LiveDeployWizard && stage !is CloudStage.TokenEntry &&
            stage !is CloudStage.LiveMonitorDashboard
        ) {
            val tokenPresent = tokenStore.hasDeployToken()
            if (machine.persisted.deployTokenPresent != tokenPresent) {
                machine.dispatch(CloudEvent.SetDeployTokenPresent(tokenPresent))
            }
        }
        _ui.value = CloudUiState(
            stage = stage,
            persisted = machine.persisted,
            paused = machine.paused,
            busy = deployJob?.isActive == true,
            message = message,
            securityLabel = tokenStore.securityLabel(),
            clipboardClearRequested = machine.clipboardClearRequested,
            offline = !isOnline(),
            payoutAddress = loadPayoutAddressSafely(),
        )
    }

    private fun loadPayoutAddressSafely(): String = try {
        payoutStore.loadPayoutAddress()
    } catch (_: Exception) {
        ""
    }

    /** True when the active network advertises internet capability (ACCESS_NETWORK_STATE). */
    private fun isOnline(): Boolean {
        return try {
            val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
            val network = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(network) ?: return false
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        } catch (_: Exception) {
            true
        }
    }

    private fun dispatch(event: CloudEvent, message: String? = null) {
        machine.dispatch(event)
        if (machine.stage is CloudStage.LiveMonitorDashboard && !machine.paused) {
            startPolling()
        } else if (machine.stage !is CloudStage.LiveMonitorDashboard) {
            stopPolling()
        }
        publish(message)
    }

    private fun service(): DeployService? {
        return try {
            val bundle = cachedBundle ?: loadBundle().also { cachedBundle = it }
            DeployService(cf, sb, bundle, transport, seedStore = seedStore)
        } catch (e: kotlin.Exception) {
            val msg = CloudRedactor.redact(e.message ?: "bundle integrity error")
            _ui.value = _ui.value.copy(message = msg)
            null
        }
    }

    private fun loadBundle(): OneTapBundle {
        val manifest = appContext.assets.open(OneTapBundles.MANIFEST_PATH).bufferedReader().use { it.readText() }
        val expected = BuildConfig.ONE_TAP_BUNDLE_SHA256
        return OneTapBundles.parse(
            manifest,
            { path -> appContext.assets.open("one-tap/$path").use { it.readBytes() } },
            expected.ifBlank { null },
        )
    }

    // ---- onboarding actions ---------------------------------------------------------

    fun selectRole(role: CloudRole) = dispatch(CloudEvent.SelectRole(role))

    fun toggleAgree() = dispatch(CloudEvent.ToggleAgree)

    fun acceptRisk() = dispatch(CloudEvent.AcceptRisk(System.currentTimeMillis()))

    fun declineRisk() = dispatch(CloudEvent.DeclineRisk)

    fun openToken(provider: CloudProvider) = dispatch(CloudEvent.OpenToken(provider))

    fun setTokenMode(mode: TokenMode) = dispatch(CloudEvent.SetTokenMode(mode))

    fun setFullAccessAck(ack: Boolean) = dispatch(CloudEvent.SetFullAccessAck(ack))

    fun selectArchive(choice: ArchiveChoice) = dispatch(CloudEvent.SelectArchive(choice))

    fun rerunDeploy() = dispatch(CloudEvent.RerunDeploy)

    fun switchNode(nodeId: String) = dispatch(CloudEvent.SwitchNode(nodeId))

    /**
     * Reconnect to an existing node/miner deployment from the first screen — no API token,
     * no deploy. Validates `https://….workers.dev` origins, derives the role, stores the
     * URLs in pins and opens the live token-free monitor.
     */
    fun reconnectExisting(nodeUrlInput: String, minerUrlInput: String) {
        when (val r = ReconnectRules.validate(nodeUrlInput, minerUrlInput)) {
            is ReconnectRules.Result.Invalid -> publish(r.message)
            is ReconnectRules.Result.Ok -> {
                dispatch(CloudEvent.ReconnectExisting(nodeUrlInput, minerUrlInput))
                if (machine.stage !is CloudStage.LiveMonitorDashboard) {
                    val reason = machine.lastRejected ?: "reconnect_failed"
                    publish("اتصال به استقرار موجود ممکن نشد: $reason")
                }
            }
        }
    }

    /**
     * "تغییر/تنظیم مجدد / Switch deployment": leave the monitor and return to the role
     * screen. Phase 21C (A-15): the encrypted token stays in TokenStore for a one-tap
     * re-deploy, so [OnboardingPersisted.deployTokenPresent] is re-synced from
     * `tokenStore.hasDeployToken()` right after the transition (no stale flag).
     */
    fun switchDeployment() {
        dispatch(CloudEvent.SwitchDeployment)
        if (machine.lastRejected != null) {
            publish("بازگشت به صفحهٔ اول ممکن نشد: ${machine.lastRejected}")
            return
        }
        machine.dispatch(CloudEvent.SetDeployTokenPresent(tokenStore.hasDeployToken()))
        publish()
    }

    /** Dismisses the transient message banner without touching the stage. */
    fun clearMessage() {
        publish(null)
    }

    /**
     * Manual refresh on the live monitor: restarts the token-free poll loop immediately
     * (the 30 s timer would otherwise wait for the next tick). No `refresh=1` here — the
     * registry probe has its own cooldown-gated button ([probeRegistry]).
     */
    fun refreshMonitorNow() {
        if (machine.stage !is CloudStage.LiveMonitorDashboard) return
        if (!isOnline()) {
            publish("آفلاین — تازه‌سازی در دسترس نیست؛ آخرین وضعیت ذخیره‌شده نمایش داده می‌شود")
            return
        }
        stopPolling()
        startPolling()
        publish()
    }

    /** Phase 21C — explicit opt-in to `Classic Pool Mode (lec-pool)` (requires the ack). */
    fun enableLegacyPool() = dispatch(CloudEvent.SetLegacyPool(true, LEGACY_POOL_ACK_VERSION))

    /** Turns Classic Pool Mode off again (hides the legacy lec-pool screens). */
    fun disableLegacyPool() = dispatch(CloudEvent.SetLegacyPool(false, null))

    /**
     * Phase 21B (A-04) — explicit operator-triggered registry probe: one
     * `GET <miner>/status?refresh=1` (worker-side 3 s timeout) with a 60 s cooldown. Only
     * available on the live monitor for a role that has a miner; the regular poll never
     * uses `refresh=1`. On failure the previous snapshot is kept and a calm message is
     * shown (a cold isolate is NOT an error).
     */
    fun probeRegistry(nowMs: Long = System.currentTimeMillis()) {
        val role = machine.persisted.role ?: return
        if (machine.stage !is CloudStage.LiveMonitorDashboard) return
        if (!role.hasMiner) return
        val minerUrl = machine.persisted.pins?.minerUrl?.takeIf { it.isNotBlank() } ?: return
        if (!registryProbeGate.canProbe(nowMs)) {
            val waitSec = (registryProbeGate.remainingMs(nowMs) + 999L) / 1000L
            publish("بررسی registry تا ${persianDigits(waitSec.toString())} ثانیهٔ دیگر در دسترس است")
            return
        }
        if (probeJob?.isActive == true) return
        if (!isOnline()) {
            publish("آفلاین — بررسی registry در دسترس نیست")
            return
        }
        probeJob = viewModelScope.launch {
            try {
                val miner = withContext(Dispatchers.IO) {
                    CloudMonitor(transport).fetchMinerStatus(minerUrl, refreshRegistry = true)
                }
                registryProbeGate.markProbed(nowMs)
                val previous = machine.snapshotOrNull() ?: MonitorSnapshot()
                dispatch(CloudEvent.MonitorUpdated(previous.copy(miner = miner, banner = null)))
            } catch (e: CloudApiException) {
                publish("${e.code}: ${CloudRedactor.redact(e.message ?: CloudErrorCodes.actionHint(e.code))}")
            } catch (e: Exception) {
                publish(CloudErrorCodes.E_0706 + ": " + CloudRedactor.redact(e.message ?: "registry probe failed"))
            }
        }
    }

    /** True when the "بررسی همین حالا" probe is currently allowed (cooldown elapsed). */
    fun canProbeRegistry(nowMs: Long = System.currentTimeMillis()): Boolean {
        val role = machine.persisted.role ?: return false
        if (machine.stage !is CloudStage.LiveMonitorDashboard || !role.hasMiner) return false
        return registryProbeGate.canProbe(nowMs)
    }

    /** Milliseconds until the registry probe is allowed again (0 = allowed now). */
    fun probeCooldownRemainingMs(nowMs: Long = System.currentTimeMillis()): Long =
        registryProbeGate.remainingMs(nowMs)

    /**
     * Payout address field (visible before AND inside the deploy wizard). Sanitizes the
     * pasted text (bidi/zero-width/whitespace stripped) and persists it in the encrypted
     * store immediately, so pressing `Retry step 3` right after typing uses the new
     * address without another screen transition.
     */
    fun updatePayoutAddress(input: String) {
        val clean = PayoutAddressRules.sanitize(input)
        try {
            payoutStore.savePayoutAddress(clean)
        } catch (e: Exception) {
            publish("ذخیرهٔ آدرس پاداش ناموفق بود: ${CloudRedactor.redact(e.message ?: "payout store error")}")
            return
        }
        publish()
    }

    fun clearPayoutAddress() = updatePayoutAddress("")

    /**
     * One-step Back for the hardware/system Back button and the visible Back buttons.
     * While the deploy wizard is running the event is consumed with a calm banner rather
     * than letting the system close the Activity mid-step; a running token verify is
     * cancelled so a late result cannot move the user forward after they backed out.
     */
    fun goBack() {
        val stage = machine.stage
        if (stage is CloudStage.LiveDeployWizard && stage.running) {
            publish("استقرار در حال اجراست — صبر کنید گام فعلی تمام شود. / Deploy is running — wait for the current step to finish.")
            return
        }
        if (stage is CloudStage.TokenEntry && stage.verifying) {
            verifyJob?.cancel()
            verifyJob = null
        }
        dispatch(CloudEvent.Back)
    }

    fun clearClipboard() {
        try {
            val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.clearPrimaryClip()
        } catch (_: Exception) {
            // API 29+: clearPrimaryClip is available; never fail the flow on this.
        }
        dispatch(CloudEvent.ClearClipboard)
    }

    /**
     * Verifies the pasted token and, only on success, encrypts it into [TokenStore]
     * (verify-then-store, S-07). The `CharArray` copy is zeroized in `finally`.
     */
    fun submitToken(input: String, manualAccountId: String = "", projectRef: String = "") {
        val entry = machine.stage as? CloudStage.TokenEntry ?: return
        if (!machine.submitEnabled()) return
        dispatch(CloudEvent.SubmitToken)
        val verifying = machine.stage as? CloudStage.TokenEntry
        if (verifying == null || !verifying.verifying) return
        // Strip spaces/NBSP/newlines/invisible RTL marks and a pasted `Bearer ` prefix
        // before the token is sent or stored (otherwise Cloudflare answers 401/1000).
        val cleanInput = CloudCredentialSanitizer.sanitizeToken(input)
        if (cleanInput.isEmpty()) {
            dispatch(CloudEvent.TokenFailed(CloudErrorCodes.E_0701, CloudCredentialMessages.emptyToken()))
            return
        }
        val chars = cleanInput.toCharArray()
        verifyJob = viewModelScope.launch {
            try {
                val fp = withContext(Dispatchers.IO) {
                    when (entry.provider) {
                        CloudProvider.CLOUDFLARE -> verifyCloudflare(chars, manualAccountId)
                        CloudProvider.SUPABASE -> verifySupabase(chars, entry, projectRef)
                    }
                }
                dispatch(CloudEvent.TokenVerified(fp))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: CloudApiException) {
                dispatch(CloudEvent.TokenFailed(e.code, e.message ?: CloudErrorCodes.actionHint(e.code)))
            } catch (e: Exception) {
                dispatch(CloudEvent.TokenFailed(CloudErrorCodes.E_0706, CloudRedactor.redact(e.message ?: "verify failed")))
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    private fun verifyCloudflare(token: CharArray, manualAccountId: String): TokenFingerprint {
        // Accept uppercase / whitespace / invisible bidi characters around a pasted Account ID.
        val accountIdInput = CloudCredentialSanitizer.sanitizeAccountId(manualAccountId)
        if (accountIdInput.isNotEmpty() && !CloudflareApi.ACCOUNT_ID_RE.matches(accountIdInput)) {
            throw CloudApiException(CloudErrorCodes.E_0701, CloudCredentialMessages.invalidAccountId(), retryable = false)
        }
        // Both User API tokens (/user/tokens/verify) and Account-owned tokens
        // (/accounts/{id}/tokens/verify) work in BOTH Scoped and Full-Access modes.
        val verification = cf.verifyToken(token, accountIdInput.takeIf { it.isNotEmpty() })
        var accountId: String? = null
        var accountName: String? = null
        if (accountIdInput.isNotEmpty()) {
            accountId = accountIdInput
            // Account name is informational only; a narrow token without Account Settings:
            // Read gets 403 here — the manually supplied Account ID stays valid.
            accountName = try {
                cf.getAccount(token, accountIdInput).name
            } catch (e: CloudApiException) {
                if (e.httpStatus == 403) null else throw e
            }
        } else {
            val accounts = try {
                cf.listAccounts(token)
            } catch (e: CloudApiException) {
                if (e.accountIdRequired) emptyList() else throw e
            }
            val first = accounts.firstOrNull()
            if (first != null) {
                accountId = first.id
                accountName = first.name
            } else {
                throw CloudApiException(
                    CloudErrorCodes.E_0701,
                    "Account Settings: Read is missing — add the permission or enter the Account ID (32 hex) manually " +
                        "(Account-owned tokens must enter the Account ID). / " +
                        "دسترسی Account Settings: Read وجود ندارد — مجوز را اضافه کنید یا Account ID (۳۲ هگز) را وارد کنید " +
                        "(برای توکن Account-owned وارد کردن Account ID الزامی است).",
                    httpStatus = 403,
                )
            }
        }
        val id = accountId ?: throw CloudApiException(CloudErrorCodes.E_0701, "no Cloudflare account selected")
        tokenStore.save(CloudProvider.CLOUDFLARE, id, token)
        val warnings = if (verification.expiresSoon) listOf("Token expires in less than 30 days") else emptyList()
        return TokenFingerprint(
            provider = CloudProvider.CLOUDFLARE,
            tokenIdOrPrefix = verification.id.take(8),
            status = verification.status,
            expiresOn = verification.expiresOn,
            expiresSoon = verification.expiresSoon,
            accountId = id,
            accountName = accountName,
            warnings = warnings,
        )
    }

    private fun verifySupabase(
        token: CharArray,
        entry: CloudStage.TokenEntry,
        preferredRef: String,
    ): TokenFingerprint {
        val scope = sb.detectTokenScope(token)
        if (scope == SupabaseApi.TokenScope.UNKNOWN) {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "این توکن Supabase Personal Access Token نیست (باید با sbp_ شروع شود؛ scoped: sbp_fc…). " +
                    "بسازید: supabase.com/dashboard/account/tokens / " +
                    "Not a Supabase Personal Access Token (must start with sbp_ / sbp_fc…).",
                retryable = false,
            )
        }
        val legacy = scope == SupabaseApi.TokenScope.LEGACY_FULL_ACCOUNT
        if (legacy && (entry.mode != TokenMode.FULL_ACCESS_ACK || !entry.fullAccessAck)) {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "Legacy sbp_ token grants full account access — switch to Full-Access and confirm / " +
                    "توکن قدیمی sbp_ به کل حساب دسترسی دارد — حالت Full-access را انتخاب و تیک تأیید را بزنید",
            )
        }
        val cleanRef = CloudCredentialSanitizer.sanitizeProjectRef(preferredRef)
        if (cleanRef.isNotEmpty() && !SupabaseApi.PROJECT_REF_RE.matches(cleanRef)) {
            throw CloudApiException(CloudErrorCodes.E_0701, CloudCredentialMessages.invalidProjectRef(), retryable = false)
        }
        val projects = sb.listProjects(token)
        val chosen = when {
            cleanRef.isNotEmpty() -> sb.getProject(token, cleanRef)
            else -> projects.firstOrNull { it.status == "ACTIVE_HEALTHY" } ?: projects.firstOrNull()
        } ?: throw CloudApiException(CloudErrorCodes.E_0701, "no Supabase project is visible to this token")
        val status = chosen.status
        tokenStore.save(CloudProvider.SUPABASE, chosen.ref, token)
        val warnings = buildList {
            if (chosen.status != "ACTIVE_HEALTHY") add("Project status is ${chosen.status} (needs ACTIVE_HEALTHY)")
            if (legacy) add("Legacy full-account token — consider a scoped sbp_fc… token")
        }
        val prefix = when (scope) {
            SupabaseApi.TokenScope.SCOPED -> "sbp_fc…"
            SupabaseApi.TokenScope.LEGACY_FULL_ACCOUNT -> "sbp_…"
            else -> "unknown"
        }
        return TokenFingerprint(
            provider = CloudProvider.SUPABASE,
            tokenIdOrPrefix = prefix,
            status = status,
            accountId = chosen.ref,
            accountName = chosen.name,
            projectRef = chosen.ref,
            projectStatus = chosen.status,
            legacyFullAccess = legacy,
            warnings = warnings,
        )
    }

    // ---- deploy ---------------------------------------------------------------------

    fun startDeploy() {
        val wizard = machine.stage as? CloudStage.LiveDeployWizard ?: return
        dispatch(CloudEvent.StartDeploy)
        val after = machine.stage as? CloudStage.LiveDeployWizard ?: return
        if (!after.running) {
            publish(
                when (machine.lastRejected) {
                    "nothing_to_run" -> "همهٔ گام‌ها قبلاً انجام شده‌اند."
                    "already_running" -> "استقرار همین حالا در حال اجراست."
                    else -> "شروع استقرار ممکن نشد — دوباره تلاش کنید."
                },
            )
            return
        }
        val previous = deployJob
        if (previous?.isActive != true) {
            deployJob = viewModelScope.launch { runDeploy(wizard) }
        } else {
            deployJob = viewModelScope.launch {
                previous?.join()
                val cur = machine.stage as? CloudStage.LiveDeployWizard ?: return@launch
                if (!cur.running) return@launch
                runDeploy(cur)
            }
        }
    }

    fun retryStep(index: Int) {
        dispatch(CloudEvent.RetryStep(index))
        val w = machine.stage as? CloudStage.LiveDeployWizard ?: return
        if (!w.running) {
            val reason = machine.lastRejected
            publish(
                when (reason) {
                    "step_not_retryable" ->
                        "این گام قابل تلاش دوباره نیست — با دکمهٔ بازگشت برگردید، ورودی/توکن را اصلاح کنید و دوباره شروع کنید. / This step is not retryable — go Back, fix the input/token and start again."
                    "step_not_failed" -> "این گام در وضعیت خطا نیست."
                    "step_index_out_of_range" -> "گام نامعتبر است."
                    else -> "تلاش دوباره ممکن نشد — از Back برگردید و دوباره تلاش کنید."
                },
            )
            return
        }
        if (deployJob?.isActive != true) {
            deployJob = viewModelScope.launch { runDeploy(w) }
        } else {
            // The previous job just marked the step FAILED and is in its finally block;
            // join it first so a fast Retry never leaves the wizard RUNNING with no job.
            val previous = deployJob
            deployJob = viewModelScope.launch {
                previous?.join()
                val cur = machine.stage as? CloudStage.LiveDeployWizard ?: return@launch
                if (!cur.running) return@launch
                runDeploy(cur)
            }
        }
    }

    private suspend fun runDeploy(planWizard: CloudStage.LiveDeployWizard) {
        val plan = planWizard.plan
        var ctx: DeployContext? = null
        var currentIdx = plan.steps.indices.indexOfFirst { idx ->
            (machine.stage as? CloudStage.LiveDeployWizard)?.steps?.getOrNull(idx)?.state !is StepState.DONE
        }
        if (currentIdx < 0) currentIdx = 0
        try {
            val service = service()
            if (service == null) {
                dispatch(
                    CloudEvent.StepUpdated(
                        currentIdx,
                        StepState.FAILED(
                            CloudErrorCodes.E_0705,
                            true,
                            "One-tap bundle failed its integrity check — update the app, then press Retry",
                        ),
                    ),
                )
                return
            }
            val built = buildContext(plan.role, plan.archive)
            if (built == null) {
                // buildContext() already published the specific reason; surface it on the
                // step so the wizard shows a retry affordance instead of staying RUNNING.
                dispatch(
                    CloudEvent.StepUpdated(
                        currentIdx,
                        StepState.FAILED(
                            CloudErrorCodes.E_0701,
                            true,
                            _ui.value.message ?: "Deploy credentials missing — re-enter the token, then press Retry",
                        ),
                    ),
                )
                return
            }
            ctx = built
            val activeCtx = built
            for ((index, step) in plan.steps.withIndex()) {
                val current = machine.stage as? CloudStage.LiveDeployWizard ?: break
                if (current.steps.getOrNull(index)?.state is StepState.DONE) continue
                currentIdx = index
                dispatch(CloudEvent.StepUpdated(index, StepState.RUNNING))
                val state = withContext(Dispatchers.IO) { service.runStep(step, activeCtx) }
                dispatch(CloudEvent.StepUpdated(index, state))
                if (state is StepState.FAILED) return
            }
            val done = machine.stage as? CloudStage.LiveDeployWizard ?: return
            if (done.steps.all { it.state is StepState.DONE }) {
                val pins = service.buildPins(activeCtx)
                dispatch(CloudEvent.DeployFinished(pins))
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            // A crash/exception mid-step must never leave the wizard stuck in RUNNING.
            val stageNow = machine.stage as? CloudStage.LiveDeployWizard
            if (stageNow != null && stageNow.running) {
                dispatch(
                    CloudEvent.StepUpdated(
                        currentIdx,
                        StepState.FAILED(
                            CloudErrorCodes.E_0706,
                            true,
                            CloudRedactor.redact(e.message ?: "deploy interrupted"),
                        ),
                    ),
                )
            }
        } finally {
            ctx?.close() // zeroizes tokens, seeds and service_role key
            publish()
        }
    }

    /**
     * Resume edge case: persists every step DONE (e.g. app killed right after the last
     * step) but `completed=false` was never persisted. Rebuilds the TOFU pins from the
     * pinned bundle (+ the account subdomain when the token is still available) and hands
     * the wizard to [CloudEvent.DeployFinished] so the user is not stranded on a
     * "finishing…" screen with no button.
     */
    fun finishCompletedDeploy() {
        val w = machine.stage as? CloudStage.LiveDeployWizard ?: return
        if (w.running || w.steps.isEmpty() || !w.steps.all { it.state is StepState.DONE }) return
        viewModelScope.launch {
            val pins = try {
                withContext(Dispatchers.IO) { buildPinsForPersistedDeploy() }
            } catch (e: Exception) {
                publish(CloudRedactor.redact(e.message ?: "could not finalize the deploy"))
                return@launch
            }
            dispatch(CloudEvent.DeployFinished(pins))
        }
    }

    private fun buildPinsForPersistedDeploy(): DeployedPins {
        val bundle = cachedBundle ?: loadBundle().also { cachedBundle = it }
        val persisted = machine.persisted
        val previous = persisted.pins
        var nodeUrl = previous?.nodeUrl
        var minerUrl = previous?.minerUrl
        val role = persisted.role ?: CloudRole.MINER
        val accountId = persisted.accountId
        if (accountId != null && (nodeUrl == null || minerUrl == null)) {
            val secret = tokenStore.load(CloudProvider.CLOUDFLARE, accountId)
            if (secret != null) {
                val chars = secret.copyChars()
                secret.close()
                try {
                    val sub = cf.getSubdomain(chars, accountId)
                    if (!sub.isNullOrBlank()) {
                        if (role.hasNode) nodeUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_NODE, sub)
                        if (role.hasMiner) minerUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_MINER, sub)
                    }
                } catch (_: Exception) {
                    // Best effort: the token-free monitor still opens with whatever URLs exist.
                } finally {
                    chars.fill('\u0000')
                }
            }
        }
        return DeployedPins(
            genesisHash = bundle.genesisHash,
            pvkSha256 = bundle.pvkSha256,
            circuitVersion = bundle.circuitVersion,
            nodeId = previous?.nodeId,
            nodeUrl = nodeUrl?.takeIf { role.hasNode },
            minerUrl = minerUrl?.takeIf { role.hasMiner },
            bundleSha256 = bundle.manifestSha256,
            recordedAtMs = System.currentTimeMillis(),
        )
    }

    private fun buildContext(role: CloudRole, archive: ArchiveChoice): DeployContext? {
        val accountId = machine.persisted.accountId
        if (accountId.isNullOrBlank()) {
            publish("حساب Cloudflare تأیید نشده — با Back به صفحهٔ توکن برگردید و دوباره Verify کنید. / Deploy needs a verified Cloudflare account — go back to token entry")
            return null
        }
        val cfSecret: CloudSecret = tokenStore.load(CloudProvider.CLOUDFLARE, accountId) ?: run {
            publish("توکن استقرار پاک شده — با Back توکن را دوباره وارد و Verify کنید. / Deploy token was wiped — rotate/re-enter the token to deploy")
            return null
        }
        val cfChars = cfSecret.copyChars()
        cfSecret.close()
        var sbChars: CharArray? = null
        var projectRef: String? = null
        if (archive == ArchiveChoice.SUPABASE && role.hasNode) {
            projectRef = machine.persisted.supabaseProjectRef
            val ref = projectRef
            if (ref.isNullOrBlank()) {
                cfChars.fill('\u0000')
                publish("Supabase project ref is missing — re-enter the Supabase token")
                return null
            }
            val sbSecret = tokenStore.load(CloudProvider.SUPABASE, ref)
            if (sbSecret == null) {
                cfChars.fill('\u0000')
                publish("Supabase token was wiped — re-enter it to migrate")
                return null
            }
            sbChars = sbSecret.copyChars()
            sbSecret.close()
        }
        return DeployContext(
            role = role,
            archive = archive,
            cfToken = cfChars,
            sbToken = sbChars,
            accountId = accountId,
            supabaseProjectRef = projectRef,
            payoutAddress = loadPayoutAddressSafely(),
            alarmBoost = machine.persisted.alarmBoost,
            network = PayoutAddressRules.DEFAULT_NETWORK,
        )
    }

    // ---- monitor actions ------------------------------------------------------------

    fun wipeDeployToken() {
        tokenStore.wipeDeployToken()
        dispatch(CloudEvent.WipeDeployToken(System.currentTimeMillis()), "Deploy token wiped — monitor stays token-free")
    }

    /** Revoke & Wipe: wipes ciphertext, Keystore alias and memory, then opens the revoke page. */
    fun revokeAndWipe() {
        tokenStore.wipeAll()
        seedStore.wipe() // explicit reset ⇒ the next deploy generates fresh seeds
        stopPolling()
        dispatch(CloudEvent.ConfirmWipeAndRevoke(System.currentTimeMillis()), "Token wiped and revoked locally")
        if (machine.revokeRequested) {
            openUrl(REVOKE_URL_CLOUDFLARE)
            if (!machine.persisted.supabaseProjectRef.isNullOrBlank()) {
                openUrl(REVOKE_URL_SUPABASE)
            }
        }
    }

    fun deleteDeployment() {
        if (!machine.persisted.deployTokenPresent) {
            publish("Delete needs a deploy token — re-enter the token first")
            return
        }
        viewModelScope.launch {
            val accountId = machine.persisted.accountId
            if (accountId.isNullOrBlank()) {
                publish("Account ID missing — cannot delete deployment")
                return@launch
            }
            val secret = tokenStore.load(CloudProvider.CLOUDFLARE, accountId)
            if (secret == null) {
                publish("Deploy token was wiped — remove the Workers from the Cloudflare dashboard")
                return@launch
            }
            val chars = secret.copyChars()
            secret.close()
            try {
                withContext(Dispatchers.IO) {
                    cf.deleteScript(chars, accountId, CloudflareApi.SCRIPT_NODE)
                    cf.deleteScript(chars, accountId, CloudflareApi.SCRIPT_MINER)
                }
                dispatch(CloudEvent.DeleteDeployment(true), "Deployment deleted — Workers removed from your account")
            } catch (e: CloudApiException) {
                publish("${e.code}: ${e.message ?: CloudErrorCodes.actionHint(e.code)}")
            } catch (e: Exception) {
                publish(CloudErrorCodes.E_0706 + ": " + CloudRedactor.redact(e.message ?: "delete failed"))
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    fun toggleMinerPause() {
        val role = machine.persisted.role ?: return
        if (!role.hasMiner) {
            dispatch(CloudEvent.ToggleMinerPause(System.currentTimeMillis()))
            return
        }
        if (!machine.persisted.deployTokenPresent) {
            publish("Deploy token was wiped — re-enter the token to change the cron schedule")
            dispatch(CloudEvent.ToggleMinerPause(System.currentTimeMillis()))
            return
        }
        val willPause = !machine.persisted.minerPaused
        viewModelScope.launch {
            val accountId = machine.persisted.accountId ?: run {
                publish("Account ID missing — cannot change the cron schedule")
                return@launch
            }
            val secret = tokenStore.load(CloudProvider.CLOUDFLARE, accountId)
            if (secret == null) {
                publish("Deploy token was wiped — re-enter the token to change the cron schedule")
                return@launch
            }
            val chars = secret.copyChars()
            secret.close()
            try {
                val monitor = CloudMonitor(transport)
                val crons = monitor.minerCron(paused = willPause, alarmBoost = machine.persisted.alarmBoost)
                withContext(Dispatchers.IO) {
                    cf.putSchedules(chars, accountId, CloudflareApi.SCRIPT_MINER, crons)
                }
                dispatch(CloudEvent.ToggleMinerPause(System.currentTimeMillis()), monitor.cronToggleNote(willPause))
            } catch (e: CloudApiException) {
                publish("${e.code}: ${e.message ?: CloudErrorCodes.actionHint(e.code)}")
            } catch (e: Exception) {
                publish(CloudErrorCodes.E_0706 + ": " + CloudRedactor.redact(e.message ?: "schedule update failed"))
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    private fun openUrl(url: String) {
        try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            appContext.startActivity(intent)
        } catch (_: Exception) {
            // No browser available — the UI also shows the URL as text.
        }
    }

    // ---- lifecycle / token-free polling --------------------------------------------

    fun onScreenResumed() {
        if (machine.paused) dispatch(CloudEvent.OnResume)
        if (machine.stage is CloudStage.LiveMonitorDashboard && !machine.paused) {
            startPolling()
        }
    }

    fun onScreenPaused() {
        stopPolling()
        if (machine.stage is CloudStage.LiveMonitorDashboard && !machine.paused) {
            dispatch(CloudEvent.OnPause)
        }
    }

    private fun startPolling() {
        if (pollJob?.isActive == true) return
        if (machine.stage !is CloudStage.LiveMonitorDashboard) return
        pollJob = viewModelScope.launch {
            val monitor = CloudMonitor(transport)
            while (isActive) {
                if (machine.paused || machine.stage !is CloudStage.LiveMonitorDashboard) break
                val pins = machine.persisted.pins
                val role = machine.persisted.role ?: CloudRole.MINER
                val previous = machine.snapshotOrNull() ?: MonitorSnapshot()
                if (!isOnline()) {
                    // Offline: keep the last cached status, show one calm banner, retry slowly
                    // instead of spamming E-0706 errors every poll period.
                    dispatch(
                        CloudEvent.MonitorUpdated(
                            previous.copy(
                                banner = "No internet — showing last cached status; retrying…",
                                errorCode = null,
                            ),
                        ),
                    )
                    delay(OFFLINE_RETRY_MS)
                    continue
                }
                val outcome = withContext(Dispatchers.IO) {
                    monitor.poll(
                        nodeUrl = if (role.hasNode) pins?.nodeUrl else null,
                        minerUrl = if (role.hasMiner) pins?.minerUrl else null,
                        pins = pins,
                        previous = previous,
                        paused = false,
                        minerEnabled = role.hasMiner,
                    )
                }
                val snapshot = outcome.snapshot.copy(
                    budget = CloudBudget.estimate(role, machine.persisted.alarmBoost),
                    deployTokenPresent = machine.persisted.deployTokenPresent,
                    minerPaused = machine.persisted.minerPaused,
                    preferredNodeId = machine.persisted.preferredNodeId,
                )
                dispatch(CloudEvent.MonitorUpdated(snapshot))
                val delayMs = snapshot.pollingIntervalMs
                if (delayMs <= 0L) break
                delay(delayMs)
            }
        }
    }

    private fun stopPolling() {
        pollJob?.cancel()
        pollJob = null
    }

    override fun onCleared() {
        stopPolling()
        deployJob?.cancel()
        verifyJob?.cancel()
        probeJob?.cancel()
        super.onCleared()
    }

    // ---- non-secret persistence (onboarding JSON file; no tokens ever) --------------

    private fun persist(p: OnboardingPersisted) {
        try {
            val json = encodePersisted(p).encode()
            stateFile.writeText(json)
        } catch (_: Exception) {
            // Persistence is best-effort; the machine keeps working in memory.
        }
    }

    private fun loadPersisted(): OnboardingPersisted {
        if (!stateFile.isFile) return OnboardingPersisted()
        return try {
            decodePersisted(JsonVal.parse(stateFile.readText()))
        } catch (_: Exception) {
            OnboardingPersisted()
        }
    }

    private fun encodePersisted(p: OnboardingPersisted): JsonVal {
        val fields = LinkedHashMap<String, JsonVal>()
        p.role?.let { fields["role"] = JsonVal.str(it.wire) }
        p.riskAck?.let {
            fields["risk_version"] = JsonVal.str(it.version)
            fields["risk_accepted_at"] = JsonVal.num(it.acceptedAtMs)
        }
        fields["archive"] = JsonVal.str(p.archive.wire)
        p.accountId?.let { fields["account_id"] = JsonVal.str(it) }
        p.supabaseProjectRef?.let { fields["supabase_ref"] = JsonVal.str(it) }
        fields["deploy_token_present"] = JsonVal.bool(p.deployTokenPresent)
        fields["miner_paused"] = JsonVal.bool(p.minerPaused)
        p.preferredNodeId?.let { fields["preferred_node"] = JsonVal.str(it) }
        fields["alarm_boost"] = JsonVal.bool(p.alarmBoost)
        fields["legacy_pool_enabled"] = JsonVal.bool(p.legacyPoolEnabled)
        p.legacyPoolAckVersion?.let { fields["legacy_pool_ack"] = JsonVal.str(it) }
        p.deploy?.let { rec ->
            val steps = rec.steps.map { sr ->
                val f = LinkedHashMap<String, JsonVal>()
                f["step"] = JsonVal.num(sr.step.number.toLong())
                when (val st = sr.state) {
                    StepState.PENDING -> f["state"] = JsonVal.str("pending")
                    StepState.RUNNING -> f["state"] = JsonVal.str("running")
                    is StepState.DONE -> {
                        f["state"] = JsonVal.str("done")
                        f["detail"] = JsonVal.str(st.detail)
                    }
                    is StepState.FAILED -> {
                        f["state"] = JsonVal.str("failed")
                        f["code"] = JsonVal.str(st.code)
                        f["retryable"] = JsonVal.bool(st.retryable)
                        f["message"] = JsonVal.str(st.message)
                    }
                }
                JsonVal.Obj(f)
            }
            fields["deploy"] = JsonVal.obj(
                "plan_id" to JsonVal.str(rec.planId),
                "role" to JsonVal.str(rec.role.wire),
                "archive" to JsonVal.str(rec.archive.wire),
                "completed" to JsonVal.bool(rec.completed),
                "wiped" to JsonVal.bool(rec.wiped),
                "updated_at" to JsonVal.num(rec.updatedAtMs),
                "steps" to JsonVal.Arr(steps),
            )
        }
        p.pins?.let { pins ->
            fields["pins"] = JsonVal.obj(
                "genesis_hash" to JsonVal.str(pins.genesisHash),
                "pvk_sha256" to JsonVal.str(pins.pvkSha256),
                "circuit_version" to JsonVal.num(pins.circuitVersion.toLong()),
                "node_url" to JsonVal.str(pins.nodeUrl ?: ""),
                "miner_url" to JsonVal.str(pins.minerUrl ?: ""),
                "bundle_sha256" to JsonVal.str(pins.bundleSha256),
                "recorded_at" to JsonVal.num(pins.recordedAtMs),
            )
        }
        return JsonVal.Obj(fields)
    }

    private fun decodePersisted(v: JsonVal): OnboardingPersisted {
        val o = v as? JsonVal.Obj ?: return OnboardingPersisted()
        val role = o.strOrNull("role")?.let { w -> CloudRole.entries.firstOrNull { it.wire == w } }
        val riskVersion = o.strOrNull("risk_version")
        val riskAt = o.longOrNull("risk_accepted_at")
        val riskAck = if (riskVersion != null && riskAt != null) RiskAck(riskVersion, riskAt) else null
        val archive = o.strOrNull("archive")?.let { w -> ArchiveChoice.entries.firstOrNull { it.wire == w } }
            ?: ArchiveChoice.PURE_CF
        val deploy = (o.fieldOrNull("deploy") as? JsonVal.Obj)?.let { d ->
            val dRole = d.strOrNull("role")?.let { w -> CloudRole.entries.firstOrNull { it.wire == w } }
                ?: CloudRole.MINER
            val dArchive = d.strOrNull("archive")?.let { w -> ArchiveChoice.entries.firstOrNull { it.wire == w } }
                ?: ArchiveChoice.PURE_CF
            val steps = d.fieldOrNull("steps")?.let { s ->
                (s as? JsonVal.Arr)?.items?.mapNotNull { item ->
                    val so = item as? JsonVal.Obj ?: return@mapNotNull null
                    val step = (so.fieldOrNull("step") as? JsonVal.Num)?.value?.toInt()?.let { DeployStep.byNumber(it) }
                        ?: return@mapNotNull null
                    val state = when (so.strOrNull("state")) {
                        "done" -> StepState.DONE(so.strOrNull("detail") ?: "")
                        "running" -> StepState.RUNNING
                        "failed" -> StepState.FAILED(
                            so.strOrNull("code") ?: CloudErrorCodes.E_0706,
                            so.boolOrNull("retryable") ?: true,
                            so.strOrNull("message") ?: "",
                        )
                        else -> StepState.PENDING
                    }
                    StepRecord(step, state)
                } ?: emptyList()
            } ?: emptyList()
            DeployRecord(
                planId = d.strOrNull("plan_id") ?: "",
                role = dRole,
                archive = dArchive,
                steps = steps,
                completed = d.boolOrNull("completed") ?: false,
                wiped = d.boolOrNull("wiped") ?: false,
                updatedAtMs = d.longOrNull("updated_at") ?: 0L,
            )
        }
        val pins = (o.fieldOrNull("pins") as? JsonVal.Obj)?.let { p ->
            DeployedPins(
                genesisHash = p.strOrNull("genesis_hash") ?: "",
                pvkSha256 = p.strOrNull("pvk_sha256") ?: "",
                circuitVersion = (p.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt() ?: 0,
                nodeId = null,
                nodeUrl = p.strOrNull("node_url")?.takeIf { it.isNotBlank() },
                minerUrl = p.strOrNull("miner_url")?.takeIf { it.isNotBlank() },
                bundleSha256 = p.strOrNull("bundle_sha256") ?: "",
                recordedAtMs = p.longOrNull("recorded_at") ?: 0L,
            )
        }
        return OnboardingPersisted(
            role = role,
            riskAck = riskAck,
            archive = archive,
            accountId = o.strOrNull("account_id"),
            supabaseProjectRef = o.strOrNull("supabase_ref"),
            deploy = deploy,
            pins = pins,
            deployTokenPresent = o.boolOrNull("deploy_token_present") ?: true,
            minerPaused = o.boolOrNull("miner_paused") ?: false,
            preferredNodeId = o.strOrNull("preferred_node"),
            alarmBoost = o.boolOrNull("alarm_boost") ?: false,
            legacyPoolEnabled = o.boolOrNull("legacy_pool_enabled") ?: false,
            legacyPoolAckVersion = o.strOrNull("legacy_pool_ack"),
        )
    }

    companion object {
        private const val STATE_FILE_NAME = "cloud-onboarding.json"
        private const val OFFLINE_RETRY_MS = 15_000L
        const val REVOKE_URL_CLOUDFLARE = "https://dash.cloudflare.com/profile/api-tokens"
        const val REVOKE_URL_SUPABASE = "https://supabase.com/dashboard/account/tokens"
    }
}
