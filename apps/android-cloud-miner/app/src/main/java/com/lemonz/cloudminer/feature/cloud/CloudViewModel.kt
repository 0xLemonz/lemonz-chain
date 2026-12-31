package com.lemonz.cloudminer.feature.cloud

import android.app.Application
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.core.AndroidKeystoreSecretBoxCipher
import com.lemonz.cloudminer.core.ArchiveChoice
import com.lemonz.cloudminer.core.CloudApiException
import com.lemonz.cloudminer.core.CloudApiTransport
import com.lemonz.cloudminer.core.CloudBudget
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.CloudEvent
import com.lemonz.cloudminer.core.CloudMonitor
import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.CloudRole
import com.lemonz.cloudminer.core.CloudSecret
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.CloudflareApi
import com.lemonz.cloudminer.core.DeployContext
import com.lemonz.cloudminer.core.DeployRecord
import com.lemonz.cloudminer.core.DeployService
import com.lemonz.cloudminer.core.DeployStep
import com.lemonz.cloudminer.core.DeployedPins
import com.lemonz.cloudminer.core.EncryptedConfigStore
import com.lemonz.cloudminer.core.FileSecretStorage
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.MonitorSnapshot
import com.lemonz.cloudminer.core.OneTapBundle
import com.lemonz.cloudminer.core.OneTapBundles
import com.lemonz.cloudminer.core.OnboardingPersisted
import com.lemonz.cloudminer.core.OnboardingStateMachine
import com.lemonz.cloudminer.core.RiskAck
import com.lemonz.cloudminer.core.ShieldedAddressValidator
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
    private val payoutStore = EncryptedConfigStore(app)
    private val stateFile = File(app.filesDir, STATE_FILE_NAME)

    private val machine = OnboardingStateMachine().apply {
        onPersist = { persist(it) }
    }

    private val _ui = MutableStateFlow(CloudUiState())
    val ui: StateFlow<CloudUiState> = _ui.asStateFlow()

    private var deployJob: Job? = null
    private var pollJob: Job? = null
    private var cachedBundle: OneTapBundle? = null

    init {
        val loaded = loadPersisted()
        val tokenPresent = tokenStore.hasDeployToken()
        machine.dispatch(CloudEvent.Loaded(loaded.copy(deployTokenPresent = tokenPresent)))
        publish(message = null)
    }

    // ---- helpers --------------------------------------------------------------------

    private fun publish(message: String? = _ui.value.message) {
        val stage = machine.stage
        _ui.value = CloudUiState(
            stage = stage,
            persisted = machine.persisted,
            paused = machine.paused,
            busy = deployJob?.isActive == true,
            message = message,
            securityLabel = tokenStore.securityLabel(),
            clipboardClearRequested = machine.clipboardClearRequested,
        )
    }

    private fun dispatch(event: CloudEvent, message: String? = null) {
        machine.dispatch(event)
        if (machine.stage is CloudStage.LiveMonitorDashboard && !machine.paused) {
            startPolling()
        }
        publish(message)
    }

    private fun service(): DeployService? {
        return try {
            val bundle = cachedBundle ?: loadBundle().also { cachedBundle = it }
            DeployService(cf, sb, bundle, transport)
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
        if (input.isBlank()) {
            dispatch(CloudEvent.TokenFailed(CloudErrorCodes.E_0701, "token is empty"))
            return
        }
        val chars = input.toCharArray()
        viewModelScope.launch {
            try {
                val fp = withContext(Dispatchers.IO) {
                    when (entry.provider) {
                        CloudProvider.CLOUDFLARE -> verifyCloudflare(chars, manualAccountId.trim())
                        CloudProvider.SUPABASE -> verifySupabase(chars, entry, projectRef.trim())
                    }
                }
                dispatch(CloudEvent.TokenVerified(fp))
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
        val verification = cf.verifyToken(token)
        var accountId: String? = null
        var accountName: String? = null
        if (manualAccountId.isNotEmpty()) {
            val acct = cf.getAccount(token, manualAccountId)
            accountId = acct.id
            accountName = acct.name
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
                    "Account Settings: Read is missing — add the permission or enter the Account ID (32 hex) manually",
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
        val legacy = scope == SupabaseApi.TokenScope.LEGACY_FULL_ACCOUNT
        if (legacy && (entry.mode != TokenMode.FULL_ACCESS_ACK || !entry.fullAccessAck)) {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "Legacy sbp_ token grants full account access — switch to Full-Access and confirm",
            )
        }
        val projects = sb.listProjects(token)
        val chosen = when {
            preferredRef.isNotEmpty() -> sb.getProject(token, preferredRef)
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
        if (!after.running) return
        if (deployJob?.isActive == true) return
        deployJob = viewModelScope.launch { runDeploy(wizard) }
    }

    fun retryStep(index: Int) {
        dispatch(CloudEvent.RetryStep(index))
        val w = machine.stage as? CloudStage.LiveDeployWizard ?: return
        if (w.running && deployJob?.isActive != true) {
            deployJob = viewModelScope.launch { runDeploy(w) }
        }
    }

    private suspend fun runDeploy(planWizard: CloudStage.LiveDeployWizard) {
        val service = service() ?: return
        val ctx = buildContext(planWizard.plan.role, planWizard.plan.archive) ?: return
        try {
            val plan = planWizard.plan
            for ((index, step) in plan.steps.withIndex()) {
                val current = machine.stage as? CloudStage.LiveDeployWizard ?: break
                if (current.steps.getOrNull(index)?.state is StepState.DONE) continue
                dispatch(CloudEvent.StepUpdated(index, StepState.RUNNING))
                val state = withContext(Dispatchers.IO) { service.runStep(step, ctx) }
                dispatch(CloudEvent.StepUpdated(index, state))
                if (state is StepState.FAILED) return
            }
            val done = machine.stage as? CloudStage.LiveDeployWizard ?: return
            if (done.steps.all { it.state is StepState.DONE }) {
                val pins = service.buildPins(ctx)
                dispatch(CloudEvent.DeployFinished(pins))
            }
        } finally {
            ctx.close() // zeroizes tokens, seeds and service_role key
            publish()
        }
    }

    private fun buildContext(role: CloudRole, archive: ArchiveChoice): DeployContext? {
        val accountId = machine.persisted.accountId
        if (accountId.isNullOrBlank()) {
            publish("Deploy needs a verified Cloudflare account — go back to token entry")
            return null
        }
        val cfSecret: CloudSecret = tokenStore.load(CloudProvider.CLOUDFLARE, accountId) ?: run {
            publish("Deploy token was wiped — rotate/re-enter the token to deploy")
            return null
        }
        val cfChars = cfSecret.copyChars()
        cfSecret.close()
        var sbChars: CharArray? = null
        var projectRef: String? = null
        if (archive == ArchiveChoice.SUPABASE) {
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
            payoutAddress = payoutStore.loadPayoutAddress(),
            alarmBoost = machine.persisted.alarmBoost,
            network = ShieldedAddressValidator.LecNetwork.DEVNET,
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
        stopPolling()
        dispatch(CloudEvent.ConfirmWipeAndRevoke(System.currentTimeMillis()), "Token wiped and revoked locally")
        if (machine.revokeRequested) {
            openUrl(REVOKE_URL_CLOUDFLARE)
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
        if (!role.hasMiner || !machine.persisted.deployTokenPresent) {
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
                val outcome = withContext(Dispatchers.IO) {
                    monitor.poll(
                        nodeUrl = pins?.nodeUrl,
                        minerUrl = pins?.minerUrl,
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
        )
    }

    companion object {
        private const val STATE_FILE_NAME = "cloud-onboarding.json"
        const val REVOKE_URL_CLOUDFLARE = "https://dash.cloudflare.com/profile/api-tokens"
        const val REVOKE_URL_SUPABASE = "https://supabase.com/dashboard/account/tokens"
    }
}
