package com.lemonz.cloudminer.core

import java.io.Closeable

/**
 * Cloud-LEC Phase 7 — One-Tap Deploy shared models (Blueprint §7.1, §10.2).
 *
 * Everything in this package is pure Kotlin (no Android framework dependency) so the
 * JVM harness (`tools/run_unit_tests_jvm.sh`) compiles and exercises it directly.
 */

/** Which deployment persona the user picked on the first onboarding screen. */
enum class CloudRole(val wire: String, val label: String, val labelFa: String) {
    MINER("miner", "I'm a miner", "ماینرم"),
    NODE("node", "I'm a node", "نودم"),
    BOTH("both", "I'm both", "هر دو"),
    ;

    val hasMiner: Boolean get() = this == MINER || this == BOTH
    val hasNode: Boolean get() = this == NODE || this == BOTH
}

/** Archive backend selection for the node role (Blueprint §2.2, OPEN-D4). */
enum class ArchiveChoice(val wire: String, val label: String, val lecStorage: String) {
    PURE_CF("do", "PureCF (Durable Object)", "do"),
    SUPABASE("supabase", "Supabase Free", "supabase"),
    NEON_MANUAL("neon", "Neon (paste DATABASE_URL)", "neon"),
}

/** Token privilege mode (Blueprint §7.3, OPEN-D2). Scoped is always the default. */
enum class TokenMode(val wire: String) {
    SCOPED_RECOMMENDED("scoped"),
    FULL_ACCESS_ACK("full_access"),
}

/** Which cloud provider a credential screen is asking for. */
enum class CloudProvider(val wire: String, val displayName: String) {
    CLOUDFLARE("cloudflare", "Cloudflare"),
    SUPABASE("supabase", "Supabase"),
}

/** App-layer error codes (Blueprint §7.6) — same identifiers used by state machine + tests. */
object CloudErrorCodes {
    const val E_0701: String = "E-0701" // token invalid/expired/insufficient scope
    const val E_0702: String = "E-0702" // storage contract check failed / SQL error
    const val E_0703: String = "E-0703" // pins mismatch / no healthy peered node
    const val E_0704: String = "E-0704" // load limit / 503 E-1102 / 429 / timeout on /v1/work
    const val E_0705: String = "E-0705" // one-tap bundle invalid (SHA-256 mismatch)
    const val E_0706: String = "E-0706" // network / TLS / timeout / redirect

    val all: List<String> get() = listOf(E_0701, E_0702, E_0703, E_0704, E_0705, E_0706)

    fun actionHint(code: String): String = when (code) {
        E_0701 -> "Re-open token entry, check the token permissions and try again."
        E_0702 -> "Storage contract check failed — fix Supabase permissions/RLS and retry the step."
        E_0703 -> "Pin mismatch or no healthy peered node — miner is paused (fail-closed)."
        E_0704 -> "Node is at its load limit — failover to the next pinned node."
        E_0705 -> "One-tap bundle failed its SHA-256 check — update the app; this cannot be retried."
        E_0706 -> "Network/TLS/timeout — check connectivity and retry the step."
        else -> "Unexpected cloud error."
    }
}

/**
 * Typed cloud API failure. Messages are always passed through [CloudRedactor] before
 * they are stored, so a token can never leak through `Throwable.message`.
 */
class CloudApiException(
    val code: String,
    message: String,
    val httpStatus: Int = 0,
    val retryable: Boolean = false,
    val accountIdRequired: Boolean = false,
    val sqlAlreadyExists: Boolean = false,
) : Exception(CloudRedactor.redact(message))

/** The seven canonical deploy steps (number 1..7) run by [DeployService]. */
enum class DeployStep(val number: Int, val id: String, val title: String) {
    TOKEN(1, "token", "Verify token & account"),
    SUBDOMAIN(2, "subdomain", "workers.dev subdomain"),
    BUNDLE(3, "bundle", "Verify one-tap bundle & keys"),
    MIGRATE(4, "supabase-migrate", "Supabase migrations & contract check"),
    UPLOAD(5, "upload", "Upload Worker script(s)"),
    CONFIGURE(6, "configure", "Secrets, subdomain & schedules"),
    VERIFY(7, "verify", "Health probe & pin verify"),
    ;

    companion object {
        fun byNumber(number: Int): DeployStep? = entries.firstOrNull { it.number == number }
    }
}

/** Per-step progress state (mirrors `StepState` in Blueprint §7.1). */
sealed interface StepState {
    data object PENDING : StepState
    data object RUNNING : StepState
    data class DONE(val detail: String = "") : StepState
    data class FAILED(
        val code: String,
        val retryable: Boolean,
        val message: String = "",
    ) : StepState

    val isDone: Boolean get() = this is DONE
    val isFailed: Boolean get() = this is FAILED
}

/** The ordered step list for one role + archive combination. */
data class DeployPlan(
    val id: String,
    val role: CloudRole,
    val archive: ArchiveChoice,
    val steps: List<DeployStep>,
) {
    companion object {
        fun forRole(role: CloudRole, archive: ArchiveChoice, alarmBoost: Boolean = false): DeployPlan {
            val steps = ArrayList<DeployStep>()
            steps.add(DeployStep.TOKEN)
            steps.add(DeployStep.SUBDOMAIN)
            steps.add(DeployStep.BUNDLE)
            if (role.hasNode && archive == ArchiveChoice.SUPABASE) steps.add(DeployStep.MIGRATE)
            steps.add(DeployStep.UPLOAD)
            steps.add(DeployStep.CONFIGURE)
            steps.add(DeployStep.VERIFY)
            val id = buildString {
                append(role.wire)
                append('-')
                append(archive.wire)
                if (alarmBoost) append("-boost")
            }
            return DeployPlan(id, role, archive, steps.toList())
        }
    }
}

/** One step of the persisted deploy record. */
data class StepRecord(val step: DeployStep, val state: StepState = StepState.PENDING)

/** Persisted (non-secret) deploy progress — enables Resume after the app is killed. */
data class DeployRecord(
    val planId: String,
    val role: CloudRole,
    val archive: ArchiveChoice,
    val steps: List<StepRecord>,
    val completed: Boolean = false,
    val failedStep: DeployStep? = null,
    val updatedAtMs: Long = 0L,
    val wiped: Boolean = false,
) {
    val allDone: Boolean get() = steps.isNotEmpty() && steps.all { it.state is StepState.DONE }
    val firstIncompleteIndex: Int get() = steps.indexOfFirst { it.state !is StepState.DONE }

    companion object {
        fun empty(plan: DeployPlan, nowMs: Long = 0L): DeployRecord = DeployRecord(
            planId = plan.id,
            role = plan.role,
            archive = plan.archive,
            steps = plan.steps.map { StepRecord(it, StepState.PENDING) },
            completed = false,
            failedStep = null,
            updatedAtMs = nowMs,
        )
    }
}

/** Risk-acknowledgement record persisted after the user explicitly presses `Agree`. */
data class RiskAck(val version: String, val acceptedAtMs: Long)

/** Non-secret token fingerprint shown in the UI (INV-2: never the raw token). */
data class TokenFingerprint(
    val provider: CloudProvider,
    val tokenIdOrPrefix: String,
    val status: String,
    val expiresOn: String? = null,
    val expiresSoon: Boolean = false,
    val accountId: String? = null,
    val accountName: String? = null,
    val projectRef: String? = null,
    val projectStatus: String? = null,
    val legacyFullAccess: Boolean = false,
    val warnings: List<String> = emptyList(),
    val manualAccountIdRequired: Boolean = false,
)

/** TOFU pins recorded when the deploy finishes (Blueprint §7.4 `pin` step). */
data class DeployedPins(
    val genesisHash: String,
    val pvkSha256: String,
    val circuitVersion: Int,
    val nodeId: String?,
    val nodeUrl: String?,
    val minerUrl: String?,
    val bundleSha256: String,
    val recordedAtMs: Long,
)

/** Non-secret persisted onboarding state (written to a JSON file only; never tokens). */
data class OnboardingPersisted(
    val role: CloudRole? = null,
    val riskAck: RiskAck? = null,
    val archive: ArchiveChoice = ArchiveChoice.PURE_CF,
    val accountId: String? = null,
    val supabaseProjectRef: String? = null,
    val deploy: DeployRecord? = null,
    val pins: DeployedPins? = null,
    val deployTokenPresent: Boolean = true,
    val minerPaused: Boolean = false,
    val preferredNodeId: String? = null,
    val alarmBoost: Boolean = false,
)

/** Snapshot of the node's `/health` + `/v1/tip`/`/v1/status` answer. */
data class NodeSnapshot(
    val ok: Boolean = false,
    val height: Long = 0,
    val finalizedHeight: Long = 0,
    val epoch: Long = 0,
    val qcPhase: String = "",
    val pqCapability: Boolean = false,
    val storageBackend: String = "",
    val genesisHash: String = "",
    val pvkSha256: String = "",
    val circuitVersion: Int = 0,
    val externalRatioPct: Int? = null,
    val watchdogSource: String = "internal",
    val soloPct: Int? = null,
)

/** Snapshot of the miner worker's `/status` answer. */
data class MinerSnapshot(
    val ok: Boolean = false,
    val regime: String = "cron",
    val hashesPerInvocation: Int = 96,
    val cpuGuardMs: Int = 6,
    val pinsMatch: Boolean = false,
    val peersCount: Int = 0,
    val probeNode: String? = null,
    val probeLoad: String? = null,
    val probeRttMs: Int? = null,
    val height: Long = 0,
    val genesisHash: String = "",
    val pvkSha256: String = "",
    val circuitVersion: Int = 0,
)

/** Tip fields parsed from `/v1/tip`. */
data class TipSnapshot(
    val height: Long = 0,
    val finalizedHeight: Long = 0,
    val epoch: Long = 0,
    val hash: String = "",
    val qcPhase: String = "",
    val finalityState: String = "",
)

/** Static worst-case budget estimate from Blueprint §6.3 (honest, no revenue promises). */
data class CloudBudgetEstimate(
    val role: CloudRole,
    val alarmBoost: Boolean,
    val worstCaseDailyPct: Double,
    val hashesPerInvocation: Int,
    val cpuGuardMs: Int,
    val leaseCeilingRatio: Double,
    val summary: String,
)

/** Live monitor snapshot (token-free: every field is public on-chain/node data). */
data class MonitorSnapshot(
    val node: NodeSnapshot? = null,
    val miner: MinerSnapshot? = null,
    val tip: TipSnapshot? = null,
    val edge: LoadHeaderInfo? = null,
    val lastPollAtMs: Long = 0L,
    val pollingStopped: Boolean = false,
    val pollingIntervalMs: Long = 30_000L,
    val failoverLog: List<String> = emptyList(),
    val preferredNodeId: String? = null,
    val minerPaused: Boolean = false,
    val deployTokenPresent: Boolean = true,
    val budget: CloudBudgetEstimate? = null,
    val errorCode: String? = null,
    val banner: String? = null,
)

/** A closeable secret buffer (S-05: zeroized on [close]). */
class CloudSecret internal constructor(private val chars: CharArray) : Closeable {
    fun copyChars(): CharArray = chars.copyOf()

    fun length(): Int = chars.size

    val isZeroized: Boolean get() = chars.all { it == '\u0000' }

    override fun close() {
        chars.fill('\u0000')
    }
}
