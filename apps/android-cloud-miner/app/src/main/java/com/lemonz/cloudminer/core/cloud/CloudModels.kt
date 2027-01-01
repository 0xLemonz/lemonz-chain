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
 *
 * [apiCode] carries the provider's first `errors[0].code` (e.g. Cloudflare 1000 =
 * "Invalid API Token" vs 10000 = "Authentication error") so callers can distinguish an
 * Account-owned token hitting `/user/tokens/verify` from a genuinely invalid token.
 */
class CloudApiException(
    val code: String,
    message: String,
    val httpStatus: Int = 0,
    val retryable: Boolean = false,
    val accountIdRequired: Boolean = false,
    val sqlAlreadyExists: Boolean = false,
    val apiCode: Int? = null,
) : Exception(CloudRedactor.redact(message))

/**
 * Normalizes pasted credential inputs before they reach any API or [TokenStore].
 *
 * Android clipboards/keyboards frequently inject NBSP (U+00A0), CR/LF, zero-width and
 * bidi marks (U+200B–U+200F, U+202A–U+202E, U+FEFF, …) into tokens pasted from chat /
 * password managers — especially in an RTL Persian UI. Sending those raw produced a
 * misleading Cloudflare `401 / 1000 Invalid API Token` (E-0701).
 */
object CloudCredentialSanitizer {
    /** Space-like chars normalized to a plain space before whitespace is removed. */
    private val SPACE_LIKE = Regex("[\\s\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000]+")

    /** Control, zero-width, bidi and soft-hyphen chars that are never part of a credential. */
    private val INVISIBLE = Regex("[\\u0000-\\u001F\\u007F-\\u009F\\u00AD\\u061C\\u180E\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\u2066-\\u2069\\uFEFF]")

    private val BEARER_PREFIX = Regex("(?i)^bearer\\s+")
    private val GLOBAL_API_KEY_RE = Regex("^[0-9a-fA-F]{37}$")
    private val HEX32_RE = Regex("^[0-9a-fA-F]{32}$")

    /** Removes whitespace/newlines/NBSP/invisible bidi chars and a pasted `Bearer ` prefix. */
    fun sanitizeToken(input: String): String {
        var s = input.replace(SPACE_LIKE, " ").replace(INVISIBLE, " ").trim()
        s = s.trim('"', '\'', '`').trim()
        s = BEARER_PREFIX.replace(s, "")
        return s.replace(SPACE_LIKE, " ").replace(INVISIBLE, " ").replace(" ", "").trim()
    }

    /** Trims, strips invisible/RTL chars and lowercases an Account ID (32 hex). */
    fun sanitizeAccountId(input: String): String = sanitizeIdentifier(input)

    /** Trims, strips invisible/RTL chars and lowercases a Supabase project ref. */
    fun sanitizeProjectRef(input: String): String = sanitizeIdentifier(input)

    fun sanitizeIdentifier(input: String): String =
        input.replace(SPACE_LIKE, " ")
            .replace(INVISIBLE, " ")
            .replace(" ", "")
            .trim()
            .lowercase(java.util.Locale.ROOT)

    /** True for a Cloudflare Global API Key (37 hex chars) — rejected, not an API Token. */
    fun isGlobalApiKey(token: String): Boolean = GLOBAL_API_KEY_RE.matches(sanitizeToken(token))

    /** True when a 32-char Account ID was accidentally pasted into the token field. */
    fun isAccountId(token: String): Boolean = HEX32_RE.matches(sanitizeToken(token))

    /** True for the new scannable Account-owned API token prefix (`cfat_...`). */
    fun isAccountOwnedToken(token: String): Boolean =
        sanitizeToken(token).startsWith("cfat_", ignoreCase = true)
}

/** Clear, bilingual credential guidance shown by the token screen (FA + EN). */
object CloudCredentialMessages {
    fun emptyToken(): String =
        "توکن خالی است — یک API Token را پیست کنید. / Token is empty — paste an API Token."

    fun globalApiKey(): String =
        "این کلید Global API Key است، نه API Token — این اپ فقط API Token را قبول می‌کند. " +
            "در Cloudflare به My Profile → API Tokens → Create Token بروید " +
            "(https://dash.cloudflare.com/profile/api-tokens) و یک API Token با مجوز " +
            "Account → Workers Scripts → Edit + Account Settings → Read بسازید. / " +
            "This is a Cloudflare Global API Key, not an API Token; the app only accepts API Tokens. " +
            "Open Cloudflare → My Profile → API Tokens → Create Token and paste the new API Token."

    fun accountIdAsToken(): String =
        "این ۳۲ کاراکتر هگز یک Account ID است، نه API Token. Account ID را در فیلد Account ID بگذارید " +
            "و API Token را از My Profile → API Tokens → Create Token بسازید. / " +
            "This 32-char hex value is an Account ID, not an API Token. Put it in the Account ID field " +
            "and paste an API Token from My Profile → API Tokens → Create Token."

    fun invalidAccountId(): String =
        "Account ID must be 32 lowercase hex characters (0-9, a-f). / " +
            "Account ID باید دقیقاً ۳۲ کاراکتر هگز (0-9 و a-f) باشد."

    fun invalidProjectRef(): String =
        "Project ref must be 20 lowercase letters/digits. / " +
            "Project ref باید ۲۰ کاراکتر حروف کوچک/عدد باشد."

    fun accountOwnedNeedsAccountId(): String =
        "توکن تأیید نشد (HTTP 401 / کد 1000). اگر این یک Account-owned API Token است (cfat_…)، " +
            "Account ID (۳۲ هگز) را در فیلد Account ID وارد کنید تا با " +
            "/accounts/{account_id}/tokens/verify بررسی شود. فقط API Token از " +
            "My Profile → API Tokens → Create Token پذیرفته می‌شود (Global API Key پذیرفته نیست). / " +
            "Token verification failed (HTTP 401 / code 1000). If this is an Account-owned API Token " +
            "(cfat_…), enter your Account ID (32 hex) so it is verified via " +
            "/accounts/{account_id}/tokens/verify. Only API Tokens from My Profile → API Tokens → " +
            "Create Token are accepted (Global API Key is not supported)."

    fun accountVerifyMismatch(): String =
        "توکن با این Account ID تأیید نشد. Account ID و توکن را چک کنید: توکن Account-owned باید از " +
            "همان حسابی باشد که Account ID آن را داده‌اید، و توکن User API از My Profile → API Tokens → " +
            "Create Token ساخته شده باشد (Global API Key پذیرفته نیست). / " +
            "Token did not verify for this Account ID. Check both: an Account-owned token must belong to " +
            "the account of the Account ID, and a user token must come from My Profile → API Tokens → " +
            "Create Token (Global API Key is not supported)."
}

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
    // Phase 21B — Classic Pool Mode (lec-pool) opt-in; always OFF by default (blueprint §2.2).
    val legacyPoolEnabled: Boolean = false,
    val legacyPoolAckVersion: String? = null,
)

/** Snapshot of the node's `/v1/status` answer. */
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
    // ---- additional real fields parsed from `GET /v1/status` -------------------------
    val chainId: String = "",
    val networkId: String = "",
    val finalityModel: String = "",
    val finalityQuorum: String = "",
    val validatorCount: Int = 0,
    val publicTxCount: Long = 0,
    val peersCount: Int = 0,
    // ---- Phase 22A/23C — node-to-node peer sync facts from `GET /v1/status` ----------
    /** `synced` / `syncing` / `behind` / `error` / `disabled` (blank when an older node omits it). */
    val syncState: String = "",
    /** Healthy sync peers reported as `peer_count` (null when the node is older and omits it). */
    val peerCount: Int? = null,
    /** Unix seconds of the last successful peer sync (`last_sync_at`), or null if never. */
    val lastSyncAt: Long? = null,
    /** Origin of the peer the last successful sync came from (`last_sync_peer`). */
    val lastSyncPeer: String = "",
    /** Height reached by the last successful peer sync (`last_sync_height`), or null. */
    val lastSyncHeight: Long? = null,
    /** Last peer-sync error message (`last_sync_error`), blank when none. */
    val lastSyncError: String = "",
    val syncSyncing: Boolean = false,
    val syncHalted: Boolean = false,
    val syncHaltReason: String = "",
    val leaseCeilingRatio: Double? = null,
    /** `load` state reported by the node ledger (`ok` / `warn` / `limit` / `shed`). */
    val loadState: String = "",
    val soloCap: Int = 0,
    val soloReserved: Int = 0,
    val soloMaxClients: Int = 0,
    val soloMinIntervalS: Int = 0,
    /** Real shielded / MASP counters from `GET /v1/shielded/status` (null until fetched). */
    val shielded: ShieldedStatus? = null,
)

/** Real shielded/MASP counters parsed from `GET <node>/v1/shielded/status`. */
data class ShieldedStatus(
    val ok: Boolean = false,
    val height: Long = 0,
    val finalizedHeight: Long = 0,
    val shieldedCircuitVersion: Int = 0,
    val maspCircuitVersion: Int = 0,
    val activeVersions: String = "",
    val noteTreeSize: Long = 0,
    val noteRoot: String = "",
    val nullifierCount: Long = 0,
    val validAnchorCount: Long = 0,
    val subtreeCount: Long = 0,
    val shieldedTxCount: Long = 0,
    val shieldedBlockCount: Long = 0,
    val shieldedLastHeight: Long? = null,
    val shieldedPendingCount: Long = 0,
    val shieldedPendingIncludable: Int = 0,
    val shieldedLeafCount: Long = 0,
    val shieldedPoolSupplyLem: String = "",
    val shieldedMintCount: Long = 0,
    val shieldedPendingMintCount: Long = 0,
    val shieldTxCount: Long = 0,
    val shieldPendingCount: Long = 0,
    val unshieldTxCount: Long = 0,
    val unshieldPendingCount: Long = 0,
    val totalShieldedLecLem: String = "",
    val maspLecPoolLem: String = "",
    val turnstileOk: Boolean? = null,
    val maspV3Enabled: Boolean = false,
    val shieldedOnlyActive: Boolean = false,
    val shieldedOnlyHeight: Long = 0,
    val maspAssetCount: Int = 0,
    val maspPendingCount: Long = 0,
    val maspPendingIncludable: Int = 0,
    val maspTxCount: Long = 0,
    val maspLeafCount: Long = 0,
    val ts: Long = 0,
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
    // ---- additional real fields parsed from `GET <miner>/status` ---------------------
    val role: String = "",
    /** Raw `mode` from the worker (`alarm-boost` / `cron-only` / `cron-eco`). */
    val mode: String = "",
    val alarmBoost: Boolean = false,
    val cron: String = "",
    val pinsConfigured: Boolean = false,
    /** Phase 20: worker-reported reason when `pins_configured=false` (e.g. EXPECTED_GENESIS_HASH missing). */
    val pinsError: String? = null,
    val seedConfigured: Boolean = false,
    val payoutAddressConfigured: Boolean = false,
    val payoutIsPlaceholder: Boolean = true,
    val peersJsonCards: Int = 0,
    val registryConfigured: Boolean = false,
    val registryUrlValid: Boolean = false,
    /**
     * Honest tri-state from the miner worker: `true` / `false` / `null` when this isolate
     * has never read the registry yet (cold isolate). `null` must NEVER be collapsed to
     * `false` (Phase 21B — fixes A-04 `registry_ok: null`).
     */
    val registryOk: Boolean? = null,
    /** True when the worker answered a real registry state (`registry_known` or a boolean `registry_ok`). */
    val registryKnown: Boolean = false,
    /** `"cold-isolate"` when the worker has no registry state in this isolate; otherwise null. */
    val registryNote: String? = null,
    /** True when the worker supports `GET /status?refresh=1` (older workers: false). */
    val registryProbeSupported: Boolean = false,
    val registryLastRefreshAt: Long? = null,
    val registryLastAttemptAt: Long? = null,
    val registryLastError: String? = null,
    val registryCachedCards: Int = 0,
    val registryRefreshDue: Boolean = false,
    val registryRollbackRejected: Boolean = false,
    val cardSource: String = "",
    val totalPeerCards: Int = 0,
    val validPeerCards: Int = 0,
    val expiredPeerCards: Int = 0,
    val invalidPeerCards: Int = 0,
    val nearestCardValidUntil: Long? = null,
    val cardValidUntil: Long? = null,
    val cardsExpired: Boolean = false,
    val ticksPerDay: Int = 0,
    val hashesPerDay: Long = 0,
    val alarmBoostMs: Long = 0,
    val alarmBoostMaxPerDay: Int = 0,
    val probeTimeoutMs: Int = 0,
    val ts: Long = 0,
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

/** Honest colour bucket for the peer-sync UI chip (mapped to CitrusColors in Compose). */
enum class PeerSyncTone { OK, PROGRESS, NEUTRAL, WARN }

/** Pure display model for the `sync_state` field returned by `GET /v1/status`. */
data class PeerSyncDisplay(
    val wire: String,
    val labelFa: String,
    val tone: PeerSyncTone,
    val active: Boolean,
)

/**
 * Phase 22A/23C — pure rules that turn the node's honest `sync_state` into UI text and
 * a tone bucket. An unknown/blank value (older node that does not report peer sync yet)
 * collapses to `disabled`, never to `synced`.
 */
object PeerSyncDisplayRules {
    const val SYNCED: String = "synced"
    const val SYNCING: String = "syncing"
    const val BEHIND: String = "behind"
    const val DISABLED: String = "disabled"
    const val ERROR: String = "error"

    /** Normalizes the wire value; unknown/blank collapses to `disabled` (never invents `synced`). */
    fun normalize(raw: String?): String = when (val v = raw?.trim()?.lowercase().orEmpty()) {
        SYNCED, SYNCING, BEHIND, DISABLED, ERROR -> v
        else -> DISABLED
    }

    fun display(raw: String?): PeerSyncDisplay = when (normalize(raw)) {
        SYNCED -> PeerSyncDisplay(SYNCED, "سینک‌شده", PeerSyncTone.OK, true)
        SYNCING -> PeerSyncDisplay(SYNCING, "در حال سینک", PeerSyncTone.PROGRESS, true)
        BEHIND -> PeerSyncDisplay(BEHIND, "عقب‌تر از همتا", PeerSyncTone.PROGRESS, true)
        ERROR -> PeerSyncDisplay(ERROR, "خطای سینک", PeerSyncTone.WARN, true)
        else -> PeerSyncDisplay(DISABLED, "غیرفعال", PeerSyncTone.NEUTRAL, false)
    }
}

/**
 * Phase 23C — true when the persisted deployment was built from a different one-tap
 * bundle than this app ships (`BuildConfig.ONE_TAP_BUNDLE_SHA256`). Blank hashes (e.g.
 * a reconnect-only deployment or an older record without a hash) never count as outdated.
 */
fun isBundleOutdated(deployedSha256: String?, currentSha256: String?): Boolean {
    val deployed = deployedSha256?.trim()?.lowercase().orEmpty()
    val current = currentSha256?.trim()?.lowercase().orEmpty()
    if (deployed.isEmpty() || current.isEmpty()) return false
    return deployed != current
}
