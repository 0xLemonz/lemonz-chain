package com.lemonz.cloudminer.core

import java.io.Closeable
import java.security.SecureRandom

/**
 * Mutable (non-UI) runtime context for one deploy run. Holds the only copies of the
 * Cloudflare/Supabase tokens, the generated 32-byte node/miner seeds and the
 * `service_role` key; [close] zeroizes them all in `finally` (S-05), even on failure.
 */
class DeployContext(
    val role: CloudRole,
    val archive: ArchiveChoice,
    val cfToken: CharArray,
    var sbToken: CharArray? = null,
    var accountId: String = "",
    var accountName: String? = null,
    var manualAccountId: String? = null,
    var subdomain: String? = null,
    var nodeUrl: String? = null,
    var minerUrl: String? = null,
    var supabaseProjectRef: String? = null,
    var payoutAddress: String? = null,
    var peersJson: String = "[]",
    var peersRegistryUrl: String? = null,
    var alarmBoost: Boolean = false,
    val network: ShieldedAddressValidator.LecNetwork = ShieldedAddressValidator.LecNetwork.TESTNET,
    var nodeSecretSeed: ByteArray? = null,
    var minerSecretSeed: ByteArray? = null,
    /** Phase 20: node-only bootstrap 5/7 validator master seed (secret_text) so the node finalizes. */
    var validatorMasterSeed: ByteArray? = null,
    /** Phase 20: separate faucet-voucher rate-limit HMAC secret (never the signing key). */
    var faucetRateSecret: ByteArray? = null,
    var minerId: String? = null,
    var payoutAddrHash: String? = null,
    var minerPk: String? = null,
    var supabaseServiceRoleKey: CharArray? = null,
) : Closeable {
    val cfTokenZeroized: Boolean get() = cfToken.all { it == '\u0000' }

    override fun close() {
        cfToken.fill('\u0000')
        sbToken?.fill('\u0000')
        supabaseServiceRoleKey?.fill('\u0000')
        nodeSecretSeed?.fill(0)
        minerSecretSeed?.fill(0)
        validatorMasterSeed?.fill(0)
        faucetRateSecret?.fill(0)
    }
}

/**
 * Idempotent 7-step deploy runner (Blueprint §7.4, §10.2).
 *
 * * Steps: `TOKEN → SUBDOMAIN → BUNDLE → [MIGRATE] → UPLOAD → CONFIGURE → VERIFY`.
 * * A [DeployRecord] is updated after every step; already-DONE steps are skipped, so
 *   retrying/resuming after a crash continues from the first non-DONE step (INV-4).
 * * Errors always map to `E-0701..E-0706` with a redacted message.
 * * `MIGRATE` hard-gates on every row of `lec_storage_contract_check()` returning
 *   `ok = true` (`E-0702`); `VERIFY` hard-gates on matching genesis/pvk pins (`E-0703`).
 * * `MINER_SECRET_SEED` / `NODE_KEY` / `NODE_SIGNING_KEY` / `BOOTSTRAP_VALIDATOR_MASTER_SEED` /
 *   `FAUCET_RATE_SECRET` / `SUPABASE_SERVICE_ROLE_KEY` only travel through `secrets-bulk` as
 *   `secret_text`; only hashes of the payout address (`PAYOUT_ADDR_HASH`, `MINER_PK`) are uploaded.
 * * `ctx.close()` zeroizes tokens, seeds and the service_role key in `finally`.
 */
class DeployService(
    private val cf: CloudflareApi,
    private val sb: SupabaseApi,
    private val bundle: OneTapBundle,
    private val probeTransport: CloudHttpTransport,
    private val random: SecureRandom = SecureRandom(),
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    private val verifyPollAttempts: Int = 45,
    private val verifyPollIntervalMs: Long = 2_000L,
    /**
     * Phase 25C (P1-2) — encrypted store of the seeds generated for a deployment, so a
     * "Rerun deploy" / resumed run reuses the exact same `NODE_KEY` / `NODE_SIGNING_KEY` /
     * `BOOTSTRAP_VALIDATOR_MASTER_SEED` / `FAUCET_RATE_SECRET` / `MINER_SECRET_SEED` /
     * `MINER_ID` instead of rotating them. Null = generate per run (legacy behaviour).
     */
    private val seedStore: DeploySeedStore? = null,
) {
    fun runAll(
        plan: DeployPlan,
        ctx: DeployContext,
        record: DeployRecord = DeployRecord.empty(plan, clock()),
        onStep: (Int, StepState) -> Unit = { _, _ -> },
        onRecordChanged: (DeployRecord) -> Unit = {},
        shouldStop: () -> Boolean = { false },
        wipeOnExit: Boolean = true,
    ): DeployRecord {
        var rec = record.copy(
            planId = plan.id,
            role = plan.role,
            archive = plan.archive,
            steps = plan.steps.mapIndexed { idx, step ->
                val existing = record.steps.getOrNull(idx)
                if (existing != null && existing.step == step) existing else StepRecord(step, StepState.PENDING)
            },
        )
        try {
            for (idx in plan.steps.indices) {
                if (rec.steps[idx].state is StepState.DONE) {
                    onStep(idx, rec.steps[idx].state)
                    continue
                }
                if (shouldStop()) break
                val step = plan.steps[idx]
                rec = replaceStep(rec, idx, StepState.RUNNING, failed = null)
                onStep(idx, StepState.RUNNING)
                onRecordChanged(rec)
                val state = runStep(step, ctx)
                rec = replaceStep(rec, idx, state, failed = if (state is StepState.FAILED) step else null)
                onStep(idx, state)
                onRecordChanged(rec)
                if (state is StepState.FAILED) {
                    return rec.copy(completed = false)
                }
            }
            val allDone = rec.steps.all { it.state is StepState.DONE }
            rec = rec.copy(completed = allDone, failedStep = null, updatedAtMs = clock())
            onRecordChanged(rec)
            return rec
        } finally {
            if (wipeOnExit) {
                try {
                    ctx.close()
                } catch (_: Exception) {
                    // best-effort zeroization; never mask a deploy error
                }
            }
        }
    }

    /** Runs a single step and maps any failure into a [StepState.FAILED]. */
    fun runStep(step: DeployStep, ctx: DeployContext): StepState {
        return try {
            when (step) {
                DeployStep.TOKEN -> stepToken(ctx)
                DeployStep.SUBDOMAIN -> stepSubdomain(ctx)
                DeployStep.BUNDLE -> stepBundle(ctx)
                DeployStep.MIGRATE -> stepMigrate(ctx)
                DeployStep.UPLOAD -> stepUpload(ctx)
                DeployStep.CONFIGURE -> stepConfigure(ctx)
                DeployStep.VERIFY -> stepVerify(ctx)
            }
        } catch (e: Exception) {
            mapException(e)
        }
    }

    fun mapException(e: Exception): StepState.FAILED = when (e) {
        is CloudApiException -> StepState.FAILED(
            e.code,
            e.retryable,
            CloudRedactor.redact(e.message ?: CloudErrorCodes.actionHint(e.code)),
        )
        is BundleIntegrityException -> StepState.FAILED(
            CloudErrorCodes.E_0705,
            false,
            e.message ?: "one-tap bundle integrity failed",
        )
        is IllegalArgumentException -> StepState.FAILED(
            CloudErrorCodes.E_0706,
            false,
            CloudRedactor.redact(e.message ?: "invalid input"),
        )
        else -> StepState.FAILED(
            CloudErrorCodes.E_0706,
            true,
            CloudRedactor.redact(e.message ?: "unexpected deploy error"),
        )
    }

    /** Builds the TOFU pins recorded when the deploy finishes. */
    fun buildPins(ctx: DeployContext): DeployedPins = DeployedPins(
        genesisHash = bundle.genesisHash,
        pvkSha256 = bundle.pvkSha256,
        circuitVersion = bundle.circuitVersion,
        nodeId = ctx.minerId,
        // Role-filtered: a miner-only deploy never creates lec-node, and a node-only
        // deploy never creates lec-cloud-miner. Leaving the other URL in the pins makes
        // the token-free monitor poll a Worker that does not exist (error banner on every
        // cycle), so only deployed targets are recorded.
        nodeUrl = ctx.nodeUrl?.takeIf { ctx.role.hasNode },
        minerUrl = ctx.minerUrl?.takeIf { ctx.role.hasMiner },
        bundleSha256 = bundle.manifestSha256,
        recordedAtMs = clock(),
    )

    // ---- steps ----------------------------------------------------------------------

    private fun stepToken(ctx: DeployContext): StepState {
        var accountId = CloudCredentialSanitizer.sanitizeAccountId(
            ctx.manualAccountId?.takeIf { it.isNotBlank() } ?: ctx.accountId,
        ).takeIf { it.isNotBlank() }
        var accountName = ctx.accountName
        // Account-owned API tokens (cfat_…) only verify at /accounts/{id}/tokens/verify,
        // so pass the known Account ID into verifyToken for its fallback.
        val verify = cf.verifyToken(ctx.cfToken, accountId)
        if (accountId == null) {
            val accounts = try {
                cf.listAccounts(ctx.cfToken)
            } catch (e: CloudApiException) {
                if (e.accountIdRequired) {
                    return StepState.FAILED(
                        CloudErrorCodes.E_0701,
                        false,
                        e.message ?: "Account Settings: Read missing — enter the Account ID manually",
                    )
                }
                throw e
            }
            if (accounts.isEmpty()) {
                return StepState.FAILED(
                    CloudErrorCodes.E_0701,
                    false,
                    "no Cloudflare account is visible to this token",
                )
            }
            accountId = accounts.first().id
            accountName = accounts.first().name
        }
        val knownAccountId = accountId ?: return StepState.FAILED(
            CloudErrorCodes.E_0701,
            false,
            "no Cloudflare account is visible to this token",
        )
        // Account name is informational only: a narrow token (e.g. Workers Scripts: Edit
        // without Account Settings: Read) gets 403 here, but the Account ID is already
        // verified/known so the deploy continues instead of dead-ending on E-0701.
        val acct = try {
            cf.getAccount(ctx.cfToken, knownAccountId)
        } catch (e: CloudApiException) {
            if (e.httpStatus == 403) null else throw e
        }
        ctx.accountId = acct?.id ?: knownAccountId
        ctx.accountName = acct?.name?.ifBlank { accountName ?: "" } ?: (accountName ?: "")
        return StepState.DONE("token ${verify.id.take(8)}… active · account ${ctx.accountId.take(8)}… verified")
    }

    private fun stepSubdomain(ctx: DeployContext): StepState {
        val existing = cf.getSubdomain(ctx.cfToken, ctx.accountId)
        val sub = if (!existing.isNullOrBlank()) existing else createSubdomainWithRetry(ctx)
        if (!CloudflareApi.SUBDOMAIN_RE.matches(sub)) {
            return StepState.FAILED(CloudErrorCodes.E_0706, false, "workers.dev subdomain is invalid")
        }
        ctx.subdomain = sub
        ctx.nodeUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_NODE, sub)
        ctx.minerUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_MINER, sub)
        return StepState.DONE("$sub.workers.dev")
    }

    private fun createSubdomainWithRetry(ctx: DeployContext): String {
        var last: CloudApiException? = null
        for (attempt in 0 until 3) {
            val candidate = "lec-" + randomHex(2)
            try {
                return cf.createSubdomain(ctx.cfToken, ctx.accountId, candidate)
            } catch (e: CloudApiException) {
                if (e.httpStatus == 400 || e.httpStatus == 409) {
                    last = e
                    continue
                }
                throw e
            }
        }
        throw CloudApiException(
            CloudErrorCodes.E_0706,
            "could not create a unique workers.dev subdomain after 3 attempts" +
                (last?.message?.let { " ($it)" } ?: ""),
            httpStatus = last?.httpStatus ?: 0,
            retryable = true,
        )
    }

    private fun stepBundle(ctx: DeployContext): StepState {
        bundle.verifyIntegrity() // re-hash before any upload → E-0705
        ensureBundleDerived(ctx)?.let { return it }
        return StepState.DONE("bundle ${bundle.version} verified (${bundle.manifestSha256.take(16)}…)")
    }

    /**
     * Idempotently derives the deploy material (32-byte node/miner seeds, payout hashes,
     * miner id). Safe to call on resume: it only fills missing fields and re-validates the
     * payout address; a seed is only ever generated before it is sent.
     *
     * Phase 25C (P1-2) — when a [seedStore] is wired, fields missing on this run are first
     * filled from the seeds already persisted (encrypted) for this account/deployment, and
     * only the still-missing ones are generated randomly. Fresh seeds are then sealed into
     * the store so the next rerun reuses them instead of rotating the Worker's keys.
     */
    private fun ensureBundleDerived(ctx: DeployContext): StepState? {
        val needsSeeds = (ctx.role.hasNode &&
            (ctx.nodeSecretSeed == null || ctx.validatorMasterSeed == null || ctx.faucetRateSecret == null)) ||
            (ctx.role.hasMiner && (ctx.minerSecretSeed == null || ctx.minerId == null))
        val stored: StoredDeploySeeds? = if (needsSeeds) loadStoredSeeds(ctx) else null
        var generated = false
        if (ctx.role.hasNode) {
            if (ctx.nodeSecretSeed == null) {
                ctx.nodeSecretSeed = stored?.nodeKeyHex?.let { DeploySeedStore.seedBytes(it) }
                    ?: randomBytes(32).also { generated = true }
            }
            // Phase 20 env alignment: the live `lec-edge` node signs 5/7 bootstrap QCs via
            // BOOTSTRAP_VALIDATOR_MASTER_SEED; a one-tap node without it never finalizes
            // (`no_validator_keys`, finalized_height stays 0). FAUCET_RATE_SECRET is the
            // separate HMAC secret the faucet voucher rate-limit requires (E-1107 otherwise).
            if (ctx.validatorMasterSeed == null) {
                ctx.validatorMasterSeed = stored?.validatorMasterSeedHex?.let { DeploySeedStore.seedBytes(it) }
                    ?: randomBytes(32).also { generated = true }
            }
            if (ctx.faucetRateSecret == null) {
                ctx.faucetRateSecret = stored?.faucetRateSecretHex?.let { DeploySeedStore.seedBytes(it) }
                    ?: randomBytes(32).also { generated = true }
            }
        }
        if (ctx.role.hasMiner) {
            val address = PayoutAddressRules.sanitize(ctx.payoutAddress?.trim().orEmpty())
            if (address.isEmpty()) {
                return StepState.FAILED(
                    "E-0401",
                    true,
                    "آدرس کیف‌پول خصوصی برای دریافت پاداش ماینینگ لازم است — در کادر «Miner payout address» آدرس zu21… یا zuot1… را از Receive کیف‌پول Lemonz پیست کنید و Retry step 3 را بزنید. / " +
                        "a shielded payout address (zu21… / zuot1…) is required for the miner — paste it from the wallet Receive screen, then Retry step 3",
                )
            }
            when (val v = ShieldedAddressValidator.validate(address, ctx.network)) {
                is ShieldedAddressValidator.Result.Invalid -> return StepState.FAILED(v.code, true, v.message)
                is ShieldedAddressValidator.Result.Valid -> Unit
            }
            if (ctx.payoutAddrHash == null) {
                ctx.payoutAddrHash = OneTapBundles.sha256Hex("LEC_BYOC_PAYOUT:$address".toByteArray(Charsets.UTF_8))
            }
            if (ctx.minerPk == null) {
                ctx.minerPk = OneTapBundles.sha256Hex("LEC_BYOC_MINER_PK:$address".toByteArray(Charsets.UTF_8))
            }
            if (ctx.minerId == null) {
                ctx.minerId = stored?.minerId?.takeIf { DeploySeedStore.hexOf(it, DeploySeedStore.MINER_ID_BYTES) != null }
                    ?: randomHex(8).also { generated = true }
            }
            if (ctx.minerSecretSeed == null) {
                ctx.minerSecretSeed = stored?.minerSecretSeedHex?.let { DeploySeedStore.seedBytes(it) }
                    ?: randomBytes(32).also { generated = true }
            }
        }
        if (generated) persistDeploySeeds(ctx, stored)
        return null
    }

    /** Reads the persisted seeds for this account; never fails a deploy on a store error. */
    private fun loadStoredSeeds(ctx: DeployContext): StoredDeploySeeds? {
        val store = seedStore ?: return null
        if (ctx.accountId.isBlank()) return null
        val stored = try {
            store.load(ctx.accountId)
        } catch (_: Exception) {
            return null
        }
        // Guard against a malformed/partial blob: only trust well-formed hex values.
        if (stored == null) return null
        return StoredDeploySeeds(
            nodeKeyHex = stored.nodeKeyHex?.takeIf { DeploySeedStore.hexOf(it, DeploySeedStore.SEED_BYTES) != null },
            validatorMasterSeedHex = stored.validatorMasterSeedHex?.takeIf {
                DeploySeedStore.hexOf(it, DeploySeedStore.SEED_BYTES) != null
            },
            faucetRateSecretHex = stored.faucetRateSecretHex?.takeIf {
                DeploySeedStore.hexOf(it, DeploySeedStore.SEED_BYTES) != null
            },
            minerSecretSeedHex = stored.minerSecretSeedHex?.takeIf {
                DeploySeedStore.hexOf(it, DeploySeedStore.SEED_BYTES) != null
            },
            minerId = stored.minerId?.takeIf { DeploySeedStore.hexOf(it, DeploySeedStore.MINER_ID_BYTES) != null },
        ).takeIf { !it.isEmpty() }
    }

    /** Seals the seeds generated in this run (merged over [existing]) into the seed store. */
    private fun persistDeploySeeds(ctx: DeployContext, existing: StoredDeploySeeds?) {
        val store = seedStore ?: return
        if (ctx.accountId.isBlank()) return
        val nodeHex = ctx.nodeSecretSeed?.takeIf { ctx.role.hasNode }?.let { Blake3.hex(it) }
        val validatorHex = ctx.validatorMasterSeed?.takeIf { ctx.role.hasNode }?.let { Blake3.hex(it) }
        val faucetHex = ctx.faucetRateSecret?.takeIf { ctx.role.hasNode }?.let { Blake3.hex(it) }
        val minerHex = ctx.minerSecretSeed?.takeIf { ctx.role.hasMiner }?.let { Blake3.hex(it) }
        val minerId = ctx.minerId?.takeIf { ctx.role.hasMiner && it.isNotBlank() }
        if (nodeHex == null && minerHex == null) return
        val merged = StoredDeploySeeds(
            nodeKeyHex = nodeHex ?: existing?.nodeKeyHex,
            validatorMasterSeedHex = validatorHex ?: existing?.validatorMasterSeedHex,
            faucetRateSecretHex = faucetHex ?: existing?.faucetRateSecretHex,
            minerSecretSeedHex = minerHex ?: existing?.minerSecretSeedHex,
            minerId = minerId ?: existing?.minerId,
        )
        if (merged == existing) return
        try {
            store.save(ctx.accountId, merged)
        } catch (_: Exception) {
            // Best-effort: seeds already generated for this run are still usable; the next
            // run regenerates if persistence failed (never fails an in-flight deploy).
        }
    }

    /** Resolves the workers.dev subdomain + script URLs when a resumed run has none yet. */
    private fun ensureUrls(ctx: DeployContext): StepState? {
        if (ctx.subdomain.isNullOrBlank()) {
            val sub = try {
                cf.getSubdomain(ctx.cfToken, ctx.accountId)
            } catch (e: CloudApiException) {
                if (e.code == CloudErrorCodes.E_0701 || e.code == CloudErrorCodes.E_0706) throw e else null
            } ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "subdomain missing — re-run step 2 first")
            if (!CloudflareApi.SUBDOMAIN_RE.matches(sub)) {
                return StepState.FAILED(CloudErrorCodes.E_0706, true, "workers.dev subdomain is invalid")
            }
            ctx.subdomain = sub
        }
        val sub = ctx.subdomain!!
        if (ctx.role.hasNode && ctx.nodeUrl == null) {
            ctx.nodeUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_NODE, sub)
        }
        if (ctx.role.hasMiner && ctx.minerUrl == null) {
            ctx.minerUrl = CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_MINER, sub)
        }
        return null
    }

    private fun stepMigrate(ctx: DeployContext): StepState {
        if (ctx.archive != ArchiveChoice.SUPABASE) return StepState.DONE("not_applicable")
        val sbToken = ctx.sbToken
            ?: return StepState.FAILED(CloudErrorCodes.E_0701, false, "Supabase token missing for archive=Supabase")
        val ref = ctx.supabaseProjectRef
            ?: return StepState.FAILED(CloudErrorCodes.E_0701, false, "Supabase project ref missing")
        val project = sb.getProject(sbToken, ref)
        if (project.status != "ACTIVE_HEALTHY") {
            return StepState.FAILED(
                CloudErrorCodes.E_0702,
                true,
                "Supabase project $ref is ${project.status} (needs ACTIVE_HEALTHY)",
            )
        }
        for (migration in bundle.migrations) {
            for (statement in migration.statements) {
                try {
                    sb.runQuery(sbToken, ref, statement)
                } catch (e: CloudApiException) {
                    if (e.code == CloudErrorCodes.E_0702 && e.sqlAlreadyExists) continue
                    throw e
                }
            }
        }
        sb.verifyStorageContract(sbToken, ref)
        if (ctx.supabaseServiceRoleKey == null) {
            ctx.supabaseServiceRoleKey = sb.fetchServiceRoleKey(sbToken, ref)
        }
        return StepState.DONE(CONTRACT_OK_DETAIL)
    }

    private fun stepUpload(ctx: DeployContext): StepState {
        ensureUrls(ctx)?.let { return it }
        ensureBundleDerived(ctx)?.let { return it }
        val sub = ctx.subdomain
            ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "subdomain missing — run step 2 first")
        val nodeUrl = ctx.nodeUrl ?: CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_NODE, sub)
        val minerUrl = ctx.minerUrl ?: CloudHostAllowlist.workerUrl(CloudflareApi.SCRIPT_MINER, sub)
        val details = ArrayList<String>()
        if (ctx.role.hasNode) {
            val extra = LinkedHashMap<String, String>()
            if (ctx.archive == ArchiveChoice.SUPABASE) {
                val ref = ctx.supabaseProjectRef
                if (!ref.isNullOrBlank()) extra["SUPABASE_URL"] = "https://$ref.supabase.co"
            }
            uploadTarget(
                ctx = ctx,
                scriptName = CloudflareApi.SCRIPT_NODE,
                target = bundle.node,
                values = nodeBindingValues(ctx, nodeUrl),
                extraPlainText = extra,
                alarmBoost = false,
            )
            details.add("${CloudflareApi.SCRIPT_NODE} → $nodeUrl")
        }
        if (ctx.role.hasMiner) {
            uploadTarget(
                ctx = ctx,
                scriptName = CloudflareApi.SCRIPT_MINER,
                target = bundle.miner,
                values = minerBindingValues(ctx, nodeUrl),
                extraPlainText = emptyMap(),
                alarmBoost = ctx.alarmBoost,
            )
            details.add("${CloudflareApi.SCRIPT_MINER} → $minerUrl")
        }
        if (details.isEmpty()) {
            return StepState.FAILED(CloudErrorCodes.E_0706, false, "no deploy target selected")
        }
        return StepState.DONE(details.joinToString("; "))
    }

    /**
     * Uploads one Worker script; when Cloudflare answers 412/10079 (the Durable Object
     * migration tag was already applied by an earlier deploy — the normal "Rerun deploy"
     * and resume case), re-uploads once with `migrations` omitted so the idempotent rerun
     * succeeds instead of failing with a non-retryable E-0702.
     */
    private fun uploadTarget(
        ctx: DeployContext,
        scriptName: String,
        target: BundleTarget,
        values: Map<String, String>,
        extraPlainText: Map<String, String>,
        alarmBoost: Boolean,
    ) {
        val metadata = bundle.buildMetadata(target, values, extraPlainText, alarmBoost)
        try {
            cf.uploadWorker(ctx.cfToken, ctx.accountId, scriptName, metadata, target.moduleParts())
        } catch (e: CloudApiException) {
            if (e.code == CloudErrorCodes.E_0702 && e.httpStatus == 412) {
                val withoutMigrations = bundle.buildMetadata(
                    target,
                    values,
                    extraPlainText,
                    alarmBoost,
                    includeMigrations = false,
                )
                cf.uploadWorker(ctx.cfToken, ctx.accountId, scriptName, withoutMigrations, target.moduleParts())
            } else {
                throw e
            }
        }
    }

    private fun stepConfigure(ctx: DeployContext): StepState {
        ensureBundleDerived(ctx)?.let { return it }
        if (ctx.role.hasNode) {
            val seed = ctx.nodeSecretSeed
                ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "node key seed missing — re-run step 3")
            val secrets = LinkedHashMap<String, String>()
            secrets["NODE_KEY"] = Blake3.hex(seed)
            // Wave 5: auto-signed GET /v1/peers registry uses the same Ed25519 seed.
            secrets["NODE_SIGNING_KEY"] = Blake3.hex(seed)
            // Phase 20: 5/7 bootstrap validators derived from this 32-byte master seed so
            // the node's 15-minute cron can finalize mined blocks (no keys ⇒ no-op).
            ctx.validatorMasterSeed?.let { secrets["BOOTSTRAP_VALIDATOR_MASTER_SEED"] = Blake3.hex(it) }
            // Phase 20: separate HMAC secret for `POST /v1/faucet/voucher` IP/global caps.
            ctx.faucetRateSecret?.let { secrets["FAUCET_RATE_SECRET"] = Blake3.hex(it) }
            ctx.supabaseServiceRoleKey?.let { secrets["SUPABASE_SERVICE_ROLE_KEY"] = String(it) }
            cf.patchSecretsBulk(ctx.cfToken, ctx.accountId, CloudflareApi.SCRIPT_NODE, secrets)
            secrets.clear()
            cf.enableSubdomain(ctx.cfToken, ctx.accountId, CloudflareApi.SCRIPT_NODE, true)
            cf.putSchedules(ctx.cfToken, ctx.accountId, CloudflareApi.SCRIPT_NODE, listOf(CloudMonitor.CRON_NODE))
        }
        if (ctx.role.hasMiner) {
            val seed = ctx.minerSecretSeed
                ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "miner secret seed missing — re-run step 3")
            cf.patchSecretsBulk(
                ctx.cfToken,
                ctx.accountId,
                CloudflareApi.SCRIPT_MINER,
                mapOf("MINER_SECRET_SEED" to Blake3.hex(seed)),
            )
            cf.enableSubdomain(ctx.cfToken, ctx.accountId, CloudflareApi.SCRIPT_MINER, true)
            val crons = if (ctx.alarmBoost) listOf(CloudMonitor.CRON_NODE) else listOf(CloudMonitor.CRON_MINER)
            cf.putSchedules(ctx.cfToken, ctx.accountId, CloudflareApi.SCRIPT_MINER, crons)
        }
        return StepState.DONE("secrets via secret_text · subdomain enabled · schedules set")
    }

    private fun stepVerify(ctx: DeployContext): StepState {
        ensureUrls(ctx)?.let { return it }
        if (ctx.role.hasNode) {
            val nodeUrl = ctx.nodeUrl
                ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "node URL missing — run step 2 first")
            var lastError: String? = null
            var healthy = false
            for (attempt in 0 until verifyPollAttempts) {
                if (attempt > 0 && verifyPollIntervalMs > 0L) sleep(verifyPollIntervalMs)
                try {
                    val resp = probeGet(nodeUrl + "/health")
                    if (resp.status == 200) {
                        val json = CloudApiCodec.parseJsonOrNull(CloudApiCodec.utf8(resp.body)) as? JsonVal.Obj
                        if (json == null) {
                            lastError = "health returned malformed JSON"
                        } else {
                            val genesis = json.strOrNull("genesis_hash")
                            val pvk = json.strOrNull("pvk_sha256")
                            val cv = (json.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt()
                            val pinMismatch =
                                (genesis != null && !genesis.equals(bundle.genesisHash, ignoreCase = true)) ||
                                    (pvk != null && !pvk.equals(bundle.pvkSha256, ignoreCase = true)) ||
                                    (cv != null && cv != bundle.circuitVersion)
                            if (pinMismatch) {
                                return StepState.FAILED(
                                    CloudErrorCodes.E_0703,
                                    false,
                                    "health pins do not match the bundle — fail-closed",
                                )
                            }
                            val ok = json.boolOrNull("ok") ?: false
                            if (ok && genesis != null && pvk != null && cv == bundle.circuitVersion) {
                                healthy = true
                                break
                            }
                            lastError = "health not ready (missing pins or ok=false)"
                        }
                    } else {
                        val body = CloudApiCodec.utf8(resp.body)
                        if (body.contains("E-1109") || body.contains("PVK_PIN_MISMATCH", ignoreCase = true)) {
                            return StepState.FAILED(
                                CloudErrorCodes.E_0703,
                                false,
                                "worker rejected with pin mismatch (E-1109)",
                            )
                        }
                        lastError = "health returned HTTP ${resp.status}"
                    }
                } catch (e: CloudApiException) {
                    lastError = e.message
                }
            }
            if (!healthy) {
                return StepState.FAILED(
                    CloudErrorCodes.E_0706,
                    true,
                    "health probe did not succeed: ${lastError ?: "timeout (workers.dev propagation)"}",
                )
            }
            try {
                val status = CloudMonitor(probeTransport, clock).fetchNodeStatus(nodeUrl)
                if (status.genesisHash.isNotBlank() && !status.genesisHash.equals(bundle.genesisHash, ignoreCase = true)) {
                    return StepState.FAILED(CloudErrorCodes.E_0703, false, "status genesis_hash does not match the bundle")
                }
                if (status.pvkSha256.isNotBlank() && !status.pvkSha256.equals(bundle.pvkSha256, ignoreCase = true)) {
                    return StepState.FAILED(CloudErrorCodes.E_0703, false, "status pvk_sha256 does not match the bundle")
                }
                if (status.circuitVersion != 0 && status.circuitVersion != bundle.circuitVersion) {
                    return StepState.FAILED(CloudErrorCodes.E_0703, false, "status circuit_version does not match the bundle")
                }
            } catch (e: CloudApiException) {
                if (e.code == CloudErrorCodes.E_0703) throw e
                // status may still be warming up; /health already passed the pin gate
            }
        }
        if (ctx.role.hasMiner) {
            val minerUrl = ctx.minerUrl
                ?: return StepState.FAILED(CloudErrorCodes.E_0706, true, "miner URL missing — run step 2 first")
            var lastError: String? = null
            var minerOk = false
            for (attempt in 0 until verifyPollAttempts) {
                if (attempt > 0 && verifyPollIntervalMs > 0L) sleep(verifyPollIntervalMs)
                try {
                    val m = CloudMonitor(probeTransport, clock).fetchMinerStatus(minerUrl)
                    // Phase 20: never a vague "pins do not match" — name the exact missing
                    // binding (EXPECTED_GENESIS_HASH / EXPECTED_PVK_SHA256 / CIRCUIT_VERSION)
                    // or the mismatching field with both values.
                    val diagnostic = minerPinDiagnostic(m)
                    if (diagnostic != null) {
                        return StepState.FAILED(CloudErrorCodes.E_0703, false, diagnostic)
                    }
                    if (m.ok) {
                        minerOk = true
                        break
                    }
                    lastError = "miner status ok=false"
                } catch (e: CloudApiException) {
                    if (e.code == CloudErrorCodes.E_0703) throw e
                    lastError = e.message
                }
            }
            if (!minerOk) {
                return StepState.FAILED(
                    CloudErrorCodes.E_0706,
                    true,
                    "miner probe did not succeed: ${lastError ?: "timeout"}",
                )
            }
        }
        return StepState.DONE(
            "pins verified · genesis ${bundle.genesisHash.take(12)}… · pvk ${bundle.pvkSha256.take(12)}…",
        )
    }

    /**
     * Phase 20 — precise pin diagnosis for step VERIFY (`E-0703`).
     *
     * Returns null only when the miner `/status` reports configured pins that match the
     * bundle; otherwise names the exact missing binding or the mismatching field (with
     * both values, truncated to 16 hex chars). `pins_error` from the worker is surfaced
     * when it says which env var it lacked.
     */
    private fun minerPinDiagnostic(m: MinerSnapshot): String? {
        val missing = ArrayList<String>()
        val mismatched = ArrayList<String>()
        if (m.genesisHash.isBlank()) {
            missing.add("EXPECTED_GENESIS_HASH")
        } else if (!m.genesisHash.equals(bundle.genesisHash, ignoreCase = true)) {
            mismatched.add("genesis_hash miner=${m.genesisHash.take(16)}… bundle=${bundle.genesisHash.take(16)}…")
        }
        if (m.pvkSha256.isBlank()) {
            missing.add("EXPECTED_PVK_SHA256")
        } else if (!m.pvkSha256.equals(bundle.pvkSha256, ignoreCase = true)) {
            mismatched.add("pvk_sha256 miner=${m.pvkSha256.take(16)}… bundle=${bundle.pvkSha256.take(16)}…")
        }
        if (m.circuitVersion == 0) {
            missing.add("CIRCUIT_VERSION")
        } else if (m.circuitVersion != bundle.circuitVersion) {
            mismatched.add("circuit_version miner=${m.circuitVersion} bundle=${bundle.circuitVersion}")
        }
        if (missing.isEmpty() && mismatched.isEmpty() && m.pinsConfigured && m.pinsMatch) return null
        val parts = ArrayList<String>()
        if (missing.isNotEmpty()) {
            parts.add(
                "miner pins not configured — missing binding(s): ${missing.joinToString(", ")} " +
                    "(pins_configured=${m.pinsConfigured})",
            )
        }
        if (mismatched.isNotEmpty()) {
            parts.add("miner pin mismatch: ${mismatched.joinToString("; ")}")
        }
        if (parts.isEmpty()) {
            // Values look right but the worker still reports pins_configured/pins_match=false.
            val why = m.pinsError?.takeIf { it.isNotBlank() }
            val whyText = if (why != null) {
                " — $why"
            } else {
                " — set EXPECTED_GENESIS_HASH and EXPECTED_PVK_SHA256 to the bundle pins"
            }
            parts.add("miner reports pins_configured=${m.pinsConfigured} pins_match=${m.pinsMatch}$whyText")
        } else if (!m.pinsError.isNullOrBlank() && missing.isNotEmpty()) {
            parts.add("worker says: ${m.pinsError}")
        }
        return parts.joinToString(" · ") + " — fail-closed"
    }

    // ---- binding values -------------------------------------------------------------

    private fun nodeBindingValues(ctx: DeployContext, nodeUrl: String): Map<String, String> {
        val lease = if (ctx.role == CloudRole.BOTH && ctx.alarmBoost) "0.59" else "0.65"
        val map = HashMap<String, String>()
        map["CHAIN_ID"] = bundle.chainId
        map["NETWORK_ID"] = bundle.networkId
        map["GENESIS_HASH"] = bundle.genesisHash
        map["PVK_SHA256"] = bundle.pvkSha256
        map["EXPECTED_PVK_SHA256"] = bundle.pvkSha256
        map["CIRCUIT_VERSION"] = bundle.circuitVersion.toString()
        map["NODE_PUBLIC_URL"] = nodeUrl
        map["LEC_STORAGE"] = ctx.archive.lecStorage
        map["LEASE_CEILING_RATIO"] = lease
        map["SOLO_BUDGET_ENABLED"] = "1"
        map["PQ_CAPABILITY_REQUIRED"] = "1"
        // Wave 4/5: fresh DO ledger name matching wrangler.toml (not the stale ledger = chain id).
        map["CHAIN_DO_NAME"] = "lec-cloud-2"
        map["PEERS_JSON"] = ctx.peersJson
        // Phase 22A/23C — node-to-node automatic peer sync defaults (public values, never
        // secrets). Explicit ctx override wins; otherwise the node always joins the live
        // edge so every fresh deploy — and every older node re-uploaded through
        // "Rerun deploy (idempotent)" — starts syncing blocks automatically.
        map["PEERS_REGISTRY_URL"] = ctx.peersRegistryUrl?.trim().orEmpty().ifEmpty { DEFAULT_PEERS_REGISTRY_URL }
        map["BOOTSTRAP_PEERS"] = DEFAULT_BOOTSTRAP_PEERS
        map["FAUCET_OPERATOR_PUBKEY"] = DEFAULT_FAUCET_OPERATOR_PUBKEY
        map["TESTNET_FAUCET_ENABLED"] = DEFAULT_TESTNET_FAUCET_ENABLED
        return map
    }

    private fun minerBindingValues(ctx: DeployContext, nodeUrl: String?): Map<String, String> {
        val map = HashMap<String, String>()
        map["CHAIN_ID"] = bundle.chainId
        map["NETWORK_ID"] = bundle.networkId
        // Phase 20 (E-0703 fix): `cloud-miner.ts` `pinsFromEnv()` reads EXPECTED_GENESIS_HASH
        // (NOT GENESIS_HASH) — a GENESIS_HASH-only upload leaves pins_configured=false and
        // every tick fails closed with MISSING_PINS.
        map["EXPECTED_GENESIS_HASH"] = bundle.genesisHash
        map["EXPECTED_PVK_SHA256"] = bundle.pvkSha256
        map["CIRCUIT_VERSION"] = bundle.circuitVersion.toString()
        map["PAYOUT_ADDR_HASH"] = ctx.payoutAddrHash ?: ""
        map["MINER_PK"] = ctx.minerPk ?: ""
        map["MINER_ID"] = ctx.minerId ?: ""
        map["HASHES_PER_INVOCATION"] = CloudBudget.HASHES_PER_INVOCATION.toString()
        map["CPU_GUARD_MS"] = CloudBudget.CPU_GUARD_MS.toString()
        map["ALARM_BOOST"] = if (ctx.alarmBoost) "1" else "0"
        map["PEERS_JSON"] = ctx.peersJson
        map["PEERS_REGISTRY_URL"] = registryUrlFor(ctx, nodeUrl)
        return map
    }

    /**
     * Wave 5: an explicit PEERS_REGISTRY_URL wins; otherwise a BOTH deploy points the
     * miner at the node's own auto-signed `/v1/peers` registry (zero manual PEERS_JSON).
     */
    private fun registryUrlFor(ctx: DeployContext, nodeUrl: String?): String {
        val explicit = ctx.peersRegistryUrl?.trim().orEmpty()
        if (explicit.isNotEmpty()) return explicit
        if (ctx.role.hasNode && !nodeUrl.isNullOrBlank()) return "${nodeUrl.trimEnd('/')}/v1/peers"
        // Miner-only deploy: the miner needs at least one signed PeerCard to find a work
        // node. Point it at the live network's self-signed /v1/peers registry (same
        // genesis/pvk pins as the bundled manifest); without it PEERS_JSON=[] and the
        // miner would never mine a single share.
        if (ctx.role.hasMiner) return DEFAULT_PEERS_REGISTRY_URL
        return ""
    }

    // ---- helpers --------------------------------------------------------------------

    private fun probeGet(url: String): HttpResponse =
        probeTransport.execute("GET", url, mapOf("Accept" to "application/json"), null, null)

    private fun replaceStep(rec: DeployRecord, index: Int, state: StepState, failed: DeployStep?): DeployRecord {
        val steps = rec.steps.toMutableList()
        steps[index] = steps[index].copy(state = state)
        return rec.copy(steps = steps, failedStep = failed, updatedAtMs = clock())
    }

    private fun randomBytes(n: Int): ByteArray {
        val b = ByteArray(n)
        random.nextBytes(b)
        return b
    }

    private fun randomHex(nBytes: Int): String = Blake3.hex(randomBytes(nBytes))

    companion object {
        /** Exact detail of the MIGRATE step when the storage contract check passed (INV-7). */
        const val CONTRACT_OK_DETAIL: String = "contract_ok"

        /** Live self-signed PeerCard registry for miner-only one-tap deploys. */
        const val DEFAULT_PEERS_REGISTRY_URL: String = "https://lec-edge.lemonz-chain.workers.dev/v1/peers"

        /** Phase 22A/23C — live edge origin every one-tap node bootstraps peer sync from. */
        const val DEFAULT_BOOTSTRAP_PEERS: String = "https://lec-edge.lemonz-chain.workers.dev"

        /** Phase 23A/23C — Ed25519 PUBLIC key of the lec-edge faucet operator (never a seed). */
        const val DEFAULT_FAUCET_OPERATOR_PUBKEY: String =
            "16b75d8c7bac49a17bac3bdf5694545343565cf6e2631f128d3a78d6cb18726b"

        /** Triple-locked testnet faucet parity with `wrangler.toml` [vars]. */
        const val DEFAULT_TESTNET_FAUCET_ENABLED: String = "1"
    }
}
