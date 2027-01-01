package com.lemonz.cloudminer.core

import java.net.URI

/**
 * Honest worst-case daily budget estimate from Blueprint §6.3 (never a revenue promise).
 * Every mode stays ≤ 77% of the free-tier ceilings; `both + Alarm-Boost` lowers the
 * node lease ceiling to 0.59 implicitly.
 */
object CloudBudget {
    const val HASHES_PER_INVOCATION: Int = 96
    const val CPU_GUARD_MS: Int = 6
    const val LEASE_CEILING_DEFAULT: Double = 0.65
    const val LEASE_CEILING_BOTH_BOOST: Double = 0.59
    const val MAX_WORST_CASE_PCT: Double = 77.0

    fun estimate(role: CloudRole, alarmBoost: Boolean): CloudBudgetEstimate {
        val lease = if (role == CloudRole.BOTH && alarmBoost) LEASE_CEILING_BOTH_BOOST else LEASE_CEILING_DEFAULT
        val pct = when (role) {
            CloudRole.MINER -> if (alarmBoost) 5.86 else 4.32
            CloudRole.NODE -> 76.95
            CloudRole.BOTH -> if (alarmBoost) 76.81 else 76.95
        }
        val summary = "worst-case daily ${pct}% ≤ 77% · CPU ≤ ~6.5 ms · ${HASHES_PER_INVOCATION} hashes/tick · lease ceiling $lease"
        return CloudBudgetEstimate(
            role = role,
            alarmBoost = alarmBoost,
            worstCaseDailyPct = pct,
            hashesPerInvocation = HASHES_PER_INVOCATION,
            cpuGuardMs = CPU_GUARD_MS,
            leaseCeilingRatio = lease,
            summary = summary,
        )
    }
}

/** Result of one token-free monitor poll (public data only, no Authorization header). */
data class PollOutcome(
    val snapshot: MonitorSnapshot,
    val failoverTo: String? = null,
)

/** `/v1/tip` answer plus its `X-LEC-*` edge headers. */
data class TipResponse(
    val status: Int,
    val tip: TipSnapshot?,
    val edge: LoadHeaderInfo,
    val notModified: Boolean = false,
)

/**
 * Live, **token-free** monitor poller (Blueprint §7.5):
 *
 * * reads public `GET <node>/v1/tip`, `GET <node>/v1/status` and `GET <miner>/status`
 *   plus the `X-LEC-Load` / `X-LEC-Quota` (incl. `solo=`) / `Retry-After` /
 *   `X-LEC-Failover` headers — never sends an `Authorization` header;
 * * `ok` → 30 s, `warn` → 2× ±20% jitter, `limit|shed` → stop polling and surface the
 *   failover origin (E-0704);
 * * any `genesis_hash` / `pvk_sha256` / `circuit_version` mismatch or `pins_match=false`
 *   → fail-closed E-0703 (miner paused, clear banner);
 * * exposes the `ON/PAUSED` cron expressions and notes that cron changes propagate within
 *   15 minutes.
 */
class CloudMonitor(
    private val transport: CloudHttpTransport,
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val random: () -> Double = { Math.random() },
) {
    fun nodeUrl(subdomain: String, scriptName: String = CloudflareApi.SCRIPT_NODE): String =
        CloudHostAllowlist.workerUrl(scriptName, subdomain)

    fun minerUrl(subdomain: String, scriptName: String = CloudflareApi.SCRIPT_MINER): String =
        CloudHostAllowlist.workerUrl(scriptName, subdomain)

    /** `GET <node>/v1/tip` — public tip + parsed `X-LEC-*` headers. */
    fun fetchTip(nodeUrl: String): TipResponse {
        val url = nodeUrl.trimEnd('/') + PATH_TIP
        val resp = try {
            transport.execute(
                "GET",
                url,
                mapOf("Accept" to "application/json"),
                null,
                null, // token-free: no Authorization header ever
            )
        } catch (e: CloudApiException) {
            throw e
        } catch (e: Exception) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "tip fetch failed: ${CloudRedactor.redact(e.message ?: "")}",
                retryable = true,
            )
        }
        val edge = EdgeHeaders.parse(resp.headers)
        if (resp.status == 304) {
            return TipResponse(304, null, edge, notModified = true)
        }
        if (resp.status !in 200..299) {
            throw mapNodeHttpError(resp, "tip")
        }
        val json = CloudApiCodec.parseJsonOrNull(CloudApiCodec.utf8(resp.body))
        val o = json as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "tip: malformed JSON", resp.status, retryable = true)
        val tip = TipSnapshot(
            height = o.longOrNull("height") ?: 0L,
            finalizedHeight = o.longOrNull("finalized_height") ?: 0L,
            epoch = o.longOrNull("epoch") ?: 0L,
            hash = o.strOrNull("hash") ?: "",
            qcPhase = o.strOrNull("qc_phase") ?: "",
            finalityState = o.strOrNull("finality_state") ?: "",
        )
        return TipResponse(resp.status, tip, edge)
    }

    /** `GET <node>/v1/status` — node details + pin fields. */
    fun fetchNodeStatus(nodeUrl: String): NodeSnapshot {
        val url = nodeUrl.trimEnd('/') + PATH_STATUS
        val resp = transport.execute("GET", url, mapOf("Accept" to "application/json"), null, null)
        if (resp.status !in 200..299) throw mapNodeHttpError(resp, "status")
        val json = CloudApiCodec.parseJsonOrNull(CloudApiCodec.utf8(resp.body))
        val o = json as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "status: malformed JSON", resp.status, retryable = true)
        val pq = o.fieldOrNull("pq_capability")
        val pqSupported = (pq as? JsonVal.Bool)?.value
            ?: (pq as? JsonVal.Obj)?.boolOrNull("supported")
            ?: false
        val watchdog = o.fieldOrNull("watchdog") as? JsonVal.Obj
        val rawRatio: Double? = watchdog?.doubleOrNull("external_ratio") ?: o.doubleOrNull("external_ratio")
        val externalPct = rawRatio?.let { if (it in 0.0..1.0) Math.round(it * 100).toInt() else it.toInt() }
        val quota = o.fieldOrNull("quota") as? JsonVal.Obj
        val soloObj = o.fieldOrNull("solo") as? JsonVal.Obj
        val solo = soloObj?.let { (it.fieldOrNull("pct") as? JsonVal.Num)?.value?.toInt() }
            ?: quota?.let { (it.fieldOrNull("solo_pct") as? JsonVal.Num)?.value?.toInt() }
            ?: o.fieldOrNull("solo_pct")?.let { (it as? JsonVal.Num)?.value?.toInt() }
        val syncObj = o.fieldOrNull("sync") as? JsonVal.Obj
        val validatorsArr = o.fieldOrNull("validators") as? JsonVal.Arr
        val validatorCountField = (o.fieldOrNull("validator_count") as? JsonVal.Num)?.value?.toInt()
        val peersField = (o.fieldOrNull("peers") as? JsonVal.Num)?.value?.toInt()
        val peerCountField = (o.fieldOrNull("peer_count") as? JsonVal.Num)?.value?.toInt()
        return NodeSnapshot(
            ok = o.boolOrNull("ok") ?: false,
            height = o.longOrNull("height") ?: 0L,
            finalizedHeight = o.longOrNull("finalized_height") ?: 0L,
            epoch = o.longOrNull("epoch") ?: 0L,
            qcPhase = o.strOrNull("qc_phase") ?: "",
            pqCapability = pqSupported,
            storageBackend = o.strOrNull("storage_backend") ?: "",
            genesisHash = o.strOrNull("genesis_hash") ?: "",
            pvkSha256 = o.strOrNull("pvk_sha256") ?: "",
            circuitVersion = (o.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt() ?: 0,
            externalRatioPct = externalPct,
            watchdogSource = o.strOrNull("watchdog_source") ?: (if (watchdog != null) "internal" else "internal"),
            soloPct = solo,
            chainId = o.strOrNull("chain_id") ?: "",
            networkId = valueText(o.fieldOrNull("network_id")),
            finalityModel = o.strOrNull("finality_model") ?: "",
            finalityQuorum = o.strOrNull("finality_quorum") ?: "",
            validatorCount = validatorCountField ?: (validatorsArr?.items?.size ?: 0),
            publicTxCount = o.longOrNull("public_tx_count") ?: 0L,
            peersCount = peersField ?: 0,
            // Phase 22A/23C — real node-to-node peer sync facts from `/v1/status`.
            syncState = o.strOrNull("sync_state") ?: "",
            peerCount = peerCountField ?: peersField,
            lastSyncAt = o.longOrNull("last_sync_at"),
            lastSyncPeer = o.strOrNull("last_sync_peer") ?: "",
            lastSyncHeight = o.longOrNull("last_sync_height"),
            lastSyncError = o.strOrNull("last_sync_error") ?: "",
            syncSyncing = syncObj?.boolOrNull("syncing") ?: false,
            syncHalted = syncObj?.boolOrNull("halted") ?: false,
            syncHaltReason = syncObj?.strOrNull("halt_reason") ?: "",
            leaseCeilingRatio = o.doubleOrNull("lease_ceiling_ratio"),
            loadState = o.strOrNull("load") ?: "",
            soloCap = intField(soloObj, "cap"),
            soloReserved = intField(soloObj, "reserved"),
            soloMaxClients = intField(soloObj, "max_clients"),
            soloMinIntervalS = intField(soloObj, "min_interval_s"),
        )
    }

    /**
     * `GET <node>/v1/shielded/status` — live shielded / MASP v3 counters (public,
     * token-free). Every value is a real SQLite/turnstile counter returned by the node;
     * the dashboard renders `—` for anything this endpoint does not report.
     */
    fun fetchShieldedStatus(nodeUrl: String): ShieldedStatus {
        val url = nodeUrl.trimEnd('/') + PATH_SHIELDED_STATUS
        val resp = transport.execute("GET", url, mapOf("Accept" to "application/json"), null, null)
        if (resp.status !in 200..299) throw mapNodeHttpError(resp, "shielded status")
        val json = CloudApiCodec.parseJsonOrNull(CloudApiCodec.utf8(resp.body))
        val o = json as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "shielded status: malformed JSON", resp.status, retryable = true)
        val versions = ((o.fieldOrNull("active_shielded_versions") as? JsonVal.Arr)?.items ?: emptyList())
            .map { valueText(it) }
            .filter { it.isNotEmpty() }
        return ShieldedStatus(
            ok = o.boolOrNull("ok") ?: false,
            height = o.longOrNull("height") ?: 0L,
            finalizedHeight = o.longOrNull("finalized_height") ?: 0L,
            shieldedCircuitVersion = intField(o, "shielded_circuit_version"),
            maspCircuitVersion = intField(o, "masp_circuit_version"),
            activeVersions = versions.joinToString(","),
            noteTreeSize = o.longOrNull("shielded_note_tree_size") ?: 0L,
            noteRoot = o.strOrNull("shielded_note_root") ?: "",
            nullifierCount = o.longOrNull("shielded_nullifier_count") ?: 0L,
            validAnchorCount = o.longOrNull("shielded_valid_anchor_count") ?: 0L,
            subtreeCount = o.longOrNull("shielded_subtree_count") ?: 0L,
            shieldedTxCount = o.longOrNull("shielded_tx_count") ?: 0L,
            shieldedBlockCount = o.longOrNull("shielded_block_count") ?: 0L,
            shieldedLastHeight = o.longOrNull("shielded_last_height"),
            shieldedPendingCount = o.longOrNull("shielded_pending_count") ?: 0L,
            shieldedPendingIncludable = intField(o, "shielded_pending_includable"),
            shieldedLeafCount = o.longOrNull("shielded_leaf_count") ?: 0L,
            shieldedPoolSupplyLem = valueText(o.fieldOrNull("shielded_pool_supply_lem")),
            shieldedMintCount = o.longOrNull("shielded_mint_count") ?: 0L,
            shieldedPendingMintCount = o.longOrNull("shielded_pending_mint_count") ?: 0L,
            shieldTxCount = o.longOrNull("shield_tx_count") ?: 0L,
            shieldPendingCount = o.longOrNull("shield_pending_count") ?: 0L,
            unshieldTxCount = o.longOrNull("unshield_tx_count") ?: 0L,
            unshieldPendingCount = o.longOrNull("unshield_pending_count") ?: 0L,
            totalShieldedLecLem = valueText(o.fieldOrNull("total_shielded_lec_lem")),
            maspLecPoolLem = valueText(o.fieldOrNull("masp_lec_pool_lem")),
            turnstileOk = o.boolOrNull("turnstile_ok"),
            maspV3Enabled = o.boolOrNull("masp_v3_enabled") ?: false,
            shieldedOnlyActive = o.boolOrNull("shielded_only_active") ?: false,
            shieldedOnlyHeight = o.longOrNull("shielded_only_height") ?: 0L,
            maspAssetCount = intField(o, "masp_asset_count"),
            maspPendingCount = o.longOrNull("masp_pending_count") ?: 0L,
            maspPendingIncludable = intField(o, "masp_pending_includable"),
            maspTxCount = o.longOrNull("masp_tx_count") ?: 0L,
            maspLeafCount = o.longOrNull("masp_leaf_count") ?: 0L,
            ts = o.longOrNull("ts") ?: 0L,
        )
    }

    /**
     * `GET <miner>/status` — miner worker status (tolerates both flat and `budget`/`pins`
     * shapes).
     *
     * @param refreshRegistry when true appends `?refresh=1`: the worker performs one
     *        bounded registry refresh before answering (operator-triggered probe only —
     *        the regular 30 s poll always passes false and never uses `refresh=1`).
     */
    fun fetchMinerStatus(minerUrl: String, refreshRegistry: Boolean = false): MinerSnapshot {
        val url = minerUrl.trimEnd('/') + PATH_MINER_STATUS + if (refreshRegistry) "?refresh=1" else ""
        val resp = transport.execute("GET", url, mapOf("Accept" to "application/json"), null, null)
        if (resp.status !in 200..299) throw mapNodeHttpError(resp, "miner status")
        val json = CloudApiCodec.parseJsonOrNull(CloudApiCodec.utf8(resp.body))
        val o = json as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "miner status: malformed JSON", resp.status, retryable = true)
        val probe = o.fieldOrNull("probe") as? JsonVal.Obj
        val budget = o.fieldOrNull("budget") as? JsonVal.Obj
        val pinsObj = o.fieldOrNull("pins") as? JsonVal.Obj
        val pinsField = o.boolOrNull("pins_match")
        val pinsConfigured = o.boolOrNull("pins_configured")
        val pinsMatch = pinsField ?: if (pinsObj != null) (pinsConfigured ?: true) else false
        val hashes = (o.fieldOrNull("hashes_per_invocation") as? JsonVal.Num)?.value?.toInt()
            ?: (budget?.fieldOrNull("hashes_per_invocation") as? JsonVal.Num)?.value?.toInt()
            ?: CloudBudget.HASHES_PER_INVOCATION
        val cpuGuard = (o.fieldOrNull("cpu_guard_ms") as? JsonVal.Num)?.value?.toInt()
            ?: (budget?.fieldOrNull("cpu_guard_ms") as? JsonVal.Num)?.value?.toInt()
            ?: CloudBudget.CPU_GUARD_MS
        val peersCountField = (o.fieldOrNull("peers_count") as? JsonVal.Num)?.value?.toInt()
        val peersJsonCards = (o.fieldOrNull("peers_json_cards") as? JsonVal.Num)?.value?.toInt()
        val validCards = (o.fieldOrNull("valid_cards") as? JsonVal.Num)?.value?.toInt()
        val validPeerCards = (o.fieldOrNull("valid_peer_cards") as? JsonVal.Num)?.value?.toInt()
        val registryCached = (o.fieldOrNull("registry_cached_cards") as? JsonVal.Num)?.value?.toInt()
        // Live miner-entry `/status` reports the registry cache in `valid_cards` /
        // `registry_cached_cards` while `peers_json_cards` is 0 (the one-tap miner uses a
        // registry URL, not static PEERS_JSON) — surface the real usable peer count.
        val peers = peersCountField
            ?: (if (peersJsonCards != null && peersJsonCards > 0) peersJsonCards else validCards ?: validPeerCards ?: registryCached ?: peersJsonCards ?: 0)
        val mode = o.strOrNull("mode") ?: o.strOrNull("regime") ?: ""
        return MinerSnapshot(
            ok = o.boolOrNull("ok") ?: false,
            regime = mode.ifBlank { "cron" },
            hashesPerInvocation = hashes,
            cpuGuardMs = cpuGuard,
            pinsMatch = pinsMatch,
            peersCount = peers,
            probeNode = probe?.strOrNull("node"),
            probeLoad = probe?.strOrNull("load"),
            probeRttMs = (probe?.fieldOrNull("rtt_ms") as? JsonVal.Num)?.value?.toInt(),
            height = o.longOrNull("height") ?: 0L,
            genesisHash = pinsObj?.strOrNull("genesis_hash") ?: o.strOrNull("genesis_hash") ?: "",
            pvkSha256 = pinsObj?.strOrNull("pvk_sha256") ?: o.strOrNull("pvk_sha256") ?: "",
            circuitVersion = (pinsObj?.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt()
                ?: (o.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt() ?: 0,
            role = o.strOrNull("role") ?: "",
            mode = mode,
            alarmBoost = o.boolOrNull("alarm_boost") ?: false,
            cron = o.strOrNull("cron") ?: "",
            pinsConfigured = pinsConfigured ?: (pinsObj != null),
            pinsError = o.strOrNull("pins_error"),
            seedConfigured = o.boolOrNull("seed_configured") ?: false,
            payoutAddressConfigured = o.boolOrNull("payout_address_configured") ?: false,
            payoutIsPlaceholder = o.boolOrNull("payout_is_placeholder") ?: true,
            peersJsonCards = peersJsonCards ?: 0,
            registryConfigured = o.boolOrNull("peers_registry_configured") ?: false,
            registryUrlValid = o.boolOrNull("registry_url_valid") ?: false,
            // Phase 21B (A-04): keep the honest tri-state. `registry_ok: null` stays null
            // (cold isolate) — never coerced to false. `registry_known`/`registry_note`/
            // `registry_probe_supported` come from the Phase 21B worker; older workers
            // (missing fields) infer `known` from a boolean `registry_ok` and report
            // probe support as false.
            registryOk = o.boolOrNull("registry_ok"),
            registryKnown = o.boolOrNull("registry_known")
                ?: (o.fieldOrNull("registry_ok") is JsonVal.Bool),
            registryNote = o.strOrNull("registry_note"),
            registryProbeSupported = o.boolOrNull("registry_probe_supported") ?: false,
            registryLastRefreshAt = o.longOrNull("registry_last_refresh_at"),
            registryLastAttemptAt = o.longOrNull("registry_last_attempt_at"),
            registryLastError = o.strOrNull("registry_last_error"),
            registryCachedCards = registryCached ?: 0,
            registryRefreshDue = o.boolOrNull("registry_refresh_due") ?: false,
            registryRollbackRejected = o.boolOrNull("registry_rollback_rejected") ?: false,
            cardSource = o.strOrNull("card_source") ?: "",
            totalPeerCards = intField(o, "total_peer_cards"),
            validPeerCards = validPeerCards ?: validCards ?: 0,
            expiredPeerCards = intField(o, "expired_peer_cards"),
            invalidPeerCards = intField(o, "invalid_peer_cards"),
            nearestCardValidUntil = o.longOrNull("nearest_card_valid_until"),
            cardValidUntil = o.longOrNull("card_valid_until"),
            cardsExpired = o.boolOrNull("cards_expired") ?: false,
            ticksPerDay = intField(budget, "ticks_per_day"),
            hashesPerDay = (budget?.fieldOrNull("hashes_per_day") as? JsonVal.Num)?.value ?: 0L,
            alarmBoostMs = (budget?.fieldOrNull("alarm_boost_ms") as? JsonVal.Num)?.value ?: 0L,
            alarmBoostMaxPerDay = intField(budget, "alarm_boost_max_per_day"),
            probeTimeoutMs = intField(budget, "probe_timeout_ms"),
            ts = o.longOrNull("ts") ?: 0L,
        )
    }

    /**
     * One full poll cycle. Never throws: every failure is mapped into the snapshot
     * (`errorCode`, `banner`, `failoverLog`) so the dashboard can render it.
     */
    fun poll(
        nodeUrl: String?,
        minerUrl: String?,
        pins: DeployedPins?,
        previous: MonitorSnapshot = MonitorSnapshot(),
        paused: Boolean = false,
        minerEnabled: Boolean = false,
    ): PollOutcome {
        if (paused) {
            return PollOutcome(
                previous.copy(pollingStopped = true, banner = "Polling paused (app in background)"),
                null,
            )
        }
        val now = clock()
        var snapshot = previous.copy(
            lastPollAtMs = now,
            budget = previous.budget ?: CloudBudget.estimate(CloudRole.BOTH, false),
            // A fresh poll starts clean: stale banner/error from an earlier failure must
            // not stick forever after the node recovers (failoverLog keeps the history).
            errorCode = null,
            banner = null,
        )
        var failoverTo: String? = null

        if (!nodeUrl.isNullOrBlank()) {
            try {
                val tipResp = fetchTip(nodeUrl)
                val edge = tipResp.edge
                if (pins != null && pins.genesisHash.isNotBlank() && !edge.genesis.isNullOrBlank() &&
                    !edge.genesis.equals(pins.genesisHash, ignoreCase = true)
                ) {
                    return PollOutcome(pinMismatch(snapshot, "X-LEC-Genesis does not match the pinned genesis_hash"), null)
                }
                if (!tipResp.notModified) {
                    snapshot = snapshot.copy(tip = tipResp.tip ?: snapshot.tip, edge = edge)
                } else {
                    // 304 keeps the cached tip body but the X-LEC-* edge headers are fresh.
                    snapshot = snapshot.copy(edge = edge)
                }
                val status = fetchNodeStatus(nodeUrl)
                if (pins != null && !pinsMatch(status, pins)) {
                    val detail = if (!status.ok) {
                        "node reports ok=false (fail-closed)"
                    } else {
                        "node pins do not match the deployed pins"
                    }
                    return PollOutcome(pinMismatch(snapshot.copy(node = status), detail), null)
                }
                snapshot = snapshot.copy(node = status)
                // Additive real shielded/MASP counters (public GET /v1/shielded/status).
                // A failure here never blocks the core node poll — fields stay `—`.
                try {
                    val shielded = fetchShieldedStatus(nodeUrl)
                    snapshot = snapshot.copy(node = status.copy(shielded = shielded))
                } catch (_: Exception) {
                    // keep the node snapshot without shielded counters
                }
                val decision = EdgeHeaders.pollingDecision(edge, POLL_BASE_MS, random)
                if (decision.stop) {
                    val host = hostOf(nodeUrl)
                    val target = edge.failoverUrl
                    val line = if (target != null) {
                        "Switched from $host → ${hostOf(target)}: X-LEC-Load=${edge.raw ?: edge.level.wire}"
                    } else {
                        "Load limit on $host (X-LEC-Load=${edge.raw ?: edge.level.wire}): polling stopped"
                    }
                    snapshot = snapshot.copy(
                        pollingStopped = true,
                        pollingIntervalMs = 0L,
                        failoverLog = (previous.failoverLog + line).takeLast(MAX_LOG_LINES),
                        errorCode = CloudErrorCodes.E_0704,
                        banner = line,
                    )
                    failoverTo = target
                } else {
                    snapshot = snapshot.copy(
                        pollingStopped = false,
                        pollingIntervalMs = decision.delayMs,
                        errorCode = null,
                    )
                }
            } catch (e: CloudApiException) {
                if (e.code == CloudErrorCodes.E_0703) {
                    return PollOutcome(pinMismatch(snapshot, e.message ?: "pin mismatch"), null)
                }
                val host = hostOf(nodeUrl)
                val line = if (e.code == CloudErrorCodes.E_0704) {
                    val target = e.message?.let { FAILOVER_URL_RE.find(it)?.groupValues?.get(1) }
                        ?: snapshot.edge?.failoverUrl
                    failoverTo = target
                    if (target != null) {
                        "Switched from $host → ${hostOf(target)}: ${e.message?.take(120) ?: "load limit"}"
                    } else {
                        "Load limit on $host: ${e.message?.take(120) ?: "node at capacity"}"
                    }
                } else {
                    null
                }
                snapshot = snapshot.copy(
                    errorCode = e.code,
                    banner = e.message ?: "monitor error",
                    pollingStopped = e.code == CloudErrorCodes.E_0704,
                    pollingIntervalMs = if (e.code == CloudErrorCodes.E_0704) 0L else snapshot.pollingIntervalMs,
                    failoverLog = if (line != null) (previous.failoverLog + line).takeLast(MAX_LOG_LINES) else previous.failoverLog,
                )
            }
        }

        if (minerEnabled && !minerUrl.isNullOrBlank()) {
            try {
                val miner = fetchMinerStatus(minerUrl)
                if (!miner.pinsMatch) {
                    return PollOutcome(
                        pinMismatch(snapshot.copy(miner = miner), "miner reports pins_match=false — paused fail-closed"),
                        null,
                    )
                }
                if (pins != null) {
                    val minerPinMismatch =
                        (miner.genesisHash.isNotBlank() && pins.genesisHash.isNotBlank() &&
                            !miner.genesisHash.equals(pins.genesisHash, ignoreCase = true)) ||
                            (miner.pvkSha256.isNotBlank() && pins.pvkSha256.isNotBlank() &&
                                !miner.pvkSha256.equals(pins.pvkSha256, ignoreCase = true)) ||
                            (miner.circuitVersion != 0 && pins.circuitVersion != 0 &&
                                miner.circuitVersion != pins.circuitVersion)
                    if (minerPinMismatch) {
                        return PollOutcome(
                            pinMismatch(snapshot.copy(miner = miner), "miner pins do not match the deployed pins"),
                            null,
                        )
                    }
                }
                snapshot = snapshot.copy(miner = miner)
            } catch (e: CloudApiException) {
                if (e.code == CloudErrorCodes.E_0703) {
                    return PollOutcome(pinMismatch(snapshot, e.message ?: "miner pin mismatch"), null)
                }
                snapshot = snapshot.copy(errorCode = e.code, banner = e.message ?: "miner status error")
            }
        }
        return PollOutcome(snapshot, failoverTo)
    }

    private fun pinsMatch(node: NodeSnapshot, pins: DeployedPins): Boolean {
        if (!node.ok) return false
        if (pins.genesisHash.isNotBlank() && node.genesisHash.isNotBlank() &&
            !node.genesisHash.equals(pins.genesisHash, ignoreCase = true)
        ) return false
        if (pins.pvkSha256.isNotBlank() && node.pvkSha256.isNotBlank() &&
            !node.pvkSha256.equals(pins.pvkSha256, ignoreCase = true)
        ) return false
        if (pins.circuitVersion != 0 && node.circuitVersion != 0 && node.circuitVersion != pins.circuitVersion) return false
        return true
    }

    private fun pinMismatch(snapshot: MonitorSnapshot, detail: String): MonitorSnapshot =
        snapshot.copy(
            errorCode = CloudErrorCodes.E_0703,
            minerPaused = true,
            banner = "Pin mismatch — fail-closed: $detail",
            miner = snapshot.miner?.copy(pinsMatch = false),
        )

    private fun mapNodeHttpError(resp: HttpResponse, context: String): CloudApiException {
        val text = CloudApiCodec.utf8(resp.body)
        if (text.contains("E-1109") || text.contains("PVK_PIN_MISMATCH", ignoreCase = true)) {
            return CloudApiException(
                CloudErrorCodes.E_0703,
                "$context: worker rejected with pin mismatch (E-1109)",
                resp.status,
                retryable = false,
            )
        }
        if (resp.status == 429 || resp.status == 503 || text.contains("E-1102")) {
            val failover = resp.header("x-lec-failover")?.trim()
            val suffix = if (!failover.isNullOrBlank()) " failover=$failover" else ""
            return CloudApiException(
                CloudErrorCodes.E_0704,
                "$context: node at load limit (HTTP ${resp.status}, E-1102)$suffix",
                resp.status,
                retryable = true,
            )
        }
        return CloudApiException(
            CloudErrorCodes.E_0706,
            "$context: node returned HTTP ${resp.status}",
            resp.status,
            retryable = resp.status in 500..599,
        )
    }

    private fun hostOf(url: String): String = try {
        URI(url).host ?: url
    } catch (_: Exception) {
        url
    }

    // ---- ON/PAUSED cron helpers ----------------------------------------------------

    /** Miner cron: empty list (PAUSED), every-minute (Cron-only ON) or 15-minute (Boost). */
    fun minerCron(paused: Boolean, alarmBoost: Boolean): List<String> = when {
        paused -> emptyList()
        alarmBoost -> listOf(CRON_NODE)
        else -> listOf(CRON_MINER)
    }

    /** Node cron: watchdog/resume every 15 minutes. */
    fun nodeCron(): List<String> = listOf(CRON_NODE)

    fun cronToggleNote(paused: Boolean): String =
        if (paused) "Cloud Miner: PAUSED — $CRON_PROPAGATION_NOTE" else "Cloud Miner: ON — $CRON_PROPAGATION_NOTE"

    companion object {
        const val POLL_BASE_MS: Long = 30_000L
        const val PATH_TIP: String = "/v1/tip"
        const val PATH_STATUS: String = "/v1/status"
        const val PATH_SHIELDED_STATUS: String = "/v1/shielded/status"
        const val PATH_MINER_STATUS: String = "/status"
        const val CRON_MINER: String = "* * * * *"
        const val CRON_NODE: String = "*/15 * * * *"
        const val CRON_PROPAGATION_NOTE: String = "Cron changes propagate within 15 minutes"
        const val MAX_LOG_LINES: Int = 10
        private val FAILOVER_URL_RE = Regex("failover=(https://[^\\s]+)")
    }
}

/** Text form of a JSON scalar (string/number/bool) — empty for objects/arrays/null/missing. */
private fun valueText(v: JsonVal?): String = when (v) {
    is JsonVal.Str -> v.value
    is JsonVal.Num -> v.value.toString()
    is JsonVal.Frac -> v.value.toString()
    is JsonVal.Bool -> v.value.toString()
    else -> ""
}

/** Integer field helper tolerating missing/null/non-numeric values (returns 0). */
private fun intField(o: JsonVal?, name: String): Int =
    ((o?.fieldOrNull(name) as? JsonVal.Num)?.value ?: 0L).toInt()
