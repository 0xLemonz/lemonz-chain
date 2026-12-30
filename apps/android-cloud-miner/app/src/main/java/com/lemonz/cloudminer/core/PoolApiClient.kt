package com.lemonz.cloudminer.core

/** Typed API outcome. */
sealed class ApiResult<out T> {
    data class Ok<T>(val value: T) : ApiResult<T>()
    data class Err(val code: String, val message: String, val httpStatus: Int) : ApiResult<Nothing>()
    data class Blocked(val code: String, val message: String) : ApiResult<Nothing>()
}

/**
 * Signed Lemonz Cloud Miner pool API client.
 *
 * Every state-changing call is a stateless `{auth, payload}` envelope:
 * * `payload` is canonical JSON (keys sorted) — its exact bytes are what the signature covers;
 * * digest = `LecHash.requestDigest("POST", path, canonicalPayloadBytes, nonce, timestamp)`;
 * * signature = Android Keystore ECDSA P-256 over `SHA-256(digest)`, 64-byte `r || s` hex;
 * * nonce is a strictly increasing per-device counter; timestamp is UNIX seconds (±300 s window).
 *
 * Shielded-only policy: [register] and [changePayoutAddress] run [ShieldedAddressValidator]
 * locally before any byte leaves the device (a `tu…` address is rejected with `E-0401`).
 */
class PoolApiClient(
    private val client: DualPinningClient,
    private val signer: DeviceSigner,
    private val network: ShieldedAddressValidator.LecNetwork,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    nonceSeed: Long = System.currentTimeMillis() * 1000L,
) {
    private var nonce: Long = nonceSeed
    private var deviceName: String = "android-cloud-miner"

    /** Parsed `X-LEC-*` edge headers of the most recent response (drives the load badge/pacing). */
    var lastEdge: LoadHeaderInfo? = null
        private set

    /** `Retry-After` seconds of the most recent response (null when absent). */
    var lastRetryAfterSec: Long? = null
        private set

    /** Signed-manifest gateway advertised via `X-LEC-Failover` after limit/shed (sticky until ok). */
    private var failoverGateway: String? = null

    /** Pinned chain identity: first seen `X-LEC-Genesis` / `pvk_sha256`; any change is E-1109. */
    var pinnedGenesis: String? = null
        private set
    var pinnedPvkSha256: String? = null
        private set
    var identityMismatch: String? = null
        private set

    fun deviceId(): String = signer.deviceId()

    fun nextNonce(): Long {
        nonce += 1
        return nonce
    }

    /** Fetch and verify the signed pin manifest; installs it if usable. */
    fun refreshPins(): PinCheck {
        return try {
            val resp = observe(client.fetchPinsManifest(failoverGateway))
            if (identityMismatch != null) return PinCheck.Blocked("E-1109", identityMismatch!!)
            if (resp.status != 200) {
                return PinCheck.Blocked("E-0811", "pins endpoint returned HTTP ${resp.status}")
            }
            client.installManifest(String(resp.body, Charsets.UTF_8))
        } catch (e: TransportBlockedException) {
            PinCheck.Blocked(e.code, e.message ?: "transport blocked")
        }
    }

    /** Register this device's Keystore public key with its shielded `zu…` payout address. */
    fun register(deviceName: String, payoutAddress: String): ApiResult<JsonVal> {
        val cleanName = sanitizeLabel(deviceName, 64)
        this.deviceName = cleanName
        when (val v = ShieldedAddressValidator.validate(payoutAddress, network)) {
            is ShieldedAddressValidator.Result.Invalid ->
                return ApiResult.Err(v.code, v.message, 400)
            is ShieldedAddressValidator.Result.Valid -> Unit
        }
        val ts = clock()
        val n = nextNonce()
        val digest = LecHash.registrationDigest(
            networkId = network.networkId,
            schemeByte = signer.schemeByte,
            publicKey = signer.publicKey(),
            payoutAddress = payoutAddress,
            deviceName = cleanName,
            nonce = n,
            timestamp = ts,
        )
        val sigHex = Blake3.hex(signer.signDigest(digest))
        val body = JsonVal.obj(
            "device_name" to JsonVal.str(cleanName),
            "scheme" to JsonVal.str(signer.schemeName),
            "public_key" to JsonVal.str(Blake3.hex(signer.publicKey())),
            "payout_address" to JsonVal.str(payoutAddress),
            "nonce" to JsonVal.num(n),
            "timestamp" to JsonVal.num(ts),
            "signature" to JsonVal.str(sigHex),
        ).encode()
        return execute { client.request("POST", "/v1/pool/register", body.toByteArray(Charsets.UTF_8), "application/json", failoverGateway) }
    }

    /** Signed device view of the pool status (includes FINALIZED_QC / POW_UNFINALIZED split). */
    fun status(): ApiResult<PoolStatus> {
        return when (val r = signedPost("/v1/pool/status", JsonVal.obj())) {
            is ApiResult.Ok -> try {
                val parsed = PoolStatus.parse(r.value)
                pinStatusIdentity(parsed)
                if (identityMismatch != null) {
                    ApiResult.Blocked("E-1109", identityMismatch!!)
                } else {
                    ApiResult.Ok(parsed)
                }
            } catch (e: Exception) {
                ApiResult.Err("E-0201", "malformed status: ${e.message}", 200)
            }
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    fun requestLease(
        workerPoolId: String,
        requestedHps: Long,
        durationEpochs: Long,
        payoutAddress: String,
        ackPoolFeeBps: Int,
    ): ApiResult<Lease> {
        when (val v = ShieldedAddressValidator.validate(payoutAddress, network)) {
            is ShieldedAddressValidator.Result.Invalid -> return ApiResult.Err(v.code, v.message, 400)
            is ShieldedAddressValidator.Result.Valid -> Unit
        }
        val payload = JsonVal.obj(
            "op" to JsonVal.str("request"),
            "worker_pool_id" to JsonVal.str(sanitizeLabel(workerPoolId, 64)),
            "requested_hps" to JsonVal.num(requestedHps),
            "duration_epochs" to JsonVal.num(durationEpochs),
            "payout_address" to JsonVal.str(payoutAddress),
            "ack_pool_fee_bps" to JsonVal.num(ackPoolFeeBps.toLong()),
        )
        return when (val r = signedPost("/v1/pool/lease", payload)) {
            is ApiResult.Ok -> try {
                ApiResult.Ok(Lease.parse(r.value))
            } catch (e: Exception) {
                ApiResult.Err("E-0201", "malformed lease: ${e.message}", 200)
            }
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    fun heartbeat(leaseId: String): ApiResult<Lease> {
        val payload = JsonVal.obj("op" to JsonVal.str("heartbeat"), "lease_id" to JsonVal.str(leaseId))
        return when (val r = signedPost("/v1/pool/lease", payload)) {
            is ApiResult.Ok -> try {
                ApiResult.Ok(Lease.parse(r.value))
            } catch (e: Exception) {
                ApiResult.Err("E-0201", "malformed lease: ${e.message}", 200)
            }
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    fun stopLease(leaseId: String): ApiResult<String> {
        val payload = JsonVal.obj("op" to JsonVal.str("stop"), "lease_id" to JsonVal.str(leaseId))
        return when (val r = signedPost("/v1/pool/lease", payload)) {
            is ApiResult.Ok -> ApiResult.Ok(r.value.strOrNull("status") ?: "STOPPED")
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    /** Queue a shielded payout to the registered `zu…` address (optional explicit amount in lem). */
    fun requestPayout(amountLem: Long? = null): ApiResult<PayoutTicket> {
        val fields = linkedMapOf<String, JsonVal>("op" to JsonVal.str("request"))
        if (amountLem != null) fields["amount_lem"] = JsonVal.num(amountLem)
        return when (val r = signedPost("/v1/pool/payout", JsonVal.Obj(fields))) {
            is ApiResult.Ok -> {
                val ticket = r.value.fieldOrNull("payout_ticket") ?: r.value
                try {
                    ApiResult.Ok(PayoutTicket.parse(ticket))
                } catch (e: Exception) {
                    ApiResult.Err("E-0201", "malformed payout ticket: ${e.message}", 200)
                }
            }
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    /** Flush queued payouts into one batched shielded transaction (≤ 8 actions). */
    fun flushPayouts(): ApiResult<FlushResult?> {
        val payload = JsonVal.obj("op" to JsonVal.str("flush"))
        return when (val r = signedPost("/v1/pool/payout", payload)) {
            is ApiResult.Ok -> {
                if (r.value is JsonVal.Null) {
                    ApiResult.Ok(null)
                } else {
                    try {
                        ApiResult.Ok(FlushResult.parse(r.value))
                    } catch (e: Exception) {
                        ApiResult.Err("E-0201", "malformed flush result: ${e.message}", 200)
                    }
                }
            }
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    /** Schedule a payout address change; effective only after the 24 h cooldown (`effective_at`). */
    fun changePayoutAddress(newAddress: String): ApiResult<Long> {
        when (val v = ShieldedAddressValidator.validate(newAddress, network)) {
            is ShieldedAddressValidator.Result.Invalid -> return ApiResult.Err(v.code, v.message, 400)
            is ShieldedAddressValidator.Result.Valid -> Unit
        }
        val payload = JsonVal.obj(
            "op" to JsonVal.str("change_payout_address"),
            "new_payout_address" to JsonVal.str(newAddress),
        )
        return when (val r = signedPost("/v1/pool/lease", payload)) {
            is ApiResult.Ok -> ApiResult.Ok(r.value.longOrNull("effective_at") ?: 0L)
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    fun cancelPayoutAddressChange(): ApiResult<Unit> {
        val payload = JsonVal.obj("op" to JsonVal.str("cancel_payout_address_change"))
        return when (val r = signedPost("/v1/pool/lease", payload)) {
            is ApiResult.Ok -> ApiResult.Ok(Unit)
            is ApiResult.Err -> r
            is ApiResult.Blocked -> r
        }
    }

    /** Build, sign and POST a `{auth, payload}` envelope; returns the `result` object. */
    fun signedPost(path: String, payload: JsonVal): ApiResult<JsonVal> {
        val canonical = LecHash.canonicalPayload(payload)
        val ts = clock()
        val n = nextNonce()
        val digest = LecHash.requestDigest("POST", path, canonical, n, ts)
        val sigHex = Blake3.hex(signer.signDigest(digest))
        val envelope = LecHash.envelope(signer.deviceId(), n, ts, sigHex, payload)
        return execute {
            client.request("POST", path, envelope.toByteArray(Charsets.UTF_8), "application/json", failoverGateway)
        }
    }

    /** Polling decision derived from the most recent response's `X-LEC-*` headers. */
    fun edgePollingDecision(baseIntervalMs: Long, random: () -> Double = { Math.random() }): PollingDecision =
        EdgeHeaders.pollingDecision(lastEdge, baseIntervalMs, random)

    /** Record edge telemetry of a response and track the signed failover gateway. */
    private fun observe(resp: HttpResponse): HttpResponse {
        val info = EdgeHeaders.parse(resp.headers)
        lastEdge = info
        lastRetryAfterSec = EdgeHeaders.retryAfterFrom(resp.headers)
        if (info.genesis != null) {
            val known = pinnedGenesis
            if (known == null) {
                pinnedGenesis = info.genesis
            } else if (!known.equals(info.genesis, ignoreCase = true)) {
                identityMismatch = "GENESIS_PIN_MISMATCH: X-LEC-Genesis changed from ${known.take(16)}… to ${info.genesis.take(16)}…"
            }
        }
        when {
            info.level.isShedOrLimit && info.failoverUrl != null -> failoverGateway = info.failoverUrl
            info.level == LoadLevel.OK -> failoverGateway = null
            else -> Unit
        }
        return resp
    }

    /** Pin `genesis_hash` / `pvk_sha256` echoed by the pool status; any change is fail-closed. */
    private fun pinStatusIdentity(status: PoolStatus) {
        status.genesisHash?.let { g ->
            val known = pinnedGenesis
            if (known == null) {
                pinnedGenesis = g
            } else if (!known.equals(g, ignoreCase = true)) {
                identityMismatch = "GENESIS_PIN_MISMATCH: status genesis_hash ${g.take(16)}… != pinned ${known.take(16)}…"
            }
        }
        status.pvkSha256?.let { p ->
            val known = pinnedPvkSha256
            if (known == null) {
                pinnedPvkSha256 = p
            } else if (!known.equals(p, ignoreCase = true)) {
                identityMismatch = "PVK_PIN_MISMATCH: status pvk_sha256 ${p.take(16)}… != pinned ${known.take(16)}…"
            }
        }
    }

    private fun execute(call: () -> HttpResponse): ApiResult<JsonVal> {
        return try {
            val resp = observe(call())
            if (identityMismatch != null) return ApiResult.Blocked("E-1109", identityMismatch!!)
            val text = String(resp.body, Charsets.UTF_8)
            val v = try {
                JsonVal.parse(text)
            } catch (e: Exception) {
                return ApiResult.Err("E-0201", "non-JSON response (HTTP ${resp.status})", resp.status)
            }
            val ok = (v.fieldOrNull("ok") as? JsonVal.Bool)?.value == true
            if (ok) {
                ApiResult.Ok(v.fieldOrNull("result") ?: v)
            } else {
                val err = v.fieldOrNull("error")
                val code = (err?.fieldOrNull("lec_code") as? JsonVal.Str)?.value ?: "E-0903"
                val msg = (err?.fieldOrNull("message") as? JsonVal.Str)?.value ?: "request failed"
                ApiResult.Err(code, msg, resp.status)
            }
        } catch (e: TransportBlockedException) {
            ApiResult.Blocked(e.code, e.message ?: "transport blocked")
        } catch (e: Exception) {
            ApiResult.Blocked("E-0202", e.message ?: "network error")
        }
    }
}
