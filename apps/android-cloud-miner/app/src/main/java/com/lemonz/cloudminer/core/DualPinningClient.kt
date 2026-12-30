package com.lemonz.cloudminer.core

/** Persistence for the last verified pin manifest (EncryptedSharedPreferences in prod). */
interface ConfigStore {
    fun loadLastSequence(): Long
    fun loadManifestJson(): String?
    fun saveManifest(json: String, sequence: Long)
}

class InMemoryConfigStore : ConfigStore {
    private var sequence: Long = 0
    private var json: String? = null
    override fun loadLastSequence(): Long = sequence
    override fun loadManifestJson(): String? = json
    override fun saveManifest(json: String, sequence: Long) {
        this.json = json
        this.sequence = sequence
    }
}

/**
 * Fail-closed pool client with **dual SPKI pinning** (current + next), a **24 h rotation
 * cooldown**, signed pin-manifest verification (rollback/expiry rejected) and an optional
 * OHTTP path through `lec-mobile-ffi`.
 *
 * Invariants:
 * * No config, expired config, rollback, missing overlap or signature failure ⇒
 *   `TransportBlockedException` (`E-0510` / `E-0811`); **zero** network bytes are sent.
 * * The active pin set only ever contains pins from the *current epoch* plus the next
 *   epoch once the 24 h cooldown has elapsed (never a pin the server did not sign).
 * * Cookies are never stored or sent; every request sets `Cache-Control: no-store`.
 */
class DualPinningClient(
    private val rootPublicKey: ByteArray,
    private val verifier: ConfigSignatureVerifier = JcaEd25519Verifier(),
    private val transport: HttpTransport = PinnedTlsTransport(),
    private val store: ConfigStore = InMemoryConfigStore(),
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    private val rotationGate: PinRotationGate = PinRotationGate(PIN_COOLDOWN_SECONDS),
    byocNodeUrl: String? = null,
    private val bootstrapPinsHex: Set<String> = emptySet(),
    private val bootstrapGatewayUrl: String? = null,
) {
    private var config: PinnedConfig? = null
    private var lastSequence: Long = store.loadLastSequence()
    private val byocBase: String?
    private val byocBlockedReason: String?

    init {
        val saved = store.loadManifestJson()
        if (saved != null) {
            runCatching { config = PinnedConfig.parse(saved) }
        }
        // BYOC node URL policy: https only for pinned TLS (loopback http is dev-only and is
        // rejected here fail-closed, never silently downgraded to cleartext).
        if (byocNodeUrl == null) {
            byocBase = null
            byocBlockedReason = null
        } else {
            when (val v = NodeUrlPolicy.validateByocNodeUrl(byocNodeUrl)) {
                is ByocNodeValidation.Ok -> if (v.kind == NodeUrlPolicy.KIND_HTTPS) {
                    byocBase = v.normalized
                    byocBlockedReason = null
                } else {
                    byocBase = null
                    byocBlockedReason = "BYOC node URL must be https for pinned transport (loopback is dev-only)"
                }
                is ByocNodeValidation.Rejected -> {
                    byocBase = null
                    byocBlockedReason = "invalid BYOC node URL (${v.reason})"
                }
            }
        }
    }

    /** Configured BYOC base URL when it passed the strict https policy, else null. */
    fun byocNode(): String? = byocBase

    /** Verify + install a manifest fetched from `GET /v1/pool/pins`. */
    fun installManifest(json: String): PinCheck {
        val parsed = try {
            PinnedConfig.parse(json)
        } catch (e: Exception) {
            return PinCheck.Blocked("E-0510", "malformed pin manifest: ${e.message}")
        }
        val check = PinPolicy.evaluate(parsed, rootPublicKey, lastSequence, clock(), verifier)
        if (check is PinCheck.Usable) {
            config = parsed
            lastSequence = parsed.configSequence
            store.saveManifest(json, parsed.configSequence)
        }
        return check
    }

    /** Current pin policy check at [clock] (fail-closed). */
    fun check(): PinCheck {
        val cfg = config ?: return PinCheck.Blocked("E-0510", "no pinned config installed")
        return PinPolicy.evaluate(cfg, rootPublicKey, cfg.configSequence - 1, clock(), verifier)
    }

    fun pinnedConfig(): PinnedConfig? = config

    fun configSequence(): Long = config?.configSequence ?: 0L

    /** Schedule a next-epoch pin; it only enters the usable set after 24 h cooldown. */
    fun scheduleNextPin(epoch: Long): Long = rotationGate.schedule(epoch, clock())

    fun rotationGate(): PinRotationGate = rotationGate

    /** Active SPKI pin hex set for TLS verification right now (fail-closed). */
    fun activePins(): Set<String> {
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        val check = check()
        if (check is PinCheck.Blocked) throw TransportBlockedException(check.code, check.reason)
        val usable = rotationGate.usablePins(cfg, clock())
        if (usable.isEmpty()) {
            throw TransportBlockedException("E-0510", "no usable SPKI pin in current epoch")
        }
        return usable.map { it.spkiSha256Hex }.toSet()
    }

    /**
     * Bootstrap fetch of the signed pin manifest (`GET /v1/pool/pins`).
     *
     * Chicken-and-egg resolution: before any config is installed the client has no
     * manifest-pinned gateway, so it uses the compiled bootstrap gateway URL + bootstrap
     * SPKI pins (mirrored in `network_security_config.xml`). Once a manifest is installed
     * the regular active pin set and signed gateway list are used. Fail-closed when
     * neither bootstrap pins nor an installed config exist (`E-0510`).
     */
    fun fetchPinsManifest(preferGateway: String? = null): HttpResponse {
        val pinsPath = "/v1/pool/pins"
        EdgeHeaders.assertSafeApiPath(pinsPath)
        if (byocBlockedReason != null) throw TransportBlockedException("E-0501", byocBlockedReason)
        val haveConfig = config != null
        val pins = if (haveConfig) activePins() else bootstrapPinsHex
        if (pins.isEmpty()) throw TransportBlockedException("E-0510", "no bootstrap SPKI pin configured")
        val base = when {
            byocBase != null -> byocBase
            haveConfig -> resolveGateway(preferGateway)
            else -> {
                val gw = bootstrapGatewayUrl?.trim()?.trimEnd('/')
                if (gw == null || !EdgeHeaders.isHttpsUrl(gw)) {
                    throw TransportBlockedException("E-0510", "no https bootstrap gateway URL configured")
                }
                gw
            }
        }
        return transport.execute(
            "GET",
            base + pinsPath,
            linkedMapOf("Accept" to "application/json", "Cache-Control" to "no-store"),
            null,
            pins,
        )
    }

    /**
     * Signed gateway base for a request. Every gateway in the manifest must be https; a
     * preferred failover origin (`X-LEC-Failover`) is honoured ONLY when it is an https
     * origin already present in the signed manifest — never an unsigned redirect.
     */
    private fun resolveGateway(preferGateway: String?): String {
        if (byocBlockedReason != null) throw TransportBlockedException("E-0501", byocBlockedReason)
        byocBase?.let { return it }
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        if (cfg.gatewayUrls.isEmpty() || cfg.gatewayUrls.any { !EdgeHeaders.isHttpsUrl(it) }) {
            throw TransportBlockedException("E-0510", "gateway URLs must be https in the signed pin manifest")
        }
        if (preferGateway != null) {
            val want = EdgeHeaders.httpsOrigin(preferGateway)
            if (want != null) {
                val match = cfg.gatewayUrls.firstOrNull { EdgeHeaders.httpsOrigin(it) == want }
                if (match != null) return match.trimEnd('/')
            }
        }
        return cfg.gatewayUrls.first().trimEnd('/')
    }

    /** Plain pinned-TLS JSON call against the first signed gateway URL (or BYOC node). */
    fun request(
        method: String,
        apiPath: String,
        body: ByteArray? = null,
        contentType: String? = "application/json",
        preferGateway: String? = null,
    ): HttpResponse {
        EdgeHeaders.assertSafeApiPath(apiPath)
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        val pins = activePins()
        val gateway = resolveGateway(preferGateway)
        val url = gateway + apiPath
        val headers = linkedMapOf(
            "Accept" to "application/json",
            "Cache-Control" to "no-store",
        )
        if (contentType != null && body != null) headers["Content-Type"] = contentType
        return transport.execute(method, url, headers, body, pins)
    }

    /**
     * OHTTP request path: framed + HPKE-sealed in a single 16,384 B bucket request by the
     * Rust FFI, posted through a **distinct https relay** (`<relay>/ohttp`) — the relay
     * forwards to the gateway, so the gateway never sees the client IP.
     *
     * Fail-closed invariants:
     * * relay MUST be https and its origin MUST differ from the gateway origin (`E-0501`);
     * * no relay / same-origin relay / non-https relay ⇒ zero network bytes are sent;
     * * inner opened response headers are restricted to the `X-LEC-*`/cache allowlist;
     * * a 3xx inner response is rejected (`E-0202`) — redirects are never followed.
     */
    fun ohttpRequest(
        method: String,
        apiPath: String,
        body: ByteArray? = null,
        contentType: String? = null,
    ): HttpResponse {
        EdgeHeaders.assertSafeApiPath(apiPath)
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        when (val c = check()) {
            is PinCheck.Blocked -> throw TransportBlockedException(c.code, c.reason)
            is PinCheck.Usable -> if (c.activeHpke == null) {
                throw TransportBlockedException("E-0811", "no active OHTTP HPKE config")
            }
        }
        val gateway = resolveGateway(null)
        val gatewayOrigin = EdgeHeaders.httpsOrigin(gateway)
            ?: throw TransportBlockedException("E-0510", "OHTTP gateway must be https")
        val httpsRelays = cfg.relayUrls.filter { EdgeHeaders.isHttpsUrl(it) }
        if (httpsRelays.isEmpty()) {
            throw TransportBlockedException("E-0501", "OHTTP requires a distinct https relay (none in pin manifest)")
        }
        val relay = httpsRelays.firstOrNull { EdgeHeaders.httpsOrigin(it) != gatewayOrigin }
            ?: throw TransportBlockedException("E-0501", "OHTTP relay must differ from gateway origin")
        val pins = activePins()
        val authority = gateway.removePrefix("https://").substringBefore('/')
        val encodedConfigList = MobileFfiConfig.encodedListHex(cfg, clock())
        if (encodedConfigList.isEmpty()) {
            throw TransportBlockedException("E-0510", "no valid active OHTTP HPKE config (32-byte X25519 key)")
        }
        var opened = false
        try {
            val sealed = MobileFfi.sealOhttpRequest(
                encodedConfigListHex = encodedConfigList,
                bucket = OHTTP_BUCKET,
                method = method,
                authority = authority,
                path = apiPath,
                contentType = contentType ?: "",
                payload = body ?: ByteArray(0),
            )
            val resp = transport.execute(
                "POST",
                relay.trimEnd('/') + "/ohttp",
                linkedMapOf("Content-Type" to "message/ohttp-req", "Cache-Control" to "no-store"),
                sealed,
                pins,
            )
            RedirectGuard.assertNotRedirect(resp.status)
            if (resp.status == 422) {
                // RFC 9458 §6.4 key rotation: gateway rejected the key config → refresh ohttp-keys.
                throw TransportBlockedException("E-0205", "OHTTP gateway rejected the key configuration (refresh ohttp-keys)")
            }
            if (resp.status != 200) throw TransportBlockedException("E-0202", "OHTTP relay returned ${resp.status}")
            val plain = MobileFfi.openOhttpResponse(resp.body)
            opened = true
            val inner = BhttpText.parseHttp11(plain)
            RedirectGuard.assertNotRedirect(inner.status)
            val allowed = inner.headers.filterKeys { it in OHTTP_RESPONSE_HEADER_ALLOWLIST }
            return HttpResponse(inner.status, allowed, inner.body)
        } finally {
            // AbortController equivalent: clear an unopened pending exchange on this thread.
            if (!opened) MobileFfi.abortOhttpRequest()
        }
    }

    fun clearConfig() {
        config = null
        lastSequence = 0
    }

    companion object {
        const val PIN_COOLDOWN_SECONDS: Long = 86_400L
        const val OHTTP_BUCKET: Int = 16_384

        /** Headers allowed through from an opened OHTTP response (mirrors web trust.ts). */
        val OHTTP_RESPONSE_HEADER_ALLOWLIST: Set<String> = setOf(
            "content-type",
            "content-length",
            "cache-control",
            "etag",
            "retry-after",
            "x-lec-load",
            "x-lec-quota",
            "x-lec-failover",
            "x-lec-node",
            "x-lec-genesis",
            "x-lec-cache",
        )
    }
}

/**
 * OHTTP HPKE key-config list handed to the FFI (RFC 9458 `application/ohttp-keys`).
 *
 * Wire format per `ohttp` crate `KeyConfig::encode_list`:
 *   list item = u16 BE length || key_id(1) || kem_id(2 BE) || public_key(32, X25519)
 *               || sym_len(2 BE = 4) || kdf_id(2 BE = 0x0001) || aead_id(2 BE = 0x0003)
 * The current active config (key_id pinned by the signed manifest) is placed first;
 * overlapping next-epoch configs follow so a server key rotation is served without
 * breaking the pin. Invalid / non-32-byte keys are skipped fail-closed (empty => blocked).
 */
object MobileFfiConfig {
    const val KEM_X25519_HKDF_SHA256: Int = 0x0020
    const val KDF_HKDF_SHA256: Int = 0x0001
    const val AEAD_CHACHA20POLY1305: Int = 0x0003

    fun encodeConfig(keyId: Int, publicKey32: ByteArray): ByteArray {
        require(keyId in 0..255) { "key_id must fit in one byte" }
        require(publicKey32.size == 32) { "X25519 public key must be 32 bytes" }
        val body = java.io.ByteArrayOutputStream()
        body.write(keyId and 0xFF)
        body.write((KEM_X25519_HKDF_SHA256 ushr 8) and 0xFF)
        body.write(KEM_X25519_HKDF_SHA256 and 0xFF)
        body.write(publicKey32)
        body.write(0)
        body.write(4)
        body.write((KDF_HKDF_SHA256 ushr 8) and 0xFF)
        body.write(KDF_HKDF_SHA256 and 0xFF)
        body.write((AEAD_CHACHA20POLY1305 ushr 8) and 0xFF)
        body.write(AEAD_CHACHA20POLY1305 and 0xFF)
        return body.toByteArray()
    }

    fun encodeList(configs: List<Pair<Int, ByteArray>>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        for ((keyId, key) in configs) {
            val body = encodeConfig(keyId, key)
            out.write((body.size ushr 8) and 0xFF)
            out.write(body.size and 0xFF)
            out.write(body)
        }
        return out.toByteArray()
    }

    fun encodedListHex(cfg: PinnedConfig, now: Long = System.currentTimeMillis() / 1000L): String {
        val current = cfg.activeHpke(now) ?: return ""
        val active = cfg.ohttpHpkeConfigs.filter { it.activeAt(now) }
        val ordered = listOf(current) + active.filter { it.configId != current.configId }.sortedBy { it.notAfter }
        val entries = ArrayList<Pair<Int, ByteArray>>()
        for (c in ordered) {
            if (c.configId !in 0..255) continue
            val key = try {
                PinnedConfig.hexToBytes(c.hpkeKeyHex)
            } catch (_: Exception) {
                continue
            }
            if (key.size != 32) continue
            entries.add(c.configId to key)
        }
        if (entries.isEmpty()) return ""
        return Blake3.hex(encodeList(entries))
    }
}

/** Parser for the HTTP/1.1 text response produced by the FFI from an opened OHTTP response. */
object BhttpText {
    fun parseHttp11(bytes: ByteArray): HttpResponse {
        val text = String(bytes, Charsets.ISO_8859_1)
        val split = text.indexOf("\r\n\r\n")
        if (split < 0) throw TransportBlockedException("E-0202", "malformed inner HTTP response")
        val head = text.substring(0, split).split("\r\n")
        val status = head.firstOrNull()?.split(" ")?.getOrNull(1)?.toIntOrNull()
            ?: throw TransportBlockedException("E-0202", "malformed inner status line")
        val headers = HashMap<String, String>()
        for (line in head.drop(1)) {
            val idx = line.indexOf(':')
            if (idx > 0) headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
        }
        val body = text.substring(split + 4).toByteArray(Charsets.ISO_8859_1)
        return HttpResponse(status, headers, body)
    }
}
