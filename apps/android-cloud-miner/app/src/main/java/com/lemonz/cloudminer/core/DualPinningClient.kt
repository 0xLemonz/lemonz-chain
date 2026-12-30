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
) {
    private var config: PinnedConfig? = null
    private var lastSequence: Long = store.loadLastSequence()

    init {
        val saved = store.loadManifestJson()
        if (saved != null) {
            runCatching { config = PinnedConfig.parse(saved) }
        }
    }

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

    /** Plain pinned-TLS JSON call against the first signed gateway URL. */
    fun request(
        method: String,
        apiPath: String,
        body: ByteArray? = null,
        contentType: String? = "application/json",
    ): HttpResponse {
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        val pins = activePins()
        val gateway = cfg.gatewayUrls.firstOrNull()
            ?: throw TransportBlockedException("E-0510", "no gateway URL in pin manifest")
        val url = gateway.trimEnd('/') + apiPath
        val headers = linkedMapOf(
            "Accept" to "application/json",
            "Cache-Control" to "no-store",
        )
        if (contentType != null && body != null) headers["Content-Type"] = contentType
        return transport.execute(method, url, headers, body, pins)
    }

    /**
     * OHTTP request path: framed + HPKE-sealed in a single 16,384 B bucket request by the
     * Rust FFI, posted to `<gateway>/ohttp` over pinned TLS; the FFI opens the 16,384 B
     * sealed response into a plain HTTP/1.1 response (`HTTP/1.1 <status>\r\n...\r\n\r\nbody`).
     */
    fun ohttpRequest(
        method: String,
        apiPath: String,
        body: ByteArray? = null,
        contentType: String? = null,
    ): HttpResponse {
        val cfg = config ?: throw TransportBlockedException("E-0510", "no pinned config installed")
        when (val c = check()) {
            is PinCheck.Blocked -> throw TransportBlockedException(c.code, c.reason)
            is PinCheck.Usable -> if (c.activeHpke == null) {
                throw TransportBlockedException("E-0811", "no active OHTTP HPKE config")
            }
        }
        val pins = activePins()
        val gateway = cfg.gatewayUrls.firstOrNull()
            ?: throw TransportBlockedException("E-0510", "no gateway URL in pin manifest")
        val authority = gateway.removePrefix("https://").substringBefore('/')
        val sealed = MobileFfi.sealOhttpRequest(
            encodedConfigListHex = MobileFfiConfig.encodedListHex(cfg),
            bucket = OHTTP_BUCKET,
            method = method,
            authority = authority,
            path = apiPath,
            contentType = contentType ?: "",
            payload = body ?: ByteArray(0),
        )
        val resp = transport.execute(
            "POST",
            gateway.trimEnd('/') + "/ohttp",
            linkedMapOf("Content-Type" to "message/ohttp-req", "Cache-Control" to "no-store"),
            sealed,
            pins,
        )
        if (resp.status != 200) throw TransportBlockedException("E-0202", "OHTTP gateway returned ${resp.status}")
        val plain = MobileFfi.openOhttpResponse(resp.body)
        return BhttpText.parseHttp11(plain)
    }

    fun clearConfig() {
        config = null
        lastSequence = 0
    }

    companion object {
        const val PIN_COOLDOWN_SECONDS: Long = 86_400L
        const val OHTTP_BUCKET: Int = 16_384
    }
}

/** OHTTP HPKE key-config list handed to the FFI (built from the active manifest entry). */
object MobileFfiConfig {
    /**
     * The FFI receives the active HPKE key + config id and derives the RFC 9180
     * `KeyConfig` bytes; the manifest stores the raw X25519 key hex.
     */
    fun encodedListHex(cfg: PinnedConfig): String {
        val active = cfg.ohttpHpkeConfigs.filter { it.notAfter > 0 }
        val first = active.firstOrNull() ?: return ""
        return first.hpkeKeyHex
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
