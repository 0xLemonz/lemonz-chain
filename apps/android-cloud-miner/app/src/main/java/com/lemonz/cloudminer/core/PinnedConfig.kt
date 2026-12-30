package com.lemonz.cloudminer.core

/**
 * Signed operational pin manifest (`GET /v1/pool/pins`, Blueprint §8.6.3).
 *
 * * Dual TLS SPKI pins and dual OHTTP HPKE configs (**current + next**, overlap ≥ 14 days).
 * * `config_sequence` must strictly increase (rollback rejected, `E-0510`).
 * * `valid_until` in the past ⇒ `BLOCKED_TRANSPORT` (`E-0811`), zero network calls.
 * * Signature: Ed25519 by the pinned root key over `verificationDigest()` — exact match
 *   with the Rust `PinnedManifest::signing_digest`.
 */
data class TlsSpkiPin(
    val epoch: Long,
    val spkiSha256Hex: String,
    val notBefore: Long,
    val notAfter: Long,
) {
    fun activeAt(now: Long): Boolean = notBefore <= now && now < notAfter
}

data class OhttpHpkeConfig(
    val configId: Int,
    val hpkeKeyHex: String,
    val notAfter: Long,
) {
    fun activeAt(now: Long): Boolean = now < notAfter
}

data class PinnedConfig(
    val configSequence: Long,
    val validUntil: Long,
    val minAppVersion: String,
    val network: String,
    val rootKeyId: String,
    val tlsSpkiPins: List<TlsSpkiPin>,
    val ohttpHpkeConfigs: List<OhttpHpkeConfig>,
    val gatewayUrls: List<String>,
    val relayUrls: List<String>,
    val signatureHex: String,
) {
    /** Canonical digest matching Rust `PinnedManifest::signing_digest()`. */
    fun verificationDigest(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        fun u32(v: Long) { for (i in 0 until 4) out.write(((v ushr (8 * i)) and 0xFF).toInt()) }
        fun u64(v: Long) { for (i in 0 until 8) out.write(((v ushr (8 * i)) and 0xFF).toInt()) }
        fun str(s: String) {
            val b = s.toByteArray(Charsets.UTF_8)
            u32(b.size.toLong())
            out.write(b)
        }
        out.write("LEC-pool-v1-pin-manifest".toByteArray(Charsets.UTF_8))
        u64(configSequence)
        u64(validUntil)
        str(minAppVersion)
        str(network)
        str(rootKeyId)
        u32(tlsSpkiPins.size.toLong())
        for (p in tlsSpkiPins) {
            u64(p.epoch)
            out.write(hexToBytes(p.spkiSha256Hex, 32))
            u64(p.notBefore)
            u64(p.notAfter)
        }
        u32(ohttpHpkeConfigs.size.toLong())
        for (c in ohttpHpkeConfigs) {
            out.write(c.configId and 0xFF)
            val kb = hexToBytes(c.hpkeKeyHex)
            u32(kb.size.toLong())
            out.write(kb)
            u64(c.notAfter)
        }
        for (list in listOf(gatewayUrls, relayUrls)) {
            u32(list.size.toLong())
            for (s in list) str(s)
        }
        return Blake3.hash(out.toByteArray())
    }

    fun activePins(now: Long): List<TlsSpkiPin> = tlsSpkiPins.filter { it.activeAt(now) }

    fun currentPin(now: Long): TlsSpkiPin? = activePins(now).maxByOrNull { it.notBefore }

    fun nextPin(now: Long): TlsSpkiPin? =
        tlsSpkiPins.filter { it.notBefore > now }.minByOrNull { it.notBefore }

    /** Active (current) HPKE config: the one expiring soonest among overlapping configs. */
    fun activeHpke(now: Long): OhttpHpkeConfig? =
        ohttpHpkeConfigs.filter { it.activeAt(now) }.minByOrNull { it.notAfter }

    companion object {
        const val MIN_PIN_OVERLAP_SECONDS = 14L * 86_400L
        const val MIN_SPKI_PINS = 2
        const val MIN_HPKE_CONFIGS = 2

        fun parse(json: String): PinnedConfig {
            val v = JsonVal.parse(json)
            val pins = (v.field("tls_spki_pins") as? JsonVal.Arr)?.items?.map {
                TlsSpkiPin(
                    epoch = it.long("epoch"),
                    spkiSha256Hex = it.str("spki_sha256"),
                    notBefore = it.long("not_before"),
                    notAfter = it.long("not_after"),
                )
            } ?: throw IllegalArgumentException("missing tls_spki_pins")
            val hpke = (v.field("ohttp_hpke_configs") as? JsonVal.Arr)?.items?.map {
                OhttpHpkeConfig(
                    configId = it.long("config_id").toInt(),
                    hpkeKeyHex = it.str("hpke_key_hex"),
                    notAfter = it.long("not_after"),
                )
            } ?: throw IllegalArgumentException("missing ohttp_hpke_configs")
            return PinnedConfig(
                configSequence = v.long("config_sequence"),
                validUntil = v.long("valid_until"),
                minAppVersion = v.str("min_app_version"),
                network = v.str("network"),
                rootKeyId = v.str("root_key_id"),
                tlsSpkiPins = pins,
                ohttpHpkeConfigs = hpke,
                gatewayUrls = v.stringList("gateway_urls"),
                relayUrls = v.stringList("relay_urls"),
                signatureHex = v.str("signature"),
            )
        }

        fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "odd hex length" }
            val out = ByteArray(hex.length / 2)
            for (i in out.indices) {
                out[i] = ((hex[i * 2].digitToInt(16) shl 4) or hex[i * 2 + 1].digitToInt(16)).toByte()
            }
            return out
        }

        fun hexToBytes(hex: String, expectedLen: Int): ByteArray {
            val b = hexToBytes(hex)
            require(b.size == expectedLen) { "expected $expectedLen bytes, got ${b.size}" }
            return b
        }
    }
}

/** Signature verifier for the root-signed manifest. */
fun interface ConfigSignatureVerifier {
    fun verify(rootPublicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

/**
 * JCA Ed25519 verifier. Ed25519 in the platform JCA is available on API 33+ (Conscrypt);
 * on older devices the Rust FFI (`lec-mobile-ffi`) verifier is expected. Any failure is
 * **fail-closed** (returns false → `BlockedTransport`), never a bypass.
 */
class JcaEd25519Verifier : ConfigSignatureVerifier {
    override fun verify(rootPublicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        return try {
            val keySpec = java.security.spec.X509EncodedKeySpec(ed25519Spki(rootPublicKey))
            val key = java.security.KeyFactory.getInstance("Ed25519").generatePublic(keySpec)
            val sig = java.security.Signature.getInstance("Ed25519")
            sig.initVerify(key)
            sig.update(message)
            sig.verify(signature)
        } catch (_: Exception) {
            false
        }
    }

    private fun ed25519Spki(raw32: ByteArray): ByteArray {
        // SubjectPublicKeyInfo prefix for Ed25519 (RFC 8410): 302a300506032b6570032100 || key.
        val prefix = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        )
        return prefix + raw32
    }
}

/** Outcome of verifying/using a pin manifest. */
sealed class PinCheck {
    data class Usable(
        val currentPin: TlsSpkiPin,
        val nextPin: TlsSpkiPin?,
        val activeHpke: OhttpHpkeConfig?,
        val activePins: List<TlsSpkiPin>,
    ) : PinCheck()

    data class Blocked(val code: String, val reason: String) : PinCheck()
}

object PinPolicy {
    /** Validate signature, sequence (no rollback), expiry and dual-pin invariants. */
    fun evaluate(
        config: PinnedConfig,
        rootPublicKey: ByteArray,
        lastSequence: Long,
        nowSeconds: Long,
        verifier: ConfigSignatureVerifier,
    ): PinCheck {
        val signature = try {
            PinnedConfig.hexToBytes(config.signatureHex)
        } catch (_: Exception) {
            return PinCheck.Blocked("E-0510", "malformed manifest signature")
        }
        if (signature.size != 64 || !verifier.verify(rootPublicKey, config.verificationDigest(), signature)) {
            return PinCheck.Blocked("E-0510", "pin manifest signature mismatch")
        }
        if (config.configSequence <= lastSequence) {
            return PinCheck.Blocked("E-0510", "config_sequence rollback rejected")
        }
        if (nowSeconds >= config.validUntil) {
            return PinCheck.Blocked("E-0811", "pinned config expired (valid_until passed)")
        }
        if (config.tlsSpkiPins.size < PinnedConfig.MIN_SPKI_PINS) {
            return PinCheck.Blocked("E-0510", "dual SPKI pins required (current + next)")
        }
        if (config.ohttpHpkeConfigs.size < PinnedConfig.MIN_HPKE_CONFIGS) {
            return PinCheck.Blocked("E-0510", "dual OHTTP HPKE configs required")
        }
        val sorted = config.tlsSpkiPins.sortedBy { it.notBefore }
        for (p in sorted) {
            if (p.notAfter <= p.notBefore) return PinCheck.Blocked("E-0510", "invalid pin window")
            if (p.spkiSha256Hex.length != 64) return PinCheck.Blocked("E-0510", "spki pin not 32 bytes")
        }
        var overlapOk = false
        for (i in 0 until sorted.size - 1) {
            val a = sorted[i]
            val b = sorted[i + 1]
            if (a.notAfter > b.notBefore) {
                val overlap = minOf(a.notAfter, b.notAfter) - b.notBefore
                if (overlap >= PinnedConfig.MIN_PIN_OVERLAP_SECONDS) overlapOk = true
            }
        }
        if (!overlapOk) {
            return PinCheck.Blocked("E-0510", "current+next pins must overlap ≥ 14 days")
        }
        val active = config.activePins(nowSeconds)
        if (active.isEmpty()) {
            return PinCheck.Blocked("E-0811", "no active TLS SPKI pin")
        }
        if (config.ohttpHpkeConfigs.none { it.activeAt(nowSeconds) }) {
            return PinCheck.Blocked("E-0811", "no active OHTTP HPKE config")
        }
        return PinCheck.Usable(
            currentPin = active.maxByOrNull { it.notBefore }!!,
            nextPin = config.nextPin(nowSeconds),
            activeHpke = config.activeHpke(nowSeconds),
            activePins = active,
        )
    }
}

/**
 * 24-hour pin rotation cooldown: a newly scheduled next-epoch pin cannot become
 * effective before `requestedAt + 24h`, even if its `notBefore` is earlier.
 */
class PinRotationGate(
    private val cooldownSeconds: Long = 86_400L,
) {
    private var pendingEpoch: Long? = null
    private var effectiveAt: Long = 0L

    fun schedule(epoch: Long, nowSeconds: Long): Long {
        pendingEpoch = epoch
        effectiveAt = nowSeconds + cooldownSeconds
        return effectiveAt
    }

    fun effectiveAt(): Long = effectiveAt

    fun pendingEpoch(): Long? = pendingEpoch

    /** Pins usable at [nowSeconds]: cooldown gates the pending epoch. */
    fun usablePins(config: PinnedConfig, nowSeconds: Long): List<TlsSpkiPin> {
        val active = config.activePins(nowSeconds)
        val pending = pendingEpoch ?: return active
        if (nowSeconds < effectiveAt) {
            return active.filter { it.epoch != pending }
        }
        return active
    }

    fun isInCooldown(nowSeconds: Long): Boolean =
        pendingEpoch != null && nowSeconds < effectiveAt
}
