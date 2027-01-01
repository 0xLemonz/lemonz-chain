package com.lemonz.cloudminer.core

import android.net.http.X509TrustManagerExtensions
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/**
 * Pure hostname-aware chain-trust policy behind [SpkiPinningTrustManager] (Phase 21B).
 *
 * Fixes A-01 (`E-0202: Domain specific configurations require that hostname aware
 * checkServerTrusted(X509Certificate[], String, String) is used`):
 *  - chain validation + hostname matching happen in ONE hostname-aware call
 *    (`X509TrustManagerExtensions.checkServerTrusted(chain, authType, host)` on Android);
 *  - the SPKI SHA-256 pin is compared with [MessageDigest.isEqual] (constant-time)
 *    against every certificate of the *verified* chain (leaf or intermediate pin);
 *  - an empty pin set is rejected before any verifier call;
 *  - there is no fallback to the two-argument `checkServerTrusted(chain, authType)`,
 *    no trust-all manager and no permissive hostname verifier.
 */
sealed class HostTrustDecision {
    data class Verified(val verifiedChain: List<X509Certificate>) : HostTrustDecision()
    data class Rejected(val code: String, val reason: String) : HostTrustDecision()
}

/** One hostname-aware chain validation (Android: `X509TrustManagerExtensions`). */
fun interface HostnameAwareChainVerifier {
    /**
     * Same contract as `X509TrustManagerExtensions.checkServerTrusted(chain, authType, host)`:
     * validate the chain against the platform trust store AND match `host` against the
     * leaf certificate, throwing [CertificateException] on any failure.
     */
    @Throws(CertificateException::class)
    fun verifyHostChain(chain: Array<X509Certificate>, authType: String, host: String): List<X509Certificate>
}

/**
 * Android verifier backed by the framework's `android.net.http.X509TrustManagerExtensions`.
 * The platform trust manager comes from the default `TrustManagerFactory` (system CAs
 * only; network_security_config.xml pins the three deploy domains to `system` trust).
 */
class AndroidHostTrustVerifier(private val platform: X509TrustManager) : HostnameAwareChainVerifier {
    @Throws(CertificateException::class)
    override fun verifyHostChain(
        chain: Array<X509Certificate>,
        authType: String,
        host: String,
    ): List<X509Certificate> {
        val extensions = X509TrustManagerExtensions(platform)
        return extensions.checkServerTrusted(chain, authType, host)
    }
}

/** SPKI SHA-256 pin policy (normalization, constant-time comparison, evaluation). */
object SpkiPinPolicy {
    private const val PIN_HEX_LEN: Int = 64

    /** Normalizes a 64-hex SPKI SHA-256 pin (accepts uppercase and surrounding spaces). */
    fun normalizePinHex(raw: String): String {
        val hex = raw.trim().lowercase()
        require(hex.length == PIN_HEX_LEN) { "malformed SPKI pin (expected 64 hex chars)" }
        require(hex.all { it in '0'..'9' || it in 'a'..'f' }) { "malformed SPKI pin (non-hex char)" }
        return hex
    }

    fun pinsFromHex(hex: Set<String>): List<ByteArray> = hex.map { hexTo32(it) }

    private fun hexTo32(raw: String): ByteArray {
        val h = normalizePinHex(raw)
        val out = ByteArray(32)
        for (i in 0 until 32) {
            out[i] = ((hexVal(h[i * 2]) shl 4) or hexVal(h[i * 2 + 1])).toByte()
        }
        return out
    }

    private fun hexVal(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        else -> throw IllegalArgumentException("not a hex digit")
    }

    /**
     * Constant-time comparison of every verified-chain certificate's SPKI SHA-256 against
     * every active pin. An empty pin list never matches (fail-closed).
     */
    fun chainMatchesAnyPin(verifiedChain: List<X509Certificate>, pins: List<ByteArray>): Boolean {
        if (pins.isEmpty()) return false
        var matched = false
        for (cert in verifiedChain) {
            val spki = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
            for (pin in pins) {
                if (MessageDigest.isEqual(spki, pin)) matched = true
            }
        }
        return matched
    }

    /**
     * Full decision: hostname-aware chain verification first, then SPKI pin match on the
     * verified chain. Empty pins / blank host are rejected before calling [verifier].
     */
    fun evaluate(
        chain: Array<X509Certificate>,
        authType: String,
        host: String,
        allowedPinsHex: Set<String>,
        verifier: HostnameAwareChainVerifier,
    ): HostTrustDecision {
        if (host.isBlank()) {
            return HostTrustDecision.Rejected("E-0510", "hostname-aware verification required (empty host)")
        }
        if (allowedPinsHex.isEmpty()) {
            return HostTrustDecision.Rejected("E-0510", "no active SPKI pins")
        }
        val pins = try {
            pinsFromHex(allowedPinsHex)
        } catch (_: Exception) {
            return HostTrustDecision.Rejected("E-0510", "malformed pin set")
        }
        val verified = try {
            verifier.verifyHostChain(chain, authType, host)
        } catch (e: CertificateException) {
            return HostTrustDecision.Rejected("E-0202", "chain/host rejected: ${e.message}")
        }
        if (verified.isEmpty()) {
            return HostTrustDecision.Rejected("E-0202", "chain/host rejected: empty verified chain")
        }
        if (!chainMatchesAnyPin(verified, pins)) {
            return HostTrustDecision.Rejected("E-0510", "SPKI pin mismatch")
        }
        return HostTrustDecision.Verified(verified)
    }
}
