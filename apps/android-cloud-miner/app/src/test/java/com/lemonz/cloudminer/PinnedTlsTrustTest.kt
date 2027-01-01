package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.AndroidHostTrustVerifier
import com.lemonz.cloudminer.core.HostTrustDecision
import com.lemonz.cloudminer.core.HostnameAwareChainVerifier
import com.lemonz.cloudminer.core.PinnedTlsTransport
import com.lemonz.cloudminer.core.SpkiPinPolicy
import com.lemonz.cloudminer.core.SpkiPins
import com.lemonz.cloudminer.core.SpkiPinningTrustManager
import com.lemonz.cloudminer.core.TransportBlockedException
import java.math.BigInteger
import java.net.Socket
import java.security.Principal
import java.security.PublicKey
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.X509TrustManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Phase 21B — regression tests for A-01 (`E-0202` hostname-aware checkServerTrusted).
 *
 * These tests cover the real [SpkiPinningTrustManager] / [SpkiPinPolicy] decision code
 * (previously nothing exercised it — the only transport test used a FakeTransport).
 */
class PinnedTlsTrustTest {
    /** Minimal certificate carrying only the SPKI bytes the pin policy hashes. */
    private class FakePublicKey(private val spki: ByteArray) : PublicKey {
        override fun getAlgorithm(): String = "EC"
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = spki.copyOf()
    }

    private class FakeCert(spki: ByteArray) : X509Certificate() {
        private val key = FakePublicKey(spki)
        override fun getPublicKey(): PublicKey = key
        override fun getEncoded(): ByteArray = ByteArray(0)
        override fun verify(key: PublicKey) = throw CertificateException("not a real certificate")
        override fun verify(key: PublicKey, sigProvider: String) = throw CertificateException("not a real certificate")
        override fun toString(): String = "FakeCert"
        override fun checkValidity() = Unit
        override fun checkValidity(date: Date) = Unit
        override fun getVersion(): Int = 3
        override fun getSerialNumber(): BigInteger = BigInteger.ONE
        override fun getIssuerDN(): Principal = javax.security.auth.x500.X500Principal("CN=fake-issuer")
        override fun getSubjectDN(): Principal = javax.security.auth.x500.X500Principal("CN=fake-subject")
        override fun getNotBefore(): Date = Date(0L)
        override fun getNotAfter(): Date = Date(Long.MAX_VALUE)
        override fun getTBSCertificate(): ByteArray = ByteArray(0)
        override fun getSignature(): ByteArray = ByteArray(0)
        override fun getSigAlgName(): String = "SHA256withECDSA"
        override fun getSigAlgOID(): String = ""
        override fun getSigAlgParams(): ByteArray? = null
        override fun getIssuerUniqueID(): BooleanArray? = null
        override fun getSubjectUniqueID(): BooleanArray? = null
        override fun getKeyUsage(): BooleanArray? = null
        override fun getBasicConstraints(): Int = -1
        override fun hasUnsupportedCriticalExtension(): Boolean = false
        override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
        override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
        override fun getExtensionValue(oid: String): ByteArray? = null
    }

    private fun cert(seed: Int): FakeCert = FakeCert(ByteArray(32) { i -> (seed * 31 + i).toByte() })
    private fun pinOf(c: X509Certificate): String = SpkiPins.spkiSha256Hex(c)
    private val acceptAll: HostnameAwareChainVerifier =
        HostnameAwareChainVerifier { chain, _, _ -> chain.toList() }

    // ---- SpkiPinPolicy.evaluate negative paths --------------------------------------

    @Test
    fun emptyPinSetRejectedE0510BeforeVerifierCall() {
        var verifierCalls = 0
        val verifier = HostnameAwareChainVerifier { chain, _, _ ->
            verifierCalls++
            chain.toList()
        }
        val d = SpkiPinPolicy.evaluate(
            arrayOf(cert(1)),
            "ECDHE_RSA",
            "api.cloudflare.com",
            emptySet(),
            verifier,
        )
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0510", (d as HostTrustDecision.Rejected).code)
        assertTrue(d.reason.contains("no active SPKI pins"))
        assertEquals(0, verifierCalls)
    }

    @Test
    fun hostMismatchRejectedByVerifierIsE0202() {
        val verifier = HostnameAwareChainVerifier { _, _, host ->
            throw CertificateException("hostname $host does not match certificate")
        }
        val d = SpkiPinPolicy.evaluate(
            arrayOf(cert(1)),
            "ECDHE_RSA",
            "evil.example",
            setOf(pinOf(cert(1))),
            verifier,
        )
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0202", (d as HostTrustDecision.Rejected).code)
        assertTrue(d.reason.contains("chain/host rejected"))
    }

    @Test
    fun expiredCertificateRejectedByVerifierIsE0202() {
        val verifier = HostnameAwareChainVerifier { _, _, _ -> throw CertificateExpiredException("expired") }
        val d = SpkiPinPolicy.evaluate(
            arrayOf(cert(1)),
            "ECDHE_RSA",
            "api.cloudflare.com",
            setOf(pinOf(cert(1))),
            verifier,
        )
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0202", (d as HostTrustDecision.Rejected).code)
    }

    @Test
    fun missingPinRejectedE0510() {
        val leaf = cert(1)
        val otherPin = pinOf(cert(2))
        val d = SpkiPinPolicy.evaluate(
            arrayOf(leaf),
            "ECDHE_RSA",
            "api.cloudflare.com",
            setOf(otherPin),
            acceptAll,
        )
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0510", (d as HostTrustDecision.Rejected).code)
        assertTrue(d.reason.contains("SPKI pin mismatch"))
    }

    @Test
    fun malformedPinSetRejectedE0510() {
        val d = SpkiPinPolicy.evaluate(
            arrayOf(cert(1)),
            "ECDHE_RSA",
            "api.cloudflare.com",
            setOf("not-hex"),
            acceptAll,
        )
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0510", (d as HostTrustDecision.Rejected).code)
        assertTrue(d.reason.contains("malformed pin set"))
    }

    @Test
    fun blankHostRejectedE0510() {
        val d = SpkiPinPolicy.evaluate(arrayOf(cert(1)), "ECDHE_RSA", "  ", setOf(pinOf(cert(1))), acceptAll)
        assertTrue(d is HostTrustDecision.Rejected)
        assertEquals("E-0510", (d as HostTrustDecision.Rejected).code)
    }

    // ---- SpkiPinPolicy positive paths ----------------------------------------------

    @Test
    fun pinOnLeafAccepted() {
        val leaf = cert(1)
        val d = SpkiPinPolicy.evaluate(arrayOf(leaf), "ECDHE_RSA", "api.cloudflare.com", setOf(pinOf(leaf)), acceptAll)
        assertTrue(d is HostTrustDecision.Verified)
        assertEquals(listOf(leaf), (d as HostTrustDecision.Verified).verifiedChain)
    }

    @Test
    fun pinOnIntermediateAccepted() {
        val leaf = cert(1)
        val intermediate = cert(2)
        val d = SpkiPinPolicy.evaluate(
            arrayOf(leaf, intermediate),
            "ECDHE_RSA",
            "api.cloudflare.com",
            setOf(pinOf(intermediate)),
            acceptAll,
        )
        assertTrue(d is HostTrustDecision.Verified)
        assertEquals(2, (d as HostTrustDecision.Verified).verifiedChain.size)
    }

    @Test
    fun pinHexNormalizationAcceptsUppercaseAndSpaces() {
        val leaf = cert(3)
        val hex = pinOf(leaf)
        val normalized = SpkiPinPolicy.normalizePinHex("  " + hex.uppercase() + "  ")
        assertEquals(hex, normalized)
        val d = SpkiPinPolicy.evaluate(
            arrayOf(leaf),
            "ECDHE_RSA",
            "api.cloudflare.com",
            setOf(" " + hex.uppercase() + " "),
            acceptAll,
        )
        assertTrue(d is HostTrustDecision.Verified)
    }

    @Test
    fun pinCompareIsConstantTimeAndLengthMismatchIsFalse() {
        val leaf = cert(4)
        val pin = SpkiPinPolicy.pinsFromHex(setOf(pinOf(leaf))).single()
        assertEquals(32, pin.size)
        assertTrue(SpkiPinPolicy.chainMatchesAnyPin(listOf(leaf), listOf(pin)))
        assertFalse(SpkiPinPolicy.chainMatchesAnyPin(listOf(leaf), listOf(ByteArray(31) { pin[it] })))
        assertFalse(SpkiPinPolicy.chainMatchesAnyPin(listOf(leaf), emptyList()))
        assertFalse(SpkiPinPolicy.chainMatchesAnyPin(emptyList(), listOf(pin)))
    }

    // ---- SpkiPinningTrustManager negative behaviours -------------------------------

    @Test
    fun twoArgCheckServerTrustedAlwaysThrowsE0510() {
        val tm = SpkiPinningTrustManager(setOf(pinOf(cert(1))), "api.cloudflare.com", { acceptAll })
        try {
            tm.checkServerTrusted(arrayOf(cert(1)), "ECDHE_RSA")
            fail("two-arg checkServerTrusted must fail closed")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("hostname-aware"))
        }
    }

    @Test
    fun socketAndEngineOverloadsFailClosedWithoutHandshakeSession() {
        val tm = SpkiPinningTrustManager(setOf(pinOf(cert(1))), "api.cloudflare.com", { acceptAll })
        try {
            tm.checkServerTrusted(arrayOf(cert(1)), "ECDHE_RSA", Socket())
            fail("plain Socket has no handshake session and must fail closed")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("SSLSocket handshake session"))
        }
        try {
            tm.checkServerTrusted(arrayOf(cert(1)), "ECDHE_RSA", null as javax.net.ssl.SSLEngine?)
            fail("null SSLEngine must fail closed")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("SSLEngine handshake session"))
        }
    }

    @Test
    fun expectedHostMismatchRejectedE0510() {
        val leaf = cert(1)
        val tm = SpkiPinningTrustManager(setOf(pinOf(leaf)), "api.cloudflare.com", { acceptAll })
        try {
            tm.checkForHost(arrayOf(leaf), "ECDHE_RSA", "api.cloudflare.com.evil.example")
            fail("expectedHost mismatch must be rejected")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("host mismatch"))
        }
    }

    @Test
    fun expectedHostMatchIsCaseInsensitiveAndPinStillChecked() {
        val leaf = cert(1)
        val tm = SpkiPinningTrustManager(setOf(pinOf(leaf)), "api.cloudflare.com", { acceptAll })
        tm.checkForHost(arrayOf(leaf), "ECDHE_RSA", "API.CLOUDFLARE.COM")

        val wrongPin = SpkiPinningTrustManager(setOf(pinOf(cert(9))), "api.cloudflare.com", { acceptAll })
        try {
            wrongPin.checkForHost(arrayOf(leaf), "ECDHE_RSA", "api.cloudflare.com")
            fail("pin mismatch must be rejected")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("SPKI pin mismatch"))
        }
    }

    @Test
    fun clientCertificatesAreNeverAccepted() {
        val tm = SpkiPinningTrustManager(setOf(pinOf(cert(1))), null, { acceptAll })
        try {
            tm.checkClientTrusted(arrayOf(cert(1)), "ECDHE_RSA")
            fail("client certificate must be rejected")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("client certificates are not accepted"))
        }
    }

    @Test
    fun emptyPinSetRejectedThroughTrustManagerBeforeVerifier() {
        var calls = 0
        val verifier = HostnameAwareChainVerifier { chain, _, _ ->
            calls++
            chain.toList()
        }
        val tm = SpkiPinningTrustManager(emptySet(), "api.cloudflare.com", { verifier })
        try {
            tm.checkForHost(arrayOf(cert(1)), "ECDHE_RSA", "api.cloudflare.com")
            fail("empty pin set must fail closed")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("E-0510"))
            assertTrue(e.message!!.contains("no active SPKI pins"))
        }
        assertEquals(0, calls)
    }

    // ---- AndroidHostTrustVerifier (against the JVM stub) ---------------------------

    @Test
    fun androidHostTrustVerifierUsesHostnameAwareExtensionCall() {
        var platformCalls = 0
        val platform = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                throw CertificateException("client")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                platformCalls++
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val verifier = AndroidHostTrustVerifier(platform)
        val out = verifier.verifyHostChain(arrayOf(cert(1)), "ECDHE_RSA", "api.cloudflare.com")
        assertEquals(1, out.size)
        assertEquals(1, platformCalls)
        try {
            verifier.verifyHostChain(arrayOf(cert(1)), "ECDHE_RSA", "  ")
            fail("blank host must be rejected by the hostname-aware verifier")
        } catch (e: CertificateException) {
            assertTrue(e.message!!.contains("non-empty host"))
        }
    }

    // ---- PinnedTlsTransport pre-network guards ------------------------------------

    @Test
    fun pinnedTlsTransportRejectsCleartextAndEmptyPinsBeforeAnyConnection() {
        val transport = PinnedTlsTransport()
        try {
            transport.execute("GET", "http://api.cloudflare.com/client/v4/user/tokens/verify", emptyMap(), null, setOf(pinOf(cert(1))))
            fail("cleartext URL must be rejected")
        } catch (e: TransportBlockedException) {
            assertEquals("E-0202", e.code)
            assertTrue(e.message!!.contains("cleartext URL rejected"))
        }
        try {
            transport.execute("GET", "https://api.cloudflare.com/client/v4/user/tokens/verify", emptyMap(), null, emptySet())
            fail("empty pin set must be rejected")
        } catch (e: TransportBlockedException) {
            assertEquals("E-0510", e.code)
            assertTrue(e.message!!.contains("no active SPKI pin"))
        }
    }
}
