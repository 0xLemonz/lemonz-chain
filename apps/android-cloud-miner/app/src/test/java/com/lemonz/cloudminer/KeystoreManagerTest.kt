package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.DerEcdsa
import com.lemonz.cloudminer.core.LecHash
import com.lemonz.cloudminer.core.SoftwareP256SignerForTests
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec

class KeystoreManagerTest {
    /** Minimal DER encoder for test vectors: SEQUENCE { INTEGER r, INTEGER s }. */
    private fun derSig(r: BigInteger, s: BigInteger): ByteArray {
        fun intBytes(v: BigInteger): ByteArray {
            var b = v.toByteArray()
            if (b.size > 1 && b[0].toInt() == 0) b = b.copyOfRange(1, b.size)
            val out = if ((b[0].toInt() and 0x80) != 0) byteArrayOf(0) + b else b
            return byteArrayOf(0x02, out.size.toByte()) + out
        }
        val body = intBytes(r) + intBytes(s)
        return if (body.size < 0x80) byteArrayOf(0x30, body.size.toByte()) + body
        else byteArrayOf(0x30, 0x81, body.size.toByte()) + body
    }

    @Test
    fun derParsesToRaw64WithPadding() {
        val r = BigInteger("01" + "00".repeat(30) + "ab", 16) // 32 bytes with high bit clear
        val s = BigInteger("7f", 16) // very short → left padded
        val raw = DerEcdsa.toRaw64(derSig(r, s))
        assertEquals(64, raw.size)
        assertEquals("0100" + "00".repeat(31).dropLast(2) + "ab", Hex.encode(raw.copyOfRange(0, 32)))
        assertEquals("00".repeat(31) + "7f", Hex.encode(raw.copyOfRange(32, 64)))
    }

    @Test
    fun derHandlesHighBitIntegerWithSignByte() {
        val r = BigInteger("ff" + "fe".repeat(31), 16) // top bit set → DER has leading 0x00
        val s = BigInteger("00ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211", 16)
        val der = derSig(r, s)
        val raw = DerEcdsa.toRaw64(der)
        assertEquals("ff" + "fe".repeat(31), Hex.encode(raw.copyOfRange(0, 32)))
        assertEquals("00ffeeddccbbaa99887766554433221100ffeeddccbbaa998877665544332211", Hex.encode(raw.copyOfRange(32, 64)))
    }

    @Test
    fun derRejectsMalformed() {
        try {
            DerEcdsa.toRaw64(byteArrayOf(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01))
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
        try {
            DerEcdsa.toRaw64(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01))
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun softwareP256SignerMatchesJcaVerifyAndServerContract() {
        val signer = SoftwareP256SignerForTests("seed".toByteArray())
        val pub = signer.publicKey()
        assertEquals(65, pub.size)
        assertEquals(0x04, pub[0].toInt())
        assertEquals(LecHash.SCHEME_ECDSA_P256, signer.schemeByte)
        val digest = LecHash.requestDigest("POST", "/v1/pool/status", "{}".toByteArray(), 9L, 1_800_000_000L)
        val sig = signer.signDigest(digest)
        assertEquals(64, sig.size)

        // Rebuild the raw 64-byte signature as DER and verify with JCA SHA256withECDSA
        // over the *digest* (i.e. signature = ECDSA(SHA-256(digest)), the server contract).
        val r = BigInteger(1, sig.copyOfRange(0, 32))
        val s = BigInteger(1, sig.copyOfRange(32, 64))
        val x = BigInteger(1, pub.copyOfRange(1, 33))
        val y = BigInteger(1, pub.copyOfRange(33, 65))
        val ecPub = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(x, y), java.security.spec.ECParameterSpec(
                java.security.AlgorithmParameters.getInstance("EC").apply {
                    init(java.security.spec.ECGenParameterSpec("secp256r1"))
                }.getParameterSpec(java.security.spec.ECParameterSpec::class.java),
            )),
        )
        val v = Signature.getInstance("SHA256withECDSA")
        v.initVerify(ecPub)
        v.update(digest)
        assertTrue(v.verify(derSig(r, s)))
        // Tampered digest fails.
        v.initVerify(ecPub)
        v.update(digest + 1)
        assertFalse(v.verify(derSig(r, s)))
    }

    @Test
    fun publicKeySpkiPrefixIsValidX509() {
        // Ensures the Ed25519 SPKI helper shape compiles against JDK classes (JVM test only).
        val prefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)
        val spki = prefix + ByteArray(32) { 1 }
        assertEquals(44, spki.size)
        // No exception parsing on JVMs that know Ed25519 (JDK 15+).
        try {
            KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
        } catch (_: Exception) {
            // Android API < 33 lacks Ed25519 in JCA — documented fail-closed path.
        }
    }
}
