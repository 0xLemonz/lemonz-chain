package com.lemonz.cloudminer.core

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** DER ECDSA (SEQUENCE of two INTEGERs) → 64-byte raw `r || s` (big-endian, zero-padded). */
object DerEcdsa {
    fun toRaw64(der: ByteArray): ByteArray {
        if (der.size < 8) throw IllegalArgumentException("DER signature too short")
        var pos = 0
        if ((der[pos++].toInt() and 0xFF) != 0x30) throw IllegalArgumentException("not a DER SEQUENCE")
        val (seqLen, afterLen) = readLength(der, pos)
        pos = afterLen
        if (pos + seqLen != der.size) throw IllegalArgumentException("DER length mismatch")
        val (r, p1) = readInt(der, pos)
        val (s, p2) = readInt(der, p1)
        if (p2 != der.size) throw IllegalArgumentException("trailing DER bytes")
        val out = ByteArray(64)
        writeIntFixed(r, out, 0)
        writeIntFixed(s, out, 32)
        return out
    }

    private fun readLength(b: ByteArray, start: Int): Pair<Int, Int> {
        if (start >= b.size) throw IllegalArgumentException("truncated DER length")
        val first = b[start].toInt() and 0xFF
        if (first < 0x80) return first to (start + 1)
        val n = first and 0x7F
        if (n == 0 || n > 2 || start + 1 + n > b.size) throw IllegalArgumentException("bad DER length")
        var len = 0
        for (i in 0 until n) len = (len shl 8) or (b[start + 1 + i].toInt() and 0xFF)
        return len to (start + 1 + n)
    }

    private fun readInt(b: ByteArray, start: Int): Pair<ByteArray, Int> {
        var pos = start
        if (pos >= b.size || (b[pos++].toInt() and 0xFF) != 0x02) {
            throw IllegalArgumentException("expected INTEGER")
        }
        val (len, afterLen) = readLength(b, pos)
        pos = afterLen
        if (len <= 0 || pos + len > b.size) throw IllegalArgumentException("truncated INTEGER")
        var v = b.copyOfRange(pos, pos + len)
        pos += len
        // Positive INTEGER: strip leading zero sign byte.
        if (v.size > 1 && v[0].toInt() == 0) v = v.copyOfRange(1, v.size)
        if (v.size > 32) throw IllegalArgumentException("ECDSA integer larger than 32 bytes")
        return v to pos
    }

    private fun writeIntFixed(v: ByteArray, out: ByteArray, offset: Int) {
        System.arraycopy(v, 0, out, offset + (32 - v.size), v.size)
    }

    fun hex(bytes: ByteArray): String = Blake3.hex(bytes)
}

/** A device-bound signing identity (Android Keystore in production, software fake in tests). */
interface DeviceSigner {
    val schemeName: String
    val schemeByte: Int

    /** Uncompressed SEC1 P-256 public key (65 bytes) or raw Ed25519 key (32 bytes). */
    fun publicKey(): ByteArray

    fun deviceId(): String = LecHash.deriveDeviceId(schemeByte, publicKey())

    /** Signs `SHA-256(digest)` and returns the 64-byte raw `r || s` signature. */
    fun signDigest(digest: ByteArray): ByteArray
}

/**
 * Android Keystore hardware-backed ECDSA P-256 identity (Blueprint §8.6.2).
 *
 * * Key alias lives in the `AndroidKeyStore` provider; the private key is non-exportable.
 * * StrongBox is requested when the device advertises it; otherwise the TEE-backed key
 *   is used (status shown in the Security tab).
 * * Signed challenge requests: callers sign `requestDigest(...)` / `registrationDigest(...)`
 *   bytes; the returned 64-byte `r || s` signature is hex-encoded into the API envelope.
 * * No secret ever crosses the Keystore boundary.
 */
class AndroidKeystoreManager(
    context: Context,
    private val alias: String = DEFAULT_ALIAS,
) : DeviceSigner {
    override val schemeName: String = "ecdsa-p256"
    override val schemeByte: Int = LecHash.SCHEME_ECDSA_P256

    private val appContext = context.applicationContext
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun ensureEntry(): KeyStore.Entry {
        synchronized(LOCK) {
            if (!keyStore.containsAlias(alias)) {
                generateKey()
            }
            return keyStore.getEntry(alias, null)
        }
    }

    private fun generateKey() {
        val strongBoxSupported = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .setKeySize(256)
        if (strongBoxSupported) {
            builder.setIsStrongBoxBacked(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setUnlockedDeviceRequired(false)
        }
        try {
            gen.initialize(builder.build())
            gen.generateKeyPair()
        } catch (e: Exception) {
            // StrongBox can fail on some devices even when advertised: fall back to TEE.
            if (strongBoxSupported) {
                val fallback = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                )
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(false)
                    .setKeySize(256)
                    .build()
                gen.initialize(fallback)
                gen.generateKeyPair()
            } else {
                throw e
            }
        }
    }

    override fun publicKey(): ByteArray {
        val entry = ensureEntry() as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("device key entry missing")
        val pub = entry.certificate.publicKey as ECPublicKey
        val x = fixed32(pub.w.affineX.toByteArray())
        val y = fixed32(pub.w.affineY.toByteArray())
        return byteArrayOf(0x04) + x + y
    }

    override fun signDigest(digest: ByteArray): ByteArray {
        require(digest.size == 32) { "digest must be 32 bytes" }
        val entry = ensureEntry() as? KeyStore.PrivateKeyEntry
            ?: throw IllegalStateException("device key entry missing")
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey as PrivateKey)
        sig.update(digest)
        val der = sig.sign()
        return try {
            DerEcdsa.toRaw64(der)
        } finally {
            // Zeroize the temporary DER signature buffer after conversion.
            java.util.Arrays.fill(der, 0)
        }
    }

    /** True when the key material resides in TEE/StrongBox (not software). */
    fun isHardwareBacked(): Boolean {
        return try {
            ensureEntry()
            val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
            val factory = KeyFactory.getInstance(entry.privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(entry.privateKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel != KeyProperties.SECURITY_LEVEL_SOFTWARE
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        } catch (_: Exception) {
            false
        }
    }

    fun securityLabel(): String {
        if (!isHardwareBacked()) return "software (warning)"
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && try {
            val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
            val factory = KeyFactory.getInstance(entry.privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(entry.privateKey, KeyInfo::class.java) as KeyInfo
            info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } catch (_: Exception) {
            false
        }
        return if (strongBox) "StrongBox" else "TEE"
    }

    fun resetIdentity() {
        synchronized(LOCK) {
            if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        }
    }

    private fun fixed32(v: ByteArray): ByteArray {
        val out = ByteArray(32)
        val src = if (v.size > 32 && v[0].toInt() == 0) v.copyOfRange(1, v.size) else v
        System.arraycopy(src, 0, out, 32 - src.size, src.size)
        return out
    }

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_ALIAS = "lemonz_cloudminer_device_p256_v1"
        private val LOCK = Any()
    }
}

/**
 * Software P-256 signer for JVM unit tests only (never shipped on the Android main path).
 * Uses the same `SHA-256(digest)` → ECDSA → raw `r || s` contract as the Keystore signer.
 */
class SoftwareP256SignerForTests(seed: ByteArray) : DeviceSigner {
    override val schemeName: String = "ecdsa-p256"
    override val schemeByte: Int = LecHash.SCHEME_ECDSA_P256
    private val keyPair: java.security.KeyPair

    init {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        // Deterministic-ish seed not required for tests; SecureRandom seeded from input.
        val rng = java.security.SecureRandom()
        rng.setSeed(seed)
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        keyPair = kpg.generateKeyPair()
    }

    override fun publicKey(): ByteArray {
        val pub = keyPair.public as ECPublicKey
        val out = ByteArray(65)
        out[0] = 0x04
        System.arraycopy(fixed32(pub.w.affineX.toByteArray()), 0, out, 1, 32)
        System.arraycopy(fixed32(pub.w.affineY.toByteArray()), 0, out, 33, 32)
        return out
    }

    override fun signDigest(digest: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(keyPair.private)
        sig.update(digest)
        return DerEcdsa.toRaw64(sig.sign())
    }

    private fun fixed32(v: ByteArray): ByteArray {
        val out = ByteArray(32)
        val src = if (v.size > 32 && v[0].toInt() == 0) v.copyOfRange(1, v.size) else v
        System.arraycopy(src, 0, out, 32 - src.size, src.size)
        return out
    }
}
