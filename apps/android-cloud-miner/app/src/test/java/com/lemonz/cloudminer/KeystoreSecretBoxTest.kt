package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.SecretBoxCipher
import com.lemonz.cloudminer.core.SecretBoxException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Software AES-256-GCM backend implementing the same contract as AndroidKeyStore. */
class FakeGcmCipher : SecretBoxCipher {
    override val ivLength: Int = 12
    private val key = SecretKeySpec(ByteArray(32) { i -> (i * 7 + 3).toByte() }, "AES")
    var deleteKeyCalls: Int = 0
    var lastIv: ByteArray? = null

    override fun encrypt(plaintext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
        lastIv = iv.copyOf()
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return c.doFinal(plaintext)
    }

    override fun decrypt(ciphertext: ByteArray, iv: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return c.doFinal(ciphertext)
    }

    override fun deleteKey() {
        deleteKeyCalls++
    }

    override fun securityLabel(): String = "TEE"
}

class KeystoreSecretBoxTest {
    private val cipher = FakeGcmCipher()
    private val box = KeystoreSecretBox(cipher)

    @Test
    fun aadMatchesBlueprintFormat() {
        assertEquals("cloud-cred-v1|cloudflare|acct-1", String(KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1")))
        assertEquals("cloud-cred-v1|supabase|ref-1", String(KeystoreSecretBox.aad(CloudProvider.SUPABASE, "ref-1")))
    }

    @Test
    fun sealOpenRoundtripWithVersionAndIvPrefix() {
        val aad = KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1")
        val plain = "cf_secret_token_value".toByteArray()
        val blob = box.seal(plain, aad)
        assertEquals(KeystoreSecretBox.FORMAT_VERSION.toInt(), blob[0].toInt())
        assertEquals(12, cipher.lastIv!!.size)
        assertArrayEquals(cipher.lastIv, blob.copyOfRange(1, 13))
        val opened = box.open(blob, aad)
        assertArrayEquals(plain, opened)
        assertFalse(String(blob, Charsets.ISO_8859_1).contains("cf_secret_token_value"))
    }

    @Test
    fun twoSealsUseDifferentIvs() {
        val aad = KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1")
        val plain = "same".toByteArray()
        val a = box.seal(plain, aad)
        val b = box.seal(plain, aad)
        assertFalse(a.contentEquals(b))
    }

    @Test
    fun aadMismatchFailsAuthentication() {
        val blob = box.seal("secret".toByteArray(), KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1"))
        try {
            box.open(blob, KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-2"))
            throw AssertionError("expected SecretBoxException")
        } catch (_: SecretBoxException) {
        }
        try {
            box.open(blob, KeystoreSecretBox.aad(CloudProvider.SUPABASE, "acct-1"))
            throw AssertionError("expected SecretBoxException")
        } catch (_: SecretBoxException) {
        }
    }

    @Test
    fun tamperedCiphertextFailsAuthentication() {
        val aad = KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1")
        val blob = box.seal("secret".toByteArray(), aad)
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 0xFF).toByte()
        try {
            box.open(blob, aad)
            throw AssertionError("expected SecretBoxException")
        } catch (_: SecretBoxException) {
        }
    }

    @Test
    fun wrongVersionAndTruncatedBlobAreRejected() {
        val aad = KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1")
        val blob = box.seal("secret".toByteArray(), aad)
        val badVersion = blob.copyOf()
        badVersion[0] = 2
        try {
            box.open(badVersion, aad)
            throw AssertionError("expected SecretBoxException")
        } catch (_: SecretBoxException) {
        }
        try {
            box.open(blob.copyOfRange(0, 10), aad)
            throw AssertionError("expected SecretBoxException")
        } catch (_: SecretBoxException) {
        }
    }

    @Test
    fun deleteKeyDelegatesAndSecurityLabelIsReported() {
        box.deleteKey()
        assertEquals(1, cipher.deleteKeyCalls)
        assertEquals("TEE", box.securityLabel())
    }

    @Test
    fun emptyPlaintextIsRejected() {
        try {
            box.seal(ByteArray(0), KeystoreSecretBox.aad(CloudProvider.CLOUDFLARE, "acct-1"))
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun androidCipherAliasIsStable() {
        assertEquals("lemonz_cloud_secrets_v1", KeystoreSecretBox.KEY_ALIAS)
        assertTrue(cipher.securityLabel().isNotEmpty())
    }
}
