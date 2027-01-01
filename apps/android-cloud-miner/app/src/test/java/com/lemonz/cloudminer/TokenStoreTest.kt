package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudProvider
import com.lemonz.cloudminer.core.FileSecretStorage
import com.lemonz.cloudminer.core.InMemorySecretStorage
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.TokenStore
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TokenStoreTest {
    private val cipher = FakeGcmCipher()
    private val storage = InMemorySecretStorage()
    private val store = TokenStore(KeystoreSecretBox(cipher), storage)

    @Test
    fun saveLoadRoundtripReturnsTokenAndCiphertextIsNotPlaintext() {
        val token = "cf_SUPER_SECRET_TOKEN_0123456789".toCharArray()
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, token)
        assertTrue(store.exists(CloudProvider.CLOUDFLARE))
        val blob = storage.read("cloudflare.bin")!!
        assertFalse(String(blob, Charsets.ISO_8859_1).contains("cf_SUPER_SECRET_TOKEN"))
        val secret = store.load(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID)
        assertNotNull(secret)
        assertArrayEquals(token, secret!!.copyChars())
        secret.close()
    }

    @Test
    fun loadingWithWrongAccountIdFailsClosedAndDeletesBlob() {
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_token_12345".toCharArray())
        assertNull(store.load(CloudProvider.CLOUDFLARE, "ffffffffffffffffffffffffffffffff"))
        assertFalse(store.exists(CloudProvider.CLOUDFLARE))
    }

    @Test
    fun tamperedBlobFailsClosedAndDeletesBlob() {
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_token_12345".toCharArray())
        val blob = storage.read("cloudflare.bin")!!
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 0x5A).toByte()
        storage.write("cloudflare.bin", blob)
        assertNull(store.load(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID))
        assertFalse(store.exists(CloudProvider.CLOUDFLARE))
    }

    @Test
    fun wipeDeployTokenDeletesAllCiphertextsIdempotently() {
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_token_12345".toCharArray())
        store.save(CloudProvider.SUPABASE, CloudTestSupport.PROJECT_REF, "sbp_fc_12345".toCharArray())
        assertTrue(store.hasDeployToken())
        store.wipeDeployToken()
        assertFalse(store.hasDeployToken())
        assertNull(store.load(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID))
        assertNull(store.load(CloudProvider.SUPABASE, CloudTestSupport.PROJECT_REF))
        store.wipeDeployToken() // idempotent
        assertFalse(store.hasDeployToken())
    }

    @Test
    fun wipeAllDeletesCiphertextsAndKeystoreAlias() {
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_token_12345".toCharArray())
        store.wipeAll()
        assertFalse(store.hasDeployToken())
        assertEquals(1, cipher.deleteKeyCalls)
        store.wipeAll() // idempotent
        assertEquals(2, cipher.deleteKeyCalls)
    }

    @Test
    fun cloudSecretCloseZeroizesBuffer() {
        store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_token_12345".toCharArray())
        val secret = store.load(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID)!!
        val copy = secret.copyChars()
        assertEquals("cf_token_12345", String(copy))
        assertFalse(secret.isZeroized)
        secret.close()
        assertTrue(secret.isZeroized)
    }

    @Test
    fun emptyTokenIsRejected() {
        try {
            store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, CharArray(0))
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun nonAsciiTokenIsRejectedInsteadOfBeingTruncated() {
        try {
            store.save(CloudProvider.CLOUDFLARE, CloudTestSupport.ACCOUNT_ID, "cf_توکن_۱۲۳".toCharArray())
            throw AssertionError("expected failure")
        } catch (_: IllegalArgumentException) {
        }
        assertFalse(store.exists(CloudProvider.CLOUDFLARE))
    }

    @Test
    fun fileSecretStorageRoundtripAndRejectsUnsafeNames() {
        val dir = File(System.getProperty("java.io.tmpdir"), "lec-tokenstore-test-" + System.nanoTime())
        try {
            val fs = FileSecretStorage(dir)
            fs.write("cloudflare.bin", byteArrayOf(1, 2, 3))
            assertArrayEquals(byteArrayOf(1, 2, 3), fs.read("cloudflare.bin"))
            assertTrue(fs.list().contains("cloudflare.bin"))
            fs.delete("cloudflare.bin")
            assertNull(fs.read("cloudflare.bin"))
            try {
                fs.write("../escape.bin", byteArrayOf(1))
                throw AssertionError("expected failure")
            } catch (_: IllegalArgumentException) {
            }
            assertNull(fs.read("../escape.bin"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
