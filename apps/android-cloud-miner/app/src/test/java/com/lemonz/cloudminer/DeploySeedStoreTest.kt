package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.Blake3
import com.lemonz.cloudminer.core.DeploySeedStore
import com.lemonz.cloudminer.core.InMemorySecretStorage
import com.lemonz.cloudminer.core.KeystoreSecretBox
import com.lemonz.cloudminer.core.StoredDeploySeeds
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 25C (P1-2) — encrypted per-deployment seed store. */
class DeploySeedStoreTest {
    private val cipher = FakeGcmCipher()
    private val storage = InMemorySecretStorage()
    private val store = DeploySeedStore(KeystoreSecretBox(cipher), storage)
    private val seedHex = "11".repeat(32)
    private val seeds = StoredDeploySeeds(
        nodeKeyHex = seedHex,
        validatorMasterSeedHex = "22".repeat(32),
        faucetRateSecretHex = "33".repeat(32),
        minerSecretSeedHex = "44".repeat(32),
        minerId = "0123456789abcdef",
    )

    @Test
    fun saveLoadRoundtripReturnsExactSeedsAndCiphertextIsNotPlaintext() {
        store.save(CloudTestSupport.ACCOUNT_ID, seeds)
        assertTrue(store.exists())
        val blob = storage.read(DeploySeedStore.FILE_NAME)!!
        val raw = String(blob, Charsets.ISO_8859_1)
        assertFalse(raw.contains(seedHex))
        assertFalse(raw.contains(seeds.minerSecretSeedHex!!))
        assertFalse(raw.contains("node_key="))
        assertEquals(KeystoreSecretBox.FORMAT_VERSION.toInt(), blob[0].toInt())
        assertEquals(seeds, store.load(CloudTestSupport.ACCOUNT_ID))
    }

    @Test
    fun loadWithoutSavedSeedsReturnsNull() {
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))
        assertFalse(store.exists())
    }

    @Test
    fun aadBindsToAccountSoAnotherAccountFailsClosedAndDeletesBlob() {
        assertEquals("cloud-deploy-seeds-v1|acct-1", String(DeploySeedStore.aad("acct-1")))
        store.save(CloudTestSupport.ACCOUNT_ID, seeds)
        assertNull(store.load("ffffffffffffffffffffffffffffffff"))
        assertFalse(store.exists()) // fail closed: unreadable blob dropped
    }

    @Test
    fun tamperedBlobFailsClosedAndDeletesBlob() {
        store.save(CloudTestSupport.ACCOUNT_ID, seeds)
        val blob = storage.read(DeploySeedStore.FILE_NAME)!!
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 0x5A).toByte()
        storage.write(DeploySeedStore.FILE_NAME, blob)
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))
        assertFalse(store.exists())
    }

    @Test
    fun wipeDeletesTheBlobAndIsIdempotent() {
        store.save(CloudTestSupport.ACCOUNT_ID, seeds)
        assertTrue(store.exists())
        store.wipe()
        assertFalse(store.exists())
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))
        store.wipe() // idempotent
        assertFalse(store.exists())
    }

    @Test
    fun malformedPlaintextInsideASealedBlobIsRejectedWithoutThrowing() {
        val aad = DeploySeedStore.aad(CloudTestSupport.ACCOUNT_ID)
        val bad = KeystoreSecretBox(cipher).seal("node_key=zzzz\n".toByteArray(Charsets.UTF_8), aad)
        storage.write(DeploySeedStore.FILE_NAME, bad)
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))

        val noVersion = KeystoreSecretBox(cipher).seal("node_key=$seedHex\n".toByteArray(Charsets.UTF_8), aad)
        storage.write(DeploySeedStore.FILE_NAME, noVersion)
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))

        val empty = KeystoreSecretBox(cipher).seal("v=1\n".toByteArray(Charsets.UTF_8), aad)
        storage.write(DeploySeedStore.FILE_NAME, empty)
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))
    }

    @Test
    fun partialSeedsRoundtripAndEmptyStoredObjectIsNormalisedToNull() {
        val minerOnly = StoredDeploySeeds(minerSecretSeedHex = "55".repeat(32), minerId = "0011223344556677")
        store.save(CloudTestSupport.ACCOUNT_ID, minerOnly)
        val loaded = store.load(CloudTestSupport.ACCOUNT_ID)
        assertNotNull(loaded)
        assertEquals(minerOnly, loaded)
        assertNull(loaded!!.nodeKeyHex)

        // A blob that decodes to no fields is treated as "no seeds" (null), not an empty record.
        val aad = DeploySeedStore.aad(CloudTestSupport.ACCOUNT_ID)
        val blank = KeystoreSecretBox(cipher).seal("v=1\n\n".toByteArray(Charsets.UTF_8), aad)
        storage.write(DeploySeedStore.FILE_NAME, blank)
        assertNull(store.load(CloudTestSupport.ACCOUNT_ID))
    }

    @Test
    fun saveRejectsAnEmptyRecord() {
        try {
            store.save(CloudTestSupport.ACCOUNT_ID, StoredDeploySeeds())
            throw AssertionError("expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }
        assertFalse(store.exists())
    }

    @Test
    fun seedBytesDecodesA64HexSeedAndRejectsMalformedHex() {
        val bytes = ByteArray(32) { i -> (i * 3 + 1).toByte() }
        val hex = Blake3.hex(bytes)
        assertArrayEquals(bytes, DeploySeedStore.seedBytes(hex))
        assertArrayEquals(bytes, DeploySeedStore.seedBytes(hex.uppercase()))
        assertNull(DeploySeedStore.seedBytes("zz".repeat(32)))
        assertNull(DeploySeedStore.seedBytes("ab".repeat(31)))
        assertEquals("0123456789abcdef", DeploySeedStore.hexOf("0123456789ABCDEF", DeploySeedStore.MINER_ID_BYTES))
        assertNull(DeploySeedStore.hexOf("0123456789abcde", DeploySeedStore.MINER_ID_BYTES))
    }
}
