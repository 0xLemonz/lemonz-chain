package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.BundleIntegrityException
import com.lemonz.cloudminer.core.CloudErrorCodes
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.OneTapBundles
import com.lemonz.cloudminer.core.fieldOrNull
import com.lemonz.cloudminer.core.strOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OneTapBundlesTest {
    private fun expectBundleError(block: () -> Unit) {
        try {
            block()
        } catch (e: BundleIntegrityException) {
            assertTrue(e.message!!.startsWith(CloudErrorCodes.E_0705))
            return
        }
        throw AssertionError("expected BundleIntegrityException E-0705")
    }

    @Test
    fun parsesSelfConsistentFixtureAndVerifiesEveryHash() {
        val fx = CloudTestSupport.BundleFixture()
        val bundle = fx.bundle
        assertEquals("1.0.0-test", bundle.version)
        assertEquals(CloudTestSupport.GENESIS, bundle.genesisHash)
        assertEquals(CloudTestSupport.PVK, bundle.pvkSha256)
        assertEquals(3, bundle.circuitVersion)
        assertEquals(2, bundle.node.files.size)
        assertEquals("worker.mjs", bundle.node.mainModule)
        assertEquals(1, bundle.miner.files.size)
        assertEquals(1, bundle.migrations.size)
        assertEquals(2, bundle.migrations[0].statements.size)
        assertEquals(fx.manifestSha256, bundle.manifestSha256)
        bundle.verifyIntegrity()
    }

    @Test
    fun manifestShaMismatchThrowsE0705() {
        val fx = CloudTestSupport.BundleFixture()
        expectBundleError {
            OneTapBundles.parse(fx.manifestJson, { fx.assets[it] }, "0".repeat(64))
        }
    }

    @Test
    fun tamperedOrMissingModuleFileThrowsE0705() {
        val fx = CloudTestSupport.BundleFixture()
        val tampered = fx.assets.toMutableMap()
        val nodeBytes = fx.nodeWorker.copyOf()
        nodeBytes[0] = (nodeBytes[0].toInt() xor 0xFF).toByte()
        tampered["node/worker.mjs"] = nodeBytes
        expectBundleError { OneTapBundles.parse(fx.manifestJson, { tampered[it] }, fx.manifestSha256) }

        expectBundleError { OneTapBundles.parse(fx.manifestJson, { null }, fx.manifestSha256) }
    }

    @Test
    fun reVerifyAfterParsingDetectsInPlaceTamper() {
        val fx = CloudTestSupport.BundleFixture()
        val bundle = fx.bundle
        bundle.node.files[0].bytes[1] = (bundle.node.files[0].bytes[1].toInt() xor 0x01).toByte()
        expectBundleError { bundle.verifyIntegrity() }
    }

    @Test
    fun tamperedSqlStatementsThrowE0705() {
        val fx = CloudTestSupport.BundleFixture()
        val badManifest = fx.manifestJson.replace("CREATE TABLE IF NOT EXISTS public.epochs (id INT);", "DROP TABLE public.epochs;")
        expectBundleError { OneTapBundles.parse(badManifest, { fx.assets[it] }, null) }
    }

    @Test
    fun buildNodeMetadataResolvesPlaceholdersAndIncludesObjectMigrationsAndWasmRule() {
        val fx = CloudTestSupport.BundleFixture()
        val values = mapOf(
            "CHAIN_DO_NAME" to "lec-cloud-2",
            "LEC_STORAGE" to "do",
            "NODE_PUBLIC_URL" to "https://lec-node.lec-abcd.workers.dev",
            "LEASE_CEILING_RATIO" to "0.65",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "",
        )
        val metadata = fx.bundle.buildMetadata(fx.bundle.node, values, extraPlainText = mapOf("SUPABASE_URL" to "https://ref.supabase.co"))
        assertEquals("worker.mjs", metadata.strOrNull("main_module"))
        assertEquals("2026-12-01", metadata.strOrNull("compatibility_date"))
        val migrations = metadata.fieldOrNull("migrations") as JsonVal.Obj
        assertEquals("v1", migrations.strOrNull("new_tag"))
        val rules = (metadata.fieldOrNull("rules") as JsonVal.Arr).items
        assertEquals("CompiledWasm", (rules[0] as JsonVal.Obj).strOrNull("type"))
        assertEquals("https://lec-node.lec-abcd.workers.dev", CloudTestSupport.bindingText(metadata, "NODE_PUBLIC_URL"))
        assertEquals("lec-cloud-2", CloudTestSupport.bindingText(metadata, "CHAIN_DO_NAME"))
        assertEquals("do", CloudTestSupport.bindingText(metadata, "LEC_STORAGE"))
        assertEquals("https://ref.supabase.co", CloudTestSupport.bindingText(metadata, "SUPABASE_URL"))
        assertEquals(false, (metadata.fieldOrNull("observability") as JsonVal.Obj).let { (it.fieldOrNull("enabled") as JsonVal.Bool).value })
    }

    @Test
    fun buildNodeMetadataUsesBakedPeerSyncDefaultsAndAllowsBindingOverride() {
        val fx = CloudTestSupport.BundleFixture()
        val baseValues = mapOf(
            "CHAIN_DO_NAME" to "lec-cloud-2",
            "LEC_STORAGE" to "do",
            "NODE_PUBLIC_URL" to "https://lec-node.lec-abcd.workers.dev",
            "LEASE_CEILING_RATIO" to "0.65",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "https://lec-edge.lemonz-chain.workers.dev/v1/peers",
        )
        val baked = fx.bundle.buildMetadata(fx.bundle.node, baseValues)
        assertEquals("https://lec-edge.lemonz-chain.workers.dev", CloudTestSupport.bindingText(baked, "BOOTSTRAP_PEERS"))
        assertEquals(
            "16b75d8c7bac49a17bac3bdf5694545343565cf6e2631f128d3a78d6cb18726b",
            CloudTestSupport.bindingText(baked, "FAUCET_OPERATOR_PUBKEY"),
        )
        // Phase 23C: a value named after the binding overrides the baked manifest default.
        val overridden = fx.bundle.buildMetadata(
            fx.bundle.node,
            baseValues + mapOf(
                "BOOTSTRAP_PEERS" to "https://backup-node.lec-abcd.workers.dev",
                "PEERS_REGISTRY_URL" to "https://backup-node.lec-abcd.workers.dev/v1/peers",
            ),
        )
        assertEquals("https://backup-node.lec-abcd.workers.dev", CloudTestSupport.bindingText(overridden, "BOOTSTRAP_PEERS"))
        assertEquals(
            "https://backup-node.lec-abcd.workers.dev/v1/peers",
            CloudTestSupport.bindingText(overridden, "PEERS_REGISTRY_URL"),
        )
    }

    @Test
    fun buildMinerMetadataAlarmBoostAddsDoBindingAndMinerDoMigration() {
        val fx = CloudTestSupport.BundleFixture()
        val values = mapOf(
            "PAYOUT_ADDR_HASH" to "aa".repeat(32),
            "MINER_PK" to "bb".repeat(32),
            "MINER_ID" to "0123456789abcdef",
            "ALARM_BOOST" to "1",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "",
        )
        val metadata = fx.bundle.buildMetadata(fx.bundle.miner, values, alarmBoost = true)
        assertEquals("0123456789abcdef", CloudTestSupport.bindingText(metadata, "MINER_ID"))
        val migrations = metadata.fieldOrNull("migrations") as JsonVal.Obj
        assertEquals("MinerDO", ((migrations.fieldOrNull("new_sqlite_classes") as JsonVal.Arr).items[0] as JsonVal.Str).value)
        val bindingNames = (metadata.fieldOrNull("bindings") as JsonVal.Arr).items.mapNotNull {
            (it as? JsonVal.Obj)?.strOrNull("name")
        }
        assertTrue(bindingNames.contains("MINER_DO"))
        // no wasm rule for the miner target
        assertEquals(null, metadata.fieldOrNull("rules"))
    }

    @Test
    fun buildMetadataFailsClosedOnMissingValueOrRawAddressOrSecretBinding() {
        val fx = CloudTestSupport.BundleFixture()
        try {
            fx.bundle.buildMetadata(fx.bundle.node, emptyMap())
            throw AssertionError("expected failure")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("missing binding value"))
        }
        val values = mapOf(
            "PAYOUT_ADDR_HASH" to CloudTestSupport.DEVNET_ZU,
            "MINER_PK" to "bb".repeat(32),
            "MINER_ID" to "0123456789abcdef",
            "ALARM_BOOST" to "0",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "",
        )
        try {
            fx.bundle.buildMetadata(fx.bundle.miner, values)
            throw AssertionError("expected failure")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("raw shielded address"))
        }
        val nodeValues = mapOf(
            "CHAIN_DO_NAME" to "lec-cloud-2",
            "LEC_STORAGE" to "do",
            "NODE_PUBLIC_URL" to "https://lec-node.lec-abcd.workers.dev",
            "LEASE_CEILING_RATIO" to "0.65",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "",
        )
        try {
            fx.bundle.buildMetadata(fx.bundle.node, nodeValues, extraPlainText = mapOf("MINER_SECRET_SEED" to "deadbeef"))
            throw AssertionError("expected failure")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("secret"))
        }
    }

    @Test
    fun sha256HexMatchesKnownVector() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", OneTapBundles.sha256Hex(ByteArray(0)))
        assertEquals("abc".toByteArray().size, 3)
    }

    @Test
    fun includeMigrationsFalseOmitsMigrationsForIdempotentReUpload() {
        val fx = CloudTestSupport.BundleFixture()
        val values = mapOf(
            "CHAIN_DO_NAME" to "lec-cloud-2",
            "LEC_STORAGE" to "do",
            "NODE_PUBLIC_URL" to "https://lec-node.lec-abcd.workers.dev",
            "LEASE_CEILING_RATIO" to "0.65",
            "PEERS_JSON" to "[]",
            "PEERS_REGISTRY_URL" to "",
        )
        val withMigrations = fx.bundle.buildMetadata(fx.bundle.node, values)
        assertNotNull(withMigrations.fieldOrNull("migrations"))
        assertEquals("30", CloudTestSupport.bindingText(withMigrations, "SHIELDED_ONLY_HEIGHT"))
        val without = fx.bundle.buildMetadata(fx.bundle.node, values, includeMigrations = false)
        assertEquals(null, without.fieldOrNull("migrations"))
        assertNotNull(without.fieldOrNull("bindings"))
    }

    @Test
    fun manifestPathTraversalIsRejectedFailClosed() {
        val fx = CloudTestSupport.BundleFixture()
        val traversalManifest = fx.manifestJson.replace("\"node/worker.mjs\"", "\"../node/worker.mjs\"")
        assertTrue(traversalManifest != fx.manifestJson)
        expectBundleError { OneTapBundles.parse(traversalManifest, { fx.assets[it] }, null) }
    }
}
