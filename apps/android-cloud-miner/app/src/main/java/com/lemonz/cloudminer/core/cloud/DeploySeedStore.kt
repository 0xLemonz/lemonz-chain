package com.lemonz.cloudminer.core

/**
 * Phase 25C (P1-2) — encrypted per-deployment seed store.
 *
 * "Rerun deploy" / resume-after-kill must be idempotent: before this store existed the
 * seeds (`NODE_KEY`, `NODE_SIGNING_KEY`, `BOOTSTRAP_VALIDATOR_MASTER_SEED`,
 * `FAUCET_RATE_SECRET`, `MINER_SECRET_SEED`, `MINER_ID`) only lived in the in-memory
 * [DeployContext] of one run, so every rerun generated brand-new random values and
 * rotated every Worker key (new `node_id`, new validator keys, reset faucet HMAC buckets).
 *
 * The seeds are derived material, so they are persisted the same way as the deploy token:
 * sealed with [KeystoreSecretBox] (AES-256-GCM, AndroidKeyStore key, StrongBox → TEE
 * fallback) into `deploy-seeds/<name>` on app-private `noBackupFilesDir`, never in
 * plaintext, never logged. The AAD binds the blob to `cloud-deploy-seeds-v1|<accountId>`:
 * a different Cloudflare account (or a tampered blob) fails authentication and is deleted
 * fail-closed, after which fresh seeds are generated for that deployment.
 *
 * The stored values are the exact 64-hex secret strings (`Blake3.hex(seed)`) that are
 * uploaded as `secret_text`, plus the 16-hex `MINER_ID` — never the raw token.
 */
data class StoredDeploySeeds(
    val nodeKeyHex: String? = null,
    val validatorMasterSeedHex: String? = null,
    val faucetRateSecretHex: String? = null,
    val minerSecretSeedHex: String? = null,
    val minerId: String? = null,
) {
    fun isEmpty(): Boolean =
        nodeKeyHex == null && validatorMasterSeedHex == null && faucetRateSecretHex == null &&
            minerSecretSeedHex == null && minerId == null
}

class DeploySeedStore(
    private val box: KeystoreSecretBox,
    private val storage: SecretStorage,
) {
    /** Returns the persisted seeds for [accountId], or null when none exist / unreadable. */
    fun load(accountId: String): StoredDeploySeeds? {
        val blob = storage.read(FILE_NAME) ?: return null
        try {
            val plain = try {
                box.open(blob, aad(accountId))
            } catch (_: SecretBoxException) {
                // Tampered or bound to another account: fail closed and drop it.
                storage.delete(FILE_NAME)
                return null
            }
            try {
                return decode(String(plain, Charsets.UTF_8))
            } finally {
                plain.fill(0)
            }
        } finally {
            blob.fill(0)
        }
    }

    /** Seals and writes [seeds] for [accountId] (never plaintext on disk). */
    fun save(accountId: String, seeds: StoredDeploySeeds) {
        if (seeds.isEmpty()) throw IllegalArgumentException("deploy seeds must not be empty")
        val plain = encode(seeds).toByteArray(Charsets.UTF_8)
        try {
            val blob = box.seal(plain, aad(accountId))
            try {
                storage.write(FILE_NAME, blob)
            } finally {
                blob.fill(0)
            }
        } finally {
            plain.fill(0)
        }
    }

    /** Deletes the persisted seed blob (explicit "Revoke & Wipe" reset). Idempotent. */
    fun wipe() {
        storage.delete(FILE_NAME)
    }

    fun exists(): Boolean = storage.list().contains(FILE_NAME)

    private fun encode(s: StoredDeploySeeds): String {
        val sb = StringBuilder()
        sb.append("v=1\n")
        s.nodeKeyHex?.let { sb.append("node_key=").append(it).append('\n') }
        s.validatorMasterSeedHex?.let { sb.append("validator_master_seed=").append(it).append('\n') }
        s.faucetRateSecretHex?.let { sb.append("faucet_rate_secret=").append(it).append('\n') }
        s.minerSecretSeedHex?.let { sb.append("miner_secret_seed=").append(it).append('\n') }
        s.minerId?.let { sb.append("miner_id=").append(it).append('\n') }
        return sb.toString()
    }

    private fun decode(text: String): StoredDeploySeeds? {
        var version = false
        var nodeKey: String? = null
        var validator: String? = null
        var faucet: String? = null
        var minerSeed: String? = null
        var minerId: String? = null
        for (rawLine in text.split('\n')) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val eq = line.indexOf('=')
            if (eq <= 0) return null
            val key = line.substring(0, eq)
            val value = line.substring(eq + 1)
            when (key) {
                "v" -> version = value == "1"
                "node_key" -> nodeKey = hexOf(value, SEED_BYTES) ?: return null
                "validator_master_seed" -> validator = hexOf(value, SEED_BYTES) ?: return null
                "faucet_rate_secret" -> faucet = hexOf(value, SEED_BYTES) ?: return null
                "miner_secret_seed" -> minerSeed = hexOf(value, SEED_BYTES) ?: return null
                "miner_id" -> minerId = hexOf(value, MINER_ID_BYTES) ?: return null
                else -> return null
            }
        }
        if (!version) return null
        val out = StoredDeploySeeds(nodeKey, validator, faucet, minerSeed, minerId)
        return if (out.isEmpty()) null else out
    }

    companion object {
        const val FILE_NAME: String = "deploy-seeds.bin"
        const val DIR_NAME: String = "cloud-deploy-seeds"
        const val SEED_BYTES: Int = 32
        const val MINER_ID_BYTES: Int = 8

        /** Canonical AAD for the deployment seeds of one Cloudflare account. */
        fun aad(accountId: String): ByteArray =
            "cloud-deploy-seeds-v1|$accountId".toByteArray(Charsets.UTF_8)

        /** Returns [hex] lower-cased when it is exactly `bytes` bytes of hex, else null. */
        fun hexOf(hex: String, bytes: Int): String? {
            if (hex.length != bytes * 2) return null
            for (c in hex) {
                val ok = (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F')
                if (!ok) return null
            }
            return hex.lowercase()
        }

        /** Decodes a 64-hex seed into 32 bytes, or null when malformed. */
        fun seedBytes(hex: String): ByteArray? {
            val norm = hexOf(hex, SEED_BYTES) ?: return null
            val out = ByteArray(SEED_BYTES)
            for (i in out.indices) {
                out[i] = ((norm[i * 2].digitToInt(16) shl 4) or norm[i * 2 + 1].digitToInt(16)).toByte()
            }
            return out
        }
    }
}
