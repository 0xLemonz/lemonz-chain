package com.lemonz.cloudminer.core

import java.io.File

/**
 * Tiny file abstraction for ciphertext blobs so [TokenStore] is JVM-testable.
 * Production uses [FileSecretStorage] on `noBackupFilesDir/cloud-creds` (app-private,
 * excluded from backups by `allowBackup=false` + `data_extraction_rules`).
 */
interface SecretStorage {
    fun write(name: String, bytes: ByteArray)
    fun read(name: String): ByteArray?
    fun delete(name: String)
    fun list(): List<String>
}

class FileSecretStorage(private val dir: File) : SecretStorage {
    override fun write(name: String, bytes: ByteArray) {
        require(SAFE_NAME.matches(name)) { "invalid storage name" }
        if (!dir.exists()) dir.mkdirs()
        val target = File(dir, name)
        val tmp = File(dir, "$name.tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            target.writeBytes(bytes)
            tmp.delete()
        }
    }

    override fun read(name: String): ByteArray? {
        if (!SAFE_NAME.matches(name)) return null
        val f = File(dir, name)
        return if (f.isFile) f.readBytes() else null
    }

    override fun delete(name: String) {
        if (!SAFE_NAME.matches(name)) return
        val f = File(dir, name)
        if (f.exists()) f.delete()
    }

    override fun list(): List<String> =
        dir.listFiles()?.filter { it.isFile }?.map { it.name } ?: emptyList()

    companion object {
        val SAFE_NAME = Regex("^[a-z0-9_.-]{1,64}$")
    }
}

class InMemorySecretStorage : SecretStorage {
    val blobs: MutableMap<String, ByteArray> = LinkedHashMap()
    var writeCount: Int = 0
        private set

    override fun write(name: String, bytes: ByteArray) {
        blobs[name] = bytes.copyOf()
        writeCount++
    }

    override fun read(name: String): ByteArray? = blobs[name]?.copyOf()

    override fun delete(name: String) {
        blobs.remove(name)
    }

    override fun list(): List<String> = blobs.keys.toList()
}

/**
 * Encrypted credential store (S-02 / S-05 / S-06):
 *
 * * ciphertext files live at `cloud-creds/<provider>.bin` (via [SecretStorage]);
 * * AAD binds each credential to `cloud-cred-v1|<provider>|<accountId>`;
 * * `save` converts the `CharArray` token to bytes, encrypts, and zeroizes the temporary
 *   byte buffer in `finally`;
 * * `load` returns a closeable [CloudSecret] (zeroized on `close()`), and wipes an
 *   unreadable/tampered file fail-closed;
 * * `wipeDeployToken()` deletes every ciphertext file instantly — the monitor keeps
 *   running token-free; `wipeAll()` additionally deletes the Keystore alias and is
 *   idempotent (S-06).
 */
class TokenStore(
    private val box: KeystoreSecretBox,
    private val storage: SecretStorage,
) {
    fun save(provider: CloudProvider, accountId: String, token: CharArray) {
        if (token.isEmpty()) throw IllegalArgumentException("token must not be empty")
        // Tokens are ASCII (Cloudflare cf_… / Supabase sbp_…). Rejecting anything outside
        // printable ASCII prevents the 8-bit truncation in charsToBytes() from silently
        // storing a corrupted token.
        if (token.any { it.code < 0x21 || it.code > 0x7E }) {
            throw IllegalArgumentException("token must be printable ASCII")
        }
        val plain = charsToBytes(token)
        try {
            val blob = box.seal(plain, KeystoreSecretBox.aad(provider, accountId))
            try {
                storage.write(fileName(provider), blob)
            } finally {
                blob.fill(0)
            }
        } finally {
            plain.fill(0)
        }
    }

    fun load(provider: CloudProvider, accountId: String): CloudSecret? {
        val blob = storage.read(fileName(provider)) ?: return null
        try {
            val plain = try {
                box.open(blob, KeystoreSecretBox.aad(provider, accountId))
            } catch (e: SecretBoxException) {
                // Tampered or undecryptable credential: fail closed and remove it.
                storage.delete(fileName(provider))
                return null
            }
            try {
                return CloudSecret(bytesToChars(plain))
            } finally {
                plain.fill(0)
            }
        } finally {
            blob.fill(0)
        }
    }

    /** True when a ciphertext blob exists for the provider (does not decrypt). */
    fun exists(provider: CloudProvider): Boolean = storage.list().contains(fileName(provider))

    /** True when any deploy token ciphertext remains on disk. */
    fun hasDeployToken(): Boolean = storage.list().any { it.endsWith(SUFFIX) && it !== KEY_MARKER }

    /** Wipes every deploy token ciphertext; idempotent. Monitor continues token-free. */
    fun wipeDeployToken() {
        for (name in storage.list()) {
            if (name.endsWith(SUFFIX)) storage.delete(name)
        }
    }

    /** Atomic wipe: ciphertext files first, then the Keystore alias, then memory state. */
    fun wipeAll() {
        wipeDeployToken()
        box.deleteKey()
    }

    fun securityLabel(): String = box.securityLabel()

    private fun fileName(provider: CloudProvider): String = "${provider.wire}$SUFFIX"

    private fun charsToBytes(chars: CharArray): ByteArray {
        val out = ByteArray(chars.size)
        for (i in chars.indices) out[i] = (chars[i].code and 0xFF).toByte()
        return out
    }

    private fun bytesToChars(bytes: ByteArray): CharArray {
        val out = CharArray(bytes.size)
        for (i in bytes.indices) out[i] = (bytes[i].toInt() and 0xFF).toChar()
        return out
    }

    companion object {
        const val SUFFIX: String = ".bin"
        const val DIR_NAME: String = "cloud-creds"
        const val KEY_MARKER: String = ".key"
    }
}
