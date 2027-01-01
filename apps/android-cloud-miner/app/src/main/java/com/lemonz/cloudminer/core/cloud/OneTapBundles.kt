package com.lemonz.cloudminer.core

import java.security.MessageDigest

/** Bundle tamper/mismatch error — always surfaces as `E-0705` and is never retryable. */
class BundleIntegrityException(message: String) : Exception("${CloudErrorCodes.E_0705}: $message")

/** One bundled module file (bytes already loaded and SHA-256 verified). */
class BundleFile(
    val partName: String,
    val path: String,
    val contentType: String,
    val bytes: ByteArray,
    val sha256: String,
)

/** Alarm-Boost add-ons for the miner target (opt-in, OPEN-D5). */
data class AlarmBoost(
    val schedule: String,
    val migrations: JsonVal?,
    val extraBindings: List<JsonVal>,
)

/** A deploy target (node or miner): main module, module files, binding template, schedule. */
data class BundleTarget(
    val mainModule: String,
    val schedule: String,
    val files: List<BundleFile>,
    val bindings: List<JsonVal>,
    val migrations: JsonVal?,
    val alarmBoost: AlarmBoost? = null,
) {
    fun moduleParts(): List<MultipartWriter.Part> = files.map { f ->
        MultipartWriter.Part(
            name = f.partName,
            filename = f.partName,
            contentType = f.contentType,
            bytes = f.bytes,
        )
    }
}

/** One SQL migration file split into individual statements by the bundle builder. */
data class MigrationBundle(
    val file: String,
    val sha256: String,
    val statements: List<String>,
)

/**
 * Parsed, SHA-256-verified one-tap bundle descriptor (`assets/one-tap/manifest.json` +
 * `node/worker.mjs`, `node/gate.wasm`, `miner/worker.mjs`; Blueprint §10.2).
 *
 * Any missing file, size mismatch or SHA-256 mismatch throws [BundleIntegrityException]
 * (`E-0705`) before a single byte is uploaded (S-08).
 */
class OneTapBundle(
    val schema: Int,
    val version: String,
    val chainId: String,
    val networkId: String,
    val genesisHash: String,
    val pvkSha256: String,
    val circuitVersion: Int,
    val compatibilityDate: String,
    val compatibilityFlags: List<String>,
    val node: BundleTarget,
    val miner: BundleTarget,
    val migrations: List<MigrationBundle>,
    val manifestSha256: String,
) {
    /** Re-hashes every bundled module file and migration statement (called before upload). */
    fun verifyIntegrity() {
        for (target in listOf(node, miner)) {
            for (f in target.files) {
                val actual = OneTapBundles.sha256Hex(f.bytes)
                if (!actual.equals(f.sha256, ignoreCase = true)) {
                    throw BundleIntegrityException("sha256 mismatch for ${f.path}")
                }
            }
        }
        for (m in migrations) {
            val joined = m.statements.joinToString("\n").toByteArray(Charsets.UTF_8)
            val actual = OneTapBundles.sha256Hex(joined)
            if (!actual.equals(m.sha256, ignoreCase = true)) {
                throw BundleIntegrityException("sha256 mismatch for migration ${m.file}")
            }
        }
    }

    /**
     * Builds the Cloudflare upload `metadata` object for [target]:
     * `main_module`, `compatibility_date`, `compatibility_flags`, `rules` (CompiledWasm
     * when a `.wasm` module is bundled), resolved `bindings`, object-shaped `migrations`
     * and `observability.enabled = false`.
     *
     * `${NAME}` placeholders are resolved from [values]; a missing value fails closed.
     * [extraPlainText] appends bindings that are only present for some choices (e.g.
     * `SUPABASE_URL`). Secret names and raw `zu…` addresses are rejected (S-09).
     */
    fun buildMetadata(
        target: BundleTarget,
        values: Map<String, String>,
        extraPlainText: Map<String, String> = emptyMap(),
        alarmBoost: Boolean = false,
        includeMigrations: Boolean = true,
    ): JsonVal {
        val resolvedBindings = ArrayList<JsonVal>()
        val presentNames = HashSet<String>()
        for (b in target.bindings) {
            val resolved = resolveBinding(b, values)
            val name = (resolved as? JsonVal.Obj)?.strOrNull("name")
            if (name != null) presentNames.add(name)
            resolvedBindings.add(resolved)
        }
        if (alarmBoost && target.alarmBoost != null) {
            for (b in target.alarmBoost.extraBindings) {
                val resolved = resolveBinding(b, values)
                val name = (resolved as? JsonVal.Obj)?.strOrNull("name")
                if (name != null && !presentNames.add(name)) continue
                resolvedBindings.add(resolved)
            }
        }
        for ((name, text) in extraPlainText) {
            if (!presentNames.add(name)) continue
            resolvedBindings.add(
                JsonVal.obj(
                    "type" to JsonVal.str("plain_text"),
                    "name" to JsonVal.str(name),
                    "text" to JsonVal.str(text),
                ),
            )
        }
        val effectiveMigrations = if (alarmBoost && target.alarmBoost?.migrations != null) {
            target.alarmBoost.migrations
        } else {
            target.migrations
        }
        val fields = LinkedHashMap<String, JsonVal>()
        fields["main_module"] = JsonVal.str(target.mainModule)
        fields["compatibility_date"] = JsonVal.str(compatibilityDate)
        fields["compatibility_flags"] = JsonVal.Arr(compatibilityFlags.map { JsonVal.str(it) })
        if (target.files.any { it.contentType == MultipartWriter.CONTENT_TYPE_WASM }) {
            fields["rules"] = JsonVal.Arr(
                listOf(
                    JsonVal.obj(
                        "type" to JsonVal.str("CompiledWasm"),
                        "globs" to JsonVal.Arr(listOf(JsonVal.str("**/*.wasm"))),
                        "fallthrough" to JsonVal.bool(true),
                    ),
                ),
            )
        }
        fields["bindings"] = JsonVal.Arr(resolvedBindings)
        if (includeMigrations && effectiveMigrations != null) {
            if (effectiveMigrations !is JsonVal.Obj) {
                throw IllegalArgumentException("migrations must be a JSON object {new_tag,new_sqlite_classes}")
            }
            fields["migrations"] = effectiveMigrations
        }
        fields["observability"] = JsonVal.obj("enabled" to JsonVal.bool(false))
        val metadata = JsonVal.Obj(fields)
        assertMetadataSafe(metadata)
        return metadata
    }

    private fun resolveBinding(binding: JsonVal, values: Map<String, String>): JsonVal {
        val o = binding as? JsonVal.Obj ?: return binding
        val type = o.strOrNull("type") ?: return binding
        if (type != "plain_text") return binding
        val text = o.strOrNull("text") ?: ""
        val replaced = PLACEHOLDER_RE.replace(text) { match ->
            val key = match.groupValues[1]
            values[key] ?: throw IllegalArgumentException("missing binding value for placeholder $key")
        }
        // Phase 23C: a caller-supplied value named after the binding itself overrides the
        // manifest's baked-in public default (e.g. BOOTSTRAP_PEERS / PEERS_REGISTRY_URL /
        // FAUCET_OPERATOR_PUBKEY on node uploads). Placeholder bindings still fail closed
        // above when their value is missing.
        val bindingName = o.strOrNull("name")
        val resolvedText = if (bindingName != null) values[bindingName] ?: replaced else replaced
        if (RAW_ADDRESS_RE.containsMatchIn(resolvedText)) {
            throw IllegalArgumentException("raw shielded address must never be placed in Worker metadata")
        }
        val copy = LinkedHashMap(o.fields)
        copy["text"] = JsonVal.str(resolvedText)
        return JsonVal.Obj(copy)
    }

    private fun assertMetadataSafe(metadata: JsonVal) {
        val bindings = (metadata.fieldOrNull("bindings") as? JsonVal.Arr)?.items ?: emptyList()
        for (b in bindings) {
            val bo = b as? JsonVal.Obj ?: continue
            val name = bo.strOrNull("name") ?: continue
            val type = bo.strOrNull("type") ?: ""
            if (name in CloudflareApi.FORBIDDEN_METADATA_BINDINGS) {
                throw IllegalArgumentException("secret $name must never appear in metadata bindings")
            }
            if (type == "secret_text") {
                throw IllegalArgumentException("secret_text bindings are not allowed in metadata")
            }
        }
        if (RAW_ADDRESS_RE.containsMatchIn(metadata.encode())) {
            throw IllegalArgumentException("raw shielded address must never be uploaded")
        }
    }

    companion object {
        val PLACEHOLDER_RE = Regex("\\$\\{([A-Z0-9_]+)\\}")
        val RAW_ADDRESS_RE = Regex("(?i)\\b(zu2|zuot|zu|zut|zud|zur|tu|tut|tud|tur)1[02-9ac-hj-np-z]{20,}")
    }
}

object OneTapBundles {
    const val MANIFEST_PATH: String = "one-tap/manifest.json"

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4])
            sb.append(HEX[v and 0x0F])
        }
        return sb.toString()
    }

    /**
     * Parses the manifest and verifies every module file (SHA-256 + size) and migration
     * statement hash. [readAsset] receives the manifest-relative path (`node/worker.mjs`).
     */
    fun parse(
        manifestJson: String,
        readAsset: (String) -> ByteArray?,
        expectedManifestSha256: String? = null,
    ): OneTapBundle {
        val manifestBytes = manifestJson.toByteArray(Charsets.UTF_8)
        val manifestSha = sha256Hex(manifestBytes)
        if (!expectedManifestSha256.isNullOrBlank() &&
            !manifestSha.equals(expectedManifestSha256.trim(), ignoreCase = true)
        ) {
            throw BundleIntegrityException("manifest sha256 mismatch")
        }
        val root = try {
            JsonVal.parse(manifestJson)
        } catch (e: Exception) {
            throw BundleIntegrityException("manifest is not valid JSON")
        }
        if (root !is JsonVal.Obj) throw BundleIntegrityException("manifest must be a JSON object")
        val schema = (root.fieldOrNull("schema") as? JsonVal.Num)?.value?.toInt() ?: 1
        if (schema != 1) throw BundleIntegrityException("unsupported manifest schema $schema")
        val version = root.strOrNull("version") ?: throw BundleIntegrityException("manifest missing version")
        val chainId = root.strOrNull("chain_id") ?: throw BundleIntegrityException("manifest missing chain_id")
        val networkId = root.strOrNull("network_id") ?: throw BundleIntegrityException("manifest missing network_id")
        val genesisHash = requireHex64(root.strOrNull("genesis_hash"), "genesis_hash")
        val pvkSha256 = requireHex64(root.strOrNull("pvk_sha256"), "pvk_sha256")
        val circuitVersion = (root.fieldOrNull("circuit_version") as? JsonVal.Num)?.value?.toInt()
            ?: throw BundleIntegrityException("manifest missing circuit_version")
        val compatibilityDate = root.strOrNull("compatibility_date")
            ?: throw BundleIntegrityException("manifest missing compatibility_date")
        val compatibilityFlags = root.fieldOrNull("compatibility_flags")
            ?.let { (it as? JsonVal.Arr)?.items?.mapNotNull { f -> (f as? JsonVal.Str)?.value } }
            ?: emptyList()

        val node = parseTarget(root.fieldOrNull("node"), readAsset, "node")
        val miner = parseTarget(root.fieldOrNull("miner"), readAsset, "miner")

        val migrations = ArrayList<MigrationBundle>()
        val migArray = (root.fieldOrNull("migrations") as? JsonVal.Arr)?.items ?: emptyList()
        for (item in migArray) {
            val o = item as? JsonVal.Obj ?: throw BundleIntegrityException("malformed migration entry")
            val file = o.strOrNull("file") ?: throw BundleIntegrityException("migration missing file")
            val sha = requireHex64(o.strOrNull("sha256"), "migration $file sha256")
            val statements = (o.fieldOrNull("statements") as? JsonVal.Arr)?.items
                ?.map { (it as? JsonVal.Str)?.value ?: throw BundleIntegrityException("migration $file has non-string statement") }
                ?: emptyList()
            if (statements.isEmpty()) throw BundleIntegrityException("migration $file has no statements")
            val joined = statements.joinToString("\n").toByteArray(Charsets.UTF_8)
            if (!sha256Hex(joined).equals(sha, ignoreCase = true)) {
                throw BundleIntegrityException("sha256 mismatch for migration $file")
            }
            migrations.add(MigrationBundle(file, sha, statements))
        }

        return OneTapBundle(
            schema = schema,
            version = version,
            chainId = chainId,
            networkId = networkId,
            genesisHash = genesisHash,
            pvkSha256 = pvkSha256,
            circuitVersion = circuitVersion,
            compatibilityDate = compatibilityDate,
            compatibilityFlags = compatibilityFlags,
            node = node,
            miner = miner,
            migrations = migrations,
            manifestSha256 = manifestSha,
        )
    }

    private fun parseTarget(value: JsonVal?, readAsset: (String) -> ByteArray?, label: String): BundleTarget {
        val o = value as? JsonVal.Obj ?: throw BundleIntegrityException("manifest missing $label target")
        val mainModule = o.strOrNull("main_module") ?: throw BundleIntegrityException("$label missing main_module")
        val schedule = o.strOrNull("schedule") ?: throw BundleIntegrityException("$label missing schedule")
        val fileItems = (o.fieldOrNull("files") as? JsonVal.Arr)?.items
            ?: throw BundleIntegrityException("$label missing files")
        if (fileItems.isEmpty()) throw BundleIntegrityException("$label has no files")
        val files = ArrayList<BundleFile>(fileItems.size)
        for (fi in fileItems) {
            val fo = fi as? JsonVal.Obj ?: throw BundleIntegrityException("$label file entry malformed")
            val path = fo.strOrNull("name") ?: throw BundleIntegrityException("$label file missing name")
            val partName = fo.strOrNull("part") ?: path.substringAfterLast('/')
            // Hardening: a manifest path can never escape the bundled `one-tap/` asset
            // directory (no traversal, no absolute/backslash path, no hidden segments).
            if (!SAFE_ASSET_PATH_RE.matches(path) || path.split('/').any { it == ".." || it == "." }) {
                throw BundleIntegrityException("unsafe bundle file path: $path")
            }
            if (!SAFE_PART_NAME_RE.matches(partName)) {
                throw BundleIntegrityException("unsafe bundle part name: $partName")
            }
            val contentType = fo.strOrNull("content_type") ?: throw BundleIntegrityException("$label file missing content_type")
            val sha = requireHex64(fo.strOrNull("sha256"), "$path sha256")
            val declaredSize = (fo.fieldOrNull("size") as? JsonVal.Num)?.value
            val bytes = readAsset(path) ?: throw BundleIntegrityException("missing bundle file $path")
            if (declaredSize != null && bytes.size.toLong() != declaredSize) {
                throw BundleIntegrityException("size mismatch for $path")
            }
            val actual = sha256Hex(bytes)
            if (!actual.equals(sha, ignoreCase = true)) {
                throw BundleIntegrityException("sha256 mismatch for $path")
            }
            if (contentType == MultipartWriter.CONTENT_TYPE_WASM && !path.endsWith(".wasm")) {
                throw BundleIntegrityException("wasm content type on non-wasm file $path")
            }
            files.add(BundleFile(partName, path, contentType, bytes, sha))
        }
        if (files.none { it.partName == mainModule }) {
            throw BundleIntegrityException("$label main_module $mainModule is not among its files")
        }
        val bindings = (o.fieldOrNull("bindings") as? JsonVal.Arr)?.items ?: emptyList()
        val migrations = o.fieldOrNull("migrations")?.takeIf { it !is JsonVal.Null }
        val boostObj = o.fieldOrNull("alarm_boost") as? JsonVal.Obj
        val alarmBoost = boostObj?.let { bo ->
            AlarmBoost(
                schedule = bo.strOrNull("schedule") ?: throw BundleIntegrityException("$label alarm_boost missing schedule"),
                migrations = bo.fieldOrNull("migrations")?.takeIf { it !is JsonVal.Null },
                extraBindings = (bo.fieldOrNull("extra_bindings") as? JsonVal.Arr)?.items ?: emptyList(),
            )
        }
        return BundleTarget(mainModule, schedule, files, bindings, migrations, alarmBoost)
    }

    private fun requireHex64(value: String?, label: String): String {
        val v = value?.trim()?.lowercase()
        if (v == null || !HEX64_RE.matches(v)) {
            throw BundleIntegrityException("$label must be a 64-hex string")
        }
        return v
    }

    private val HEX64_RE = Regex("^[0-9a-f]{64}$")
    private val SAFE_ASSET_PATH_RE = Regex("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
    private val SAFE_PART_NAME_RE = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    private val HEX = "0123456789abcdef".toCharArray()
}
