package com.lemonz.cloudminer.core

import java.time.OffsetDateTime

/**
 * Cloudflare Workers REST client (Blueprint §3.2 / §3.3, base
 * `https://api.cloudflare.com/client/v4`).
 *
 * * Bearer API tokens only — no email/password/global-key authentication exists in code.
 * * Every response must be HTTP 2xx **and** `{success:true}`; anything else is mapped
 *   through [CloudErrorCodes] without echoing the token or raw URL back to the UI.
 * * `429` is retried with exponential backoff (2s → 4s → 8s); `5xx` once; mutations are
 *   never blindly retried on network errors.
 * * `migrations` is uploaded as a JSON **object** `{new_tag, new_sqlite_classes}` (never
 *   an array) — an array/old_tag mistake is rejected locally and mapped from 412/10079.
 * * Secrets (NODE_KEY, MINER_SECRET_SEED, SUPABASE_SERVICE_ROLE_KEY) go ONLY through
 *   `PATCH …/secrets-bulk` with `type: "secret_text"`; upload metadata is guarded
 *   against secret bindings and raw `zu…` payout addresses (S-09).
 */
class CloudflareApi(
    private val transport: CloudHttpTransport,
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    data class TokenVerification(
        val id: String,
        val status: String,
        val expiresOn: String?,
        val expiresSoon: Boolean,
    )

    data class Account(val id: String, val name: String)

    data class UploadResult(val id: String, val etag: String?)

    private data class Envelope(val status: Int, val result: JsonVal?, val raw: JsonVal)

    // ---- public API ---------------------------------------------------------------

    /** `GET /user/tokens/verify` — only `status == "active"` is accepted (S-07). */
    fun verifyToken(token: CharArray): TokenVerification {
        val env = readEnvelope(sendWithRetry("GET", "/user/tokens/verify", token), "verify token")
        val result = env.result as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0701, "verify token: empty result", env.status)
        val id = result.strOrNull("id") ?: ""
        val status = result.strOrNull("status") ?: "unknown"
        val expiresOn = result.strOrNull("expires_on")
        if (status != "active") {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "Cloudflare token status is $status (must be active)",
                env.status,
                retryable = false,
            )
        }
        return TokenVerification(id, status, expiresOn, parseExpirySoon(expiresOn))
    }

    /** `GET /accounts?per_page=5`. A 403 surfaces `accountIdRequired` (manual Account ID path). */
    fun listAccounts(token: CharArray): List<Account> {
        val resp = sendWithRetry("GET", "/accounts?per_page=$PER_PAGE_ACCOUNTS", token)
        val env = readEnvelope(resp, "list accounts", accountIdHint = true)
        val items = (env.result as? JsonVal.Arr)?.items ?: emptyList()
        return items.mapNotNull { item ->
            val id = (item as? JsonVal.Obj)?.strOrNull("id") ?: return@mapNotNull null
            if (!ACCOUNT_ID_RE.matches(id)) return@mapNotNull null
            Account(id, (item as? JsonVal.Obj)?.strOrNull("name") ?: "")
        }
    }

    /** `GET /accounts/{account_id}` — validates a manually entered 32-hex Account ID. */
    fun getAccount(token: CharArray, accountId: String): Account {
        validateAccountId(accountId)
        val env = readEnvelope(sendWithRetry("GET", "/accounts/$accountId", token), "get account")
        val r = env.result as? JsonVal.Obj
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "get account: empty result", env.status)
        return Account(r.strOrNull("id") ?: accountId, r.strOrNull("name") ?: "")
    }

    /** `GET /accounts/{account_id}/workers/subdomain` — null when the subdomain does not exist yet. */
    fun getSubdomain(token: CharArray, accountId: String): String? {
        validateAccountId(accountId)
        val resp = sendWithRetry("GET", "/accounts/$accountId/workers/subdomain", token)
        if (resp.status == 404) return null
        val env = readEnvelope(resp, "get subdomain")
        val result = env.result
        if (result == null || result is JsonVal.Null) return null
        val sub = (result as? JsonVal.Obj)?.strOrNull("subdomain") ?: return null
        return sub.takeIf { it.isNotBlank() }
    }

    /** `PUT /accounts/{account_id}/workers/subdomain` — returns the created subdomain. */
    fun createSubdomain(token: CharArray, accountId: String, subdomain: String): String {
        validateAccountId(accountId)
        if (!SUBDOMAIN_RE.matches(subdomain)) {
            throw CloudApiException(CloudErrorCodes.E_0706, "invalid workers.dev subdomain name", retryable = false)
        }
        val body = JsonVal.obj("subdomain" to JsonVal.str(subdomain)).encode().toByteArray(Charsets.UTF_8)
        val resp = sendWithRetry("PUT", "/accounts/$accountId/workers/subdomain", token, body, "application/json")
        val env = readEnvelope(resp, "create subdomain")
        val created = (env.result as? JsonVal.Obj)?.strOrNull("subdomain")
        return if (!created.isNullOrBlank()) created else subdomain
    }

    /**
     * `PUT /accounts/{account_id}/workers/scripts/{script_name}` — multipart upload with a
     * `metadata` JSON part followed by the module parts (`worker.mjs`, `gate.wasm`).
     */
    fun uploadWorker(
        token: CharArray,
        accountId: String,
        scriptName: String,
        metadata: JsonVal,
        modules: List<MultipartWriter.Part>,
    ): UploadResult {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        validateMetadataSafety(metadata)
        if (modules.isEmpty()) throw IllegalArgumentException("at least one module part is required")
        val parts = ArrayList<MultipartWriter.Part>(modules.size + 1)
        parts.add(
            MultipartWriter.Part(
                name = "metadata",
                filename = null,
                contentType = MultipartWriter.CONTENT_TYPE_JSON,
                bytes = metadata.encode().toByteArray(Charsets.UTF_8),
            ),
        )
        parts.addAll(modules)
        val encoded = MultipartWriter.encode(parts)
        val resp = sendWithRetry(
            "PUT",
            "/accounts/$accountId/workers/scripts/$scriptName",
            token,
            encoded.body,
            encoded.contentType,
        )
        val env = readEnvelope(resp, "upload $scriptName")
        return parseUpload(env, scriptName)
    }

    /** `PUT …/workers/scripts/{script_name}/content` — code-only update (no bindings/secrets). */
    fun updateContent(
        token: CharArray,
        accountId: String,
        scriptName: String,
        modules: List<MultipartWriter.Part>,
    ): UploadResult {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        if (modules.isEmpty()) throw IllegalArgumentException("at least one module part is required")
        val encoded = MultipartWriter.encode(modules)
        val resp = sendWithRetry(
            "PUT",
            "/accounts/$accountId/workers/scripts/$scriptName/content",
            token,
            encoded.body,
            encoded.contentType,
        )
        val env = readEnvelope(resp, "update content $scriptName")
        return parseUpload(env, scriptName)
    }

    /**
     * `PATCH …/workers/scripts/{script_name}/secrets-bulk` — the only path for secrets;
     * every value is sent as `type: "secret_text"`.
     */
    fun patchSecretsBulk(
        token: CharArray,
        accountId: String,
        scriptName: String,
        secrets: Map<String, String>,
    ) {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        if (secrets.isEmpty()) throw IllegalArgumentException("at least one secret is required")
        val secretFields = LinkedHashMap<String, JsonVal>()
        for ((name, value) in secrets) {
            if (!SECRET_NAME_RE.matches(name)) throw IllegalArgumentException("invalid secret name: $name")
            secretFields[name] = JsonVal.obj(
                "name" to JsonVal.str(name),
                "text" to JsonVal.str(value),
                "type" to JsonVal.str("secret_text"),
            )
        }
        val bodyJson = JsonVal.obj(
            "secrets" to JsonVal.Obj(secretFields),
            "version_tags" to JsonVal.obj(),
        ).encode()
        val body = bodyJson.toByteArray(Charsets.UTF_8)
        try {
            val resp = sendWithRetry(
                "PATCH",
                "/accounts/$accountId/workers/scripts/$scriptName/secrets-bulk",
                token,
                body,
                "application/json",
            )
            readEnvelope(resp, "patch secrets $scriptName")
        } finally {
            body.fill(0)
        }
    }

    /** `POST …/workers/scripts/{script_name}/subdomain` — enables workers.dev routing. */
    fun enableSubdomain(
        token: CharArray,
        accountId: String,
        scriptName: String,
        enabled: Boolean = true,
    ) {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        val body = JsonVal.obj(
            "enabled" to JsonVal.bool(enabled),
            "previews_enabled" to JsonVal.bool(false),
        ).encode().toByteArray(Charsets.UTF_8)
        val resp = sendWithRetry(
            "POST",
            "/accounts/$accountId/workers/scripts/$scriptName/subdomain",
            token,
            body,
            "application/json",
        )
        readEnvelope(resp, "enable subdomain $scriptName")
    }

    /** `PUT …/workers/scripts/{script_name}/schedules` — an array of `{"cron":"…"}` or `[]`. */
    fun putSchedules(token: CharArray, accountId: String, scriptName: String, crons: List<String>) {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        for (cron in crons) {
            if (!isValidCron(cron)) throw IllegalArgumentException("invalid cron expression: $cron")
        }
        val body = JsonVal.Arr(crons.map { JsonVal.obj("cron" to JsonVal.str(it)) })
            .encode()
            .toByteArray(Charsets.UTF_8)
        val resp = sendWithRetry(
            "PUT",
            "/accounts/$accountId/workers/scripts/$scriptName/schedules",
            token,
            body,
            "application/json",
        )
        readEnvelope(resp, "put schedules $scriptName")
    }

    /** `GET …/workers/scripts/{script_name}/schedules` — active cron expressions. */
    fun getSchedules(token: CharArray, accountId: String, scriptName: String): List<String> {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        val resp = sendWithRetry("GET", "/accounts/$accountId/workers/scripts/$scriptName/schedules", token)
        val env = readEnvelope(resp, "get schedules $scriptName")
        val items = (env.result as? JsonVal.Arr)?.items ?: emptyList()
        return items.mapNotNull { (it as? JsonVal.Obj)?.strOrNull("cron") }
    }

    /** `DELETE …/workers/scripts/{script_name}` — idempotent (404 counts as deleted). */
    fun deleteScript(token: CharArray, accountId: String, scriptName: String) {
        validateAccountId(accountId)
        validateScriptName(scriptName)
        val resp = sendWithRetry("DELETE", "/accounts/$accountId/workers/scripts/$scriptName", token)
        if (resp.status == 404) return
        readEnvelope(resp, "delete $scriptName")
    }

    /** `GET …/workers/scripts` — names of existing scripts on the account. */
    fun listScripts(token: CharArray, accountId: String): List<String> {
        validateAccountId(accountId)
        val resp = sendWithRetry("GET", "/accounts/$accountId/workers/scripts", token)
        val env = readEnvelope(resp, "list scripts")
        val items = (env.result as? JsonVal.Arr)?.items ?: return emptyList()
        return items.mapNotNull { item ->
            val o = item as? JsonVal.Obj ?: return@mapNotNull null
            o.strOrNull("id") ?: o.strOrNull("tag")
        }
    }

    // ---- validation helpers (public for tests + DeployService) ---------------------

    fun validateAccountId(accountId: String) {
        if (!ACCOUNT_ID_RE.matches(accountId)) {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "Account ID must be 32 lowercase hex characters",
                retryable = false,
            )
        }
    }

    fun validateScriptName(scriptName: String) {
        if (!SCRIPT_NAME_RE.matches(scriptName)) {
            throw IllegalArgumentException("invalid worker script name")
        }
    }

    /**
     * Local guard before any upload: migrations must be an object, no secret bindings or
     * secret_text entries in metadata, and no raw `zu…` shielded address in any value.
     */
    fun validateMetadataSafety(metadata: JsonVal) {
        val obj = metadata as? JsonVal.Obj
            ?: throw IllegalArgumentException("metadata must be a JSON object")
        val migrations = obj.fieldOrNull("migrations")
        if (migrations != null && migrations !is JsonVal.Obj) {
            throw IllegalArgumentException("metadata.migrations must be an object {new_tag,new_sqlite_classes}, not an array")
        }
        val bindings = (obj.fieldOrNull("bindings") as? JsonVal.Arr)?.items ?: emptyList()
        for (b in bindings) {
            val bo = b as? JsonVal.Obj ?: continue
            val name = bo.strOrNull("name") ?: continue
            val type = bo.strOrNull("type") ?: ""
            if (name in FORBIDDEN_METADATA_BINDINGS) {
                throw IllegalArgumentException(
                    "secret $name must be injected via secrets-bulk secret_text, never metadata bindings",
                )
            }
            if (type == "secret_text") {
                throw IllegalArgumentException("secret_text bindings are not allowed in upload metadata")
            }
        }
        val encoded = metadata.encode()
        if (RAW_ADDRESS_RE.containsMatchIn(encoded)) {
            throw IllegalArgumentException("raw shielded payout address must never be uploaded to Cloudflare")
        }
    }

    // ---- request pipeline ---------------------------------------------------------

    private fun send(
        method: String,
        path: String,
        token: CharArray?,
        body: ByteArray? = null,
        contentType: String? = null,
    ): HttpResponse {
        val url = if (path.startsWith("https://")) path else BASE + path
        val headers = LinkedHashMap<String, String>()
        headers["Accept"] = "application/json"
        if (contentType != null) headers["Content-Type"] = contentType
        // Disposable copy: CloudApiTransport zeroizes the array in finally.
        val auth = token?.copyOf()
        try {
            return transport.execute(method, url, headers, body, auth)
        } finally {
            auth?.fill('\u0000')
        }
    }

    private fun sendWithRetry(
        method: String,
        path: String,
        token: CharArray?,
        body: ByteArray? = null,
        contentType: String? = null,
    ): HttpResponse {
        var retries429 = 0
        var retries5xx = 0
        while (true) {
            val resp = send(method, path, token, body, contentType)
            if (resp.status == 429 && retries429 < MAX_RETRY_429) {
                sleep(RETRY_429_BASE_MS shl retries429)
                retries429++
                continue
            }
            if (resp.status in 500..599 && retries5xx < MAX_RETRY_5XX) {
                sleep(RETRY_5XX_DELAY_MS)
                retries5xx++
                continue
            }
            return resp
        }
    }

    private fun readEnvelope(resp: HttpResponse, context: String, accountIdHint: Boolean = false): Envelope {
        val text = CloudApiCodec.utf8(resp.body)
        val json = CloudApiCodec.parseJsonOrNull(text)
        if (resp.status !in 200..299) {
            val err = firstError(json)
            throw mapHttpError(resp.status, err?.first, err?.second, context, accountIdHint)
        }
        if (json !is JsonVal.Obj) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "$context: malformed Cloudflare response (HTTP ${resp.status})",
                resp.status,
                retryable = false,
            )
        }
        val success = (json.fieldOrNull("success") as? JsonVal.Bool)?.value
        if (success != true) {
            val err = firstError(json)
            throw mapHttpError(resp.status, err?.first, err?.second, context, accountIdHint)
        }
        return Envelope(resp.status, json.fieldOrNull("result"), json)
    }

    private fun firstError(json: JsonVal?): Pair<Int?, String?>? {
        val errors = (json?.fieldOrNull("errors") as? JsonVal.Arr)?.items ?: return null
        val first = errors.firstOrNull() as? JsonVal.Obj ?: return null
        val code = (first.fieldOrNull("code") as? JsonVal.Num)?.value?.toInt()
        val message = first.strOrNull("message")
        return code to message
    }

    private fun mapHttpError(
        status: Int,
        apiCode: Int?,
        rawMessage: String?,
        context: String,
        accountIdHint: Boolean,
    ): CloudApiException {
        val safe = CloudRedactor.redact(rawMessage ?: "").take(200)
        val suffix = if (safe.isNotBlank()) " — $safe" else ""
        return when {
            status == 403 ->
                CloudApiException(
                    CloudErrorCodes.E_0701,
                    "$context: Cloudflare token is missing permission (HTTP 403)$suffix. " +
                        "Add Account Settings: Read + Workers Scripts: Edit, or enter the Account ID manually.",
                    status,
                    retryable = false,
                    accountIdRequired = accountIdHint,
                )
            status == 401 || apiCode == 10000 ->
                CloudApiException(
                    CloudErrorCodes.E_0701,
                    "$context: Cloudflare token invalid or expired (HTTP ${if (status == 0) 401 else status})$suffix",
                    status,
                    retryable = false,
                )
            status == 412 || apiCode == 10079 ->
                CloudApiException(
                    CloudErrorCodes.E_0702,
                    "$context: invalid migrations old_tag (HTTP 412 / 10079)$suffix. " +
                        "Redeploy needs old_tag equal to the current tag, or omit it on first upload.",
                    status,
                    retryable = false,
                )
            status == 429 ->
                CloudApiException(
                    CloudErrorCodes.E_0706,
                    "$context: Cloudflare rate limited the change (HTTP 429)$suffix",
                    status,
                    retryable = true,
                )
            status in 500..599 ->
                CloudApiException(
                    CloudErrorCodes.E_0706,
                    "$context: Cloudflare temporary error (HTTP $status)$suffix",
                    status,
                    retryable = true,
                )
            else ->
                CloudApiException(
                    CloudErrorCodes.E_0706,
                    "$context: Cloudflare API error (HTTP $status)$suffix",
                    status,
                    retryable = false,
                )
        }
    }

    private fun parseUpload(env: Envelope, scriptName: String): UploadResult {
        val r = env.result as? JsonVal.Obj
        val id = r?.strOrNull("id") ?: scriptName
        val etag = r?.strOrNull("etag")
        return UploadResult(id, etag)
    }

    private fun parseExpirySoon(expiresOn: String?): Boolean {
        if (expiresOn.isNullOrBlank()) return false
        return try {
            val t = OffsetDateTime.parse(expiresOn).toInstant().toEpochMilli()
            t - clock() < EXPIRY_WARN_MS
        } catch (_: Exception) {
            false
        }
    }

    private fun isValidCron(expr: String): Boolean {
        val parts = expr.trim().split(Regex("\\s+"))
        if (parts.size != 5) return false
        return parts.all { p ->
            p.isNotEmpty() && p.all { c -> c.isLetterOrDigit() || c == '*' || c == '/' || c == ',' || c == '-' }
        }
    }

    companion object {
        const val BASE: String = "https://api.cloudflare.com/client/v4"
        const val PER_PAGE_ACCOUNTS: Int = 5
        const val MAX_RETRY_429: Int = 3
        const val RETRY_429_BASE_MS: Long = 2_000L
        const val MAX_RETRY_5XX: Int = 1
        const val RETRY_5XX_DELAY_MS: Long = 1_000L
        const val EXPIRY_WARN_MS: Long = 30L * 86_400_000L

        const val SCRIPT_NODE: String = "lec-node"
        const val SCRIPT_MINER: String = "lec-cloud-miner"

        val ACCOUNT_ID_RE = Regex("^[0-9a-f]{32}$")
        val SCRIPT_NAME_RE = Regex("^[a-z0-9_][a-z0-9-_]{0,62}$")
        val SUBDOMAIN_RE = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        val SECRET_NAME_RE = Regex("^[A-Z][A-Z0-9_]{0,63}$")
        val RAW_ADDRESS_RE = Regex("(?i)\\b(zu|zut|zud|zur|tu|tut|tud|tur)1[02-9ac-hj-np-z]{20,}")

        val FORBIDDEN_METADATA_BINDINGS: Set<String> = setOf(
            "NODE_KEY",
            "NODE_SIGNING_KEY",
            "MINER_SECRET_SEED",
            "SUPABASE_SERVICE_ROLE_KEY",
            "CF_ANALYTICS_TOKEN",
        )
    }
}
