package com.lemonz.cloudminer.core

/**
 * Supabase Management API client (Blueprint §4, base `https://api.supabase.com/v1`).
 *
 * * Personal access tokens only (`sbp_fc…` = scoped, recommended; `sbp_…` = legacy
 *   full-account access — surfaced as `legacyFullAccess` and gated by the double confirm).
 * * `ref`, `organization_slug` and `region` are validated with strict regexes before
 *   they are interpolated into a URL path (no path traversal).
 * * Migration SQL is executed through `POST /projects/{ref}/database/query` (2xx only)
 *   and the deploy is gated on every row of
 *   `SELECT * FROM public.lec_storage_contract_check()` returning `ok = true` (`E-0702`).
 * * `GET /projects/{ref}/api-keys?reveal=true` returns the `service_role` key as a
 *   `CharArray`; the response body is zeroed in `finally` and the key is never held in
 *   any UI/logged field.
 */
class SupabaseApi(
    private val transport: CloudHttpTransport,
    private val sleep: (Long) -> Unit = { Thread.sleep(it) },
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    enum class TokenScope { SCOPED, LEGACY_FULL_ACCOUNT, UNKNOWN }

    data class Project(
        val ref: String,
        val name: String,
        val organizationSlug: String?,
        val region: String?,
        val status: String,
        val databaseHost: String?,
        val databaseVersion: String?,
    )

    data class ApiKeyMeta(
        val name: String,
        val type: String,
        val prefix: String?,
        val role: String?,
    )

    data class ContractCheck(
        val ok: Boolean,
        val rows: List<Pair<String, Boolean>>,
        val failedChecks: List<String>,
    )

    // ---- token scope (preflight) ----------------------------------------------------

    /**
     * Reliable Supabase-only preflight check (Blueprint §4.1): `sbp_fc…` is scoped and
     * accepted by default; `sbp_…` is legacy full-account access and needs the explicit
     * Full-Access acknowledgement. Only the first 6 characters are inspected.
     */
    fun detectTokenScope(token: CharArray): TokenScope {
        val clean = CloudCredentialSanitizer.sanitizeToken(String(token))
        if (clean.length < 4) return TokenScope.UNKNOWN
        if (!clean.startsWith("sbp_")) return TokenScope.UNKNOWN
        if (clean.length >= 6 && clean.startsWith("sbp_fc")) return TokenScope.SCOPED
        return TokenScope.LEGACY_FULL_ACCOUNT
    }

    // ---- projects -------------------------------------------------------------------

    /** `GET /projects` — also verifies the token (S-07: 401/403 → `E-0701`). */
    fun listProjects(token: CharArray): List<Project> {
        val resp = sendWithRetry("GET", "/projects", token)
        val json = parseSuccess(resp, "list projects")
        val items = (json as? JsonVal.Arr)?.items
            ?: throw CloudApiException(CloudErrorCodes.E_0706, "list projects: expected an array", resp.status)
        return items.mapNotNull { parseProject(it) }
    }

    /** `GET /projects/{ref}` — status must be `ACTIVE_HEALTHY` for a deploy target. */
    fun getProject(token: CharArray, ref: String): Project {
        validateProjectRef(ref)
        val resp = sendWithRetry("GET", "/projects/$ref", token)
        val json = parseSuccess(resp, "get project")
        return parseProject(json)
            ?: throw CloudApiException(CloudErrorCodes.E_0702, "get project: malformed project object", resp.status)
    }

    /**
     * `POST /projects` — optional dedicated project (`lec-archive-<4hex>`). `dbPass` is
     * zeroized in `finally` (and the request body bytes too).
     */
    fun createProject(
        token: CharArray,
        organizationSlug: String,
        name: String,
        dbPass: CharArray,
        regionCode: String,
    ): String {
        if (!ORG_SLUG_RE.matches(organizationSlug)) throw IllegalArgumentException("invalid organization slug")
        if (!PROJECT_NAME_RE.matches(name)) throw IllegalArgumentException("project name must match lec-archive-<4hex>")
        if (dbPass.size < 16) throw IllegalArgumentException("db_pass must be at least 16 characters")
        if (!REGION_RE.matches(regionCode)) throw IllegalArgumentException("invalid region code")
        val dbPassString = String(dbPass)
        val body = try {
            JsonVal.obj(
                "organization_slug" to JsonVal.str(organizationSlug),
                "name" to JsonVal.str(name),
                "db_pass" to JsonVal.str(dbPassString),
                "region_selection" to JsonVal.obj(
                    "type" to JsonVal.str("specific"),
                    "code" to JsonVal.str(regionCode),
                ),
            ).encode().toByteArray(Charsets.UTF_8)
        } finally {
            dbPass.fill('\u0000')
        }
        try {
            val resp = sendWithRetry("POST", "/projects", token, body, "application/json")
            val json = parseSuccess(resp, "create project")
            return ((json as? JsonVal.Obj)?.strOrNull("ref"))?.takeIf { PROJECT_REF_RE.matches(it) }
                ?: throw CloudApiException(
                    CloudErrorCodes.E_0702,
                    "create project: response did not include a valid project ref",
                    resp.status,
                )
        } finally {
            body.fill(0)
        }
    }

    /** Polls `GET /projects/{ref}` until `status == ACTIVE_HEALTHY` (bounded; retryable). */
    fun pollProjectActive(
        token: CharArray,
        ref: String,
        timeoutMs: Long = 10L * 60_000L,
        intervalMs: Long = 5_000L,
    ): Project {
        validateProjectRef(ref)
        val deadline = clock() + timeoutMs
        var polls = 0
        while (true) {
            val p = getProject(token, ref)
            if (p.status == "ACTIVE_HEALTHY") return p
            polls++
            if (clock() >= deadline || polls >= MAX_PROJECT_POLLS) {
                throw CloudApiException(
                    CloudErrorCodes.E_0706,
                    "project $ref is still ${p.status} (needs ACTIVE_HEALTHY) — retry later",
                    retryable = true,
                )
            }
            sleep(intervalMs)
        }
    }

    // ---- SQL migrations -------------------------------------------------------------

    /** `POST /projects/{ref}/database/query` — returns the result rows as [JsonVal]. */
    fun runQuery(token: CharArray, ref: String, sql: String): JsonVal? {
        validateProjectRef(ref)
        if (sql.isBlank()) throw IllegalArgumentException("SQL statement must not be blank")
        val body = JsonVal.obj(
            "query" to JsonVal.str(sql),
            "read_only" to JsonVal.bool(false),
        ).encode().toByteArray(Charsets.UTF_8)
        val resp = sendWithRetry("POST", "/projects/$ref/database/query", token, body, "application/json")
        return parseSqlResponse(resp, "database query")
    }

    /** `POST /projects/{ref}/database/query/read-only` — read-only SQL (contract checks). */
    fun runReadOnly(token: CharArray, ref: String, sql: String): JsonVal? {
        validateProjectRef(ref)
        if (sql.isBlank()) throw IllegalArgumentException("SQL statement must not be blank")
        val body = JsonVal.obj("query" to JsonVal.str(sql)).encode().toByteArray(Charsets.UTF_8)
        val resp = sendWithRetry("POST", "/projects/$ref/database/query/read-only", token, body, "application/json")
        return parseSqlResponse(resp, "database read-only query")
    }

    /**
     * Mandatory gate before "Deploy OK" (INV-7, `E-0702`): runs
     * `SELECT * FROM public.lec_storage_contract_check();` and requires every row to
     * report `ok = true` (including `schema_version_1`). Any failure throws `E-0702`
     * and the deploy stops before the monitor.
     */
    fun verifyStorageContract(token: CharArray, ref: String): ContractCheck {
        val resp = sendWithRetry(
            "POST",
            "/projects/${requireRef(ref)}/database/query",
            token,
            JsonVal.obj(
                "query" to JsonVal.str(CONTRACT_SQL),
                "read_only" to JsonVal.bool(false),
            ).encode().toByteArray(Charsets.UTF_8),
            "application/json",
        )
        val rows = parseSqlResponse(resp, "storage contract check")
        val check = verifyContractRows(rows)
        if (!check.ok) {
            val failed = check.failedChecks.joinToString(", ")
            throw CloudApiException(
                CloudErrorCodes.E_0702,
                "lec_storage_contract_check() failed: ${failed.ifBlank { "no rows returned" }}",
                resp.status,
                retryable = true,
            )
        }
        return check
    }

    /** Pure contract-row evaluation (exposed for tests and [DeployService]). */
    fun verifyContractRows(rows: JsonVal?): ContractCheck {
        val items = (rows as? JsonVal.Arr)?.items ?: emptyList()
        if (items.isEmpty()) return ContractCheck(ok = false, rows = emptyList(), failedChecks = listOf("empty_result"))
        val evaluated = ArrayList<Pair<String, Boolean>>(items.size)
        val failed = ArrayList<String>()
        for ((idx, item) in items.withIndex()) {
            val o = item as? JsonVal.Obj
            if (o == null) {
                evaluated.add("row_$idx" to false)
                failed.add("row_$idx")
                continue
            }
            val name = o.strOrNull("check_name") ?: o.strOrNull("name") ?: "row_$idx"
            val ok = (o.fieldOrNull("ok") as? JsonVal.Bool)?.value ?: false
            evaluated.add(name to ok)
            if (!ok) failed.add(name)
        }
        return ContractCheck(ok = failed.isEmpty() && evaluated.isNotEmpty(), rows = evaluated, failedChecks = failed)
    }

    // ---- API keys (service_role) ----------------------------------------------------

    /** Metadata of the project's API keys — never includes the key material. */
    fun listApiKeyMeta(token: CharArray, ref: String): List<ApiKeyMeta> {
        validateProjectRef(ref)
        val resp = sendWithRetry("GET", "/projects/$ref/api-keys", token)
        val json = parseSuccess(resp, "list api keys")
        val items = (json as? JsonVal.Arr)?.items ?: return emptyList()
        return items.mapNotNull { parseApiKeyMeta(it) }
    }

    /**
     * `GET /projects/{ref}/api-keys?reveal=true` — returns the `service_role` secret as a
     * `CharArray` (caller zeroizes). Both key shapes are recognized: legacy
     * `name="service_role"` and modern `type="secret"` with
     * `secret_jwt_template.role == "service_role"`. The response body is zeroed in
     * `finally` so the revealed key never lingers in a byte buffer.
     */
    fun fetchServiceRoleKey(token: CharArray, ref: String): CharArray {
        validateProjectRef(ref)
        val resp = sendWithRetry("GET", "/projects/$ref/api-keys?reveal=true", token)
        try {
            val json = parseSuccess(resp, "reveal api keys")
            val items = (json as? JsonVal.Arr)?.items ?: emptyList()
            for (item in items) {
                val o = item as? JsonVal.Obj ?: continue
                val name = o.strOrNull("name") ?: ""
                val type = o.strOrNull("type") ?: ""
                val templateRole = (o.fieldOrNull("secret_jwt_template") as? JsonVal.Obj)?.strOrNull("role")
                val isServiceRole = (name == "service_role" && type != "publishable") ||
                    (type == "secret" && templateRole == "service_role")
                if (!isServiceRole) continue
                val apiKey = o.strOrNull("api_key") ?: continue
                if (apiKey.isNotEmpty()) return apiKey.toCharArray()
            }
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "service_role key not returned — token needs api_gateway_keys_read (+ secret read) permission",
                resp.status,
                retryable = false,
            )
        } finally {
            resp.body.fill(0)
        }
    }

    // ---- request pipeline ---------------------------------------------------------

    private fun validateProjectRef(ref: String) {
        if (!PROJECT_REF_RE.matches(ref)) {
            throw CloudApiException(
                CloudErrorCodes.E_0701,
                "invalid Supabase project ref / " + CloudCredentialMessages.invalidProjectRef(),
                retryable = false,
            )
        }
    }

    private fun requireRef(ref: String): String {
        validateProjectRef(ref)
        return ref
    }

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
        // Strip whitespace/NBSP/newlines/invisible bidi marks and a pasted `Bearer `
        // prefix before the token reaches the Authorization header.
        val auth = token?.let { CloudCredentialSanitizer.sanitizeToken(String(it)).toCharArray() }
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

    private fun parseSuccess(resp: HttpResponse, context: String): JsonVal {
        val text = CloudApiCodec.utf8(resp.body)
        val json = CloudApiCodec.parseJsonOrNull(text)
        if (resp.status !in 200..299) {
            val raw = (json as? JsonVal.Obj)?.strOrNull("message")
                ?: (json as? JsonVal.Obj)?.strOrNull("error")
                ?: ""
            throw mapHttpError(resp.status, raw, context)
        }
        if (json == null) {
            throw CloudApiException(
                CloudErrorCodes.E_0706,
                "$context: malformed Supabase response (HTTP ${resp.status})",
                resp.status,
            )
        }
        return json
    }

    private fun parseSqlResponse(resp: HttpResponse, context: String): JsonVal? {
        val text = CloudApiCodec.utf8(resp.body)
        val json = CloudApiCodec.parseJsonOrNull(text)
        if (resp.status !in 200..299) {
            val raw = (json as? JsonVal.Obj)?.strOrNull("message")
                ?: (json as? JsonVal.Obj)?.strOrNull("error")
                ?: ""
            if (resp.status in 400..499 && resp.status != 429) {
                val already = raw.contains("already exists", ignoreCase = true)
                throw CloudApiException(
                    CloudErrorCodes.E_0702,
                    "$context: SQL failed (HTTP ${resp.status}) — ${CloudRedactor.redact(raw).take(200)}",
                    resp.status,
                    retryable = false,
                    sqlAlreadyExists = already,
                )
            }
            throw mapHttpError(resp.status, raw, context)
        }
        return json
    }

    private fun mapHttpError(status: Int, rawMessage: String, context: String): CloudApiException {
        val safe = CloudRedactor.redact(rawMessage).take(200)
        val suffix = if (safe.isNotBlank()) " — $safe" else ""
        return when (status) {
            401, 403 -> CloudApiException(
                CloudErrorCodes.E_0701,
                "$context: Supabase token invalid or missing scope (HTTP $status)$suffix",
                status,
                retryable = false,
            )
            429 -> CloudApiException(
                CloudErrorCodes.E_0706,
                "$context: Supabase rate limited (HTTP 429)$suffix",
                status,
                retryable = true,
            )
            in 500..599 -> CloudApiException(
                CloudErrorCodes.E_0706,
                "$context: Supabase temporary error (HTTP $status)$suffix",
                status,
                retryable = true,
            )
            else -> CloudApiException(
                CloudErrorCodes.E_0702,
                "$context: Supabase request failed (HTTP $status)$suffix",
                status,
                retryable = false,
            )
        }
    }

    private fun parseProject(item: JsonVal): Project? {
        val o = item as? JsonVal.Obj ?: return null
        val ref = o.strOrNull("ref") ?: return null
        if (!PROJECT_REF_RE.matches(ref)) return null
        val db = o.fieldOrNull("database") as? JsonVal.Obj
        return Project(
            ref = ref,
            name = o.strOrNull("name") ?: "",
            organizationSlug = o.strOrNull("organization_slug"),
            region = o.strOrNull("region"),
            status = o.strOrNull("status") ?: "UNKNOWN",
            databaseHost = db?.strOrNull("host"),
            databaseVersion = db?.strOrNull("version"),
        )
    }

    private fun parseApiKeyMeta(item: JsonVal): ApiKeyMeta? {
        val o = item as? JsonVal.Obj ?: return null
        val name = o.strOrNull("name") ?: return null
        val templateRole = (o.fieldOrNull("secret_jwt_template") as? JsonVal.Obj)?.strOrNull("role")
        return ApiKeyMeta(
            name = name,
            type = o.strOrNull("type") ?: "",
            prefix = o.strOrNull("prefix"),
            role = templateRole,
        )
    }

    companion object {
        const val BASE: String = "https://api.supabase.com/v1"
        const val CONTRACT_SQL: String = "SELECT * FROM public.lec_storage_contract_check();"
        const val MAX_RETRY_429: Int = 3
        const val RETRY_429_BASE_MS: Long = 2_000L
        const val MAX_RETRY_5XX: Int = 1
        const val RETRY_5XX_DELAY_MS: Long = 1_000L
        const val MAX_PROJECT_POLLS: Int = 1_000

        /** Supabase project refs are 20 lowercase alphanumeric characters. */
        val PROJECT_REF_RE = Regex("^[a-z0-9]{20}$")
        val ORG_SLUG_RE = Regex("^[a-z0-9][a-z0-9-]{0,62}$")
        val PROJECT_NAME_RE = Regex("^lec-archive-[0-9a-f]{4}$")
        val REGION_RE = Regex("^[a-z0-9-]{2,32}$")
    }
}
