package com.lemonz.cloudminer.core

import java.net.URI
import java.util.Locale

/**
 * BYOC (bring-your-own Cloud-LEC) node URL validation — port of the web
 * `validateByocNodeUrl` (`apps/web/packages/core/src/trust.ts`).
 *
 * Rules:
 *   - `https://host[:port][/base]`            -> ok, kind `https`
 *   - `http://127.0.0.1…` / `localhost` / `[::1]` -> ok, kind `loopback` (dev only)
 *   - any other `http://`                     -> rejected `insecure` (never plaintext to a remote node)
 *   - credentials in the URL                  -> rejected `invalid`
 *   - empty / unparsable                      -> rejected `empty` / `invalid`
 *
 * A normalized URL has trailing slashes removed. The pinned transport only ever connects
 * over TLS; a `loopback` result is accepted only by the dev/loopback route, never for
 * remote traffic.
 */
sealed class ByocNodeValidation {
    data class Ok(val kind: String, val normalized: String) : ByocNodeValidation()
    data class Rejected(val reason: String) : ByocNodeValidation()
}

object NodeUrlPolicy {
    const val KIND_HTTPS = "https"
    const val KIND_LOOPBACK = "loopback"

    fun validateByocNodeUrl(raw: String?): ByocNodeValidation {
        val value = (raw ?: "").trim()
        if (value.isEmpty()) return ByocNodeValidation.Rejected("empty")
        val u = try {
            URI(value)
        } catch (_: Exception) {
            return ByocNodeValidation.Rejected("invalid")
        }
        val scheme = u.scheme?.lowercase(Locale.US) ?: return ByocNodeValidation.Rejected("invalid")
        if (u.rawUserInfo != null) return ByocNodeValidation.Rejected("invalid")
        if (scheme == "https") {
            if (u.host.isNullOrEmpty()) return ByocNodeValidation.Rejected("invalid")
            return ByocNodeValidation.Ok(KIND_HTTPS, value.trimEnd('/'))
        }
        if (scheme == "http") {
            if (!EdgeHeaders.isLoopbackUrl(value)) return ByocNodeValidation.Rejected("insecure")
            return ByocNodeValidation.Ok(KIND_LOOPBACK, value.trimEnd('/'))
        }
        return ByocNodeValidation.Rejected("insecure")
    }

    /** True only when [raw] is a BYOC node this pinned-TLS client may contact (https kind). */
    fun isPinnedHttpsByoc(raw: String?): Boolean =
        validateByocNodeUrl(raw) is ByocNodeValidation.Ok &&
            (validateByocNodeUrl(raw) as ByocNodeValidation.Ok).kind == KIND_HTTPS
}

/** Top-level alias matching the shared web name (`validateByocNodeUrl`). */
fun validateByocNodeUrl(raw: String?): ByocNodeValidation = NodeUrlPolicy.validateByocNodeUrl(raw)
