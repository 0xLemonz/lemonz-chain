package com.lemonz.cloudminer.core

import java.net.URI
import java.util.Locale

/**
 * Rules for **"Reconnect existing deployment"** (Mahdi #13143): let a user open the live
 * monitor of an already-deployed node / miner without an API token and without a new
 * deploy. Only `https://<name>.workers.dev` origins are accepted (strict allowlist);
 * any path, query, fragment, credentials, non-443 port or non-workers.dev host is
 * rejected fail-closed.
 *
 * Role is derived from which fields were supplied:
 *  * only node URL   → [CloudRole.NODE]
 *  * only miner URL  → [CloudRole.MINER]
 *  * both URLs       → [CloudRole.BOTH]
 */
object ReconnectRules {
    sealed class Result {
        data class Ok(val nodeUrl: String?, val minerUrl: String?, val role: CloudRole) : Result()
        data class Invalid(val message: String) : Result()
    }

    private const val WORKERS_SUFFIX = ".workers.dev"

    private sealed class One {
        data class Ok(val url: String) : One()
        data class Bad(val message: String) : One()
    }

    /** Sanitizes a pasted URL: strips bidi/zero-width/control chars and whitespace. */
    fun sanitize(input: String): String =
        stripDangerousBidi(input).trim().filterNot { it.isWhitespace() }

    /**
     * Validates and normalizes one optional URL. Blank input → `null` (field absent).
     */
    private fun validateOne(input: String, labelFa: String): One? {
        val raw = sanitize(input)
        if (raw.isEmpty()) return null
        val uri: URI = try {
            URI(raw)
        } catch (_: Exception) {
            return One.Bad("$labelFa نامعتبر است — یک آدرس کامل https://….workers.dev وارد کنید.")
        }
        val scheme = uri.scheme?.lowercase(Locale.US)
        if (scheme != "https") {
            return One.Bad("$labelFa باید با https:// شروع شود (بدون http یا پروتکل دیگر).")
        }
        if (uri.rawUserInfo != null) {
            return One.Bad("$labelFa نباید username/password داشته باشد.")
        }
        if (uri.port != -1 && uri.port != 443) {
            return One.Bad("$labelFa فقط روی پورت پیش‌فرض 443 مجاز است.")
        }
        val path = uri.rawPath ?: ""
        if (path.isNotEmpty() && path != "/") {
            return One.Bad("$labelFa باید فقط origin باشد (بدون مسیر/query).")
        }
        if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) {
            return One.Bad("$labelFa نباید query یا fragment داشته باشد.")
        }
        val host = (uri.host ?: "").lowercase(Locale.US)
        if (host.isEmpty()) {
            return One.Bad("$labelFa میزبان ندارد.")
        }
        if (!host.endsWith(WORKERS_SUFFIX)) {
            return One.Bad("$labelFa فقط روی دامنهٔ ….workers.dev مجاز است.")
        }
        if (!CloudHostAllowlist.isAllowedHost(host)) {
            return One.Bad("$labelFa میزبان مجاز نیست (فقط نام‌های معتبر workers.dev).")
        }
        return One.Ok("https://$host")
    }

    /** Validates the pair of optional URLs and derives the role. */
    fun validate(nodeInput: String, minerInput: String): Result {
        val node = validateOne(nodeInput, "آدرس نود")
        if (node is One.Bad) return Result.Invalid(node.message)
        val miner = validateOne(minerInput, "آدرس ماینر")
        if (miner is One.Bad) return Result.Invalid(miner.message)
        val nodeUrl = (node as? One.Ok)?.url
        val minerUrl = (miner as? One.Ok)?.url
        if (nodeUrl == null && minerUrl == null) {
            return Result.Invalid("حداقل یکی از آدرس‌های نود یا ماینر (https://….workers.dev) را وارد کنید.")
        }
        val role = when {
            nodeUrl != null && minerUrl != null -> CloudRole.BOTH
            nodeUrl != null -> CloudRole.NODE
            else -> CloudRole.MINER
        }
        return Result.Ok(nodeUrl, minerUrl, role)
    }
}
