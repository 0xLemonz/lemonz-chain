/**
 * Same-origin proxy for the live public Lemonz Chain testnet (`lec-edge`).
 *
 * Cloudflare Pages route: `/v1/*` → `${LEC_LIVE_INDEXER_BASE}/v1/*`
 *
 * Security model (Wave 3 steering #649–#651):
 * - The wallet's strict CSP keeps `connect-src 'self'`; no third-party origin is added
 *   to the browser policy and there are no CORS preflights.
 * - Explicit method/path allowlist: read-only GET on a fixed set of indexer routes
 *   (`/v1/tip`, `/v1/status`, `/v1/pow`, `/v1/value-pools`, `/v1/fee-schedule`,
 *   `/v1/compact`, `/v1/peers`, `/v1/subtrees`, `/v1/headers/:h`, `/v1/bundles/:h`,
 *   `/v1/faucet/balance`, `/v1/shielded/status`, `/v1/shielded/params`,
 *   `/v1/shielded/leaves?from=&limit=`). Everything else ⇒ 405/404.
 * - `POST` is allowed ONLY on `/v1/faucet`, `/v1/faucet/shielded` and `/v1/submit`, and
 *   only with:
 *     · same-origin proof (`Origin` === request origin or `Sec-Fetch-Site: same-origin`,
 *       conflicting markers rejected),
 *     · `POST /v1/faucet`: `Content-Type: application/json` + shape gate + ACTUAL streamed
 *       byte cap of 1,024 B (Content-Length is never trusted),
 *     · `POST /v1/faucet/shielded` (Phase 8B Wave 7C-4, Client-Blind Mint):
 *       `Content-Type: application/json` + shape gate exactly `{"cm_hex":"<64 hex>"}`
 *       (canonical non-zero BN254 Fr) + ACTUAL streamed byte cap of 256 B, single upstream
 *       attempt (NO auto-retry), `no-store`, `x-robots-tag: noindex, nofollow`, zero CORS,
 *     · `POST /v1/submit`: `Content-Type: application/lect1` + cheap `LECT1` transfer magic gate
 *       (kind=1 ONLY) + ACTUAL streamed byte cap of 8,192 B (mirrors `LECT1_MAX_TX_BYTES`), OR
 *       `Content-Type: application/lecs1` + cheap `LECS1` shielded bundle wire gate
 *       (magic, version 1, kind 2|8, flags 0, exact length, total_len trailer)
 *       + ACTUAL streamed byte cap of 1,172 B (mirrors `SHIELDED_MAX_BUNDLE_BYTES`), OR
 *       (Phase 9 Wave 2B) `Content-Type: application/lecshield1` + cheap `LECT1` v1 kind=3
 *       (Shield) gate: magic/version/kind/reserved, 1..8 inputs, 0..16 outputs, exact wire
 *       length + tx_len trailer, canonical non-zero `cm_out`, `shield_value_lem > 0`, and
 *       ACTUAL streamed byte cap of 4,096 B (mirrors `LECT1_SHIELD_MAX_TX_BYTES`; `413 E-1106`).
 *       Strict media ↔ magic/kind match, single upstream attempt (NO auto-retry);
 *       `application/lecunshield1` is rejected fail-closed `501 UNSHIELD_DISABLED` (Stage 2);
 *       JSON is always rejected with 415,
 *     · `redirect: 'manual'` and all 3xx rejected.
 * - `GET /v1/public/account` is allowlisted with a strict query allowlist
 *   (`address` = `tut1…` 46-char transparent testnet address OR `account_id` = 40 hex).
 * - Credentials/cookies are never forwarded; secrets are rejected in query param names;
 *   traversal is rejected; upstream redirects fail closed; network failures become a
 *   truthful 502 JSON error. Upstream diagnostic headers are value-validated before
 *   being forwarded; every response carries `cache-control: no-store`.
 */

export const LIVE_INDEXER_BASE = 'https://lec-edge.lemonz-chain.workers.dev';

export const LIVE_PROXY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  // Phase 24C (@bob #893 & @sucuk #895) — Pages Functions responses bypass `_headers`,
  // so the proxy sets HSTS itself (same 1-year policy as `_headers`).
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
  // Wave 5 security checklist (Bob #710 / Suçuk #711): proxied responses stay out of
  // search indexes; no `Access-Control-Allow-Origin: *` is ever added (same-origin only).
  'x-robots-tag': 'noindex, nofollow',
} as const;

/** Actual streamed byte cap for `POST /v1/faucet` (wallet sends its compact 45/46-char testnet `tut…` public receiving address, ~60 B JSON; the 2.7 kB shielded `zut…` form is intentionally rejected here). */
export const MAX_FAUCET_PROXY_BODY_BYTES = 1024;

/** Actual streamed byte cap for `POST /v1/faucet/shielded` (mirrors `MAX_SHIELDED_FAUCET_BODY_BYTES`; `{"cm_hex":"<64>"}` ≈ 80 B). */
export const MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES = 256;

/** Hard page cap for `GET /v1/shielded/leaves` (mirrors `SHIELDED_LEAVES_MAX_LIMIT`). */
export const SHIELDED_LEAVES_MAX_LIMIT = 512;

/** Query parameters allowlisted on `GET /v1/shielded/leaves` (both optional, decimal digits only). */
export const SHIELDED_LEAVES_QUERY_KEYS: readonly string[] = ['from', 'limit'];

/** BN254 scalar field modulus `q` (Fr) — `cm_hex` must be canonical `0 < cm < q`. */
const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Actual streamed byte cap for `POST /v1/submit` — mirrors `LECT1_MAX_TX_BYTES` (lec-edge). */
export const MAX_SUBMIT_PROXY_BODY_BYTES = 8192;

/** Canonical LECT1 transfer wire content type (binary); JSON is NOT accepted on /v1/submit. */
export const SUBMIT_PROXY_CONTENT_TYPE = 'application/lect1';

/** Canonical LECS1 shielded (BN254 Groth16) bundle content type on `POST /v1/submit`. */
export const SHIELDED_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecs1';

/**
 * Phase 9 Wave 2B (D-16, Suçuk #741) — dedicated media type for `LECT1` v1 kind=3
 * (`Shield`, public `tut…` → private BN254 note). Strict exact match — never JSON /
 * octet-stream fallback, never accepted under `application/lect1`.
 */
export const LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecshield1';

/** Reserved Stage-2 media type for `Unshield` (z→t) — fail-closed 501 until circuit v2 ships. */
export const LECUNSHIELD1_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecunshield1';

/**
 * Phase 9B Wave 2C — Circuit v2 `LECS2` media types on `POST /v1/submit`:
 *  - `application/lecunshield2` ⇔ `LECS2` exit ONLY (`unshield_amount_lem > 0`) — the
 *    only Unshield carrier (circuit v2, pinned `vk2_v2`);
 *  - `application/lecs2` ⇔ `LECS2` z→z ONLY (`unshield_amount_lem == 0`).
 * `application/lecunshield1` above stays fail-closed 501 `UNSHIELD_DISABLED` forever.
 */
export const LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecunshield2';
export const LECS2_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecs2';
/** Stream-enforced body cap for both v2 media — mirrors `LECS2_SUBMIT_MAX_BYTES` (2 KiB, 413 E-1106). */
export const MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES = 2048;
/** `LECS2` wire sizes: 228 + 128·K → K=2 484 B, K=8 1,252 B. */
export const SHIELDED_V2_K2_BYTES = 484;
export const SHIELDED_V2_K8_BYTES = 1252;
const LECS2_MAGIC = 'LECS2';
const LECS2_MIN_BYTES = 16 + 128 + 80 + 4; // 228

/** Stream-enforced body cap for `application/lecshield1` — mirrors `LECT1_SHIELD_MAX_TX_BYTES` (4 KiB, 413 E-1106). */
export const MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES = 4096;

/** Minimal kind=3 wire: base 51 + 1 input 130 + tail 40 + trailer 4 = 225 B. */
export const MIN_LECT1_SHIELD_BYTES = 51 + 130 + 40 + 4;

export const LECT1_KIND_TRANSFER_BYTE = 1;
export const LECT1_KIND_SHIELD_BYTE = 3;

/** Minimum LECT1 transfer wire: base(51) + 1 input(130) + 1 output(28) + trailer(4). */
export const MIN_LECT1_TRANSFER_BYTES = 51 + 130 + 28 + 4;
const LECT1_MAGIC = 'LECT1';

/**
 * LECS1 shielded bundle wire caps (mirror `apps/cloud/src/shielded-v1.ts`):
 * header(16) + proof(128) + K×action(128) + trailer(4) ⇒ K=2 → 404 B, K=8 → 1,172 B.
 */
export const SHIELDED_MAX_BUNDLE_BYTES = 16 + 128 + 8 * 128 + 4; // 1,172
export const SHIELDED_MIN_BUNDLE_BYTES = 16 + 128 + 2 * 128 + 4; // 404
export const SHIELDED_BUNDLE_KINDS: readonly number[] = [2, 8];
const LECS1_MAGIC = 'LECS1';

/** Query parameters allowlisted on `GET /v1/public/account`. */
export const PUBLIC_ACCOUNT_QUERY_KEYS: readonly string[] = ['address', 'account_id'];

const FORWARDED_UPSTREAM_HEADERS = [
  'x-lec-load',
  'x-lec-quota',
  'x-lec-failover',
  'x-lec-node',
  'x-lec-genesis',
  'x-lec-cache',
  'x-lec-provenance',
  'x-lec-snapshot',
  'x-lec-finality-state',
  'retry-after',
  'etag',
  'x-robots-tag',
] as const;

/** GET routes the wallet may read through the same-origin proxy. */
export const ALLOWED_GET_EXACT: readonly string[] = [
  '/v1/tip',
  '/v1/status',
  '/v1/pow',
  '/v1/value-pools',
  '/v1/turnstile',
  '/v1/fee-schedule',
  '/v1/compact',
  '/v1/peers',
  '/v1/subtrees',
  '/v1/shielded/status',
  '/v1/shielded/params',
  '/v1/shielded/v3/params',
  '/v1/shielded/leaves',
  '/v1/masp/assets',
];
const ALLOWED_GET_PATTERNS: readonly RegExp[] = [
  /^\/v1\/headers\/\d+$/,
  /^\/v1\/bundles\/\d+$/,
  // Content-addressed private-token icons (LECMA1 asset icons) only.
  /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/,
];

/**
 * Phase 14D — Shielded-Only chain (`SHIELDED_ONLY_CHAIN`).
 * Deprecated public/legacy read routes answer honestly `410 GONE E-1116` in the proxy
 * itself (never forwarded upstream).
 */
export const DEPRECATED_GET_PATHS: readonly string[] = [
  '/v1/public/account',
  '/v1/faucet/balance',
  '/v1/tokens',
  '/v1/pools',
  '/v1/pools/quote',
];
export const DEPRECATED_GET_PATTERNS: readonly RegExp[] = [
  /^\/v1\/balances\/[0-9a-f]{40}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/,
  /^\/v1\/pools\/[0-9a-f]{64}$/,
];

/** `410 GONE E-1116 SHIELDED_ONLY_CHAIN` — honest Shielded-Only refusal. */
export function shieldedOnlyGone(what: string): Response {
  return jsonError(
    410,
    'E-1116',
    `SHIELDED_ONLY_CHAIN: ${what} is retired on the Shielded-Only chain — use the MASP v3 shielded endpoints only`,
  );
}

// ── Phase 14D — MASP v3 media types / caps (mirror apps/cloud 14C) ──────────────
export const LECS3_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecs3';
export const LECM3_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecm3';
export const LECM3_ALIAS_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecmint3';
export const LECMA1_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecma1';
export const MAX_LECS3_SUBMIT_PROXY_BODY_BYTES = 512;
export const MAX_LECM3_SUBMIT_PROXY_BODY_BYTES = 512;
export const MAX_LECMA1_SUBMIT_PROXY_BODY_BYTES = 4096;
export const LECS3_K2_BYTES = 420;
export const LECM3_BYTES = 388;
export const LECMA1_MIN_BYTES = 58 + 64 + 4; // header + signature + total_len
/** `POST /v1/faucet/voucher` body cap (the client sends `{}`). */
export const MAX_FAUCET_VOUCHER_PROXY_BODY_BYTES = 256;

/** Deprecated legacy media on `POST /v1/submit` ⇒ `410 E-1116`. */
export const DEPRECATED_SUBMIT_MEDIA: readonly string[] = [
  'application/lect1',
  'application/lecshield1',
  'application/lecunshield1',
  'application/lecunshield2',
  'application/lectk1',
  'application/lecamm1',
];

// ── Phase 10 Wave 2B — token / AMM proxy constants ──────────────────────────
export const MAX_ICON_PROXY_BODY_BYTES = 32768;
export const LECTK1_SUBMIT_PROXY_CONTENT_TYPE = 'application/lectk1';
export const LECAMM1_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecamm1';
export const MAX_LECTK1_SUBMIT_PROXY_BODY_BYTES = 40 * 1024;
export const MAX_LECAMM1_SUBMIT_PROXY_BODY_BYTES = 4096;
const LECTK1_MAGIC = 'LECTK1';
const LECAMM1_MAGIC = 'LECAMM1';
const ICON_PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

/** True for the three icon GET routes (binary response with sandbox headers). */
export function isIconGetPath(pathname: string): boolean {
  return /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(pathname) || /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(pathname);
}

/** Strict query allowlist for the new read routes. */
export function validateTokenPoolQuery(url: URL): Response | null {
  const p = url.pathname;
  const keys = [...url.searchParams.keys()];
  const only = (allowed: readonly string[]): Response | null => {
    if (url.search === '') return null;
    for (const k of keys) {
      if (!allowed.includes(k)) return jsonError(400, 'E-0903', `query parameter "${k}" is not allowed on ${p}`);
    }
    return null;
  };
  if (p === '/v1/tokens') {
    const bad = only(['limit', 'offset', 'creator', 'owner']);
    if (bad) return bad;
    const limit = url.searchParams.get('limit');
    if (limit !== null && !/^\d{1,4}$/.test(limit)) return jsonError(400, 'E-0903', 'limit must be an integer 0..100');
    const offset = url.searchParams.get('offset');
    if (offset !== null && !/^\d{1,9}$/.test(offset)) return jsonError(400, 'E-0903', 'offset must be a non-negative integer');
    for (const k of ['creator', 'owner']) {
      const v = url.searchParams.get(k);
      if (v !== null && !/^[0-9a-fA-F]{40}$/.test(v)) return jsonError(400, 'E-0903', `${k} must be 40-hex account id`);
    }
    return null;
  }
  if (p === '/v1/pools') {
    const bad = only(['limit', 'offset']);
    if (bad) return bad;
    const limit = url.searchParams.get('limit');
    if (limit !== null && !/^\d{1,4}$/.test(limit)) return jsonError(400, 'E-0903', 'limit must be an integer 0..100');
    const offset = url.searchParams.get('offset');
    if (offset !== null && !/^\d{1,9}$/.test(offset)) return jsonError(400, 'E-0903', 'offset must be a non-negative integer');
    return null;
  }
  if (p === '/v1/pools/quote') {
    const bad = only(['pair_id', 'direction', 'amount_in']);
    if (bad) return bad;
    const pairId = url.searchParams.get('pair_id') ?? '';
    const direction = url.searchParams.get('direction') ?? '';
    const amountIn = url.searchParams.get('amount_in') ?? '';
    if (!/^[0-9a-fA-F]{64}$/.test(pairId)) return jsonError(400, 'E-0903', 'pair_id must be 64-hex');
    if (direction !== '0' && direction !== '1') return jsonError(400, 'E-0903', 'direction must be 0 or 1');
    if (!/^\d{1,17}$/.test(amountIn)) return jsonError(400, 'E-0903', 'amount_in must be a decimal integer');
    return null;
  }
  if (url.search !== '') {
    return jsonError(400, 'E-0903', `query string is not allowed on ${p}`);
  }
  return null;
}

/** True when `pathname` is on the wallet's read-only GET allowlist. */
export function isAllowedGetPath(pathname: string): boolean {
  if (ALLOWED_GET_EXACT.includes(pathname)) return true;
  return ALLOWED_GET_PATTERNS.some((re) => re.test(pathname));
}

/** Strict https origin check for `X-LEC-Failover` (no credentials, path or query). */
function isHttpsOrigin(value: string): boolean {
  try {
    const u = new URL(value);
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return false;
    return Boolean(u.hostname);
  } catch {
    return false;
  }
}

/** Reject header-injection and out-of-vocabulary values before forwarding upstream headers. */
export function isSafeUpstreamHeaderValue(name: string, value: string): boolean {
  if (value.length === 0 || value.length > 512) return false;
  if (/[\r\n\u0000]/.test(value)) return false;
  const v = value.trim();
  switch (name) {
    case 'x-lec-load':
      return /^(ok|warn|limit|shed)$/i.test(v);
    case 'x-lec-quota':
      return v.length <= 200 && /^[a-z0-9=;_-]+$/i.test(v);
    case 'x-lec-failover':
      return isHttpsOrigin(v);
    case 'x-lec-node':
      return /^[A-Za-z0-9_.:-]{1,64}$/.test(v);
    case 'x-lec-genesis':
      return /^[0-9a-f]{64}$/i.test(v);
    case 'x-lec-cache':
      return /^[A-Za-z0-9_-]{1,32}$/.test(v);
    case 'x-lec-provenance':
    case 'x-lec-snapshot':
    case 'x-lec-finality-state':
      return /^[A-Za-z0-9_.: -]{1,128}$/.test(v);
    case 'retry-after':
      return /^\d{1,9}$/.test(v);
    case 'etag':
      return /^"?[A-Za-z0-9._:-]{1,80}"?$/.test(v);
    case 'x-robots-tag':
      return /^noindex,\s*nofollow$/i.test(v);
    default:
      return false;
  }
}

export interface PagesFunctionContext {
  request: Request;
  env?: Record<string, unknown>;
  params?: Record<string, string | string[]>;
}

export interface ProxyOptions {
  fetchImpl?: typeof fetch;
  upstreamBase?: string;
  timeoutMs?: number;
}

function jsonError(status: number, code: string, message: string, extra?: Record<string, string>): Response {
  return new Response(JSON.stringify({ ok: false, error: { lec_code: code, message } }), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...LIVE_PROXY_HEADERS,
      ...extra,
    },
  });
}

/** Expand an IPv6 literal (already URL-canonicalized, e.g. `::ffff:7f00:1`) to 8 groups. */
function expandIPv6(hostIn: string): number[] | null {
  let host = hostIn;
  const zone = host.indexOf('%');
  if (zone >= 0) host = host.slice(0, zone);
  if (host === '::') return [0, 0, 0, 0, 0, 0, 0, 0];
  const parts = host.split('::');
  if (parts.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === '') return [];
    const out: number[] = [];
    for (const seg of s.split(':')) {
      if (seg.includes('.')) {
        const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(seg);
        if (!m) return null;
        const oct = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
        if (oct.some((n) => n > 255)) return null;
        out.push(((oct[0]! << 8) | oct[1]!) & 0xffff, ((oct[2]! << 8) | oct[3]!) & 0xffff);
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/i.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };
  if (parts.length === 1) {
    const g = parseGroups(parts[0]!);
    return g && g.length === 8 ? g : null;
  }
  const head = parseGroups(parts[0]!);
  const tail = parseGroups(parts[1]!);
  if (!head || !tail) return null;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return null;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function ipv4IsPrivate(a: number, b: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true; // 0.0.0.0/8, 10/8, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16/12
  if (a === 192 && b === 168) return true; // 192.168/16
  return false;
}

/**
 * Phase 8B Wave 7C-4 (matches explorer Wave 7C-1 Suçuk #718 P1) — true when `hostname`
 * is a loopback / private / link-local literal (SSRF guard). Fail-closed on malformed
 * literals. Handles WHATWG-URL-normalized forms such as `127.0.0.1` (from
 * `0x7f000001` / `2130706433`), `[::1]` and `[::ffff:7f00:1]`.
 */
export function isPrivateOrLoopbackHost(hostname: string): boolean {
  let host = hostname.trim().toLowerCase();
  if (!host) return true;
  if (host.startsWith('[') || host.endsWith(']')) {
    if (!host.startsWith('[') || !host.endsWith(']')) return true;
    host = host.slice(1, -1);
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }
  if (host.endsWith('.')) host = host.slice(0, -1);
  const m4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (m4) {
    const oct = [Number(m4[1]), Number(m4[2]), Number(m4[3]), Number(m4[4])];
    if (oct.some((n) => n > 255)) return true;
    return ipv4IsPrivate(oct[0]!, oct[1]!);
  }
  if (host.includes(':')) {
    const g = expandIPv6(host);
    if (!g) return true;
    const allZeroPrefix = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0;
    if (allZeroPrefix && g[5] === 0) {
      if (g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
      return ipv4IsPrivate(g[6]! >> 8, g[6]! & 0xff);
    }
    if (allZeroPrefix && g[5] === 0xffff) {
      return ipv4IsPrivate(g[6]! >> 8, g[6]! & 0xff);
    }
    if ((g[0]! & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
    if ((g[0]! & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
    if ((g[0]! & 0xffc0) === 0xfec0) return true; // site-local fec0::/10
    return false;
  }
  // Bare numeric / hex-encoded hostnames are rejected fail-closed.
  if (/^[0-9]+$/.test(host) || /^0x[0-9a-f]+$/.test(host)) return true;
  return false;
}

/**
 * Resolve an optional HTTPS upstream override; the pinned live testnet edge is the
 * default. Phase 8B Wave 7C-4: the override must be a bare https origin — no
 * credentials, path, query or fragment, and never a loopback/private IP literal —
 * otherwise it is ignored (fail closed to `LIVE_INDEXER_BASE`).
 */
export function resolveUpstreamBase(env?: Record<string, unknown>): string {
  const raw = typeof env?.LEC_LIVE_INDEXER_BASE === 'string' ? env.LEC_LIVE_INDEXER_BASE.trim() : '';
  if (raw && !/[?#]/.test(raw)) {
    try {
      const u = new URL(raw);
      if (
        u.protocol === 'https:' &&
        !u.username &&
        !u.password &&
        u.pathname === '/' &&
        u.search === '' &&
        u.hash === '' &&
        !isPrivateOrLoopbackHost(u.hostname)
      ) {
        return u.origin;
      }
    } catch {
      /* fall back to the pinned live base */
    }
  }
  return LIVE_INDEXER_BASE;
}

function validatePathAndQuery(url: URL): { path: string; search: string } | Response {
  if (!url.pathname.startsWith('/v1/') || url.pathname === '/v1/') {
    return jsonError(400, 'E-0903', 'path must be under /v1/*');
  }
  if (
    url.pathname.includes('//') ||
    url.pathname.includes('/../') ||
    url.pathname.endsWith('/..') ||
    /%(?:2e|2f|5c)/i.test(url.pathname)
  ) {
    return jsonError(400, 'E-0903', 'invalid path');
  }
  if (url.pathname.startsWith('/v1/tx/')) {
    return jsonError(403, 'E-0404', 'tx lookup by id is not proxied; decode compact data locally');
  }
  for (const key of url.searchParams.keys()) {
    if (/viewkey|view_key|ivk|ovk|fvk|seed|mnemonic|spend_key|tx_key/i.test(key)) {
      return jsonError(400, 'E-0404', 'secrets are never allowed in URLs');
    }
  }
  return { path: url.pathname, search: url.search };
}

/** Read a request body with a hard ACTUAL byte cap (Content-Length is never trusted). */
async function readBodyCapped(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const body = (request as unknown as { body?: ReadableStream<Uint8Array> | null }).body;
  if (!body || typeof body.getReader !== 'function') {
    const buf = new Uint8Array(await request.arrayBuffer());
    return buf.length > maxBytes ? null : buf;
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel();
          } catch {
            /* best-effort cancel */
          }
          return null;
        }
        chunks.push(value);
      }
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      /* already released */
    }
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function buildUpstreamHeaders(upstream: Response): Headers {
  const headers = new Headers(LIVE_PROXY_HEADERS);
  const upstreamType = upstream.headers.get('content-type');
  headers.set(
    'content-type',
    upstreamType && /json/i.test(upstreamType) ? 'application/json; charset=utf-8' : upstreamType ?? 'application/json; charset=utf-8',
  );
  for (const name of FORWARDED_UPSTREAM_HEADERS) {
    const value = upstream.headers.get(name);
    if (value && isSafeUpstreamHeaderValue(name, value)) headers.set(name, value);
  }
  return headers;
}

async function fetchUpstream(
  target: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const upstream = await fetchImpl(target, { ...init, redirect: 'manual', signal: controller.signal });
    if (upstream.status >= 300 && upstream.status < 400) {
      return jsonError(502, 'E-0404', 'live indexer redirected; refusing to follow');
    }
    const body = await upstream.arrayBuffer();
    return new Response(body, { status: upstream.status, headers: buildUpstreamHeaders(upstream) });
  } catch (e) {
    const reason = e instanceof Error ? e.message : 'network error';
    return jsonError(502, 'E-0404', `live indexer unreachable: ${reason}`);
  } finally {
    clearTimeout(timeout);
  }
}

/** Same-origin CSRF proof: at least one positive marker, and no conflicting one. */
function hasSameOriginProof(request: Request, url: URL): boolean {
  const origin = request.headers.get('origin');
  const site = (request.headers.get('sec-fetch-site') ?? '').toLowerCase();
  if (origin !== null && origin !== url.origin) return false;
  if (site !== '' && site !== 'same-origin') return false;
  return origin === url.origin || site === 'same-origin';
}

/**
 * Strict query allowlist for `GET /v1/public/account`: exactly ONE of `address`
 * (testnet transparent `tut1…`, 46 chars) or `account_id` (40 hex). Anything else
 * ⇒ 400 `E-0903` before any upstream call.
 */
export function validatePublicAccountQuery(url: URL): Response | null {
  for (const key of url.searchParams.keys()) {
    if (!PUBLIC_ACCOUNT_QUERY_KEYS.includes(key)) {
      return jsonError(400, 'E-0903', `query parameter "${key}" is not allowed on /v1/public/account`);
    }
  }
  const addresses = url.searchParams.getAll('address');
  const accountIds = url.searchParams.getAll('account_id');
  if (addresses.length > 1 || accountIds.length > 1) {
    return jsonError(400, 'E-0903', 'duplicate query parameter on /v1/public/account');
  }
  if (addresses.length === 1 && accountIds.length === 1) {
    return jsonError(400, 'E-0903', 'use either address or account_id, not both');
  }
  if (addresses.length === 1) {
    const a = addresses[0] ?? '';
    if (!/^tut1[a-z0-9]{42}$/.test(a)) {
      return jsonError(400, 'E-0101', 'address must be a 46-char testnet transparent tut1… address');
    }
    return null;
  }
  if (accountIds.length === 1) {
    const id = accountIds[0] ?? '';
    if (!/^[0-9a-fA-F]{40}$/.test(id)) {
      return jsonError(400, 'E-0101', 'account_id must be 40 hex chars (20 bytes)');
    }
    return null;
  }
  return jsonError(400, 'E-0903', 'address or account_id query parameter is required');
}

/**
 * Strict query allowlist for `GET /v1/shielded/leaves`: only `from` and `limit`
 * (optional, decimal digits only, each at most once) and bounded to the edge's
 * contract (`limit` in 1..512). Anything else ⇒ 400 `E-0903` before any upstream call.
 */
export function validateShieldedLeavesQuery(url: URL): Response | null {
  for (const key of url.searchParams.keys()) {
    if (!SHIELDED_LEAVES_QUERY_KEYS.includes(key)) {
      return jsonError(400, 'E-0903', `query parameter "${key}" is not allowed on /v1/shielded/leaves`);
    }
  }
  const froms = url.searchParams.getAll('from');
  const limits = url.searchParams.getAll('limit');
  if (froms.length > 1 || limits.length > 1) {
    return jsonError(400, 'E-0903', 'duplicate query parameter on /v1/shielded/leaves');
  }
  if (froms.length === 1) {
    const v = froms[0] ?? '';
    if (!/^\d{1,10}$/.test(v) || !Number.isSafeInteger(Number(v))) {
      return jsonError(400, 'E-0903', 'from must be a non-negative decimal integer');
    }
  }
  if (limits.length === 1) {
    const v = limits[0] ?? '';
    if (!/^\d{1,10}$/.test(v)) {
      return jsonError(400, 'E-0903', 'limit must be a positive decimal integer');
    }
    const n = Number(v);
    if (!Number.isSafeInteger(n) || n < 1 || n > SHIELDED_LEAVES_MAX_LIMIT) {
      return jsonError(400, 'E-0903', `limit must be an integer in [1, ${SHIELDED_LEAVES_MAX_LIMIT}]`);
    }
  }
  return null;
}

/** True when a 64-hex little-endian BN254 Fr is canonical and non-zero (`0 < cm < q`). */
export function isCanonicalNonZeroFrHex(hex: string): boolean {
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/.test(hex)) return false;
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  return v > 0n && v < BN254_FR_MODULUS;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/**
 * `POST /v1/faucet/voucher` — Phase 14C bearer faucet voucher (MASP v3, 10 LEC).
 * Strict same-origin CSRF → JSON → declared + ACTUAL streamed byte cap 256 B →
 * body must be empty or `{}` → SINGLE upstream POST (no retry). Zero logging.
 */
async function handleFaucetVoucherPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  if (url.search !== '') return jsonError(400, 'E-0903', 'query string is not allowed on /v1/faucet/voucher');
  if (!hasSameOriginProof(request, url)) {
    return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  }
  const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  if (ct !== 'application/json') {
    return jsonError(415, 'E-0903', 'content-type must be application/json');
  }
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_FAUCET_VOUCHER_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `voucher body exceeds ${MAX_FAUCET_VOUCHER_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_FAUCET_VOUCHER_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `voucher body exceeds ${MAX_FAUCET_VOUCHER_PROXY_BODY_BYTES} B`);
  }
  if (bytes.length > 0) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return jsonError(400, 'E-1103', 'voucher body must be valid JSON ({} or empty)');
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed) || Object.keys(parsed as Record<string, unknown>).length !== 0) {
      return jsonError(400, 'E-1103', 'voucher body must be {} (the voucher is client-blind; no keys/addresses are accepted)');
    }
  }
  return fetchUpstream(
    `${upstreamBase}/v1/faucet/voucher`,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: '{}',
    },
    fetchImpl,
    timeoutMs,
  );
}

type SubmitV3Kind = 'lecs3' | 'lecm3' | 'lecma1';

async function handleShieldedV3Submit(request: Request, url: URL, upstreamBase: string, fetchImpl: typeof fetch, timeoutMs: number, kind: SubmitV3Kind): Promise<Response> {
  const cap =
    kind === 'lecma1' ? MAX_LECMA1_SUBMIT_PROXY_BODY_BYTES : kind === 'lecs3' ? MAX_LECS3_SUBMIT_PROXY_BODY_BYTES : MAX_LECM3_SUBMIT_PROXY_BODY_BYTES;
  const contentType =
    kind === 'lecma1' ? LECMA1_SUBMIT_PROXY_CONTENT_TYPE : kind === 'lecs3' ? LECS3_SUBMIT_PROXY_CONTENT_TYPE : LECM3_SUBMIT_PROXY_CONTENT_TYPE;
  // 413 gate BEFORE any body read / magic inspection (declared + ACTUAL streamed cap).
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > cap) {
      return jsonError(413, 'E-1106', `${kind} body exceeds ${cap} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, cap);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `${kind} body exceeds ${cap} B`);
  }
  const magic = kind === 'lecs3' ? 'LECS3' : kind === 'lecm3' ? 'LECM3' : 'LECMA1';
  if (bytes.length < magic.length) {
    return jsonError(400, 'E-1103', `MEDIA_MAGIC_MISMATCH: ${kind} body truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic.charCodeAt(i)) {
      return jsonError(400, 'E-1103', `MEDIA_MAGIC_MISMATCH: expected ${magic} magic for Content-Type ${contentType}`);
    }
  }
  if (kind === 'lecs3' || kind === 'lecm3') {
    const exact = kind === 'lecs3' ? LECS3_K2_BYTES : LECM3_BYTES;
    if (bytes.length !== exact) {
      return jsonError(400, 'E-1103', `MEDIA_MAGIC_MISMATCH: ${magic} bundle length ${bytes.length} B != ${exact} B`);
    }
    if (bytes[5] !== 1 || bytes[6] !== 2 || bytes[7] !== 0) {
      return jsonError(400, 'E-1103', `${magic} wire must be version 1, kind 2, flags 0`);
    }
    if (readU32LE(bytes, exact - 4) !== exact) {
      return jsonError(400, 'E-1103', `${magic} total_len trailer does not match byte length`);
    }
  } else {
    if (bytes.length < LECMA1_MIN_BYTES) {
      return jsonError(400, 'E-1103', `LECMA1 truncated (${bytes.length} B < ${LECMA1_MIN_BYTES} B)`);
    }
    if (bytes[6] !== 1 || bytes[7]! < 1 || bytes[7]! > 4 || bytes[8] !== 0) {
      return jsonError(400, 'E-1103', 'LECMA1 wire must be version 1, op 1..4, reserved 0');
    }
    if (readU32LE(bytes, bytes.length - 4) !== bytes.length) {
      return jsonError(400, 'E-1103', 'LECMA1 total_len trailer does not match byte length');
    }
  }
  return fetchUpstream(
    `${upstreamBase}${url.pathname}`,
    { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': contentType }, body: bytes as unknown as BodyInit },
    fetchImpl,
    timeoutMs,
  );
}

async function handleFaucetPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  // CSRF: require same-origin proof (Origin header or Sec-Fetch-Site; conflicts rejected).
  if (url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/faucet');
  }
  if (!hasSameOriginProof(request, url)) {
    return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  }
  const ct = (request.headers.get('content-type') ?? '').toLowerCase();
  if (!ct.startsWith('application/json')) {
    return jsonError(415, 'E-0903', 'content-type must be application/json');
  }
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_FAUCET_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `faucet body exceeds ${MAX_FAUCET_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_FAUCET_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `faucet body exceeds ${MAX_FAUCET_PROXY_BODY_BYTES} B`);
  }
  // Fail fast on a body that is not exactly {"address":"<public address>"} — the edge
  // re-validates the bech32m address itself (this is only a cheap shape gate).
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return jsonError(400, 'E-1103', 'faucet body must be valid JSON');
  }
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    Object.keys(parsed as Record<string, unknown>).length !== 1 ||
    typeof (parsed as { address?: unknown }).address !== 'string'
  ) {
    return jsonError(400, 'E-1103', 'faucet body must be exactly {"address":"<public address>"}');
  }

  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/**
 * `POST /v1/faucet/shielded` — Phase 8B Wave 7C-4 Client-Blind Mint. Only
 * `{"cm_hex":"<64 hex>"}` crosses the wire (the client keeps rho/rcm/nk local).
 * Same-origin CSRF → content-type JSON → declared + ACTUAL streamed 256 B cap →
 * strict body shape + canonical non-zero BN254 Fr → single upstream POST (NO retry).
 */
async function handleShieldedFaucetPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  if (url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/faucet/shielded');
  }
  if (!hasSameOriginProof(request, url)) {
    return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  }
  const ct = (request.headers.get('content-type') ?? '').toLowerCase();
  if (!ct.startsWith('application/json')) {
    return jsonError(415, 'E-0903', 'content-type must be application/json');
  }
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `shielded faucet body exceeds ${MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `shielded faucet body exceeds ${MAX_SHIELDED_FAUCET_PROXY_BODY_BYTES} B`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return jsonError(400, 'E-1103', 'shielded faucet body must be valid JSON');
  }
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    Object.keys(parsed as Record<string, unknown>).length !== 1 ||
    typeof (parsed as { cm_hex?: unknown }).cm_hex !== 'string' ||
    !isCanonicalNonZeroFrHex(((parsed as { cm_hex: string }).cm_hex ?? '').toLowerCase())
  ) {
    return jsonError(400, 'E-1103', 'shielded faucet body must be exactly {"cm_hex":"<64 hex canonical non-zero BN254 Fr>"}');
  }
  // Normalize to lowercase hex before forwarding (the edge is case-insensitive too).
  const normalized = (parsed as { cm_hex: string }).cm_hex.toLowerCase();
  const body = new TextEncoder().encode(JSON.stringify({ cm_hex: normalized }));
  const target = `${upstreamBase}/v1/faucet/shielded`;
  // Single upstream attempt — no automatic retry on this POST.
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/**
 * `POST /v1/submit` — the wallet's binary write route (signed `LECT1` public transfer
 * or canonical `LECS1` shielded bundle). Hardened like portal's `POST /v1/block`: query/CSRF → content-type → size cap
 * (declared + ACTUAL streamed bytes) → cheap LECT1 transfer magic gate → forward bytes.
 */
async function handleSubmitPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  if (url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/submit');
  }
  if (!hasSameOriginProof(request, url)) {
    return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  }
  const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  // Phase 14D — Shielded-Only: deprecated public/legacy media answer 410 E-1116.
  if (DEPRECATED_SUBMIT_MEDIA.includes(ct)) {
    return shieldedOnlyGone(`POST /v1/submit Content-Type ${ct}`);
  }
  // Phase 14D — MASP v3 media (strict Content-Type ↔ magic match, 413 before body).
  if (ct === LECS3_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedV3Submit(request, url, upstreamBase, fetchImpl, timeoutMs, 'lecs3');
  }
  if (ct === LECM3_SUBMIT_PROXY_CONTENT_TYPE || ct === LECM3_ALIAS_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedV3Submit(request, url, upstreamBase, fetchImpl, timeoutMs, 'lecm3');
  }
  if (ct === LECMA1_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedV3Submit(request, url, upstreamBase, fetchImpl, timeoutMs, 'lecma1');
  }
  if (ct === SHIELDED_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedSubmit(request, url, upstreamBase, fetchImpl, timeoutMs);
  }
  // Phase 9B Wave 2C — Circuit v2 LECS2 z→z transfer stays allowed during transition.
  if (ct === LECS2_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedV2Submit(request, url, upstreamBase, fetchImpl, timeoutMs, 'transfer');
  }
  if (ct !== 'application/lecs1') {
    return jsonError(
      415,
      'E-0903',
      `content-type must be ${LECS3_SUBMIT_PROXY_CONTENT_TYPE}, ${LECM3_SUBMIT_PROXY_CONTENT_TYPE}, ${LECMA1_SUBMIT_PROXY_CONTENT_TYPE}, ${LECS2_SUBMIT_PROXY_CONTENT_TYPE} or application/lecs1`,
    );
  }
  return handleShieldedSubmit(request, url, upstreamBase, fetchImpl, timeoutMs);
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0;
}

/**
 * `POST /v1/submit` with `Content-Type: application/lecshield1` — Phase 9 Wave 2B
 * `LECT1` v1 `kind=3` (Shield). Query/CSRF gates already ran in `handleSubmitPost`.
 *
 * Strict media ↔ magic match (no fallback): this media carries ONLY `LECT1` v1 kind=3.
 * Enforces:
 *   · declared + ACTUAL streamed byte cap `≤ 4,096 B` (`413 E-1106`) BEFORE any DO hop;
 *   · magic `LECT1`, version 1, kind 3, reserved 0 (`400 E-1103` otherwise);
 *   · `1..8` inputs, `0..16` change outputs, exact wire length + `tx_len` trailer;
 *   · canonical non-zero BN254 Fr `cm_out` and `shield_value_lem > 0`.
 * The edge re-parses the whole tx + verifies every Ed25519 signature itself.
 * Single upstream attempt — NO auto-retry on this POST.
 */
async function handleShieldSubmit(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `shield tx exceeds ${MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `shield tx exceeds ${MAX_SHIELD_SUBMIT_PROXY_BODY_BYTES} B`);
  }
  if (bytes.length < MIN_LECT1_SHIELD_BYTES) {
    return jsonError(400, 'E-1103', `LECT1 shield tx truncated (${bytes.length} B < ${MIN_LECT1_SHIELD_BYTES} B)`);
  }
  for (let i = 0; i < LECT1_MAGIC.length; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) {
      return jsonError(400, 'E-1103', 'shield tx magic invalid, expected LECT1');
    }
  }
  if (bytes[5] !== 1 || bytes[6] !== LECT1_KIND_SHIELD_BYTE || bytes[7] !== 0) {
    return jsonError(400, 'E-1103', `application/lecshield1 carries only LECT1 v1 kind=${LECT1_KIND_SHIELD_BYTE} (reserved 0)`);
  }
  const inputsCount = bytes[49]!;
  const outputsCount = bytes[50]!;
  if (inputsCount < 1 || inputsCount > 8) {
    return jsonError(400, 'E-1103', `shield inputs ${inputsCount} outside [1, 8]`);
  }
  if (outputsCount > 16) {
    return jsonError(400, 'E-1103', `shield outputs ${outputsCount} > 16`);
  }
  const expectedLen = 51 + inputsCount * 130 + outputsCount * 28 + 40 + 4;
  if (bytes.length !== expectedLen) {
    return jsonError(400, 'E-1103', `LECT1 shield wire length ${bytes.length} != expected ${expectedLen}`);
  }
  if (readU32LE(bytes, bytes.length - 4) !== bytes.length) {
    return jsonError(400, 'E-1103', 'LECT1 shield tx_len trailer does not match byte length');
  }
  const cmOff = 51 + inputsCount * 130 + outputsCount * 28;
  if (!isCanonicalNonZeroFrHex(bytesToHexLower(bytes.subarray(cmOff, cmOff + 32)))) {
    return jsonError(400, 'E-1103', 'shield cm_out must be a canonical 0 < cm < q BN254 Fr');
  }
  let shieldValuePositive = false;
  for (let i = cmOff + 32; i < cmOff + 40; i++) {
    if (bytes[i] !== 0) {
      shieldValuePositive = true;
      break;
    }
  }
  if (!shieldValuePositive) {
    return jsonError(400, 'E-1103', 'shield_value_lem must be > 0');
  }
  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': LECSHIELD1_SUBMIT_PROXY_CONTENT_TYPE },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/**
 * `POST /v1/submit` with `Content-Type: application/lecunshield2` (exit) or
 * `application/lecs2` (z→z) — Phase 9B Circuit v2 `LECS2` bundles. Query/CSRF gates
 * already ran in `handleSubmitPost`; here we enforce:
 *   · declared + ACTUAL streamed byte cap `≤ 2,048 B` (`413 E-1106`) BEFORE any DO hop;
 *   · magic `LECS2`, wire version 1, kind ∈ {2, 8}, flags 0, exact length 228 + 128·kind
 *     (484 / 1,252 B), `total_len` u32 trailer == byte length (`400 E-1103`);
 *   · strict media ↔ bundle-kind: `lecunshield2` requires `unshield_amount_lem > 0`,
 *     `lecs2` requires `unshield_amount_lem == 0` (`400 E-1103`).
 * The edge re-parses the whole bundle, runs `checkShieldedV2Policy` + the deadline
 * pre-check and verifies the proof with the separate pinned `lec-groth16-gate-v2`.
 * Single upstream attempt — NO auto-retry on this POST.
 */
async function handleShieldedV2Submit(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  mode: 'unshield' | 'transfer',
): Promise<Response> {
  const contentType =
    mode === 'unshield' ? LECUNSHIELD2_SUBMIT_PROXY_CONTENT_TYPE : LECS2_SUBMIT_PROXY_CONTENT_TYPE;
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `LECS2 bundle exceeds ${MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `LECS2 bundle exceeds ${MAX_SHIELDED_V2_SUBMIT_PROXY_BODY_BYTES} B`);
  }
  if (bytes.length < LECS2_MIN_BYTES) {
    return jsonError(400, 'E-1103', `LECS2 bundle truncated (${bytes.length} B < ${LECS2_MIN_BYTES} B)`);
  }
  if (bytes.length > SHIELDED_V2_K8_BYTES) {
    return jsonError(413, 'E-1106', `LECS2 bundle exceeds ${SHIELDED_V2_K8_BYTES} B`);
  }
  for (let i = 0; i < LECS2_MAGIC.length; i++) {
    if (bytes[i] !== LECS2_MAGIC.charCodeAt(i)) {
      return jsonError(400, 'E-1103', 'MEDIA_MAGIC_MISMATCH: bundle magic invalid, expected LECS2');
    }
  }
  if (bytes[5] !== 1) {
    return jsonError(400, 'E-1103', 'LECS2 wire version must be 1');
  }
  const kind = bytes[6]!;
  if (kind !== 2 && kind !== 8) {
    return jsonError(400, 'E-1103', `unsupported LECS2 bundle kind ${kind} (expected 2 or 8)`);
  }
  if (bytes[7] !== 0) {
    return jsonError(400, 'E-1103', 'LECS2 reserved flags byte must be 0');
  }
  const expectedLen = 228 + 128 * kind;
  if (bytes.length !== expectedLen) {
    return jsonError(400, 'E-1103', `LECS2 bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`);
  }
  if (readU32LE(bytes, bytes.length - 4) !== bytes.length) {
    return jsonError(400, 'E-1103', 'LECS2 total_len trailer does not match byte length');
  }
  // Exit metadata: ext(32) | recipient_pkh_32(32) | unshield_amount_lem u64 | deadline u64.
  const exitMetaOff = 16 + 128 + 128 * kind;
  const unshieldAmountOff = exitMetaOff + 32 + 32;
  let unshieldAmount = 0n;
  for (let i = 7; i >= 0; i--) unshieldAmount = (unshieldAmount << 8n) | BigInt(bytes[unshieldAmountOff + i]!);
  const isExit = unshieldAmount > 0n;
  if (mode === 'unshield' && !isExit) {
    return jsonError(400, 'E-1103', 'application/lecunshield2 requires an exit bundle (unshield_amount_lem > 0)');
  }
  if (mode === 'transfer' && isExit) {
    return jsonError(400, 'E-1103', 'application/lecs2 carries only z→z bundles (unshield_amount_lem == 0); use application/lecunshield2');
  }
  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': contentType },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/**
 * `POST /v1/submit` with `Content-Type: application/lecs1` — raw shielded bundle.
 * Same-origin/query gates already ran in `handleSubmitPost`; here we enforce the
 * LECS1 byte cap (declared + ACTUAL streamed) and the cheap wire header gate
 * (magic, version, kind, flags, exact length, total_len trailer) before forwarding.
 * The edge re-parses, checks policy and verifies the BN254 Groth16 proof itself.
 */
async function handleShieldedSubmit(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > SHIELDED_MAX_BUNDLE_BYTES) {
      return jsonError(413, 'E-1106', `shielded bundle exceeds ${SHIELDED_MAX_BUNDLE_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, SHIELDED_MAX_BUNDLE_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `shielded bundle exceeds ${SHIELDED_MAX_BUNDLE_BYTES} B`);
  }
  if (bytes.length < SHIELDED_MIN_BUNDLE_BYTES) {
    return jsonError(400, 'E-1103', `LECS1 bundle truncated (${bytes.length} B < ${SHIELDED_MIN_BUNDLE_BYTES} B)`);
  }
  for (let i = 0; i < LECS1_MAGIC.length; i++) {
    if (bytes[i] !== LECS1_MAGIC.charCodeAt(i)) {
      return jsonError(400, 'E-1103', 'bundle magic invalid, expected LECS1');
    }
  }
  if (bytes[5] !== 1) {
    return jsonError(400, 'E-1103', 'LECS1 wire version must be 1');
  }
  const kind = bytes[6]!;
  if (!SHIELDED_BUNDLE_KINDS.includes(kind)) {
    return jsonError(400, 'E-1103', `unsupported LECS1 bundle kind ${kind} (expected 2 or 8)`);
  }
  if (bytes[7] !== 0) {
    return jsonError(400, 'E-1103', 'LECS1 reserved flags byte must be 0');
  }
  const expectedLen = 148 + 128 * kind;
  if (bytes.length !== expectedLen) {
    return jsonError(400, 'E-1103', `LECS1 bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`);
  }
  if (readU32LE(bytes, bytes.length - 4) !== bytes.length) {
    return jsonError(400, 'E-1103', 'LECS1 total_len trailer does not match byte length');
  }
  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': SHIELDED_SUBMIT_PROXY_CONTENT_TYPE },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/**
 * Pure-ish request handler (fetch injectable for unit tests and live verification).
 */
export async function handleProxy(request: Request, opts: ProxyOptions = {}): Promise<Response> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return jsonError(400, 'E-0903', 'invalid request URL');
  }
  const method = request.method.toUpperCase();
  const validated = validatePathAndQuery(url);
  if (validated instanceof Response) return validated;

  const upstreamBase = (opts.upstreamBase ?? LIVE_INDEXER_BASE).replace(/\/+$/, '');
  const fetchImpl = opts.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const timeoutMs = opts.timeoutMs ?? 10_000;

  if (method === 'POST') {
    if (url.pathname === '/v1/faucet') {
      return shieldedOnlyGone('POST /v1/faucet (public faucet)');
    }
    if (url.pathname === '/v1/faucet/voucher') {
      return handleFaucetVoucherPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    if (url.pathname === '/v1/faucet/shielded') {
      return handleShieldedFaucetPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    if (url.pathname === '/v1/submit') {
      return handleSubmitPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    if (url.pathname === '/v1/tokens/icon') {
      return handleTokenIconPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    return jsonError(405, 'E-0903', 'POST is only allowed on /v1/faucet/voucher, /v1/faucet/shielded, /v1/submit and /v1/tokens/icon', { allow: 'GET' });
  }
  if (method !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy (except POST /v1/faucet/voucher, /v1/faucet/shielded, /v1/submit and /v1/tokens/icon)', {
      allow: url.pathname === '/v1/faucet/voucher' || url.pathname === '/v1/faucet/shielded' || url.pathname === '/v1/submit' || url.pathname === '/v1/tokens/icon' ? 'POST' : 'GET',
    });
  }
  // Phase 14D — deprecated public routes answer 410 E-1116 (honest Shielded-Only refusal).
  if (DEPRECATED_GET_PATHS.includes(url.pathname) || DEPRECATED_GET_PATTERNS.some((re) => re.test(url.pathname))) {
    return shieldedOnlyGone(`GET ${url.pathname}`);
  }
  if (!isAllowedGetPath(url.pathname)) {
    return jsonError(404, 'E-0404', `route ${url.pathname} is not proxied`);
  }
  if (url.pathname === '/v1/shielded/leaves') {
    const qErr = validateShieldedLeavesQuery(url);
    if (qErr) return qErr;
  }
  if (
    (url.pathname === '/v1/shielded/status' ||
      url.pathname === '/v1/shielded/params' ||
      url.pathname === '/v1/shielded/v3/params') &&
    url.search !== ''
  ) {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/shielded/*');
  }
  if (/^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(url.pathname) && url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/tokens/icon/*');
  }

  const target = `${upstreamBase}${validated.path}${validated.search}`;
  if (isIconGetPath(url.pathname)) {
    return handleIconGet(target, fetchImpl, timeoutMs);
  }
  return fetchUpstream(target, { method: 'GET', headers: { Accept: 'application/json' } }, fetchImpl, timeoutMs);
}

/** Fetch an icon upstream and enforce the sandboxed binary response headers. */
async function handleIconGet(target: string, fetchImpl: typeof fetch, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const upstream = await fetchImpl(target, { method: 'GET', headers: { Accept: 'image/png, image/webp' }, redirect: 'manual', signal: controller.signal });
    if (upstream.status >= 300 && upstream.status < 400) {
      return jsonError(502, 'E-0404', 'live indexer redirected; refusing to follow');
    }
    const ct = (upstream.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    if (upstream.ok) {
      if (ct !== 'image/png' && ct !== 'image/webp') {
        return jsonError(502, 'E-0404', 'upstream icon had an invalid content-type');
      }
    }
    const body = await upstream.arrayBuffer();
    if (!upstream.ok) return new Response(body, { status: upstream.status, headers: buildUpstreamHeaders(upstream) });
    return new Response(body, {
      status: 200,
      headers: {
        'content-type': ct === 'image/webp' ? 'image/webp' : 'image/png',
        'cache-control': 'public, max-age=31536000, immutable',
        'content-security-policy': "sandbox; default-src 'none'",
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'x-content-type-options': 'nosniff',
        'cross-origin-resource-policy': 'same-origin',
        'referrer-policy': 'no-referrer',
        'x-robots-tag': 'noindex, nofollow',
      },
    });
  } catch (e) {
    const reason = e instanceof Error ? e.message : 'network error';
    return jsonError(502, 'E-0404', `live indexer unreachable: ${reason}`);
  } finally {
    clearTimeout(timeout);
  }
}

/** `POST /v1/tokens/icon` — raw PNG/WebP upload (≤ 32,768 B, same-origin only). */
async function handleTokenIconPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  if (url.search !== '') return jsonError(400, 'E-0903', 'query string is not allowed on /v1/tokens/icon');
  if (!hasSameOriginProof(request, url)) return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  if (ct !== 'image/png' && ct !== 'image/webp') {
    return jsonError(415, 'E-1103', `icon upload requires Content-Type image/png or image/webp (got ${ct === '' ? 'none' : ct})`);
  }
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_ICON_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `icon body exceeds ${MAX_ICON_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_ICON_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) return jsonError(413, 'E-1106', `icon body exceeds ${MAX_ICON_PROXY_BODY_BYTES} B`);
  if (bytes.length === 0) return jsonError(400, 'E-1103', 'empty icon body');
  // Cheap magic ↔ declared media check (the edge re-validates PNG/WebP fully).
  const isPng = bytes.length >= 8 && ICON_PNG_SIG.every((b, i) => bytes[i] === b);
  const isWebp = bytes.length >= 12 && asciiAt(bytes, 0, 4) === 'RIFF' && asciiAt(bytes, 8, 4) === 'WEBP';
  if (ct === 'image/png' && !isPng) return jsonError(400, 'E-1103', 'icon body is not a PNG binary');
  if (ct === 'image/webp' && !isWebp) return jsonError(400, 'E-1103', 'icon body is not a WebP binary');
  return fetchUpstream(
    `${upstreamBase}/v1/tokens/icon`,
    { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': ct }, body: bytes as unknown as BodyInit },
    fetchImpl,
    timeoutMs,
  );
}

function asciiAt(bytes: Uint8Array, off: number, len: number): string {
  let s = '';
  for (let i = 0; i < len; i++) s += String.fromCharCode(bytes[off + i] ?? 0);
  return s;
}

/** `application/lectk1` on `POST /v1/submit` — cap, magic, version, op, reserved. */
async function handleLectK1Submit(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_LECTK1_SUBMIT_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `LECTK1 body exceeds ${MAX_LECTK1_SUBMIT_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_LECTK1_SUBMIT_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) return jsonError(413, 'E-1106', `LECTK1 body exceeds ${MAX_LECTK1_SUBMIT_PROXY_BODY_BYTES} B`);
  if (bytes.length < 12) return jsonError(400, 'E-1103', 'LECTK1 tx truncated');
  for (let i = 0; i < LECTK1_MAGIC.length; i++) {
    if (bytes[i]! !== LECTK1_MAGIC.charCodeAt(i)) return jsonError(400, 'E-1103', 'LECTK1 tx magic invalid');
  }
  if (bytes[6]! !== 1) return jsonError(400, 'E-1103', 'LECTK1 version must be 1');
  if (bytes[7]! < 1 || bytes[7]! > 10) return jsonError(400, 'E-1103', 'LECTK1 op must be 1..10');
  if (bytes[8]! !== 0) return jsonError(400, 'E-1103', 'LECTK1 reserved byte must be 0');
  return fetchUpstream(
    `${upstreamBase}${url.pathname}`,
    { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': LECTK1_SUBMIT_PROXY_CONTENT_TYPE }, body: bytes as unknown as BodyInit },
    fetchImpl,
    timeoutMs,
  );
}

/** `application/lecamm1` on `POST /v1/submit` — cap 4 KiB, magic, version, op, reserved. */
async function handleLecAmm1Submit(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_LECAMM1_SUBMIT_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `LECAMM1 body exceeds ${MAX_LECAMM1_SUBMIT_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_LECAMM1_SUBMIT_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) return jsonError(413, 'E-1106', `LECAMM1 body exceeds ${MAX_LECAMM1_SUBMIT_PROXY_BODY_BYTES} B`);
  if (bytes.length < 12) return jsonError(400, 'E-1103', 'LECAMM1 tx truncated');
  for (let i = 0; i < LECAMM1_MAGIC.length; i++) {
    if (bytes[i]! !== LECAMM1_MAGIC.charCodeAt(i)) return jsonError(400, 'E-1103', 'LECAMM1 tx magic invalid');
  }
  if (bytes[7]! !== 1) return jsonError(400, 'E-1103', 'LECAMM1 version must be 1');
  if (bytes[8]! < 1 || bytes[8]! > 3) return jsonError(400, 'E-1103', 'LECAMM1 op must be 1..3');
  if (bytes[9]! !== 0) return jsonError(400, 'E-1103', 'LECAMM1 reserved byte must be 0');
  return fetchUpstream(
    `${upstreamBase}${url.pathname}`,
    { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': LECAMM1_SUBMIT_PROXY_CONTENT_TYPE }, body: bytes as unknown as BodyInit },
    fetchImpl,
    timeoutMs,
  );
}

/** Cloudflare Pages Functions entry point for `/v1/*`. */
export async function onRequest(context: PagesFunctionContext): Promise<Response> {
  return handleProxy(context.request, {
    upstreamBase: resolveUpstreamBase(context.env),
  });
}
