/**
 * Same-origin read-only proxy for the live public Lemonz Chain testnet indexer.
 *
 * Cloudflare Pages route: `/v1/*` → `${LIVE_INDEXER_BASE}/v1/*`
 *
 * Why this exists:
 * - The explorer's strict CSP keeps `connect-src 'self'`; no third-party origin is
 *   added to the browser policy and there are no CORS preflights.
 * - This function forwards read-only GET requests only, drops all credentials/cookies,
 *   and passes through the real upstream status/body/error.
 * - It never invents data: network failures become a truthful 502 JSON error.
 * - `/v1/tx/{txid}` is deliberately refused (explorer decodes locally from compact
 *   blocks and never puts txids in a URL).
 */

/** Live Cloud-LEC edge (`lec-edge`); matches `wallet-pwa` and `portal` proxies. */
export const LIVE_INDEXER_BASE = 'https://lec-edge.lemonz-chain.workers.dev';

export const LIVE_PROXY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  // Phase 24C (@bob #893 & @sucuk #895) — Pages Functions responses bypass `_headers`,
  // so the proxy sets HSTS itself (same 1-year policy as `_headers`).
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
  // Phase 8B Wave 7C-1 (Suçuk #718 P1): every response — including local
  // 400/403/404/405/502 errors — stays out of search indexes. An upstream
  // `x-robots-tag` is only forwarded when it passes `isSafeUpstreamHeaderValue`.
  'x-robots-tag': 'noindex, nofollow',
} as const;

/**
 * Cloud-LEC edge diagnostics forwarded verbatim (after value validation) so the UI's
 * `LoadBadge` / provenance badges read the real `X-LEC-Load`, `X-LEC-Quota`, … values.
 * Before the 2026-12-31 live fix the proxy only forwarded provenance/snapshot/finality
 * and silently dropped every other `X-LEC-*` header ⇒ the explorer showed `load: —`.
 * `cache-control` stays the proxy's own `no-store` (never cache live breaker state).
 */
/** Phase 8B Wave 5 — shielded pool GET routes explicitly allowed through the explorer proxy. */
export const ALLOWED_SHIELDED_GET_PATHS: readonly string[] = [
  '/v1/shielded/status',
  '/v1/shielded/params',
  '/v1/shielded/v3/params',
  '/v1/shielded/leaves',
];

/**
 * Phase 14C — public MASP v3 asset registry GET routes allowed through the explorer
 * proxy (turnstile metadata only; zero owner/amount data).
 */
export const ALLOWED_MASP_GET_PATHS: readonly string[] = ['/v1/masp/assets'];

/**
 * Phase 14D — Shielded-Only chain (`410 GONE E-1116 SHIELDED_ONLY_CHAIN`).
 * Deprecated public read routes are refused honestly in the explorer proxy.
 */
export const SHIELDED_ONLY_DEPRECATED_EXACT: readonly string[] = [
  '/v1/public/account',
  '/v1/faucet/balance',
  '/v1/tokens',
  '/v1/pools',
  '/v1/pools/quote',
];
export const SHIELDED_ONLY_DEPRECATED_PATTERNS: readonly RegExp[] = [
  /^\/v1\/balances\/[0-9a-f]{40}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/,
  /^\/v1\/pools\/[0-9a-f]{64}$/,
];

export function isShieldedOnlyDeprecatedPath(pathname: string): boolean {
  return SHIELDED_ONLY_DEPRECATED_EXACT.includes(pathname) || SHIELDED_ONLY_DEPRECATED_PATTERNS.some((re) => re.test(pathname));
}

/** Bound for `limit` on `GET /v1/shielded/leaves` (mirrors `SHIELDED_LEAVES_MAX_LIMIT`). */
export const SHIELDED_LEAVES_MAX_LIMIT = 512;

/** Strict query allowlist for `GET /v1/shielded/leaves` (`from`/`limit`, decimal, each once). */
export function validateShieldedLeavesQuery(url: URL): Response | null {
  for (const key of url.searchParams.keys()) {
    if (key !== 'from' && key !== 'limit') {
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

// ── Phase 10 Wave 2B — token / pool read routes ─────────────────────────────
export const TOKEN_POOL_GET_EXACT: readonly string[] = ['/v1/tokens', '/v1/pools', '/v1/pools/quote'];
export const TOKEN_POOL_GET_PATTERNS: readonly RegExp[] = [
  /^\/v1\/balances\/[0-9a-f]{40}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}$/,
  /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/,
  /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/,
  /^\/v1\/pools\/[0-9a-f]{64}$/,
];

export function isTokenPoolGetPath(pathname: string): boolean {
  return TOKEN_POOL_GET_EXACT.includes(pathname) || TOKEN_POOL_GET_PATTERNS.some((re) => re.test(pathname));
}

export function isIconGetPath(pathname: string): boolean {
  return /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(pathname) || /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(pathname);
}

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
  if (url.search !== '') return jsonError(400, 'E-0903', `query string is not allowed on ${p}`);
  return null;
}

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
 * True when `hostname` is a loopback / private / link-local literal (SSRF guard).
 * Fail-closed on malformed literals. Handles WHATWG-URL-normalized forms such as
 * `127.0.0.1` (from `0x7f000001` / `2130706433`), `[::1]` and `[::ffff:7f00:1]`.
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
      // ::, ::1 and deprecated IPv4-compatible ::a.b.c.d
      if (g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
      return ipv4IsPrivate(g[6]! >> 8, g[6]! & 0xff);
    }
    if (allZeroPrefix && g[5] === 0xffff) {
      // IPv4-mapped ::ffff:a.b.c.d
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
 * default. Phase 8B Wave 7C-1 (Suçuk #718 P1): the override must be a bare https
 * origin — no credentials, path, query or fragment, and never a loopback/private
 * IP literal — otherwise it is ignored (fail closed to `LIVE_INDEXER_BASE`).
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
  // Reject traversal/double-slash encoding attempts early; the fixed upstream origin
  // already prevents SSRF, and this keeps the forwarded path unambiguous.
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
  // Phase 8B Wave 5 — explicit shielded read allowlist: only the live shielded GET
  // routes are proxied. Status/params take no query string; leaves accepts only bounded
  // `from`/`limit` (Phase 8B Wave 7C-4).
  if (url.pathname.startsWith('/v1/shielded/')) {
    if (!ALLOWED_SHIELDED_GET_PATHS.includes(url.pathname)) {
      return jsonError(404, 'E-0404', `shielded route ${url.pathname} is not proxied`);
    }
    if (url.pathname === '/v1/shielded/leaves') {
      const qErr = validateShieldedLeavesQuery(url);
      if (qErr) return qErr;
    } else if (url.search !== '') {
      return jsonError(400, 'E-0903', 'query string is not allowed on /v1/shielded/*');
    }
  }
  // Phase 14C — public MASP v3 registry allowlist (strict allowlist, no query string).
  if (url.pathname.startsWith('/v1/masp/')) {
    if (!ALLOWED_MASP_GET_PATHS.includes(url.pathname)) {
      return jsonError(404, 'E-0404', `masp route ${url.pathname} is not proxied`);
    }
    if (url.search !== '') {
      return jsonError(400, 'E-0903', 'query string is not allowed on /v1/masp/*');
    }
  }
  // Phase 14D — Shielded-Only: deprecated public Pool/Turnstile/Tokens/AMM reads ⇒ 410 E-1116.
  if (isShieldedOnlyDeprecatedPath(url.pathname)) {
    return jsonError(
      410,
      'E-1116',
      `SHIELDED_ONLY_CHAIN: ${url.pathname} is retired on the Shielded-Only chain — use MASP v3 shielded endpoints only`,
    );
  }
  if (isTokenPoolGetPath(url.pathname)) {
    const qErr = validateTokenPoolQuery(url);
    if (qErr) return qErr;
  }
  for (const key of url.searchParams.keys()) {
    if (/viewkey|view_key|ivk|ovk|fvk|seed|mnemonic|spend_key|tx_key/i.test(key)) {
      return jsonError(400, 'E-0404', 'secrets are never allowed in URLs');
    }
  }
  return { path: url.pathname, search: url.search };
}

/**
 * Pure-ish request handler (fetch injectable for unit tests and live verification).
 */
export async function handleProxy(request: Request, opts: ProxyOptions = {}): Promise<Response> {
  if (request.method !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy', { allow: 'GET' });
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return jsonError(400, 'E-0903', 'invalid request URL');
  }

  const validated = validatePathAndQuery(url);
  if (validated instanceof Response) return validated;

  const upstreamBase = (opts.upstreamBase ?? LIVE_INDEXER_BASE).replace(/\/+$/, '');
  const target = `${upstreamBase}${validated.path}${validated.search}`;
  const fetchImpl = opts.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), opts.timeoutMs ?? 10_000);
  let upstream: Response;
  try {
    upstream = await fetchImpl(target, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'manual',
      signal: controller.signal,
    });
  } catch (e) {
    const reason = e instanceof Error ? e.message : 'network error';
    return jsonError(502, 'E-0404', `live indexer unreachable: ${reason}`);
  } finally {
    clearTimeout(timeout);
  }

  if (upstream.status >= 300 && upstream.status < 400) {
    return jsonError(502, 'E-0404', 'live indexer redirected; refusing to follow');
  }

  const body = await upstream.arrayBuffer();
  if (isIconGetPath(url.pathname)) {
    const ct = (upstream.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    if (upstream.ok && ct !== 'image/png' && ct !== 'image/webp') {
      return jsonError(502, 'E-0404', 'upstream icon had an invalid content-type');
    }
    if (upstream.ok) {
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
    }
  }
  const headers = new Headers(LIVE_PROXY_HEADERS);
  const upstreamType = upstream.headers.get('content-type');
  headers.set(
    'content-type',
    upstreamType && /json/i.test(upstreamType) ? 'application/json; charset=utf-8' : upstreamType ?? 'application/json; charset=utf-8',
  );
  // Preserve the indexer's provenance/snapshot/finality + Cloud-LEC edge diagnostics
  // (`X-LEC-Load`, `X-LEC-Quota`, `X-LEC-Failover`, `X-LEC-Node`, `X-LEC-Genesis`, …).
  for (const name of FORWARDED_UPSTREAM_HEADERS) {
    const value = upstream.headers.get(name);
    if (value && isSafeUpstreamHeaderValue(name, value)) headers.set(name, value);
  }

  return new Response(body, { status: upstream.status, headers });
}

/** Cloudflare Pages Functions entry point for `/v1/*`. */
export async function onRequest(context: PagesFunctionContext): Promise<Response> {
  return handleProxy(context.request, {
    upstreamBase: resolveUpstreamBase(context.env),
  });
}
