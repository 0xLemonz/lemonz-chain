/**
 * Same-origin proxy for the live public Lemonz Chain testnet (`lec-edge`).
 *
 * Cloudflare Pages route: `/v1/*` → `${LEC_LIVE_INDEXER_BASE}/v1/*`
 *
 * Why this exists:
 * - The portal's strict CSP keeps `connect-src 'self'`; no third-party origin is added
 *   to the browser policy and there are no CORS preflights.
 * - Read routes: GET only, on a fixed allowlist (no faucet, no tx lookup).
 *   Every other method ⇒ 405 `Allow: GET`; every other path ⇒ 404.
 * - The ONLY write route is `POST /v1/block` (browser WebWorker miner submission):
 *     · same-origin CSRF proof (`Origin` === request origin or `Sec-Fetch-Site: same-origin`,
 *       conflicting markers rejected),
 *     · `Content-Type: application/lec-block` (the canonical binary block wire accepted by
 *       lec-edge — `LECBLK1` empty blocks and `LECBLK5` MASP v3 blocks; JSON and any other
 *       type ⇒ 415),
 *     · an ACTUAL streamed byte cap of 65,536 B (`MAX_BLOCK_BYTES` in apps/cloud; Content-Length
 *       is never trusted), plus a cheap `LECBLK1` / `LECBLK5` magic+shape gate ⇒ 413 / 400,
 *     · required, validated `X-LEC-Miner-Id` (`^[0-9a-f]{16,32}$`) forwarded upstream.
 *   Every other POST (faucet, tip, work, …) stays 405 `Allow: GET`.
 * - Credentials/cookies are never forwarded, secrets are rejected in query parameter
 *   names, traversal is rejected, upstream redirects fail closed (3xx ⇒ 502), network
 *   failures become a truthful 502 JSON error, and every response is `cache-control:
 *   no-store` with value-validated `X-LEC-*` diagnostics forwarded.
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
  // Phase 8B Wave 7C-2: every response — including local 400/403/404/405/413/415/502
  // errors — stays out of search indexes. An upstream `x-robots-tag` is only
  // forwarded when it passes `isSafeUpstreamHeaderValue` (same `noindex, nofollow`).
  'x-robots-tag': 'noindex, nofollow',
} as const;

/** Actual streamed byte cap for `POST /v1/block` — mirrors `MAX_BLOCK_BYTES` (lec-edge). */
export const MAX_BLOCK_PROXY_BODY_BYTES = 65_536;

/** Canonical block wire content type (binary block wire); JSON is NOT accepted. */
export const BLOCK_PROXY_CONTENT_TYPE = 'application/lec-block';

/** Minimum `LECBLK1` wire: magic(7) | header(316) | bundle_count(1) | total_len(u32 LE). */
export const MIN_BLOCK_WIRE_BYTES = 7 + 316 + 1 + 4;
const BLOCK_MAGIC = 'LECBLK1';
/** Phase 16D — MASP v3 block wire magic (`LECBLK5`) accepted from the browser miner. */
const BLOCK5_MAGIC = 'LECBLK5';
const MAX_MASP_PROOFS_PER_BLOCK = 2;
const MASP_ITEM_MAX_BYTES = 4096;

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

/** Read-only GET routes the portal may call through the same-origin proxy. */
export const ALLOWED_GET_EXACT: readonly string[] = [
  '/v1/tip',
  '/v1/status',
  '/v1/pow',
  '/v1/value-pools',
  '/v1/turnstile',
  '/v1/fee-schedule',
  '/v1/compact',
  '/v1/peers',
  // P0-1: browser WebWorker miner work template (GET, read-only; miner id hex).
  '/v1/work',
  // Phase 14D — Shielded-Only reads (MASP v3).
  '/v1/shielded/status',
  '/v1/shielded/params',
  '/v1/shielded/v3/params',
  '/v1/shielded/leaves',
];
const ALLOWED_GET_PATTERNS: readonly RegExp[] = [
  /^\/v1\/headers\/\d+$/,
  /^\/v1\/bundles\/\d+$/,
];

/** Phase 14D — deprecated public routes ⇒ `410 GONE E-1116 SHIELDED_ONLY_CHAIN`. */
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

/** Validated miner identifier forwarded on GET /v1/work (`^[0-9a-f]{16,32}$`). */
export const MINER_ID_RE = /^[0-9a-f]{16,32}$/i;

/** True when `pathname` is on the portal's read-only GET allowlist. */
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

/** Resolve an optional HTTPS upstream override; the pinned live testnet edge is the default. */
export function resolveUpstreamBase(env?: Record<string, unknown>): string {
  const raw = typeof env?.LEC_LIVE_INDEXER_BASE === 'string' ? env.LEC_LIVE_INDEXER_BASE.trim() : '';
  if (raw) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'https:') return raw.replace(/\/+$/, '');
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

/** Same-origin CSRF proof: at least one positive marker, and no conflicting one. */
function hasSameOriginProof(request: Request, url: URL): boolean {
  const origin = request.headers.get('origin');
  const site = (request.headers.get('sec-fetch-site') ?? '').toLowerCase();
  if (origin !== null && origin !== url.origin) return false;
  if (site !== '' && site !== 'same-origin') return false;
  return origin === url.origin || site === 'same-origin';
}

/** Value-validated upstream response headers + no-store proxy defaults. */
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

/** Single upstream fetch: manual redirects (3xx ⇒ 502), timeout, no-store, validated headers. */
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

/**
 * Cheap canonical block-wire shape gate (mirrors apps/cloud light-pow `parseBlockWire`):
 *  - `LECBLK1`: magic + minimum length (legacy empty-block wire);
 *  - `LECBLK5`: magic `LECBLK5` | header(316) | masp_count u8 ∈ [1,2] |
 *    (u32le len | `LECS3`/`LECM3`/`LECMA1` item)* | u32le total_len == byte length.
 * Returns an error string when invalid, null when the shape is acceptable.
 */
export function validateBlockWireShape(bytes: Uint8Array): string | null {
  if (bytes.length < MIN_BLOCK_WIRE_BYTES) {
    return `block wire truncated (${bytes.length} B < ${MIN_BLOCK_WIRE_BYTES} B)`;
  }
  const ascii = (off: number, len: number): string =>
    off + len <= bytes.length ? String.fromCharCode(...bytes.subarray(off, off + len)) : '';
  const magic7 = ascii(0, 7);
  if (magic7 === BLOCK_MAGIC) return null;
  if (magic7 !== BLOCK5_MAGIC) return 'block wire invalid magic, expected LECBLK1 or LECBLK5';
  const trailerOff = bytes.length - 4;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint32(trailerOff, true) !== bytes.length) {
    return `LECBLK5 total_len trailer does not match byte length ${bytes.length}`;
  }
  const countOff = 7 + 316;
  if (countOff >= trailerOff) return 'LECBLK5 missing masp_count';
  let cur = countOff;
  const maspCount = bytes[cur++]!;
  if (maspCount === 0) return 'LECBLK5 must carry 1..2 masp items (encode empty blocks as LECBLK1)';
  if (maspCount > MAX_MASP_PROOFS_PER_BLOCK) {
    return `LECBLK5 carries ${maspCount} MASP items > budget ${MAX_MASP_PROOFS_PER_BLOCK}`;
  }
  for (let i = 0; i < maspCount; i++) {
    if (cur + 4 > trailerOff) return `LECBLK5 truncated masp item length at index ${i}`;
    const len = dv.getUint32(cur, true);
    cur += 4;
    if (len === 0 || len > MASP_ITEM_MAX_BYTES) return `LECBLK5 masp item ${i} has invalid length ${len}`;
    if (cur + len > trailerOff) return `LECBLK5 masp item ${i} length ${len} overruns the block body`;
    const itemMagic5 = ascii(cur, 5);
    const itemMagic6 = ascii(cur, 6);
    if (itemMagic5 !== 'LECS3' && itemMagic5 !== 'LECM3' && itemMagic6 !== 'LECMA1') {
      return `LECBLK5 masp item ${i} has an unknown magic`;
    }
    cur += len;
  }
  if (cur !== trailerOff) return `LECBLK5 has ${trailerOff - cur} trailing byte(s) before the trailer`;
  return null;
}

/**
 * `POST /v1/block` — the portal's only write route (browser WebWorker miner).
 * Gate order: query/CSRF → content-type → miner id → size cap (declared + actual) →
 * cheap LECBLK1/LECBLK5 shape gate → forward the exact wire bytes upstream.
 */
async function handleBlockPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  if (url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/block');
  }
  if (!hasSameOriginProof(request, url)) {
    return jsonError(403, 'E-0404', 'cross-site POST rejected: same-origin only');
  }
  const ct = (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  if (ct !== BLOCK_PROXY_CONTENT_TYPE) {
    return jsonError(415, 'E-0903', `content-type must be ${BLOCK_PROXY_CONTENT_TYPE}`);
  }
  const rawMinerId = request.headers.get('x-lec-miner-id');
  if (rawMinerId === null) {
    return jsonError(400, 'E-0903', 'X-LEC-Miner-Id header is required on POST /v1/block');
  }
  const trimmedMinerId = rawMinerId.trim();
  if (!MINER_ID_RE.test(trimmedMinerId)) {
    return jsonError(400, 'E-0903', 'invalid X-LEC-Miner-Id header (expected 16-32 hex chars)');
  }
  const minerId = trimmedMinerId.toLowerCase();
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_BLOCK_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `block body exceeds ${MAX_BLOCK_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_BLOCK_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `block body exceeds ${MAX_BLOCK_PROXY_BODY_BYTES} B`);
  }
  if (bytes.length < MIN_BLOCK_WIRE_BYTES) {
    return jsonError(400, 'E-1103', `block wire truncated (${bytes.length} B < ${MIN_BLOCK_WIRE_BYTES} B)`);
  }
  const shapeErr = validateBlockWireShape(bytes);
  if (shapeErr) return jsonError(400, 'E-1103', shapeErr);
  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': BLOCK_PROXY_CONTENT_TYPE,
        'X-LEC-Miner-Id': minerId,
      },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

/** Pure-ish request handler (fetch injectable for unit tests and live verification). */
export async function handleProxy(request: Request, opts: ProxyOptions = {}): Promise<Response> {
  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return jsonError(400, 'E-0903', 'invalid request URL');
  }
  const method = request.method.toUpperCase();
  const upstreamBase = (opts.upstreamBase ?? LIVE_INDEXER_BASE).replace(/\/+$/, '');
  const fetchImpl = opts.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const timeoutMs = opts.timeoutMs ?? 10_000;

  if (method === 'POST') {
    if (url.pathname !== '/v1/block') {
      return jsonError(405, 'E-0903', 'POST is only allowed on /v1/block', { allow: 'GET' });
    }
    const validatedPost = validatePathAndQuery(url);
    if (validatedPost instanceof Response) return validatedPost;
    return handleBlockPost(request, url, upstreamBase, fetchImpl, timeoutMs);
  }
  if (method !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy (except POST /v1/block)', {
      allow: url.pathname === '/v1/block' ? 'POST' : 'GET',
    });
  }

  const validated = validatePathAndQuery(url);
  if (validated instanceof Response) return validated;
  if (isShieldedOnlyDeprecatedPath(url.pathname)) {
    return jsonError(
      410,
      'E-1116',
      `SHIELDED_ONLY_CHAIN: ${url.pathname} is retired on the Shielded-Only chain — use MASP v3 shielded endpoints only`,
    );
  }
  if (!isAllowedGetPath(url.pathname)) {
    return jsonError(404, 'E-0404', `route ${url.pathname} is not proxied`);
  }
  if (
    url.pathname === '/v1/tokens' ||
    url.pathname === '/v1/pools' ||
    url.pathname === '/v1/pools/quote' ||
    /^\/v1\/balances\/[0-9a-f]{40}$/.test(url.pathname) ||
    /^\/v1\/tokens\/[0-9a-f]{64}$/.test(url.pathname) ||
    /^\/v1\/tokens\/[0-9a-f]{64}\/icon$/.test(url.pathname) ||
    /^\/v1\/tokens\/icon\/[0-9a-f]{64}$/.test(url.pathname) ||
    /^\/v1\/pools\/[0-9a-f]{64}$/.test(url.pathname)
  ) {
    const qErr = validateTokenPoolQuery(url);
    if (qErr) return qErr;
  }

  // P0-1: /v1/work accepts a validated `X-LEC-Miner-Id` header (never forwarded on
  // any other route). Anything else present is rejected fail-closed (400).
  let minerId: string | null = null;
  if (validated.path === '/v1/work') {
    const rawMinerId = request.headers.get('x-lec-miner-id');
    if (rawMinerId !== null) {
      const trimmed = rawMinerId.trim();
      if (!MINER_ID_RE.test(trimmed)) {
        return jsonError(400, 'E-0903', 'invalid X-LEC-Miner-Id header (expected 16-32 hex chars)');
      }
      minerId = trimmed.toLowerCase();
    }
  }

  const target = `${upstreamBase}${validated.path}${validated.search}`;
  if (isIconGetPath(url.pathname)) {
    return handleIconGet(target, fetchImpl, timeoutMs);
  }
  const upstreamHeaders: Record<string, string> = { Accept: 'application/json' };
  if (minerId) upstreamHeaders['X-LEC-Miner-Id'] = minerId;

  return fetchUpstream(target, { method: 'GET', headers: upstreamHeaders }, fetchImpl, timeoutMs);
}

/** Fetch an icon upstream and enforce sandboxed binary response headers. */
async function handleIconGet(target: string, fetchImpl: typeof fetch, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const upstream = await fetchImpl(target, { method: 'GET', headers: { Accept: 'image/png, image/webp' }, redirect: 'manual', signal: controller.signal });
    if (upstream.status >= 300 && upstream.status < 400) {
      return jsonError(502, 'E-0404', 'live indexer redirected; refusing to follow');
    }
    const ct = (upstream.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
    if (upstream.ok && ct !== 'image/png' && ct !== 'image/webp') {
      return jsonError(502, 'E-0404', 'upstream icon had an invalid content-type');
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

/** Cloudflare Pages Functions entry point for `/v1/*`. */
export async function onRequest(context: PagesFunctionContext): Promise<Response> {
  return handleProxy(context.request, {
    upstreamBase: resolveUpstreamBase(context.env),
  });
}
