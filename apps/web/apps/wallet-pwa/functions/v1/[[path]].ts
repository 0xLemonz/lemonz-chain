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
 *   `/v1/faucet/balance`). Everything else ⇒ 405/404.
 * - `POST` is allowed ONLY on `/v1/faucet` and `/v1/submit`, and only with:
 *     · same-origin proof (`Origin` === request origin or `Sec-Fetch-Site: same-origin`,
 *       conflicting markers rejected),
 *     · `POST /v1/faucet`: `Content-Type: application/json` + shape gate + ACTUAL streamed
 *       byte cap of 1,024 B (Content-Length is never trusted),
 *     · `POST /v1/submit`: `Content-Type: application/lect1` + cheap `LECT1` transfer magic gate
 *       + ACTUAL streamed byte cap of 8,192 B (mirrors `LECT1_MAX_TX_BYTES`), OR
 *       `Content-Type: application/lecs1` + cheap `LECS1` shielded bundle wire gate
 *       (magic, version 1, kind 2|8, flags 0, exact length, total_len trailer)
 *       + ACTUAL streamed byte cap of 1,172 B (mirrors `SHIELDED_MAX_BUNDLE_BYTES`);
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
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
  // Wave 5 security checklist (Bob #710 / Suçuk #711): proxied responses stay out of
  // search indexes; no `Access-Control-Allow-Origin: *` is ever added (same-origin only).
  'x-robots-tag': 'noindex, nofollow',
} as const;

/** Actual streamed byte cap for `POST /v1/faucet` (wallet sends its compact 45/46-char testnet `tut…` public receiving address, ~60 B JSON; the 2.7 kB shielded `zut…` form is intentionally rejected here). */
export const MAX_FAUCET_PROXY_BODY_BYTES = 1024;

/** Actual streamed byte cap for `POST /v1/submit` — mirrors `LECT1_MAX_TX_BYTES` (lec-edge). */
export const MAX_SUBMIT_PROXY_BODY_BYTES = 8192;

/** Canonical LECT1 transfer wire content type (binary); JSON is NOT accepted on /v1/submit. */
export const SUBMIT_PROXY_CONTENT_TYPE = 'application/lect1';

/** Canonical LECS1 shielded (BN254 Groth16) bundle content type on `POST /v1/submit`. */
export const SHIELDED_SUBMIT_PROXY_CONTENT_TYPE = 'application/lecs1';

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
  '/v1/faucet/balance',
  '/v1/public/account',
  '/v1/shielded/status',
  '/v1/shielded/params',
];
const ALLOWED_GET_PATTERNS: readonly RegExp[] = [/^\/v1\/headers\/\d+$/, /^\/v1\/bundles\/\d+$/];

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
 * `POST /v1/submit` — the wallet's ONLY binary write route (signed `LECT1` public transfer).
 * Hardened like portal's `POST /v1/block`: query/CSRF → content-type → size cap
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
  if (ct === SHIELDED_SUBMIT_PROXY_CONTENT_TYPE) {
    return handleShieldedSubmit(request, url, upstreamBase, fetchImpl, timeoutMs);
  }
  if (ct !== SUBMIT_PROXY_CONTENT_TYPE) {
    return jsonError(415, 'E-0903', `content-type must be ${SUBMIT_PROXY_CONTENT_TYPE} or ${SHIELDED_SUBMIT_PROXY_CONTENT_TYPE}`);
  }
  const declared = request.headers.get('content-length');
  if (declared !== null) {
    const n = Number(declared);
    if (!Number.isFinite(n) || n < 0 || n > MAX_SUBMIT_PROXY_BODY_BYTES) {
      return jsonError(413, 'E-1106', `submit body exceeds ${MAX_SUBMIT_PROXY_BODY_BYTES} B`);
    }
  }
  let bytes: Uint8Array | null;
  try {
    bytes = await readBodyCapped(request, MAX_SUBMIT_PROXY_BODY_BYTES);
  } catch {
    return jsonError(400, 'E-0903', 'unreadable request body');
  }
  if (bytes === null) {
    return jsonError(413, 'E-1106', `submit body exceeds ${MAX_SUBMIT_PROXY_BODY_BYTES} B`);
  }
  // Cheap shape gate only — the edge re-parses + verifies the Ed25519 signature.
  if (bytes.length < MIN_LECT1_TRANSFER_BYTES) {
    return jsonError(400, 'E-1103', `LECT1 tx truncated (${bytes.length} B < ${MIN_LECT1_TRANSFER_BYTES} B)`);
  }
  for (let i = 0; i < LECT1_MAGIC.length; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) {
      return jsonError(400, 'E-1103', 'tx magic invalid, expected LECT1');
    }
  }
  if (bytes[5] !== 1 || bytes[6] !== 1 || bytes[7] !== 0) {
    return jsonError(400, 'E-1103', 'only LECT1 v1 transfer txs (kind=1) are accepted on /v1/submit');
  }
  const target = `${upstreamBase}${url.pathname}`;
  return fetchUpstream(
    target,
    {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': SUBMIT_PROXY_CONTENT_TYPE },
      body: bytes as unknown as BodyInit,
    },
    fetchImpl,
    timeoutMs,
  );
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0;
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
      return handleFaucetPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    if (url.pathname === '/v1/submit') {
      return handleSubmitPost(request, url, upstreamBase, fetchImpl, timeoutMs);
    }
    return jsonError(405, 'E-0903', 'POST is only allowed on /v1/faucet and /v1/submit', { allow: 'GET' });
  }
  if (method !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy (except POST /v1/faucet and /v1/submit)', {
      allow: url.pathname === '/v1/faucet' || url.pathname === '/v1/submit' ? 'POST' : 'GET',
    });
  }
  if (!isAllowedGetPath(url.pathname)) {
    return jsonError(404, 'E-0404', `route ${url.pathname} is not proxied`);
  }
  if (url.pathname === '/v1/public/account') {
    const qErr = validatePublicAccountQuery(url);
    if (qErr) return qErr;
  }
  if ((url.pathname === '/v1/shielded/status' || url.pathname === '/v1/shielded/params') && url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/shielded/*');
  }

  const target = `${upstreamBase}${validated.path}${validated.search}`;
  return fetchUpstream(target, { method: 'GET', headers: { Accept: 'application/json' } }, fetchImpl, timeoutMs);
}

/** Cloudflare Pages Functions entry point for `/v1/*`. */
export async function onRequest(context: PagesFunctionContext): Promise<Response> {
  return handleProxy(context.request, {
    upstreamBase: resolveUpstreamBase(context.env),
  });
}
