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
 * - `POST` is allowed ONLY on `/v1/faucet`, and only with:
 *     · same-origin proof (`Origin` === request origin OR `Sec-Fetch-Site: same-origin`),
 *     · `Content-Type: application/json`,
 *     · an ACTUAL streamed byte cap of 1,024 B (Content-Length is never trusted),
 *     · `redirect: 'manual'` and all 3xx rejected.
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
} as const;

/** Actual streamed byte cap for `POST /v1/faucet` (wallet sends its compact 45/46-char testnet `tut…` public receiving address, ~60 B JSON; the 2.7 kB shielded `zut…` form is intentionally rejected here). */
export const MAX_FAUCET_PROXY_BODY_BYTES = 1024;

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

async function handleFaucetPost(
  request: Request,
  url: URL,
  upstreamBase: string,
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<Response> {
  // CSRF: require same-origin proof (Origin header or Sec-Fetch-Site).
  if (url.search !== '') {
    return jsonError(400, 'E-0903', 'query string is not allowed on /v1/faucet');
  }
  const origin = request.headers.get('origin');
  const site = request.headers.get('sec-fetch-site');
  const sameOrigin = (origin !== null && origin === url.origin) || (site ?? '').toLowerCase() === 'same-origin';
  if (!sameOrigin) {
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
    if (url.pathname !== '/v1/faucet') {
      return jsonError(405, 'E-0903', 'POST is only allowed on /v1/faucet', { allow: 'GET' });
    }
    return handleFaucetPost(request, url, upstreamBase, fetchImpl, timeoutMs);
  }
  if (method !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy (except POST /v1/faucet)', {
      allow: url.pathname === '/v1/faucet' ? 'POST' : 'GET',
    });
  }
  if (!isAllowedGetPath(url.pathname)) {
    return jsonError(404, 'E-0404', `route ${url.pathname} is not proxied`);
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
