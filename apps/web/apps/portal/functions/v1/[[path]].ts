/**
 * Same-origin READ-ONLY proxy for the live public Lemonz Chain testnet (`lec-edge`).
 *
 * Cloudflare Pages route: `/v1/*` → `${LEC_LIVE_INDEXER_BASE}/v1/*`
 *
 * Why this exists:
 * - The portal's strict CSP keeps `connect-src 'self'`; no third-party origin is added
 *   to the browser policy and there are no CORS preflights.
 * - GET only, on a fixed allowlist of read routes (no faucet, no POST, no tx lookup).
 *   Every other method ⇒ 405 `Allow: GET`; every other path ⇒ 404.
 * - Credentials/cookies are never forwarded, secrets are rejected in query parameter
 *   names, traversal is rejected, upstream redirects fail closed (3xx ⇒ 502), network
 *   failures become a truthful 502 JSON error, and every response is `cache-control:
 *   no-store` with value-validated `X-LEC-*` diagnostics forwarded.
 */

export const LIVE_INDEXER_BASE = 'https://lec-edge.lemonz-chain.workers.dev';

export const LIVE_PROXY_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
} as const;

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
];
const ALLOWED_GET_PATTERNS: readonly RegExp[] = [/^\/v1\/headers\/\d+$/, /^\/v1\/bundles\/\d+$/];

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

/** Pure-ish request handler (fetch injectable for unit tests and live verification). */
export async function handleProxy(request: Request, opts: ProxyOptions = {}): Promise<Response> {
  if (request.method.toUpperCase() !== 'GET') {
    return jsonError(405, 'E-0903', 'GET only on live indexer proxy (read-only portal)', { allow: 'GET' });
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return jsonError(400, 'E-0903', 'invalid request URL');
  }

  const validated = validatePathAndQuery(url);
  if (validated instanceof Response) return validated;
  if (!isAllowedGetPath(url.pathname)) {
    return jsonError(404, 'E-0404', `route ${url.pathname} is not proxied`);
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

  const upstreamBase = (opts.upstreamBase ?? LIVE_INDEXER_BASE).replace(/\/+$/, '');
  const target = `${upstreamBase}${validated.path}${validated.search}`;
  const fetchImpl = opts.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  const upstreamHeaders: Record<string, string> = { Accept: 'application/json' };
  if (minerId) upstreamHeaders['X-LEC-Miner-Id'] = minerId;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), opts.timeoutMs ?? 10_000);
  let upstream: Response;
  try {
    upstream = await fetchImpl(target, {
      method: 'GET',
      headers: upstreamHeaders,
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
  return new Response(body, { status: upstream.status, headers });
}

/** Cloudflare Pages Functions entry point for `/v1/*`. */
export async function onRequest(context: PagesFunctionContext): Promise<Response> {
  return handleProxy(context.request, {
    upstreamBase: resolveUpstreamBase(context.env),
  });
}
