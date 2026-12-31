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
  'referrer-policy': 'no-referrer',
  'cross-origin-resource-policy': 'same-origin',
} as const;

/**
 * Cloud-LEC edge diagnostics forwarded verbatim (after value validation) so the UI's
 * `LoadBadge` / provenance badges read the real `X-LEC-Load`, `X-LEC-Quota`, … values.
 * Before the 2026-12-31 live fix the proxy only forwarded provenance/snapshot/finality
 * and silently dropped every other `X-LEC-*` header ⇒ the explorer showed `load: —`.
 * `cache-control` stays the proxy's own `no-store` (never cache live breaker state).
 */
/** Phase 8B Wave 5 — shielded pool GET routes explicitly allowed through the explorer proxy. */
export const ALLOWED_SHIELDED_GET_PATHS: readonly string[] = ['/v1/shielded/status', '/v1/shielded/params'];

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

/** Resolve an optional HTTPS upstream override; the live testnet is always the default. */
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
  // Phase 8B Wave 5 — explicit shielded read allowlist: only the two live
  // shielded GET routes are proxied (no query string needed, none allowed).
  if (url.pathname.startsWith('/v1/shielded/')) {
    if (!ALLOWED_SHIELDED_GET_PATHS.includes(url.pathname)) {
      return jsonError(404, 'E-0404', `shielded route ${url.pathname} is not proxied`);
    }
    if (url.search !== '') {
      return jsonError(400, 'E-0903', 'query string is not allowed on /v1/shielded/*');
    }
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
