/**
 * Fail-Closed transport state + TrustBadge model (Blueprint §8.1, design report §6.3).
 *
 * `LocalNode` / `Remote+OHTTP` / `Tor` / `BYOC node (HTTPS)` / `Blocked (Fail-Closed)`.
 * The single source of truth is `TransportController`; every network request goes
 * through `fetch()` which **throws** in `blocked` state — there is no silent clearnet
 * fallback.
 *
 * Hardening integrated from Phase 3 Part 1 (Suçuk #564 / Agent #565):
 *   - `tor` mode requires a loopback `torUrl` (`isLoopbackUrl`) — no arbitrary URL label leak;
 *   - `ohttp` mode requires BOTH an https gateway AND a distinct https relay — no silent
 *     relay→gateway fallback that would break IP unlinkability;
 *   - every route uses `redirect: 'error'` (a 3xx can never bounce to a foreign origin);
 *   - OHTTP: `arrayBuffer()` is guarded, the pending exchange is released in a `finally`
 *     block, and opened response headers are restricted to an allowlist;
 *   - protocol-relative paths (`//evil.com`) and backslashes are rejected (`E-0404`);
 *   - `byoc` mode goes only to an `https://` node (`validateByocNodeUrl` also accepts
 *     loopback http for `wrangler dev` and routes it to `local` mode);
 *   - every response feeds `onEdgeTelemetry({ load, quota, failover, node, genesis, … })`.
 */
import { LecError } from './errors';
import {
  isHttpsOrigin,
  parseLoadHeaders,
  parseRetryAfter,
  type LoadHeaderInfo,
  type LoadLevel,
  type LoadQuota,
} from './load-header';

export type TrustState = 'live' | 'local' | 'ohttp' | 'tor' | 'blocked' | 'byoc';

export interface TrustDescriptor {
  state: TrustState;
  labelEn: string;
  labelFa: string;
  /** Short compact-mode label (topbar badge) — full label stays in the title/aria-label. */
  shortEn: string;
  shortFa: string;
  colorVar: string;
  icon: 'shield-check' | 'cloud-lock' | 'onion' | 'lock-closed';
  broadcastAllowed: boolean;
  detailEn: string;
  detailFa: string;
}

export const TRUST_STATES: Record<TrustState, TrustDescriptor> = {
  live: {
    state: 'live',
    labelEn: 'Live Testnet — same-origin indexer',
    labelFa: 'تست‌نت زنده — ایندکسر هم‌مبدأ',
    shortEn: 'Live Testnet',
    shortFa: 'تست‌نت زنده',
    colorVar: 'var(--trust-live)',
    icon: 'shield-check',
    broadcastAllowed: false,
    detailEn: 'Read-only public testnet data via same-origin /v1. No keys, txids or secrets are sent.',
    detailFa: 'دادهٔ عمومی تست‌نت به‌صورت فقط‌خواندنی از /v1 هم‌مبدأ. هیچ کلید، txid یا رازی ارسال نمی‌شود.',
  },
  local: {
    state: 'local',
    labelEn: 'Local node — direct verification',
    labelFa: 'نود محلی — تأیید مستقیم',
    shortEn: 'Local node',
    shortFa: 'نود محلی',
    colorVar: 'var(--trust-local)',
    icon: 'shield-check',
    broadcastAllowed: true,
    detailEn: 'Requests go only to your loopback node (127.0.0.1). No third party sees them.',
    detailFa: 'درخواست‌ها فقط به نود لوکال شما (127.0.0.1) می‌روند.',
  },
  ohttp: {
    state: 'ohttp',
    labelEn: 'Remote protected server (OHTTP)',
    labelFa: 'سرور ریموت محافظت‌شده (OHTTP)',
    shortEn: 'OHTTP',
    shortFa: 'OHTTP',
    colorVar: 'var(--trust-ohttp)',
    icon: 'cloud-lock',
    broadcastAllowed: true,
    detailEn: 'Encrypted OHTTP single-frame buckets via a distinct relay: the gateway does not see your IP.',
    detailFa: 'باکت‌های تک‌فریم رمزشده OHTTP از طریق relay مجزا؛ gateway نشانی IP شما را نمی‌بیند.',
  },
  tor: {
    state: 'tor',
    labelEn: 'Tor enabled — protected route',
    labelFa: 'Tor روشن — مسیر محافظت‌شده',
    shortEn: 'Tor',
    shortFa: 'Tor',
    colorVar: 'var(--trust-tor)',
    icon: 'onion',
    broadcastAllowed: true,
    detailEn: 'All requests leave through your loopback Tor proxy. Tor hides the route, not timing or volume.',
    detailFa: 'همهٔ درخواست‌ها از پروکسی لوکال Tor می‌روند. Tor مسیر را پنهان می‌کند، نه زمان یا حجم را.',
  },
  byoc: {
    state: 'byoc',
    labelEn: 'BYOC node — direct HTTPS to your node',
    labelFa: 'نود BYOC — اتصال HTTPS مستقیم به نود خودتان',
    shortEn: 'BYOC node',
    shortFa: 'نود BYOC',
    colorVar: 'var(--trust-byoc)',
    icon: 'cloud-lock',
    broadcastAllowed: true,
    detailEn:
      'Direct HTTPS to the Cloud-LEC node you deployed. Traffic is not anonymised (use OHTTP/Tor for network privacy); the node accepts same-origin requests only.',
    detailFa:
      'اتصال HTTPS مستقیم به نود Cloud-LEC خودتان. ترافیک ناشناس نمی‌شود (برای حریم شبکه از OHTTP/Tor استفاده کن)؛ نود فقط درخواست هم‌مبدأ را می‌پذیرد.',
  },
  blocked: {
    state: 'blocked',
    labelEn: 'No protected route — sending stopped (Fail-Closed)',
    labelFa: 'مسیر امن در دسترس نیست — ارسال متوقف شد (Fail-Closed)',
    shortEn: 'Fail-Closed',
    shortFa: 'Fail-Closed',
    colorVar: 'var(--trust-blocked)',
    icon: 'lock-closed',
    broadcastAllowed: false,
    detailEn: 'No local node, OHTTP, Tor or BYOC route is available. The wallet will not fall back to clearnet.',
    detailFa: 'هیچ مسیر محلی، OHTTP، Tor یا BYOC در دسترس نیست. کیف‌پول هرگز به clearnet برنمی‌گردد.',
  },
};

export interface TransportConfig {
  /** Protected/live mode the user selected. */
  mode: 'live' | 'local' | 'ohttp' | 'tor' | 'byoc';
  /** Loopback JSON-RPC/indexer URL for `local` mode (must be 127.0.0.1 / localhost / [::1]). */
  localUrl?: string;
  /** OHTTP gateway base URL (https only). */
  ohttpGateway?: string;
  /** OHTTP relay URL (https only, MUST be a different origin than the gateway). */
  ohttpRelay?: string;
  /** Pinned `application/ohttp-keys` list (hex). */
  ohttpConfigListHex?: string;
  /** Optional pinned gateway `key_id` (uses the WASM pinned-seal export, E-0510). */
  ohttpKeyId?: number;
  /** Tor proxy/sidecar URL (must be loopback: `http://127.0.0.1:8118`). */
  torUrl?: string;
  /** Whether the Tor route is currently reachable (checked explicitly). */
  torAvailable?: boolean;
  /** BYOC (Cloud-LEC) node base URL — https only. */
  byocNodeUrl?: string;
}

export function isLoopbackUrl(url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    return u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]' || u.hostname === '::1';
  } catch {
    return false;
  }
}

export function isHttpsUrl(url: string): boolean {
  try {
    return new URL(url).protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Allowed `torUrl` values (#564/#568): a loopback Tor proxy/sidecar, or an explicit
 * `https://*.onion` host. Anything else (clearnet http/https) is rejected fail-closed.
 */
export function isTorRouteUrl(url: string): boolean {
  try {
    const u = new URL(url);
    if (isLoopbackUrl(url)) return true;
    return u.protocol === 'https:' && u.hostname.endsWith('.onion') && u.hostname.length > '.onion'.length;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// BYOC node URL validation (https:// OR loopback http for `wrangler dev`)
// ---------------------------------------------------------------------------------------------

export type ByocNodeValidation =
  | { ok: true; kind: 'https' | 'loopback'; normalized: string }
  | { ok: false; reason: 'empty' | 'invalid' | 'insecure' };

/**
 * Validate a BYOC (Cloud-LEC) node URL:
 *   - `https://host[:port][/base]` → ok, kind 'https' (direct HTTPS route)
 *   - `http://127.0.0.1:…` / `http://localhost:…` / `http://[::1]:…` → ok, kind 'loopback'
 *   - any other `http://` → rejected (`insecure`): plaintext to a remote node is forbidden
 *   - credentials in the URL are rejected
 */
export function validateByocNodeUrl(raw: string): ByocNodeValidation {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (value === '') return { ok: false, reason: 'empty' };
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return { ok: false, reason: 'invalid' };
  }
  if (u.username || u.password) return { ok: false, reason: 'invalid' };
  if (u.protocol === 'https:') {
    if (!u.hostname) return { ok: false, reason: 'invalid' };
    return { ok: true, kind: 'https', normalized: value.replace(/\/+$/, '') };
  }
  if (u.protocol === 'http:') {
    if (!isLoopbackUrl(value)) return { ok: false, reason: 'insecure' };
    return { ok: true, kind: 'loopback', normalized: value.replace(/\/+$/, '') };
  }
  return { ok: false, reason: 'insecure' };
}

export type FetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/** Resolves the current trust state from the selected mode + reachability. */
export function resolveTrustState(config: TransportConfig): TrustState {
  if (config.mode === 'live') {
    // The live route is same-origin only: `/v1/*` (and `/health`) is served by the
    // Pages Function (or the Vite dev proxy), so the strict CSP needs no third-party connect-src.
    return 'live';
  }
  if (config.mode === 'local') {
    return config.localUrl && isLoopbackUrl(config.localUrl) ? 'local' : 'blocked';
  }
  if (config.mode === 'ohttp') {
    if (!config.ohttpGateway || !isHttpsUrl(config.ohttpGateway) || !config.ohttpConfigListHex) return 'blocked';
    if (!config.ohttpRelay || !isHttpsUrl(config.ohttpRelay)) return 'blocked';
    // The relay MUST be a different origin than the gateway — otherwise the gateway
    // would see the client IP and OHTTP's IP-unlinkability would silently break.
    // The relay URL must be a bare https origin (no query/hash/path: the request URL is
    // always built as `<relay-origin>/ohttp`, Agent #585).
    try {
      const relay = new URL(config.ohttpRelay);
      const gw = new URL(config.ohttpGateway);
      if (relay.origin === gw.origin) return 'blocked';
      if ((relay.pathname && relay.pathname !== '/') || relay.search || relay.hash) return 'blocked';
    } catch {
      return 'blocked';
    }
    return 'ohttp';
  }
  if (config.mode === 'tor') {
    // torUrl is the local Tor proxy/sidecar (loopback) or an explicit https .onion host.
    return config.torUrl && isTorRouteUrl(config.torUrl) && config.torAvailable ? 'tor' : 'blocked';
  }
  if (config.mode === 'byoc') {
    return config.byocNodeUrl && isHttpsUrl(config.byocNodeUrl) ? 'byoc' : 'blocked';
  }
  return 'blocked';
}

// ---------------------------------------------------------------------------------------------
// Edge telemetry (one state machine feeding every app's LoadBadge / status cards)
// ---------------------------------------------------------------------------------------------

export interface EdgeTelemetry {
  load: LoadLevel;
  rawLoad: string | null;
  quota: LoadQuota | null;
  failoverUrl: string | null;
  failoverRejected: boolean;
  nodeId: string | null;
  genesis: string | null;
  cache: string | null;
  retryAfterSec: number | null;
  etag: string | null;
  status: number | null;
  path: string | null;
  at: number;
}

export type EdgeTelemetryListener = (telemetry: EdgeTelemetry) => void;

/** Headers allowed through from an opened OHTTP response (everything else is dropped). */
export const OHTTP_RESPONSE_HEADER_ALLOWLIST: ReadonlySet<string> = new Set([
  'content-type',
  'content-length',
  'cache-control',
  'etag',
  'retry-after',
  'x-lec-load',
  'x-lec-quota',
  'x-lec-failover',
  'x-lec-node',
  'x-lec-genesis',
  'x-lec-cache',
  'x-lec-provenance',
  'x-lec-finality-state',
]);

export interface OhttpSealer {
  /** When set, the sealer is pinned to this gateway key_id (used for fail-closed checks). */
  readonly pinnedKeyId?: number | null;
  seal(
    configListHex: string,
    bucket: number,
    method: string,
    authority: string,
    path: string,
    contentType: string,
    payloadHex: string,
  ): Promise<{ ok: boolean; request_id?: number; request_hex?: string; code?: string; message?: string }>;
  open(requestId: number, encResponseHex: string): Promise<{
    ok: boolean;
    status?: number;
    headers?: Array<[string, string]>;
    body_hex?: string;
    code?: string;
    message?: string;
  }>;
  /** Abort/discard a pending exchange (timeout/cancel) so its wasm slot is freed. */
  abort?(requestId: number): Promise<void>;
}

export const OHTTP_BUCKET = 16_384;
export const OHTTP_BUCKET_BATCH = 32_768;

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new LecError('E-0202', 'odd hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const SECRET_PATH_RE = /viewkey|view_key|ivk|ovk|fvk|seed|mnemonic/i;

/**
 * Validate an API path supplied by callers: absolute, no `//host`, no backslash, no controls.
 * Secret-looking names are rejected on the pathname and on query PARAMETER NAMES only —
 * query VALUES are never inspected, because a legitimate public `zu…` address in
 * `/v1/faucet/balance?address=zu1…` can randomly contain the triplet `fvk`.
 */
export function assertSafeApiPath(path: string): void {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
    throw new LecError('E-0404', 'API path must be an absolute same-origin path');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\s]/.test(path)) {
    throw new LecError('E-0404', 'API path contains control characters');
  }
  const qIdx = path.indexOf('?');
  const pathname = qIdx === -1 ? path : path.slice(0, qIdx);
  if (SECRET_PATH_RE.test(pathname)) {
    throw new LecError('E-0404', 'secrets are never allowed in URLs');
  }
  if (qIdx !== -1) {
    for (const part of path.slice(qIdx + 1).split('&')) {
      const rawName = part.split('=')[0] ?? '';
      let name = rawName;
      try {
        name = decodeURIComponent(rawName);
      } catch {
        /* keep the raw parameter name */
      }
      if (SECRET_PATH_RE.test(name)) {
        throw new LecError('E-0404', 'secrets are never allowed in URLs');
      }
    }
  }
}

/**
 * Single source of truth for all remote requests. Fail-closed: in `blocked` state the
 * request is rejected with `E-0501` before touching the network.
 */
export class TransportController {
  private config: TransportConfig;
  private readonly rawFetch: FetchFn;
  private readonly ohttp: OhttpSealer | null;
  private stateOverride: TrustState | null = null;
  private telemetryListener: EdgeTelemetryListener | null;
  private last: EdgeTelemetry | null = null;

  constructor(
    config: TransportConfig,
    rawFetch: FetchFn = fetch,
    ohttp: OhttpSealer | null = null,
    telemetryListener: EdgeTelemetryListener | null = null,
  ) {
    this.config = { ...config };
    this.rawFetch = rawFetch;
    this.ohttp = ohttp;
    this.telemetryListener = telemetryListener;
  }

  get trustState(): TrustState {
    return this.stateOverride ?? resolveTrustState(this.config);
  }

  get descriptor(): TrustDescriptor {
    return TRUST_STATES[this.trustState];
  }

  get broadcastAllowed(): boolean {
    return this.descriptor.broadcastAllowed;
  }

  get lastTelemetry(): EdgeTelemetry | null {
    return this.last;
  }

  setTelemetryListener(listener: EdgeTelemetryListener | null): void {
    this.telemetryListener = listener;
  }

  getConfig(): TransportConfig {
    return { ...this.config };
  }

  /** Change mode/config. Fails closed if the new route is not usable. */
  configure(config: TransportConfig): void {
    this.config = { ...config };
    this.stateOverride = null;
  }

  /** Explicitly mark the route unavailable (e.g. relay/health failure) → blocked. */
  markBlocked(): void {
    this.stateOverride = 'blocked';
  }

  /** Retry after an explicit user action. */
  retry(): void {
    this.stateOverride = null;
  }

  /**
   * GET a JSON API path (e.g. `/v1/tip`) through the protected route.
   * Never falls back to direct clearnet.
   */
  async fetchJson<T = unknown>(path: string, init?: RequestInit): Promise<T> {
    const res = await this.fetch(path, init);
    return (await res.json()) as T;
  }

  private observe(res: Response, path: string): Response {
    const info: LoadHeaderInfo = parseLoadHeaders(res.headers);
    const telemetry: EdgeTelemetry = {
      load: info.level,
      rawLoad: info.raw,
      quota: info.quota,
      failoverUrl: info.failoverUrl,
      failoverRejected: info.failoverRejected,
      nodeId: info.nodeId,
      genesis: info.genesis,
      cache: info.cache,
      retryAfterSec: parseRetryAfter(res.headers.get('retry-after')),
      etag: res.headers.get('etag'),
      status: res.status,
      path,
      at: Date.now(),
    };
    this.last = telemetry;
    try {
      this.telemetryListener?.(telemetry);
    } catch {
      /* telemetry must never break a request */
    }
    return res;
  }

  async fetch(path: string, init: RequestInit = {}): Promise<Response> {
    const state = this.trustState;
    if (state === 'blocked') {
      throw new LecError('E-0501', 'transport blocked');
    }
    assertSafeApiPath(path);

    if (state === 'live') {
      if (!path.startsWith('/v1/') && path !== '/health') {
        throw new LecError('E-0404', 'live testnet route only serves /v1/* and /health');
      }
      const res = await this.rawFetch(path, {
        ...init,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
      return this.observe(res, path);
    }

    if (state === 'local') {
      const url = `${this.config.localUrl!.replace(/\/$/, '')}${path}`;
      if (!isLoopbackUrl(url) || !isLoopbackUrl(this.config.localUrl!)) {
        throw new LecError('E-0501', 'non-loopback local URL');
      }
      const res = await this.rawFetch(url, {
        ...init,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
      return this.observe(res, path);
    }

    if (state === 'tor') {
      // Fail-closed: the Tor sidecar must be loopback (or an explicit https .onion host).
      if (!this.config.torUrl || !isTorRouteUrl(this.config.torUrl)) {
        throw new LecError('E-0501', 'tor URL must be loopback or an https .onion host');
      }
      const url = `${this.config.torUrl.replace(/\/$/, '')}${path}`;
      if (!isTorRouteUrl(url) && !isLoopbackUrl(this.config.torUrl)) {
        throw new LecError('E-0501', 'non-loopback tor URL');
      }
      const res = await this.rawFetch(url, {
        ...init,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
      return this.observe(res, path);
    }

    if (state === 'byoc') {
      const base = this.config.byocNodeUrl;
      if (!base || !isHttpsUrl(base)) throw new LecError('E-0501', 'BYOC node must be https');
      const url = `${base.replace(/\/$/, '')}${path}`;
      if (!isHttpsUrl(url)) throw new LecError('E-0501', 'BYOC node must be https');
      let res: Response;
      try {
        res = await this.rawFetch(url, {
          ...init,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
        });
      } catch (e) {
        throw new LecError('E-0404', `BYOC node unreachable: ${(e as Error).message}`);
      }
      return this.observe(res, path);
    }

    // OHTTP: single-frame bucket via a distinct relay → gateway.
    if (!this.ohttp) throw new LecError('E-0501', 'OHTTP sealer unavailable');
    const gateway = new URL(this.config.ohttpGateway!);
    const relay = new URL(this.config.ohttpRelay!);
    if (relay.origin === gateway.origin) throw new LecError('E-0501', 'OHTTP relay must differ from gateway origin');
    if (
      this.config.ohttpKeyId !== undefined &&
      this.config.ohttpKeyId !== null &&
      (this.ohttp.pinnedKeyId ?? null) !== this.config.ohttpKeyId
    ) {
      throw new LecError('E-0510', 'OHTTP sealer is not pinned to the configured key_id');
    }
    const method = (init.method ?? 'GET').toUpperCase();
    const body = init.body ? new Uint8Array(await new Response(init.body).arrayBuffer()) : new Uint8Array();
    const contentType =
      new Headers(init.headers).get('content-type') ?? (body.length ? 'application/json' : '');
    const sealed = await this.ohttp.seal(
      this.config.ohttpConfigListHex!,
      OHTTP_BUCKET,
      method,
      gateway.host,
      path,
      contentType,
      bytesToHex(body),
    );
    if (!sealed.ok || !sealed.request_hex) throw new LecError(sealed.code ?? 'E-0501', sealed.message);
    if (sealed.request_id === undefined) throw new LecError('E-0202', 'OHTTP seal returned no request_id');
    const requestId = sealed.request_id;
    const frame = hexToBytes(sealed.request_hex);
    if (frame.length !== OHTTP_BUCKET) {
      await this.ohttp.abort?.(requestId);
      throw new LecError('E-0201', 'sealed request is not a single-frame bucket');
    }
    const relayUrl = new URL('/ohttp', relay.origin).toString();
    let openedOk = false;
    let openedHeaders: Array<[string, string]> | undefined;
    let openedStatus = 0;
    let openedBodyHex = '';
    try {
      let resp: Response;
      try {
        resp = await this.rawFetch(relayUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'message/ohttp-req', 'Cache-Control': 'no-store' },
          body: frame,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
          signal: init.signal,
        });
      } catch (e) {
        // A caller-initiated abort (component unmount / ON_STOP / cancel) is NOT a
        // transport failure: never flip the whole route to blocked just because a
        // request was cancelled (Agent #585 P1). Only a real network failure blocks.
        const errName = (e as { name?: string } | null)?.name;
        if (errName === 'AbortError' || init.signal?.aborted === true) {
          throw e;
        }
        this.markBlocked();
        throw new LecError('E-0501', `relay unreachable: ${(e as Error).message}`);
      }
      if (resp.status === 422) {
        // RFC 9458 §6.4 key rotation: the gateway rejected the key config → refresh ohttp-keys.
        throw new LecError('E-0205', 'OHTTP gateway rejected the key configuration (refresh ohttp-keys)');
      }
      if (resp.status !== 200) {
        throw new LecError('E-0404', `OHTTP relay returned ${resp.status}`);
      }
      let enc: Uint8Array;
      try {
        enc = new Uint8Array(await resp.arrayBuffer());
      } catch (e) {
        throw new LecError('E-0201', `OHTTP relay response unreadable: ${(e as Error).message}`);
      }
      if (enc.length !== OHTTP_BUCKET && enc.length !== OHTTP_BUCKET_BATCH) {
        throw new LecError('E-0201', 'OHTTP response is not a single-frame bucket');
      }
      const opened = await this.ohttp.open(requestId, bytesToHex(enc));
      if (!opened.ok || opened.status === undefined || opened.body_hex === undefined) {
        throw new LecError(opened.code ?? 'E-0501', opened.message);
      }
      openedOk = true; // `open()` consumed the pending slot
      openedHeaders = opened.headers;
      openedStatus = opened.status;
      openedBodyHex = opened.body_hex;
    } finally {
      if (!openedOk) await this.ohttp.abort?.(requestId);
    }
    const headers = new Headers();
    for (const [k, v] of openedHeaders ?? []) {
      // Allowlist only — a hostile gateway cannot inject arbitrary headers (e.g. CSP/Script).
      if (OHTTP_RESPONSE_HEADER_ALLOWLIST.has(k.toLowerCase())) headers.set(k, v);
    }
    const res = new Response(openedStatus === 204 || openedStatus === 304 ? null : hexToBytes(openedBodyHex), {
      status: openedStatus,
      headers,
    });
    return this.observe(res, path);
  }
}
