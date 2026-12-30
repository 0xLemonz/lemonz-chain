/**
 * Fail-Closed transport state + TrustBadge model (Blueprint §8.1, design report §6.3).
 *
 * `LocalNode` / `Remote+OHTTP` / `Tor` / `Blocked (Fail-Closed)`.
 * The single source of truth is `TransportController`; every network request goes
 * through `fetch()` which **throws** in `blocked` state — there is no silent clearnet
 * fallback.
 */
import { LecError } from './errors';

export type TrustState = 'live' | 'local' | 'ohttp' | 'tor' | 'blocked';

export interface TrustDescriptor {
  state: TrustState;
  labelEn: string;
  labelFa: string;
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
    colorVar: 'var(--trust-ohttp)',
    icon: 'cloud-lock',
    broadcastAllowed: true,
    detailEn: 'Encrypted OHTTP single-frame buckets via a relay: the gateway does not see your IP.',
    detailFa: 'باکت‌های تک‌فریم رمزشده OHTTP از طریق relay؛ gateway نشانی IP شما را نمی‌بیند.',
  },
  tor: {
    state: 'tor',
    labelEn: 'Tor enabled — protected route',
    labelFa: 'Tor روشن — مسیر محافظت‌شده',
    colorVar: 'var(--trust-tor)',
    icon: 'onion',
    broadcastAllowed: true,
    detailEn: 'All requests leave through Tor. Tor hides the route, not timing or volume.',
    detailFa: 'همهٔ درخواست‌ها از Tor می‌روند. Tor مسیر را پنهان می‌کند، نه زمان یا حجم را.',
  },
  blocked: {
    state: 'blocked',
    labelEn: 'No protected route — sending stopped (Fail-Closed)',
    labelFa: 'مسیر امن در دسترس نیست — ارسال متوقف شد (Fail-Closed)',
    colorVar: 'var(--trust-blocked)',
    icon: 'lock-closed',
    broadcastAllowed: false,
    detailEn: 'No local node, OHTTP or Tor route is available. The wallet will not fall back to clearnet.',
    detailFa: 'هیچ مسیر محلی، OHTTP یا Tor در دسترس نیست. کیف‌پول هرگز به clearnet برنمی‌گردد.',
  },
};

export interface TransportConfig {
  /** Protected/live mode the user selected. */
  mode: 'live' | 'local' | 'ohttp' | 'tor';
  /** Loopback JSON-RPC/indexer URL for `local` mode (must be 127.0.0.1 / localhost / [::1]). */
  localUrl?: string;
  /** OHTTP gateway base URL (https only). */
  ohttpGateway?: string;
  /** OHTTP relay URL (https only). */
  ohttpRelay?: string;
  /** Pinned `application/ohttp-keys` list (hex). */
  ohttpConfigListHex?: string;
  /** Tor proxy/sidecar URL (e.g. `http://127.0.0.1:8118` or `.onion` gateway). */
  torUrl?: string;
  /** Whether the Tor route is currently reachable (checked explicitly). */
  torAvailable?: boolean;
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

export type FetchFn = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

/** Resolves the current trust state from the selected mode + reachability. */
export function resolveTrustState(config: TransportConfig): TrustState {
  if (config.mode === 'live') {
    // The live route is same-origin only: `/v1/*` is served by the Pages Function
    // (or the Vite dev proxy), so the strict CSP needs no third-party connect-src.
    return 'live';
  }
  if (config.mode === 'local') {
    return config.localUrl && isLoopbackUrl(config.localUrl) ? 'local' : 'blocked';
  }
  if (config.mode === 'ohttp') {
    return config.ohttpGateway && isHttpsUrl(config.ohttpGateway) && config.ohttpConfigListHex
      ? 'ohttp'
      : 'blocked';
  }
  if (config.mode === 'tor') {
    return config.torUrl && config.torAvailable ? 'tor' : 'blocked';
  }
  return 'blocked';
}

export interface OhttpSealer {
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

/**
 * Single source of truth for all remote requests. Fail-closed: in `blocked` state the
 * request is rejected with `E-0501` before touching the network.
 */
export class TransportController {
  private config: TransportConfig;
  private readonly rawFetch: FetchFn;
  private readonly ohttp: OhttpSealer | null;
  private stateOverride: TrustState | null = null;

  constructor(config: TransportConfig, rawFetch: FetchFn = fetch, ohttp: OhttpSealer | null = null) {
    this.config = { ...config };
    this.rawFetch = rawFetch;
    this.ohttp = ohttp;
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
   * GET a JSON API path (e.g. `/v1/value-pools`) through the protected route.
   * Never falls back to direct clearnet.
   */
  async fetchJson<T = unknown>(path: string, init?: RequestInit): Promise<T> {
    const res = await this.fetch(path, init);
    return (await res.json()) as T;
  }

  async fetch(path: string, init: RequestInit = {}): Promise<Response> {
    const state = this.trustState;
    if (state === 'blocked') {
      throw new LecError('E-0501', 'transport blocked');
    }
    if (!path.startsWith('/')) throw new LecError('E-0404', 'API path must be absolute');
    if (/viewkey|view_key|ivk|ovk|seed|mnemonic/i.test(path)) {
      throw new LecError('E-0404', 'secrets are never allowed in URLs');
    }
    if (state === 'live') {
      if (!path.startsWith('/v1/')) throw new LecError('E-0404', 'live testnet route only serves /v1/*');
      return this.rawFetch(path, { ...init, credentials: 'omit', cache: 'no-store' });
    }
    if (state === 'local') {
      const url = `${this.config.localUrl!.replace(/\/$/, '')}${path}`;
      if (!isLoopbackUrl(url)) throw new LecError('E-0501', 'non-loopback local URL');
      return this.rawFetch(url, { ...init, credentials: 'omit', cache: 'no-store' });
    }
    if (state === 'tor') {
      const url = `${this.config.torUrl!.replace(/\/$/, '')}${path}`;
      return this.rawFetch(url, { ...init, credentials: 'omit', cache: 'no-store' });
    }
    // OHTTP: single-frame bucket via relay → gateway.
    if (!this.ohttp) throw new LecError('E-0501', 'OHTTP sealer unavailable');
    const gateway = new URL(this.config.ohttpGateway!);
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
    if (frame.length !== OHTTP_BUCKET) throw new LecError('E-0201', 'sealed request is not a single-frame bucket');
    const relayUrl = (this.config.ohttpRelay ?? this.config.ohttpGateway!).replace(/\/$/, '') + '/ohttp';
    let resp: Response;
    try {
      resp = await this.rawFetch(relayUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'message/ohttp-req', 'Cache-Control': 'no-store' },
        body: frame,
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      });
    } catch (e) {
      await this.ohttp.abort?.(requestId);
      this.markBlocked();
      throw new LecError('E-0501', `relay unreachable: ${(e as Error).message}`);
    }
    if (resp.status !== 200) {
      await this.ohttp.abort?.(requestId);
      throw new LecError('E-0404', `OHTTP relay returned ${resp.status}`);
    }
    const enc = new Uint8Array(await resp.arrayBuffer());
    if (enc.length !== OHTTP_BUCKET && enc.length !== OHTTP_BUCKET_BATCH) {
      await this.ohttp.abort?.(requestId);
      throw new LecError('E-0201', 'OHTTP response is not a single-frame bucket');
    }
    const opened = await this.ohttp.open(requestId, bytesToHex(enc));
    if (!opened.ok || opened.status === undefined || !opened.body_hex) {
      throw new LecError(opened.code ?? 'E-0501', opened.message);
    }
    const headers = new Headers();
    for (const [k, v] of opened.headers ?? []) headers.set(k, v);
    return new Response(hexToBytes(opened.body_hex), { status: opened.status, headers });
  }
}
