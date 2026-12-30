/**
 * `OhttpClient` — the real WASM-backed single-frame OHTTP (RFC 9458) sealer/opener
 * used by `TransportController` in `ohttp` mode.
 *
 * Wires the `lec-wasm` hardened export (Agent #537 / Bob #538):
 *   - `ohttp_seal_request_json(...)`            → `{ok, request_id, request_hex}`
 *   - `ohttp_seal_request_pinned_json(..., key_id, ...)` → same, fail-closed `E-0510`
 *     when the advertised config list does not carry the pinned gateway `key_id`
 *   - `ohttp_open_response_json(request_id, enc_response_hex)` → `{ok, status, headers, body_hex}`
 *   - `ohttp_abort_request(request_id)` → frees the BTreeMap<u32> slot (max 16 pending)
 *
 * This client mirrors the WASM `BTreeMap<u32, PendingExchange>` on the JS side:
 *   - every sealed exchange is recorded by `request_id` (uint32, never 0, never reused);
 *   - `open()` consumes the slot (success or failure) and frees the WASM slot on error;
 *   - `abort()` / `abortAll()` free pending slots (timeout, cancel, relay failure);
 *   - bounded: at most `maxPending` (≤ 16) exchanges may be in flight — beyond that
 *     sealing fails closed (`E-0501`) instead of clobbering a live HPKE context;
 *   - `key_id` pinning: when `keyId` is configured, ONLY the pinned seal export is
 *     used; if the module lacks it the call fails closed with `E-0510`.
 *
 * Zero dependencies beyond the injected WASM port (testable with a fake port).
 */

const OHTTP_BUCKET_SINGLE = 16_384;
const OHTTP_BUCKET_BATCH = 32_768;
export const OHTTP_MAX_PENDING = 16;

export interface OhttpWasmPort {
  ohttp_seal_request_json(
    configListHex: string,
    bucket: number,
    method: string,
    authority: string,
    path: string,
    contentType: string,
    payloadHex: string,
  ): string;
  ohttp_seal_request_pinned_json?(
    configListHex: string,
    pinnedKeyId: number,
    bucket: number,
    method: string,
    authority: string,
    path: string,
    contentType: string,
    payloadHex: string,
  ): string;
  ohttp_open_response_json(requestId: number, encResponseHex: string): string;
  ohttp_abort_request(requestId: number): boolean;
}

export type OhttpWasmLoader = () => OhttpWasmPort | Promise<OhttpWasmPort>;

export interface OhttpClientOptions {
  /** Pin the gateway `key_id` (uses `ohttp_seal_request_pinned_json`, fail-closed E-0510). */
  keyId?: number | null;
  /** Max simultaneous pending exchanges (bounded to <= 16, the WASM BTreeMap cap). */
  maxPending?: number;
  /** Optional pending TTL (ms) — stale slots are aborted before sealing a new exchange. */
  pendingTtlMs?: number;
  /** Injectable clock (tests). */
  now?: () => number;
}

export interface OhttpSealOutcome {
  ok: boolean;
  request_id?: number;
  request_hex?: string;
  code?: string;
  message?: string;
}

export interface OhttpOpenOutcome {
  ok: boolean;
  status?: number;
  headers?: Array<[string, string]>;
  body_hex?: string;
  code?: string;
  message?: string;
}

interface PendingExchange {
  requestId: number;
  sealedAt: number;
  bucket: number;
  /** Path fingerprint only (never a secret): used for diagnostics/tests. */
  path: string;
}

const HEX_RE = /^[0-9a-fA-F]*$/;

function isHex(s: string): boolean {
  return s.length % 2 === 0 && HEX_RE.test(s);
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(raw);
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function isUint32(n: unknown): n is number {
  return typeof n === 'number' && Number.isSafeInteger(n) && n > 0 && n <= 0xffff_ffff;
}

export class OhttpClient {
  /** Exposed for TransportController's fail-closed pin check. */
  readonly pinnedKeyId: number | null;
  private readonly maxPending: number;
  private readonly pendingTtlMs: number;
  private readonly now: () => number;
  private readonly pending = new Map<number, PendingExchange>();
  /** Slots reserved by `seal()` calls that are awaiting port resolution (single-thread TOCTOU gate). */
  private inflightSeals = 0;
  private resolvedPort: OhttpWasmPort | null;

  constructor(
    private readonly port: OhttpWasmPort | OhttpWasmLoader,
    options: OhttpClientOptions = {},
  ) {
    const keyId = options.keyId ?? null;
    // RFC 9458 §3.1: the Key Identifier is a single byte (uint8 0..255).
    if (keyId !== null && (!Number.isSafeInteger(keyId) || keyId < 0 || keyId > 0xff)) {
      throw new RangeError(`invalid pinned key_id: ${String(keyId)} (expected uint8 0..255)`);
    }
    this.pinnedKeyId = keyId;
    const cap = options.maxPending ?? OHTTP_MAX_PENDING;
    this.maxPending = Math.max(1, Math.min(OHTTP_MAX_PENDING, Math.trunc(cap)));
    this.pendingTtlMs = options.pendingTtlMs ?? 0;
    this.now = options.now ?? (() => Date.now());
    this.resolvedPort = typeof port === 'function' ? null : port;
  }

  /** Number of in-flight exchanges tracked on the JS side (mirrors the WASM BTreeMap). */
  get pendingCount(): number {
    return this.pending.size;
  }

  /** Sorted ids of in-flight exchanges. */
  pendingIds(): number[] {
    return [...this.pending.keys()].sort((a, b) => a - b);
  }

  hasPending(requestId: number): boolean {
    return this.pending.has(requestId);
  }

  private async resolvePort(): Promise<OhttpWasmPort> {
    if (this.resolvedPort) return this.resolvedPort;
    const loaded = await (this.port as OhttpWasmLoader)();
    this.resolvedPort = loaded;
    return loaded;
  }

  /** Abort exchanges older than `pendingTtlMs` (returns how many were freed). */
  async sweepExpired(): Promise<number> {
    if (this.pendingTtlMs <= 0) return 0;
    const cutoff = this.now() - this.pendingTtlMs;
    const expired: number[] = [];
    for (const [id, entry] of this.pending) {
      if (entry.sealedAt <= cutoff) expired.push(id);
    }
    let freed = 0;
    for (const id of expired) {
      await this.abort(id);
      freed++;
    }
    return freed;
  }

  /**
   * Seal one request into a single-frame bucket (16,384 or 32,768 bytes).
   * Records the `request_id` in the pending map (consume-on-attempt: the caller MUST
   * `open()` or `abort()` it; `TransportController` guarantees this in a finally block).
   */
  async seal(
    configListHex: string,
    bucket: number,
    method: string,
    authority: string,
    path: string,
    contentType: string,
    payloadHex: string,
  ): Promise<OhttpSealOutcome> {
    if (bucket !== OHTTP_BUCKET_SINGLE && bucket !== OHTTP_BUCKET_BATCH) {
      return { ok: false, code: 'E-0201', message: `invalid OHTTP bucket size ${String(bucket)}` };
    }
    const m = typeof method === 'string' ? method.trim().toUpperCase() : '';
    if (m !== 'GET' && m !== 'POST') {
      return { ok: false, code: 'E-0404', message: `method ${String(method)} is not allowed over OHTTP` };
    }
    if (typeof configListHex !== 'string' || !isHex(configListHex) || configListHex.length === 0) {
      return { ok: false, code: 'E-0202', message: 'invalid OHTTP config list hex' };
    }
    if (typeof payloadHex !== 'string' || !isHex(payloadHex)) {
      return { ok: false, code: 'E-0202', message: 'invalid OHTTP payload hex' };
    }
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
      return { ok: false, code: 'E-0404', message: 'invalid OHTTP request path' };
    }
    if (typeof authority !== 'string' || authority.length === 0) {
      return { ok: false, code: 'E-0404', message: 'invalid OHTTP authority' };
    }

    await this.sweepExpired();
    // Reserve the slot synchronously (no await between the check and the increment):
    // without this, concurrent cold-start seal() calls all passed the gate while awaiting
    // resolvePort() and overflowed the 16-slot WASM BTreeMap (Agent #581 TOCTOU).
    if (this.pending.size + this.inflightSeals >= this.maxPending) {
      return {
        ok: false,
        code: 'E-0501',
        message: `too many pending OHTTP exchanges (${this.pending.size + this.inflightSeals}/${this.maxPending})`,
      };
    }
    this.inflightSeals += 1;
    try {
      return await this.sealReserved(
        configListHex,
        bucket,
        m,
        authority,
        path,
        contentType,
        payloadHex,
      );
    } finally {
      this.inflightSeals -= 1;
    }
  }

  private async sealReserved(
    configListHex: string,
    bucket: number,
    m: string,
    authority: string,
    path: string,
    contentType: string,
    payloadHex: string,
  ): Promise<OhttpSealOutcome> {
    let wasm: OhttpWasmPort;
    try {
      wasm = await this.resolvePort();
    } catch (e) {
      return { ok: false, code: 'E-0501', message: `OHTTP WASM unavailable: ${(e as Error).message}` };
    }

    let raw: string;
    try {
      if (this.pinnedKeyId !== null) {
        const pinnedFn = wasm.ohttp_seal_request_pinned_json;
        if (typeof pinnedFn !== 'function') {
          return { ok: false, code: 'E-0510', message: 'key_id pinning requested but this WASM build has no pinned seal' };
        }
        raw = pinnedFn.call(
          wasm,
          configListHex,
          this.pinnedKeyId,
          bucket,
          m,
          authority,
          path,
          contentType,
          payloadHex,
        );
      } else {
        raw = wasm.ohttp_seal_request_json(configListHex, bucket, m, authority, path, contentType, payloadHex);
      }
    } catch (e) {
      return { ok: false, code: 'E-0501', message: `OHTTP seal failed: ${(e as Error).message}` };
    }

    const body = parseJsonObject(raw);
    if (!body) return { ok: false, code: 'E-0202', message: 'OHTTP seal returned invalid JSON' };
    if (body.ok !== true) {
      return {
        ok: false,
        code: typeof body.code === 'string' ? body.code : 'E-0501',
        message: typeof body.message === 'string' ? body.message : 'OHTTP seal rejected',
      };
    }
    const requestId = body.request_id;
    const requestHex = body.request_hex;
    if (!isUint32(requestId)) {
      return { ok: false, code: 'E-0202', message: 'OHTTP seal returned no valid request_id' };
    }
    if (typeof requestHex !== 'string' || requestHex.length !== bucket * 2) {
      // Fail closed: free the WASM slot that was just allocated.
      try {
        wasm.ohttp_abort_request(requestId);
      } catch {
        /* best effort */
      }
      return { ok: false, code: 'E-0201', message: 'sealed request is not a single-frame bucket' };
    }
    if (this.pending.has(requestId)) {
      // Invariant breach: WASM returned an id that is already live. Free the colliding
      // slot consistently on BOTH sides (abort() deletes the JS entry and frees the WASM
      // BTreeMap slot) and fail closed — never strand a JS entry on a burned slot (Agent #581).
      await this.abort(requestId);
      return { ok: false, code: 'E-0202', message: `request_id ${requestId} is already pending` };
    }
    this.pending.set(requestId, { requestId, sealedAt: this.now(), bucket, path });
    return { ok: true, request_id: requestId, request_hex: requestHex };
  }

  /**
   * Open the encapsulated response for a pending `request_id`. The pending slot is
   * consumed on every outcome; on failure the WASM slot is aborted (freed + zeroized).
   */
  async open(requestId: number, encResponseHex: string): Promise<OhttpOpenOutcome> {
    if (!this.pending.has(requestId)) {
      return { ok: false, code: 'E-0202', message: `unknown or already-opened request_id ${String(requestId)}` };
    }
    if (typeof encResponseHex !== 'string' || !isHex(encResponseHex)) {
      await this.abort(requestId);
      return { ok: false, code: 'E-0202', message: 'invalid OHTTP response hex' };
    }
    let wasm: OhttpWasmPort;
    try {
      wasm = await this.resolvePort();
    } catch (e) {
      await this.abort(requestId);
      return { ok: false, code: 'E-0501', message: `OHTTP WASM unavailable: ${(e as Error).message}` };
    }

    let raw: string;
    try {
      raw = wasm.ohttp_open_response_json(requestId, encResponseHex);
    } catch (e) {
      await this.abort(requestId);
      return { ok: false, code: 'E-0201', message: `OHTTP open failed: ${(e as Error).message}` };
    }

    const body = parseJsonObject(raw);
    const ok = Boolean(body && body.ok === true);
    const status = body?.status;
    const validStatus = typeof status === 'number' && Number.isInteger(status) && status >= 100 && status <= 599;
    const bodyHex = body?.body_hex;
    if (!body || !ok || !validStatus || typeof bodyHex !== 'string' || !isHex(bodyHex)) {
      // The WASM side already dropped the entry on error; abort is idempotent.
      await this.abort(requestId);
      return {
        ok: false,
        code: body && typeof body.code === 'string' ? body.code : 'E-0201',
        message: body && typeof body.message === 'string' ? body.message : 'OHTTP response could not be opened',
      };
    }

    const headers: Array<[string, string]> = [];
    if (Array.isArray(body.headers)) {
      for (const pair of body.headers) {
        if (Array.isArray(pair) && pair.length >= 2 && typeof pair[0] === 'string' && typeof pair[1] === 'string') {
          headers.push([pair[0], pair[1]]);
        }
      }
    }
    this.pending.delete(requestId);
    return { ok: true, status: status as number, headers, body_hex: bodyHex };
  }

  /** Abort/discard a pending exchange so its WASM slot is freed (idempotent). */
  async abort(requestId: number): Promise<void> {
    this.pending.delete(requestId);
    // Never lazily instantiate the WASM module just to abort nothing (Agent #581 P3):
    // if no port has been resolved yet, no WASM exchange can exist.
    const wasm = this.resolvedPort;
    if (!wasm) return;
    try {
      wasm.ohttp_abort_request(requestId);
    } catch {
      /* best effort: nothing else to free */
    }
  }

  /** Abort every pending exchange (teardown / network down / lock). Returns count freed. */
  async abortAll(): Promise<number> {
    const ids = [...this.pending.keys()];
    for (const id of ids) await this.abort(id);
    return ids.length;
  }
}
