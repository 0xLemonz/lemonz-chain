/**
 * Unified `StorageAdapter` — `NeonAdapter` (serverless HTTP SQL) and
 * `SupabaseAdapter` (PostgREST + hardened RPC `public.lec_append_epoch`).
 *
 * Contract (blueprint §4.7 / §5.3, Jack #532/#553, Suçuk #550):
 *  - Every write is followed by a mandatory read-back of `(sha256, byte_len)`
 *    for the same semantic key and compared locally (`verifyArchiveReadBack`);
 *    any mismatch throws `ArchiveConflictError` (`E-1113`) and the caller
 *    stops sync + pruning and keeps every hot row.
 *  - Secrets (`DATABASE_URL`, Supabase `service_role`) live only in headers
 *    built at request time; they are never placed in URLs, logs, or error
 *    messages (`redactSecrets` applied to every error path).
 *  - Hard per-request timeout = 3000 ms (cold-start safe) with single-flight
 *    de-duplication for identical reads.
 *  - `42501 permission denied` from Postgres/PostgREST propagates as
 *    `StoragePrivilegeError` (never swallowed).
 *  - int8 values are decoded/encoded as decimal strings / BigInt — never
 *    passed through `Number()` when larger than `MAX_SAFE_INTEGER`.
 */

import {
  ARCHIVE_SCHEMA_VERSION,
  STORAGE_TIMEOUT_MS,
  LecError,
} from './types';
import { canonicalJson, fromHex, sha256 as sha256Bytes, toHex, utf8Encode } from './crypto';
import {
  ArchiveConflictError,
  buildArchiveExpectation,
  normalizeHash32,
  verifyArchiveReadBack,
  verifyEpochRpcResult,
  type ArchiveReceipt,
  type ReceiptExpectation,
} from './archive-receipt';

// ───────────────────────────── Public records ─────────────────────────────

export type StorageKind = 'neon' | 'supabase' | 'do' | 'purecf';

export interface TileRow {
  level: number;
  idx: number;
  partial?: number;
  data: Uint8Array;
}

export interface ArchiveBlockRow {
  height: number;
  hash: string;
  prev_hash: string;
  epoch: number;
  header: Uint8Array;
  body: Uint8Array;
}

export interface SignedCheckpoint {
  epoch: number;
  height: number;
  hash: string;
  prev_checkpoint_hash: string | null;
  root: string;
  sig_bundle: unknown;
  circuit_version: number;
  pvk_sha256: string;
}

export interface EpochNoteBundle {
  epoch: number;
  height_from: number;
  height_to: number;
  payload: Uint8Array;
  block_hash: string;
  pvk_sha256: string;
}

export interface CompactReceipt {
  epoch: number;
  checkpoint_hash: string;
  root: string;
  block_count: number;
  total_bytes: number;
  digest: string;
  verified: true;
}

export interface StorageAdapter {
  readonly kind: StorageKind;
  putTileBatch(tiles: TileRow[]): Promise<ArchiveReceipt[]>;
  getTile(level: number, idx: number, partial?: number): Promise<Uint8Array | null>;
  putBlock(block: ArchiveBlockRow): Promise<ArchiveReceipt>;
  putCheckpoint(checkpoint: SignedCheckpoint): Promise<ArchiveReceipt>;
  putEpochBundle(bundle: EpochNoteBundle): Promise<ArchiveReceipt>;
  getCheckpointLatest(): Promise<SignedCheckpoint | null>;
  getArchiveRange(from: number, to: number, limit: number): Promise<ArchiveBlockRow[]>;
  compactEpoch(epoch: number): Promise<CompactReceipt>;
  verifySchemaVersion(): Promise<{ ok: boolean; version: number }>;
  healthPing(): Promise<{ ok: boolean; latencyMs: number }>;
}

// ───────────────────────────── Errors ─────────────────────────────

export class StoragePrivilegeError extends Error {
  readonly pgCode = '42501';
  readonly httpStatus: number;
  constructor(message: string, httpStatus = 403) {
    super(`42501 permission denied: ${message}`);
    this.name = 'StoragePrivilegeError';
    this.httpStatus = httpStatus;
  }
}

export class StoragePgError extends Error {
  constructor(
    message: string,
    readonly pgCode: string | undefined,
    readonly httpStatus: number,
  ) {
    super(message);
    this.name = 'StoragePgError';
  }
}

/** Cold-start timeout / transport outage: controlled 503 with failover hint. */
export class StorageTimeoutError extends LecError {
  constructor(message: string, cause?: unknown) {
    super('E-1102', message, {
      retryAfterSeconds: 30,
      headers: { 'X-LEC-Failover': 'true' },
      cause,
    });
    this.name = 'StorageTimeoutError';
  }
}

export class StorageUnavailableError extends LecError {
  constructor(message: string, cause?: unknown) {
    super('E-1102', message, {
      retryAfterSeconds: 30,
      headers: { 'X-LEC-Failover': 'true' },
      cause,
    });
    this.name = 'StorageUnavailableError';
  }
}

// ───────────────────────────── Secret hygiene ─────────────────────────────

const CONN_STRING_RE = /postgres(?:ql)?:\/\/[^\s"']+/gi;

/** Remove every secret occurrence from a text before it enters an Error message. */
export function redactSecrets(text: string, secrets: ReadonlyArray<string>): string {
  let out = text.replace(CONN_STRING_RE, 'postgresql://[REDACTED]');
  for (const secret of secrets) {
    if (!secret) continue;
    if (out.includes(secret)) out = out.split(secret).join('[REDACTED]');
    // Also redact the password portion of a connection string.
    try {
      const u = new URL(secret);
      if (u.password) out = out.split(u.password).join('[REDACTED]');
    } catch {
      /* not a URL */
    }
  }
  return out;
}

// ───────────────────────────── Postgres value helpers ─────────────────────────────

/** Encode bytes for a `bytea` JSON parameter: `\x` + hex. */
export function toPgBytea(bytes: Uint8Array): string {
  return `\\x${toHex(bytes)}`;
}

/** Convert a 32-byte hex digest to a `bytea` JSON parameter. */
export function hashToPgBytea(hex: string): string {
  const norm = normalizeHash32(hex);
  if (norm === null) throw new ArchiveConflictError(`invalid 32-byte hash ${hex}`);
  return `\\x${norm}`;
}

/** Decode a PostgREST / Neon `bytea` value (`\x…` string or numeric array). */
export function decodePgBytea(value: unknown): Uint8Array | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Uint8Array) return value;
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  if (typeof value === 'string') {
    const hex = value.startsWith('\\x') ? value.slice(2) : value;
    if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
    return fromHex(hex);
  }
  return null;
}

/** Decode a `bytea` to lowercase hex (null when absent/malformed). */
export function decodePgHash(value: unknown): string | null {
  const bytes = decodePgBytea(value);
  return bytes && bytes.length === 32 ? toHex(bytes) : null;
}

/** Exact int8 decoding — never loses precision beyond `MAX_SAFE_INTEGER`. */
export function decodePgInt8(value: unknown): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('int8 value lost precision before decoding');
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value)) return BigInt(value);
  throw new Error(`invalid int8 value ${JSON.stringify(value)}`);
}

/** Encode int8 parameter as decimal string (JSON safe). */
export function encodePgInt8(value: bigint | number | string): string {
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('int8 number exceeds safe integer range');
    return String(value);
  }
  if (/^-?\d+$/.test(value)) return value;
  throw new Error(`invalid int8 string ${value}`);
}

function safeNumber(v: unknown, field: string): number {
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) {
    const n = Number(v);
    if (Number.isSafeInteger(n)) return n;
  }
  throw new Error(`field ${field} is not a safe integer: ${String(v)}`);
}

// ───────────────────────────── Single-flight + timeout ─────────────────────────────

class SingleFlight {
  private readonly inflight = new Map<string, Promise<unknown>>();

  run<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const existing = this.inflight.get(key);
    if (existing) return existing as Promise<T>;
    const p = fn().finally(() => {
      if (this.inflight.get(key) === p) this.inflight.delete(key);
    });
    this.inflight.set(key, p);
    return p;
  }
}

async function fetchWithTimeout(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new StorageTimeoutError(`storage request timed out after ${timeoutMs} ms`));
    }, timeoutMs);
  });
  try {
    const res = await Promise.race([
      fetchImpl(url, { ...init, signal: controller.signal }),
      timeoutPromise,
    ]);
    return res;
  } catch (err) {
    if (err instanceof LecError) throw err;
    if (controller.signal.aborted) throw new StorageTimeoutError(`storage request timed out after ${timeoutMs} ms`, err);
    throw new StorageUnavailableError('storage transport error', err);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function parseJsonSafe(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** Map a Postgres/PostgREST error payload to the right fail-closed error class. */
function classifyPgError(status: number, body: unknown, secrets: ReadonlyArray<string>): never {
  const obj = (body !== null && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const rawCode = typeof obj.code === 'string' ? obj.code : undefined;
  const rawMsg = typeof obj.message === 'string' ? obj.message : `HTTP ${status}`;
  const msg = redactSecrets(rawMsg, secrets);
  if (status === 401 || status === 403 || rawCode === '42501' || /permission denied/i.test(msg)) {
    throw new StoragePrivilegeError(msg, status);
  }
  if (rawCode === '22023' || /PAYLOAD_SHA_MISMATCH|CONFLICT_MISMATCH|ARCHIVE_CONFLICT/i.test(msg)) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: ${msg}`);
  }
  throw new StoragePgError(msg, rawCode, status);
}

// ───────────────────────────── NeonAdapter ─────────────────────────────

export interface NeonAdapterOptions {
  /** `postgresql://user:pass@host/db` — Worker secret only. */
  connectionString: string;
  /** Override the SQL endpoint (defaults to `https://<host>/sql`). */
  endpoint?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

interface NeonQueryResult {
  rows?: Record<string, unknown>[];
  rowCount?: number;
  command?: string;
}

export class NeonAdapter implements StorageAdapter {
  readonly kind = 'neon' as const;
  private readonly connStr: string;
  private readonly endpoint: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly singleFlight = new SingleFlight();
  private readonly secrets: string[];

  constructor(opts: NeonAdapterOptions) {
    if (typeof opts.connectionString !== 'string' || !/^postgres(?:ql)?:\/\//.test(opts.connectionString)) {
      throw new Error('NeonAdapter requires a postgresql:// connection string');
    }
    let parsed: URL;
    try {
      parsed = new URL(opts.connectionString);
    } catch {
      throw new Error('NeonAdapter connection string is not a valid URL');
    }
    if (!parsed.hostname) throw new Error('NeonAdapter connection string has no host');
    this.connStr = opts.connectionString;
    const ep = opts.endpoint ?? `https://${parsed.hostname}/sql`;
    const epUrl = new URL(ep);
    if (epUrl.protocol !== 'https:') throw new Error('NeonAdapter endpoint must be https://');
    this.endpoint = epUrl.toString();
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? STORAGE_TIMEOUT_MS;
    this.secrets = [opts.connectionString, parsed.password].filter((s) => Boolean(s));
  }

  private sanitize(msg: string): string {
    return redactSecrets(msg, this.secrets);
  }

  private encodeParams(params: unknown[]): unknown[] {
    return params.map((p) => {
      if (p instanceof Uint8Array) return toPgBytea(p);
      if (typeof p === 'bigint') return p.toString();
      return p;
    });
  }

  private headers(): Record<string, string> {
    return {
      'Neon-Connection-String': this.connStr,
      'Neon-Raw-Text-Output': 'true',
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'User-Agent': 'lec-cloud-storage/1.0',
    };
  }

  /** Single SQL query via Neon HTTP. Returns raw rows (int8 stays decimal string). */
  async sqlQuery(sql: string, params: unknown[] = []): Promise<Record<string, unknown>[]> {
    const res = await fetchWithTimeout(
      this.fetchImpl,
      this.endpoint,
      { method: 'POST', headers: this.headers(), body: JSON.stringify({ query: sql, params: this.encodeParams(params) }) },
      this.timeoutMs,
    );
    const text = await res.text();
    const body = parseJsonSafe(text);
    if (!res.ok) classifyPgError(res.status, body, this.secrets);
    const result = body as NeonQueryResult | null;
    if (!result || !Array.isArray(result.rows)) {
      throw new StoragePgError(this.sanitize('Neon SQL response missing rows array'), undefined, res.status);
    }
    return result.rows;
  }

  /** Non-interactive transaction batch (`{ queries: [{ query, params }] }`). */
  async sqlTransaction(queries: Array<{ query: string; params?: unknown[] }>): Promise<NeonQueryResult[]> {
    const res = await fetchWithTimeout(
      this.fetchImpl,
      this.endpoint,
      {
        method: 'POST',
        headers: this.headers(),
        body: JSON.stringify({
          queries: queries.map((q) => ({ query: q.query, params: this.encodeParams(q.params ?? []) })),
        }),
      },
      this.timeoutMs,
    );
    const text = await res.text();
    const body = parseJsonSafe(text);
    if (!res.ok) classifyPgError(res.status, body, this.secrets);
    if (Array.isArray(body)) return body as NeonQueryResult[];
    if (body !== null && typeof body === 'object' && Array.isArray((body as { results?: unknown }).results)) {
      return (body as { results: NeonQueryResult[] }).results;
    }
    throw new StoragePgError(this.sanitize('Neon transaction response malformed'), undefined, res.status);
  }

  async putTileBatch(tiles: TileRow[]): Promise<ArchiveReceipt[]> {
    if (tiles.length === 0) return [];
    const expectations: ReceiptExpectation[] = [];
    const queries: Array<{ query: string; params?: unknown[] }> = [];
    for (const t of tiles) {
      const partial = t.partial ?? 0;
      const exp = buildArchiveExpectation(`tile:${t.level}/${t.idx}/${partial}`, t.data);
      expectations.push(exp);
      queries.push({
        query: `INSERT INTO public.tlog_tiles (level, idx, partial, data, sha256, byte_len) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (level, idx, partial) DO NOTHING`,
        params: [t.level, t.idx, partial, t.data, fromHex(exp.sha256), t.data.length],
      });
      queries.push({
        query: `SELECT sha256, octet_length(data) AS byte_len FROM public.tlog_tiles WHERE level = $1 AND idx = $2 AND partial = $3`,
        params: [t.level, t.idx, partial],
      });
    }
    const results = await this.sqlTransaction(queries);
    const receipts: ArchiveReceipt[] = [];
    for (let i = 0; i < tiles.length; i++) {
      const insertRes = results[i * 2];
      const readRes = results[i * 2 + 1];
      const row = readRes?.rows?.[0];
      if (!row) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${expectations[i]!.key}`, {
          key: expectations[i]!.key,
        });
      }
      receipts.push(
        verifyArchiveReadBack(
          expectations[i]!,
          { sha256: decodePgHash(row.sha256), byte_len: safeNumber(row.byte_len, 'byte_len') },
          (insertRes?.rowCount ?? 0) > 0,
        ),
      );
    }
    return receipts;
  }

  async getTile(level: number, idx: number, partial = 0): Promise<Uint8Array | null> {
    return this.singleFlight.run(`tile:${level}/${idx}/${partial}`, async () => {
      const rows = await this.sqlQuery(
        `SELECT data FROM public.tlog_tiles WHERE level = $1 AND idx = $2 AND partial = $3`,
        [level, idx, partial],
      );
      const row = rows[0];
      if (!row) return null;
      return decodePgBytea(row.data);
    });
  }

  async putBlock(block: ArchiveBlockRow): Promise<ArchiveReceipt> {
    const exp = buildArchiveExpectation(`block:${block.height}`, block.body);
    const epochOffset = block.height % 60;
    const insertRes = await this.sqlQuery(
      `INSERT INTO public.epoch_blocks (epoch, height, hash, prev_hash, epoch_offset, header, body_blob, sha256, byte_len)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (height) DO NOTHING
       RETURNING height`,
      [
        block.epoch,
        block.height,
        fromHex(normalizeHash32(block.hash) ?? ''),
        fromHex(normalizeHash32(block.prev_hash) ?? ''),
        epochOffset,
        block.header,
        block.body,
        fromHex(exp.sha256),
        exp.byte_len,
      ],
    );
    const readBack = await this.sqlQuery(
      `SELECT sha256, octet_length(body_blob) AS byte_len, encode(hash, 'hex') AS hash FROM public.epoch_blocks WHERE height = $1`,
      [block.height],
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} missing on read-back`, { key: exp.key });
    }
    const storedHash = decodePgHash(row.hash);
    if (storedHash !== normalizeHash32(block.hash)) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} hash mismatch on read-back`, {
        key: exp.key,
        existingSha256: decodePgHash(row.sha256),
      });
    }
    return verifyArchiveReadBack(
      exp,
      { sha256: decodePgHash(row.sha256), byte_len: safeNumber(row.byte_len, 'byte_len') },
      insertRes.length > 0,
    );
  }

  private checkpointPayload(cp: SignedCheckpoint): Uint8Array {
    return utf8Encode(
      canonicalJson({
        epoch: cp.epoch,
        height: cp.height,
        hash: cp.hash.toLowerCase(),
        prev_checkpoint_hash: cp.prev_checkpoint_hash ? cp.prev_checkpoint_hash.toLowerCase() : null,
        root: cp.root.toLowerCase(),
        sig_bundle: cp.sig_bundle,
        circuit_version: cp.circuit_version,
        pvk_sha256: cp.pvk_sha256.toLowerCase(),
      }),
    );
  }

  async putCheckpoint(cp: SignedCheckpoint): Promise<ArchiveReceipt> {
    const payload = this.checkpointPayload(cp);
    const exp = buildArchiveExpectation(`checkpoint:${cp.epoch}`, payload, cp.prev_checkpoint_hash);
    const insertEpoch = await this.sqlQuery(
      `INSERT INTO public.epochs (epoch, checkpoint_height, checkpoint_hash, prev_checkpoint_hash, state_root, sig_bundle, circuit_version, pvk_sha256)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        cp.epoch,
        cp.height,
        fromHex(normalizeHash32(cp.hash) ?? ''),
        cp.prev_checkpoint_hash ? fromHex(normalizeHash32(cp.prev_checkpoint_hash) ?? '') : null,
        fromHex(normalizeHash32(cp.root) ?? ''),
        JSON.stringify(cp.sig_bundle),
        cp.circuit_version,
        fromHex(normalizeHash32(cp.pvk_sha256) ?? ''),
      ],
    );
    const insertReceipt = await this.sqlQuery(
      `INSERT INTO public.archive_receipts (epoch, sha256, prev_checkpoint_hash, byte_len, blocks_applied, nullifiers_applied, tiles_applied)
       VALUES ($1, $2, $3, $4, 0, 0, 0) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        cp.epoch,
        fromHex(exp.sha256),
        cp.prev_checkpoint_hash ? fromHex(normalizeHash32(cp.prev_checkpoint_hash) ?? '') : null,
        exp.byte_len,
      ],
    );
    const readBack = await this.sqlQuery(
      `SELECT sha256, prev_checkpoint_hash, byte_len FROM public.archive_receipts WHERE epoch = $1`,
      [cp.epoch],
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: checkpoint ${cp.epoch} missing on read-back`, { key: exp.key });
    }
    return verifyArchiveReadBack(
      exp,
      {
        sha256: decodePgHash(row.sha256),
        byte_len: safeNumber(row.byte_len, 'byte_len'),
        prev_checkpoint_hash: decodePgHash(row.prev_checkpoint_hash),
      },
      insertEpoch.length > 0 || insertReceipt.length > 0,
    );
  }

  async putEpochBundle(bundle: EpochNoteBundle): Promise<ArchiveReceipt> {
    const exp = buildArchiveExpectation(`epoch:${bundle.epoch}`, bundle.payload);
    const blockHashHex = normalizeHash32(bundle.block_hash);
    const pvkHex = normalizeHash32(bundle.pvk_sha256);
    if (!blockHashHex || !pvkHex) {
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: epoch ${bundle.epoch} has a malformed block_hash/pvk_sha256`,
        { key: exp.key },
      );
    }
    const insert = await this.sqlQuery(
      `INSERT INTO public.note_bundles (epoch, height_from, height_to, bundle_sha256, byte_len, payload)
       VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (epoch) DO NOTHING RETURNING epoch`,
      [
        bundle.epoch,
        bundle.height_from,
        bundle.height_to,
        fromHex(exp.sha256),
        exp.byte_len,
        bundle.payload,
      ],
    );
    // Read-back must include the height range: an existing epoch row with the same payload
    // but a different range is an ARCHIVE_CONFLICT (mirrors the Supabase RPC, Jack #587 P2).
    const readBack = await this.sqlQuery(
      `SELECT bundle_sha256, byte_len, height_from, height_to FROM public.note_bundles WHERE epoch = $1`,
      [bundle.epoch],
    );
    const row = readBack[0];
    if (!row) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: epoch bundle ${bundle.epoch} missing on read-back`, {
        key: exp.key,
      });
    }
    const receipt = verifyArchiveReadBack(
      exp,
      { sha256: decodePgHash(row.bundle_sha256), byte_len: safeNumber(row.byte_len, 'byte_len') },
      insert.length > 0,
    );
    if (
      safeNumber(row.height_from, 'height_from') !== bundle.height_from ||
      safeNumber(row.height_to, 'height_to') !== bundle.height_to
    ) {
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: epoch ${bundle.epoch} stored range ${String(row.height_from)}-${String(row.height_to)} != ${bundle.height_from}-${bundle.height_to}`,
        { key: exp.key },
      );
    }
    // Guarded monotonic sync_state advancement (Jack #587):
    //  - pvk_sha256 is write-once (zero seed may be filled once; never silently rewritten);
    //  - last_block_hash only moves on STRICT height advance (`>`), and a same-height
    //    replay with a different hash matches zero rows ⇒ ARCHIVE_CONFLICT;
    //  - a missing singleton row matches zero rows and is detected below (never a silent OK).
    const zeroPin = `\\x${'00'.repeat(32)}`;
    const updated = await this.sqlQuery(
      `UPDATE public.sync_state SET
         last_epoch = GREATEST(last_epoch, $1),
         last_height = GREATEST(last_height, $2),
         last_block_hash = CASE WHEN $2::bigint > last_height THEN $3::bytea ELSE last_block_hash END,
         pvk_sha256 = CASE WHEN pvk_sha256 = $5 THEN $4::bytea ELSE pvk_sha256 END,
         updated_at = now()
       WHERE id = 1
         AND (pvk_sha256 = $5 OR pvk_sha256 = $4::bytea)
         AND NOT ($2::bigint = last_height AND $3::bytea <> last_block_hash)
       RETURNING last_epoch, last_height`,
      [
        bundle.epoch,
        bundle.height_to,
        `\\x${blockHashHex}`,
        `\\x${pvkHex}`,
        zeroPin,
      ],
    );
    if (updated.length === 0) {
      const state = await this.sqlQuery(
        `SELECT encode(pvk_sha256, 'hex') AS pvk_sha256, last_height, encode(last_block_hash, 'hex') AS last_block_hash
           FROM public.sync_state WHERE id = 1`,
      );
      const s = state[0];
      if (!s) {
        throw new ArchiveConflictError(
          'SYNC_STATE_MISSING: public.sync_state row id=1 is missing',
          { key: exp.key },
        );
      }
      const storedPin = String(s.pvk_sha256 ?? '').toLowerCase();
      if (storedPin !== '0'.repeat(64) && storedPin !== pvkHex) {
        throw new ArchiveConflictError(
          `PVK_PIN_MISMATCH: sync_state pvk_sha256 ${storedPin.slice(0, 16)}… != ${pvkHex.slice(0, 16)}…`,
          { key: exp.key },
        );
      }
      throw new ArchiveConflictError(
        `ARCHIVE_CONFLICT: sync_state replay at height ${bundle.height_to} with a different last_block_hash`,
        { key: exp.key },
      );
    }
    return receipt;
  }

  async getCheckpointLatest(): Promise<SignedCheckpoint | null> {
    return this.singleFlight.run('checkpoint:latest', async () => {
      const rows = await this.sqlQuery(
        `SELECT epoch, checkpoint_height, encode(checkpoint_hash, 'hex') AS hash,
                encode(prev_checkpoint_hash, 'hex') AS prev_checkpoint_hash,
                encode(state_root, 'hex') AS root, sig_bundle, circuit_version,
                encode(pvk_sha256, 'hex') AS pvk_sha256
         FROM public.epochs ORDER BY epoch DESC LIMIT 1`,
      );
      const row = rows[0];
      if (!row) return null;
      return {
        epoch: safeNumber(row.epoch, 'epoch'),
        height: safeNumber(row.checkpoint_height, 'checkpoint_height'),
        hash: String(row.hash ?? ''),
        prev_checkpoint_hash: row.prev_checkpoint_hash ? String(row.prev_checkpoint_hash) : null,
        root: String(row.root ?? ''),
        sig_bundle: row.sig_bundle,
        circuit_version: safeNumber(row.circuit_version, 'circuit_version'),
        pvk_sha256: String(row.pvk_sha256 ?? ''),
      };
    });
  }

  async getArchiveRange(from: number, to: number, limit: number): Promise<ArchiveBlockRow[]> {
    const cap = Math.max(0, Math.min(limit, 1000));
    return this.singleFlight.run(`range:${from}:${to}:${cap}`, async () => {
      const rows = await this.sqlQuery(
        `SELECT height, encode(hash, 'hex') AS hash, encode(prev_hash, 'hex') AS prev_hash, epoch, header, body_blob
         FROM public.epoch_blocks WHERE height >= $1 AND height <= $2 ORDER BY height ASC LIMIT $3`,
        [from, to, cap],
      );
      return rows.map((row) => ({
        height: safeNumber(row.height, 'height'),
        hash: String(row.hash ?? ''),
        prev_hash: String(row.prev_hash ?? ''),
        epoch: safeNumber(row.epoch, 'epoch'),
        header: decodePgBytea(row.header) ?? new Uint8Array(0),
        body: decodePgBytea(row.body_blob) ?? new Uint8Array(0),
      }));
    });
  }

  async compactEpoch(epoch: number): Promise<CompactReceipt> {
    const rows = await this.sqlQuery(
      `SELECT encode(e.checkpoint_hash, 'hex') AS checkpoint_hash, encode(e.state_root, 'hex') AS root,
              COUNT(b.height) AS block_count, COALESCE(SUM(b.byte_len), 0) AS total_bytes
       FROM public.epochs e LEFT JOIN public.epoch_blocks b ON b.epoch = e.epoch
       WHERE e.epoch = $1 GROUP BY e.epoch, e.checkpoint_hash, e.state_root`,
      [epoch],
    );
    const row = rows[0];
    if (!row) throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unknown epoch ${epoch} for compactEpoch`);
    const checkpoint_hash = String(row.checkpoint_hash ?? '');
    const root = String(row.root ?? '');
    const block_count = safeNumber(row.block_count, 'block_count');
    const total_bytes = safeNumber(row.total_bytes, 'total_bytes');
    const digest = toHex(sha256Bytes(utf8Encode(canonicalJson({ epoch, checkpoint_hash, root, block_count, total_bytes }))));
    return { epoch, checkpoint_hash, root, block_count, total_bytes, digest, verified: true };
  }

  async verifySchemaVersion(): Promise<{ ok: boolean; version: number }> {
    const rows = await this.sqlQuery(`SELECT version FROM public.lec_schema_version WHERE id = 1`);
    const row = rows[0];
    if (!row) return { ok: false, version: -1 };
    const version = safeNumber(row.version, 'version');
    return { ok: version === ARCHIVE_SCHEMA_VERSION, version };
  }

  async healthPing(): Promise<{ ok: boolean; latencyMs: number }> {
    const t0 = Date.now();
    try {
      await this.sqlQuery(`SELECT 1 AS ok`);
      return { ok: true, latencyMs: Date.now() - t0 };
    } catch {
      return { ok: false, latencyMs: Date.now() - t0 };
    }
  }
}

// ───────────────────────────── SupabaseAdapter ─────────────────────────────

export interface SupabaseAdapterOptions {
  /** `https://<project-ref>.supabase.co` — public project URL. */
  projectUrl: string;
  /** `service_role` JWT — Worker secret only, never logged or put in URLs. */
  serviceRoleKey: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export class SupabaseAdapter implements StorageAdapter {
  readonly kind = 'supabase' as const;
  private readonly restBase: string;
  private readonly serviceKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly singleFlight = new SingleFlight();
  private readonly secrets: string[];

  constructor(opts: SupabaseAdapterOptions) {
    const url = new URL(opts.projectUrl);
    if (url.protocol !== 'https:') throw new Error('SupabaseAdapter projectUrl must be https://');
    if (typeof opts.serviceRoleKey !== 'string' || opts.serviceRoleKey.length < 16) {
      throw new Error('SupabaseAdapter requires a service_role key');
    }
    this.restBase = `${url.origin}/rest/v1`;
    this.serviceKey = opts.serviceRoleKey;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.timeoutMs = opts.timeoutMs ?? STORAGE_TIMEOUT_MS;
    this.secrets = [opts.serviceRoleKey];
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    return {
      apikey: this.serviceKey,
      Authorization: `Bearer ${this.serviceKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'User-Agent': 'lec-cloud-storage/1.0',
      ...extra,
    };
  }

  private async request(
    method: string,
    path: string,
    opts: { body?: unknown; prefer?: string; headers?: Record<string, string> } = {},
  ): Promise<unknown> {
    const extra: Record<string, string> = { ...(opts.headers ?? {}) };
    if (opts.prefer) extra.Prefer = opts.prefer;
    const res = await fetchWithTimeout(
      this.fetchImpl,
      `${this.restBase}${path}`,
      {
        method,
        headers: this.headers(extra),
        ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}),
      },
      this.timeoutMs,
    );
    const text = await res.text();
    const parsed = text.length > 0 ? parseJsonSafe(text) : null;
    if (!res.ok) classifyPgError(res.status, parsed ?? { message: text }, this.secrets);
    return parsed;
  }

  async putEpochBundle(bundle: EpochNoteBundle): Promise<ArchiveReceipt> {
    const exp = buildArchiveExpectation(`epoch:${bundle.epoch}`, bundle.payload);
    const body = {
      p_epoch: encodePgInt8(bundle.epoch),
      p_height_from: encodePgInt8(bundle.height_from),
      p_height_to: encodePgInt8(bundle.height_to),
      p_bundle_sha256: hashToPgBytea(exp.sha256),
      p_payload: toPgBytea(bundle.payload),
      p_block_hash: hashToPgBytea(bundle.block_hash),
      p_pvk_sha256: hashToPgBytea(bundle.pvk_sha256),
    };
    const raw = await this.request('POST', '/rpc/lec_append_epoch', { body });
    // RETURNS TABLE(...) ⇒ array with one row; tolerate object shape too.
    const row = Array.isArray(raw) ? raw[0] : raw;
    if (!row || typeof row !== 'object') {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: lec_append_epoch returned no row for epoch ${bundle.epoch}`, {
        key: exp.key,
      });
    }
    const r = row as Record<string, unknown>;
    return verifyEpochRpcResult(exp, {
      status: String(r.status ?? ''),
      stored_sha256: r.stored_sha256,
      stored_byte_len: r.stored_byte_len,
    });
  }

  async putBlock(block: ArchiveBlockRow): Promise<ArchiveReceipt> {
    const exp = buildArchiveExpectation(`block:${block.height}`, block.body);
    const row = {
      epoch: encodePgInt8(block.epoch),
      height: encodePgInt8(block.height),
      hash: hashToPgBytea(block.hash),
      prev_hash: hashToPgBytea(block.prev_hash),
      epoch_offset: block.height % 60,
      header: toPgBytea(block.header),
      body_blob: toPgBytea(block.body),
      sha256: hashToPgBytea(exp.sha256),
      byte_len: exp.byte_len,
    };
    await this.request('POST', '/epoch_blocks', {
      body: [row],
      prefer: 'resolution=ignore-duplicates,return=minimal',
    });
    const readRaw = await this.request(
      'GET',
      `/epoch_blocks?height=eq.${encodePgInt8(block.height)}&select=sha256,byte_len,hash`,
    );
    const rows = Array.isArray(readRaw) ? readRaw : [];
    const rb = rows[0] as Record<string, unknown> | undefined;
    if (!rb) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} missing on read-back`, { key: exp.key });
    }
    const storedSha = decodePgHash(rb.sha256);
    if (storedSha !== exp.sha256) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} sha mismatch on read-back`, {
        key: exp.key,
        existingSha256: storedSha,
        existingByteLen: rb.byte_len === null ? null : Number(rb.byte_len),
      });
    }
    const storedHash = decodePgHash(rb.hash);
    if (storedHash !== normalizeHash32(block.hash)) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: block ${block.height} hash mismatch on read-back`, {
        key: exp.key,
        existingSha256: storedSha,
      });
    }
    return verifyArchiveReadBack(exp, { sha256: storedSha, byte_len: safeNumber(rb.byte_len, 'byte_len') }, true);
  }

  async putTileBatch(tiles: TileRow[]): Promise<ArchiveReceipt[]> {
    if (tiles.length === 0) return [];
    const expectations: ReceiptExpectation[] = [];
    const body = tiles.map((t) => {
      const partial = t.partial ?? 0;
      const exp = buildArchiveExpectation(`tile:${t.level}/${t.idx}/${partial}`, t.data);
      expectations.push(exp);
      return {
        level: t.level,
        idx: encodePgInt8(t.idx),
        partial,
        data: toPgBytea(t.data),
        sha256: hashToPgBytea(exp.sha256),
        byte_len: exp.byte_len,
      };
    });
    await this.request('POST', '/tlog_tiles', {
      body,
      prefer: 'resolution=ignore-duplicates,return=minimal',
    });
    const clauses = tiles
      .map((t) => `and(level.eq.${t.level},idx.eq.${t.idx},partial.eq.${t.partial ?? 0})`)
      .join(',');
    const filter = `or=(${clauses})`;
    const readRaw = await this.request(
      'GET',
      `/tlog_tiles?${filter}&select=level,idx,partial,sha256,byte_len`,
    );
    const rows = Array.isArray(readRaw) ? (readRaw as Record<string, unknown>[]) : [];
    const byKey = new Map<string, Record<string, unknown>>();
    for (const r of rows) {
      byKey.set(`${safeNumber(r.level, 'level')}/${String(decodePgInt8(r.idx))}/${safeNumber(r.partial, 'partial')}`, r);
    }
    return expectations.map((exp) => {
      const rb = byKey.get(exp.key.slice('tile:'.length));
      if (!rb) {
        throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${exp.key}`, { key: exp.key });
      }
      return verifyArchiveReadBack(
        exp,
        { sha256: decodePgHash(rb.sha256), byte_len: safeNumber(rb.byte_len, 'byte_len') },
        false,
      );
    });
  }

  async getTile(level: number, idx: number, partial = 0): Promise<Uint8Array | null> {
    return this.singleFlight.run(`tile:${level}/${idx}/${partial}`, async () => {
      const raw = await this.request(
        'GET',
        `/tlog_tiles?level=eq.${level}&idx=eq.${encodePgInt8(idx)}&partial=eq.${partial}&select=data`,
      );
      const rows = Array.isArray(raw) ? (raw as Record<string, unknown>[]) : [];
      const row = rows[0];
      if (!row) return null;
      return decodePgBytea(row.data);
    });
  }

  async putCheckpoint(cp: SignedCheckpoint): Promise<ArchiveReceipt> {
    const payload = utf8Encode(
      canonicalJson({
        epoch: cp.epoch,
        height: cp.height,
        hash: cp.hash.toLowerCase(),
        prev_checkpoint_hash: cp.prev_checkpoint_hash ? cp.prev_checkpoint_hash.toLowerCase() : null,
        root: cp.root.toLowerCase(),
        sig_bundle: cp.sig_bundle,
        circuit_version: cp.circuit_version,
        pvk_sha256: cp.pvk_sha256.toLowerCase(),
      }),
    );
    const exp = buildArchiveExpectation(`checkpoint:${cp.epoch}`, payload, cp.prev_checkpoint_hash);
    await this.request('POST', '/epochs', {
      body: [
        {
          epoch: encodePgInt8(cp.epoch),
          checkpoint_height: encodePgInt8(cp.height),
          checkpoint_hash: hashToPgBytea(cp.hash),
          prev_checkpoint_hash: cp.prev_checkpoint_hash ? hashToPgBytea(cp.prev_checkpoint_hash) : null,
          state_root: hashToPgBytea(cp.root),
          sig_bundle: cp.sig_bundle,
          circuit_version: cp.circuit_version,
          pvk_sha256: hashToPgBytea(cp.pvk_sha256),
          block_count: 0,
        },
      ],
      prefer: 'resolution=ignore-duplicates,return=minimal',
    });
    await this.request('POST', '/archive_receipts', {
      body: [
        {
          epoch: encodePgInt8(cp.epoch),
          sha256: hashToPgBytea(exp.sha256),
          prev_checkpoint_hash: cp.prev_checkpoint_hash ? hashToPgBytea(cp.prev_checkpoint_hash) : null,
          byte_len: exp.byte_len,
          blocks_applied: 0,
          nullifiers_applied: 0,
          tiles_applied: 0,
        },
      ],
      prefer: 'resolution=ignore-duplicates,return=minimal',
    });
    const readRaw = await this.request(
      'GET',
      `/archive_receipts?epoch=eq.${encodePgInt8(cp.epoch)}&select=sha256,prev_checkpoint_hash,byte_len`,
    );
    const rows = Array.isArray(readRaw) ? (readRaw as Record<string, unknown>[]) : [];
    const rb = rows[0];
    if (!rb) {
      throw new ArchiveConflictError(`ARCHIVE_CONFLICT: checkpoint ${cp.epoch} missing on read-back`, { key: exp.key });
    }
    return verifyArchiveReadBack(
      exp,
      {
        sha256: decodePgHash(rb.sha256),
        byte_len: safeNumber(rb.byte_len, 'byte_len'),
        prev_checkpoint_hash: decodePgHash(rb.prev_checkpoint_hash),
      },
      true,
    );
  }

  async getCheckpointLatest(): Promise<SignedCheckpoint | null> {
    return this.singleFlight.run('checkpoint:latest', async () => {
      const raw = await this.request(
        'GET',
        '/epochs?select=epoch,checkpoint_height,checkpoint_hash,prev_checkpoint_hash,state_root,sig_bundle,circuit_version,pvk_sha256&order=epoch.desc&limit=1',
      );
      const rows = Array.isArray(raw) ? (raw as Record<string, unknown>[]) : [];
      const row = rows[0];
      if (!row) return null;
      return {
        epoch: Number(decodePgInt8(row.epoch)),
        height: Number(decodePgInt8(row.checkpoint_height)),
        hash: decodePgHash(row.checkpoint_hash) ?? '',
        prev_checkpoint_hash: decodePgHash(row.prev_checkpoint_hash),
        root: decodePgHash(row.state_root) ?? '',
        sig_bundle: row.sig_bundle,
        circuit_version: safeNumber(row.circuit_version, 'circuit_version'),
        pvk_sha256: decodePgHash(row.pvk_sha256) ?? '',
      };
    });
  }

  async getArchiveRange(from: number, to: number, limit: number): Promise<ArchiveBlockRow[]> {
    const cap = Math.max(0, Math.min(limit, 1000));
    return this.singleFlight.run(`range:${from}:${to}:${cap}`, async () => {
      const raw = await this.request(
        'GET',
        `/epoch_blocks?height=gte.${encodePgInt8(from)}&height=lte.${encodePgInt8(to)}&order=height.asc&limit=${cap}&select=height,hash,prev_hash,epoch,header,body_blob`,
      );
      const rows = Array.isArray(raw) ? (raw as Record<string, unknown>[]) : [];
      return rows.map((row) => ({
        height: Number(decodePgInt8(row.height)),
        hash: decodePgHash(row.hash) ?? '',
        prev_hash: decodePgHash(row.prev_hash) ?? '',
        epoch: Number(decodePgInt8(row.epoch)),
        header: decodePgBytea(row.header) ?? new Uint8Array(0),
        body: decodePgBytea(row.body_blob) ?? new Uint8Array(0),
      }));
    });
  }

  async compactEpoch(epoch: number): Promise<CompactReceipt> {
    const cpRaw = await this.request(
      'GET',
      `/epochs?epoch=eq.${encodePgInt8(epoch)}&select=checkpoint_hash,state_root`,
    );
    const cpRows = Array.isArray(cpRaw) ? (cpRaw as Record<string, unknown>[]) : [];
    const cp = cpRows[0];
    if (!cp) throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unknown epoch ${epoch} for compactEpoch`);
    const blkRaw = await this.request('GET', `/epoch_blocks?epoch=eq.${encodePgInt8(epoch)}&select=byte_len`);
    const blocks = Array.isArray(blkRaw) ? (blkRaw as Record<string, unknown>[]) : [];
    let total_bytes = 0;
    for (const b of blocks) total_bytes += safeNumber(b.byte_len, 'byte_len');
    const checkpoint_hash = decodePgHash(cp.checkpoint_hash) ?? '';
    const root = decodePgHash(cp.state_root) ?? '';
    const digest = toHex(sha256Bytes(utf8Encode(canonicalJson({ epoch, checkpoint_hash, root, block_count: blocks.length, total_bytes }))));
    return { epoch, checkpoint_hash, root, block_count: blocks.length, total_bytes, digest, verified: true };
  }

  async verifySchemaVersion(): Promise<{ ok: boolean; version: number }> {
    const raw = await this.request('GET', '/lec_schema_version?id=eq.1&select=version');
    const rows = Array.isArray(raw) ? (raw as Record<string, unknown>[]) : [];
    const row = rows[0];
    if (!row) return { ok: false, version: -1 };
    const version = safeNumber(row.version, 'version');
    return { ok: version === ARCHIVE_SCHEMA_VERSION, version };
  }

  async healthPing(): Promise<{ ok: boolean; latencyMs: number }> {
    const t0 = Date.now();
    try {
      await this.request('GET', '/epochs?select=epoch&order=epoch.desc&limit=1');
      return { ok: true, latencyMs: Date.now() - t0 };
    } catch {
      return { ok: false, latencyMs: Date.now() - t0 };
    }
  }
}
