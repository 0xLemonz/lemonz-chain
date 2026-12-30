/**
 * P0-03 — deterministic `ArchiveReceipt` builder + fail-closed read-back verifier.
 *
 * Golden rule: `INSERT ... ON CONFLICT DO NOTHING` is only an attempt, never a
 * success. After every write the adapter MUST read back `(sha256, byte_len)`
 * for the same semantic key and compare against the locally computed digest:
 *   - equal  ⇒ receipt `{ verified: true, inserted, sha256, byte_len }`
 *   - differ ⇒ `ArchiveConflictError` (`E-1113`) — sync + pruning halt,
 *              `synced` stays `0`, operator alert is emitted.
 *
 * The same verifier consumes the Supabase RPC result (`status`,
 * `stored_sha256`, `stored_byte_len`) from `public.lec_append_epoch`.
 */

import { constantTimeEqual, fromHex, sha256, toHex } from './crypto';
import { LecError } from './types';

export class ArchiveConflictError extends LecError {
  readonly key: string;
  readonly existingSha256: string | null;
  readonly existingByteLen: number | null;

  constructor(
    message: string,
    opts: { key?: string; existingSha256?: string | null; existingByteLen?: number | null; cause?: unknown } = {},
  ) {
    super('E-1113', message, { cause: opts.cause });
    this.name = 'ArchiveConflictError';
    this.key = opts.key ?? '';
    this.existingSha256 = opts.existingSha256 ?? null;
    this.existingByteLen = opts.existingByteLen ?? null;
  }
}

export interface ReceiptExpectation {
  /** Semantic key, e.g. `epoch:7`, `block:123`, `tile:2/0/0`, `checkpoint:7`. */
  key: string;
  /** Lowercase hex SHA-256 of the canonical payload bytes (32 bytes). */
  sha256: string;
  byte_len: number;
  /** Optional checkpoint chain link (must equal the stored `prev_checkpoint_hash`). */
  prev_checkpoint_hash?: string | null;
}

export interface ReadBackRow {
  sha256: string | Uint8Array | null;
  byte_len: number | string | null;
  prev_checkpoint_hash?: string | Uint8Array | null;
}

export interface ArchiveReceipt {
  key: string;
  sha256: string;
  byte_len: number;
  inserted: boolean;
  verified: true;
}

/** Normalize a 32-byte digest from hex (optionally `\x`-prefixed) or bytes. */
export function normalizeHash32(value: unknown): string | null {
  if (value instanceof Uint8Array) {
    return value.length === 32 ? toHex(value) : null;
  }
  if (typeof value !== 'string') return null;
  let s = value;
  if (s.startsWith('\\x')) s = s.slice(2);
  if (s.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(s)) return null;
  return s.toLowerCase();
}

/**
 * Strict non-negative integer parse for `byte_len` read-backs (Jack `#583` P2).
 * `Number("") === 0`, `Number("   ") === 0` and `Number(false) === 0`, so a naive
 * `Number()` let empty/malformed DB values silently validate an expected length of 0.
 * Only real safe integers (number) or canonical decimal digit strings are accepted;
 * everything else returns NaN and fails closed as `ArchiveConflictError`.
 */
export function parseStrictByteLen(value: unknown): number {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? value : Number.NaN;
  }
  if (typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/.test(value)) {
    const n = Number(value);
    return Number.isSafeInteger(n) ? n : Number.NaN;
  }
  return Number.NaN;
}

/** Build the expected receipt for a payload blob (deterministic SHA-256 + length). */
export function buildArchiveExpectation(
  key: string,
  payload: Uint8Array,
  prevCheckpointHash?: string | null,
): ReceiptExpectation {
  if (!(payload instanceof Uint8Array)) throw new TypeError('payload must be Uint8Array');
  const exp: ReceiptExpectation = {
    key,
    sha256: toHex(sha256(payload)),
    byte_len: payload.length,
  };
  if (prevCheckpointHash !== undefined) exp.prev_checkpoint_hash = prevCheckpointHash;
  return exp;
}

/** Verify the optional `prev_checkpoint_hash` chain link (fail-closed). */
export function verifyCheckpointLink(expectedPrev: string | null | undefined, storedPrev: unknown): void {
  if (expectedPrev === undefined) return;
  const want = expectedPrev === null ? null : normalizeHash32(expectedPrev);
  if (expectedPrev !== null && want === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: malformed expected prev_checkpoint_hash`);
  }
  const got = storedPrev === null || storedPrev === undefined ? null : normalizeHash32(storedPrev);
  if (storedPrev !== null && storedPrev !== undefined && got === null) {
    throw new ArchiveConflictError('ARCHIVE_CONFLICT: malformed stored prev_checkpoint_hash');
  }
  if (want !== got) {
    throw new ArchiveConflictError(
      `PREV_CHECKPOINT_HASH_MISMATCH: expected ${want ?? 'null'}, stored ${got ?? 'null'}`,
      { key: 'prev_checkpoint_hash' },
    );
  }
}

/**
 * P0-03 fail-closed verification of a write read-back.
 * Throws `ArchiveConflictError` (E-1113) on any missing row, digest mismatch,
 * length mismatch, or checkpoint-chain mismatch. `inserted=false` is returned
 * for an idempotent duplicate with the SAME digest (and only then).
 */
export function verifyArchiveReadBack(
  expected: ReceiptExpectation,
  readBack: ReadBackRow | null | undefined,
  inserted: boolean,
): ArchiveReceipt {
  const expectedSha = normalizeHash32(expected.sha256);
  if (expectedSha === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: expected sha256 for ${expected.key} is not 32-byte hex`, {
      key: expected.key,
    });
  }
  if (!Number.isSafeInteger(expected.byte_len) || expected.byte_len < 0) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: expected byte_len for ${expected.key} is invalid`, {
      key: expected.key,
    });
  }
  if (readBack === null || readBack === undefined) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: read-back returned no row for ${expected.key}`, {
      key: expected.key,
    });
  }
  const storedSha = normalizeHash32(readBack.sha256);
  const storedLen = parseStrictByteLen(readBack.byte_len);
  if (storedSha === null) {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: stored sha256 for ${expected.key} is malformed`, {
      key: expected.key,
    });
  }
  if (!constantTimeEqual(fromHex(storedSha), fromHex(expectedSha))) {
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: sha256 mismatch for ${expected.key} (expected ${expectedSha.slice(0, 16)}…, stored ${storedSha.slice(0, 16)}…)`,
      { key: expected.key, existingSha256: storedSha, existingByteLen: Number.isFinite(storedLen) ? storedLen : null },
    );
  }
  if (!Number.isSafeInteger(storedLen) || storedLen !== expected.byte_len) {
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: byte_len mismatch for ${expected.key} (expected ${expected.byte_len}, stored ${String(readBack.byte_len)})`,
      { key: expected.key, existingSha256: storedSha, existingByteLen: Number.isFinite(storedLen) ? storedLen : null },
    );
  }
  if (expected.prev_checkpoint_hash !== undefined) {
    verifyCheckpointLink(expected.prev_checkpoint_hash, readBack.prev_checkpoint_hash ?? null);
  }
  return { key: expected.key, sha256: expectedSha, byte_len: expected.byte_len, inserted, verified: true };
}

export interface EpochRpcResult {
  status: string;
  stored_sha256: unknown;
  stored_byte_len: unknown;
  /** Optional: set by callers that can tell a fresh insert from an idempotent replay. */
  inserted?: boolean;
}

/**
 * Verify the JSON row returned by Supabase `lec_append_epoch`
 * (`status | stored_sha256 | stored_byte_len`).
 */
export function verifyEpochRpcResult(expected: ReceiptExpectation, result: EpochRpcResult): ArchiveReceipt {
  if (result.status === 'ARCHIVE_CONFLICT') {
    const existingSha = normalizeHash32(result.stored_sha256);
    throw new ArchiveConflictError(
      `ARCHIVE_CONFLICT: epoch ${expected.key} already archived with a different digest`,
      {
        key: expected.key,
        existingSha256: existingSha,
        existingByteLen: result.stored_byte_len === null ? null : Number(result.stored_byte_len),
      },
    );
  }
  if (result.status !== 'OK') {
    throw new ArchiveConflictError(`ARCHIVE_CONFLICT: unexpected RPC status ${String(result.status)} for ${expected.key}`, {
      key: expected.key,
    });
  }
  const rb: ReadBackRow = {
    sha256: result.stored_sha256 instanceof Uint8Array || typeof result.stored_sha256 === 'string' ? result.stored_sha256 : null,
    byte_len: typeof result.stored_byte_len === 'number' || typeof result.stored_byte_len === 'string' ? result.stored_byte_len : null,
  };
  return verifyArchiveReadBack(expected, rb, result.inserted === true);
}
