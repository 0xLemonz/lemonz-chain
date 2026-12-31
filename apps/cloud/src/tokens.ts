/**
 * Phase 10 Wave 2A — `LECTK1`: token factory wire codec, strict text/icon
 * validation, the in-DO asset ledger port (`LedgerPort`) and the stateful
 * `LECTK1` apply function (`applyLectK1Op`).
 *
 * Design references: `research/PHASE10-TOKEN-FACTORY-AMM-BLUEPRINT.md` §3.
 *
 * Canonical little-endian envelope (shared with `LECAMM1`):
 *
 *   off   size  field
 *   0     M     magic            "LECTK1" (M=6)
 *   M     1     version          1
 *   M+1   1     op               1..10
 *   M+2   1     reserved         0
 *   M+3   8     chain_id_hash    SHA-256("LEC_CHAIN_ID_V1\0" || utf8(chain_id))[0..8]
 *   M+11  32    genesis_hash     32-byte chain genesis
 *   M+43  1     network_id       0x54 (LECT1_NETWORK_ID)
 *   M+44  8     expiry_height    u64 LE — deadline (0 = none for LECTK1)
 *   M+52  32    signer_pk        Ed25519 public key (32 B, non-zero)
 *   M+84  8     nonce            u64 LE (replay nonce; 0 allowed for UTXO-bound ops)
 *   M+92  …     op body
 *   len-68 64   signature        Ed25519 (RFC 8032 strict S < L)
 *   len-4  4    tx_len           u32 LE == total byte length
 *
 *   canonical_bytes = bytes[0 .. len-68)
 *   signing_digest  = SHA-256(op_domain_with_NUL || canonical_bytes)
 *   txid            = SHA-256("LEC_TXID_V1\0" || op_domain_with_NUL || canonical_bytes)
 *   asset_id        = SHA-256("LEC_ASSET_V1" || creator_pkh[20] || creation_txid[32])
 *
 * Every amount is `bigint`; every SQL INTEGER stays ≤ 9e15 (< 2^53).
 */

import { LecError, LECT1_MAX_VALUE_LEM, LECT1_NETWORK_ID, MAX_SUPPLY_LEM, type LecErrorCode } from './types';
import { fromHex, sha256, toHex, utf8Encode } from './crypto';
import { ed25519StrictCheck, publicAccountId, verifyEd25519 } from './lect1';

// ───────────────────────────── constants ─────────────────────────────

export const LECTK1_MAGIC = 'LECTK1';
export const LECTK1_MAGIC_BYTES = 6;
export const TOKEN_TX_VERSION = 1;

export const LECTK1_OP_CREATE = 1;
export const LECTK1_OP_MINT = 2;
export const LECTK1_OP_BURN = 3;
export const LECTK1_OP_TRANSFER = 4;
export const LECTK1_OP_FREEZE = 5;
export const LECTK1_OP_UNFREEZE = 6;
export const LECTK1_OP_UPDATE_METADATA = 7;
export const LECTK1_OP_LOCK_METADATA = 8;
export const LECTK1_OP_TRANSFER_OWNERSHIP = 9;
export const LECTK1_OP_RENOUNCE_AUTHORITY = 10;

export const LECTK1_MAX_TX_BYTES = 8192;
export const LECTK1_SUBMIT_MAX_BYTES = 40 * 1024;
export const LECTK1_MEDIA_TYPE = 'application/lectk1';
export const LECAMM1_MAGIC = 'LECAMM1';
export const LECAMM1_MAGIC_BYTES = 7;
export const LECAMM1_MAX_TX_BYTES = 8192;
export const LECAMM1_SUBMIT_MAX_BYTES = 4096;
export const LECAMM1_MEDIA_TYPE = 'application/lecamm1';

export const LEC_CHAIN_ID_DOMAIN = 'LEC_CHAIN_ID_V1\0';
export const TOKEN_TXID_DOMAIN = 'LEC_TXID_V1\0';

export const ASSET_ID_DOMAIN = 'LEC_ASSET_V1';
export const POOL_ID_DOMAIN = 'LEC_POOL_V1';
export const ASSET_META_DOMAIN = 'LEC_ASSET_META_V1\0';

/** Native LEC asset id (`0x00…00`, 32 bytes). */
export const LEC_ASSET_ID_HEX = '00'.repeat(32);
/** Designated locked-LP sink (`0x00…00`, 20 bytes) — first 1,000 LP units are locked forever. */
export const DEAD_PKH_HEX = '00'.repeat(20);

/** 5 LEC creation fee, burned into `asset_fees` (exact conservation: Σin == Σout + fee). */
export const ASSET_CREATION_FEE_LEM = 500_000_000n;
export const ASSET_MAX_SUPPLY_BASE = 9_000_000_000_000_000n;
export const MAX_ASSETS = 128;
export const MAX_POOLS = 64;
export const MAX_ICON_BYTES = 32768;
export const MAX_ICON_STORE_BYTES = 4 * 1024 * 1024;
export const MAX_ICON_DIMENSION = 256;
export const MAX_ICON_CHUNKS_PNG = 64;
export const MAX_ASSET_OP_INPUTS = 8;
export const MAX_ASSET_OP_OUTPUTS = 16;
export const MAX_AMM_DEADLINE_BLOCKS = 720;

export const LECTK1_FLAG_METADATA_MUTABLE = 1 << 0;
export const LECTK1_FLAG_OFFICIAL_TESTNET = 1 << 1;
export const LECTK1_FLAG_FREEZABLE = 1 << 3;

/** Reserved display symbols — only the pinned testnet issuer key may claim them. */
export const RESERVED_SYMBOLS: ReadonlySet<string> = new Set([
  'LEC', 'USDT', 'USDC', 'ETH', 'WETH', 'BTC', 'WBTC',
  'SOL', 'XMR', 'ZEC', 'DAI', 'USD', 'TUSD', 'BUSD', 'FDUSD', 'EUR',
  // Official testnet demo symbols (mixed case, issuer-only).
  'tUSDT', 'zETH', 'zBTC',
]);
/** Exact mixed-case symbols the pinned testnet issuer uses for the demo assets. */
export const OFFICIAL_DEMO_SYMBOLS: ReadonlySet<string> = new Set(['tUSDT', 'zETH', 'zBTC']);

/** Per-op signature domains (NUL-terminated ASCII, Bob #749). */
const LECTK1_OP_DOMAINS: Record<number, string> = {
  [LECTK1_OP_CREATE]: 'LEC_ASSET_CREATE_V1\0',
  [LECTK1_OP_MINT]: 'LEC_ASSET_MINT_V1\0',
  [LECTK1_OP_BURN]: 'LEC_ASSET_BURN_V1\0',
  [LECTK1_OP_TRANSFER]: 'LEC_ASSET_TRANSFER_V1\0',
  [LECTK1_OP_FREEZE]: 'LEC_ASSET_FREEZE_V1\0',
  [LECTK1_OP_UNFREEZE]: 'LEC_ASSET_FREEZE_V1\0',
  [LECTK1_OP_UPDATE_METADATA]: 'LEC_ASSET_META_V1\0',
  [LECTK1_OP_LOCK_METADATA]: 'LEC_ASSET_META_V1\0',
  [LECTK1_OP_TRANSFER_OWNERSHIP]: 'LEC_ASSET_OWNER_V1\0',
  [LECTK1_OP_RENOUNCE_AUTHORITY]: 'LEC_ASSET_RENOUNCE_V1\0',
};

export const LECTK1_OP_NAMES: Record<number, string> = {
  1: 'create',
  2: 'mint',
  3: 'burn',
  4: 'transfer',
  5: 'freeze',
  6: 'unfreeze',
  7: 'update_metadata',
  8: 'lock_metadata',
  9: 'transfer_ownership',
  10: 'renounce_authority',
};

export function lectK1OpDomain(op: number): string {
  const d = LECTK1_OP_DOMAINS[op];
  if (!d) throw new LecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  return d;
}

export function hasLectK1Magic(bytes: Uint8Array): boolean {
  if (bytes.length < LECTK1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

/** `chain_id_hash = SHA-256("LEC_CHAIN_ID_V1\0" || utf8(chain_id))[0..8]`. */
export function chainIdHashOf(chainId: string): Uint8Array {
  return sha256(utf8Encode(`${LEC_CHAIN_ID_DOMAIN}${chainId}`)).slice(0, 8);
}

/** `asset_id = SHA-256("LEC_ASSET_V1" || creator_pkh[20] || creation_txid[32])`. */
export function deriveAssetId(creatorPkh: Uint8Array, creationTxid: Uint8Array): Uint8Array {
  if (creatorPkh.length !== 20 || creationTxid.length !== 32) {
    throw new LecError('E-1103', 'LECTK1_INVALID: deriveAssetId field length mismatch');
  }
  const buf = new Uint8Array(ASSET_ID_DOMAIN.length + 20 + 32);
  buf.set(utf8Encode(ASSET_ID_DOMAIN), 0);
  buf.set(creatorPkh, ASSET_ID_DOMAIN.length);
  buf.set(creationTxid, ASSET_ID_DOMAIN.length + 20);
  return sha256(buf);
}

export function shortAssetId(assetIdHex: string): string {
  return `0x${assetIdHex.slice(0, 4)}…${assetIdHex.slice(-4)}`;
}

export function isZero32(b: Uint8Array): boolean {
  if (b.length !== 32) return false;
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false;
  return true;
}

export function isZero20(b: Uint8Array): boolean {
  if (b.length !== 20) return false;
  for (let i = 0; i < 20; i++) if (b[i] !== 0) return false;
  return true;
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/** Canonical Ed25519 public key: 32 bytes, non-zero, compressed y < p. */
export function isCanonicalEd25519Pubkey(pk: Uint8Array): boolean {
  if (pk.length !== 32) return false;
  let allZero = true;
  for (let i = 0; i < 32; i++) if (pk[i] !== 0) allZero = false;
  if (allZero) return false;
  // Reuse the canonical encoding bound from ed25519StrictCheck with a dummy sig.
  const dummySig = new Uint8Array(64);
  dummySig[32] = 1; // S = 1 < L so only the pk bound can fail
  return ed25519StrictCheck(pk, dummySig).ok;
}

// ───────────────────────────── binary helpers ─────────────────────────────

export function concatBytes(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function writeU64LE(out: Uint8Array, off: number, v: bigint): void {
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new LecError('E-1103', 'TOKEN_TX_INVALID: u64 out of range');
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

export function readU64LE(buf: Uint8Array, off: number): bigint {
  let x = 0n;
  for (let i = 7; i >= 0; i--) x = (x << 8n) | BigInt(buf[off + i] ?? 0);
  return x;
}

export function readU32LE(buf: Uint8Array, off: number): number {
  return ((buf[off] ?? 0) | ((buf[off + 1] ?? 0) << 8) | ((buf[off + 2] ?? 0) << 16) | ((buf[off + 3] ?? 0) << 24)) >>> 0;
}

export function readU16LE(buf: Uint8Array, off: number): number {
  return ((buf[off] ?? 0) | ((buf[off + 1] ?? 0) << 8)) & 0xffff;
}

/** Append-only writer used by both `LECTK1` and `LECAMM1` encoders. */
export class ByteWriter {
  private readonly out: number[] = [];

  u8(v: number): this {
    this.out.push(v & 0xff);
    return this;
  }
  u16le(v: number): this {
    this.out.push(v & 0xff, (v >>> 8) & 0xff);
    return this;
  }
  u32le(v: number): this {
    this.out.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    return this;
  }
  u64le(v: bigint): this {
    let x = v;
    for (let i = 0; i < 8; i++) {
      this.out.push(Number(x & 0xffn));
      x >>= 8n;
    }
    return this;
  }
  bytes(b: Uint8Array): this {
    for (let i = 0; i < b.length; i++) this.out.push(b[i]!);
    return this;
  }
  ascii(s: string): this {
    for (let i = 0; i < s.length; i++) this.out.push(s.charCodeAt(i) & 0xff);
    return this;
  }
  get length(): number {
    return this.out.length;
  }
  toBytes(): Uint8Array {
    return Uint8Array.from(this.out);
  }
}

/** Bounds-checked reader for the envelope + op bodies. */
export class ByteReader {
  constructor(
    private readonly buf: Uint8Array,
    public offset: number,
    private readonly errPrefix: string,
  ) {}

  get remaining(): number {
    return this.buf.length - this.offset;
  }

  private need(n: number, label: string): void {
    if (this.offset + n > this.buf.length) {
      throw new LecError('E-1103', `${this.errPrefix}: truncated at ${label}`);
    }
  }
  u8(label: string): number {
    this.need(1, label);
    return this.buf[this.offset++]!;
  }
  u16le(label: string): number {
    this.need(2, label);
    const v = readU16LE(this.buf, this.offset);
    this.offset += 2;
    return v;
  }
  u16be(label: string): number {
    this.need(2, label);
    const v = ((this.buf[this.offset] ?? 0) << 8) | (this.buf[this.offset + 1] ?? 0);
    this.offset += 2;
    return v;
  }
  u32le(label: string): number {
    this.need(4, label);
    const v = readU32LE(this.buf, this.offset);
    this.offset += 4;
    return v;
  }
  u64le(label: string): bigint {
    this.need(8, label);
    const v = readU64LE(this.buf, this.offset);
    this.offset += 8;
    return v;
  }
  bytes(n: number, label: string): Uint8Array {
    this.need(n, label);
    const out = this.buf.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
}

// ───────────────────────────── text validation (§3.5) ─────────────────────────────

// C0/C1 controls, bidi overrides/isolates, L/R marks, zero-width chars, BOM.
const NAME_FORBIDDEN_RE =
  /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B-\u200D\uFEFF]/;
// Description allows ZWNJ U+200C (Persian) — every other forbidden class is rejected.
const DESC_FORBIDDEN_RE =
  /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B\u200D\uFEFF]/;

const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

export function validateAssetNameBytes(raw: Uint8Array): string {
  if (raw.length < 1 || raw.length > 32) {
    throw new LecError('E-1103', `NAME_INVALID: name must be 1..32 UTF-8 bytes (got ${raw.length})`);
  }
  let name: string;
  try {
    name = utf8Fatal.decode(raw);
  } catch {
    throw new LecError('E-1103', 'NAME_INVALID: name is not valid UTF-8');
  }
  if (NAME_FORBIDDEN_RE.test(name)) {
    throw new LecError('E-1103', 'NAME_INVALID: bidi/control/zero-width characters are not allowed in name');
  }
  const trimmed = name.trim();
  if (trimmed.length === 0) throw new LecError('E-1103', 'NAME_INVALID: name must contain a visible character');
  return trimmed;
}

export function validateAssetSymbolBytes(raw: Uint8Array, allowOfficialDemo = false): string {
  if (raw.length < 2 || raw.length > 10) {
    throw new LecError('E-1103', `SYMBOL_INVALID: symbol must be 2..10 ASCII bytes (got ${raw.length})`);
  }
  let symbol = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    const isDigit = c >= 0x30 && c <= 0x39;
    const isUpper = c >= 0x41 && c <= 0x5a;
    const isLower = c >= 0x61 && c <= 0x7a;
    const mixedCaseAllowed = allowOfficialDemo && isLower;
    if (!isDigit && !isUpper && !mixedCaseAllowed) {
      throw new LecError('E-1103', 'SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)');
    }
    symbol += String.fromCharCode(c);
  }
  // Lowercase is accepted ONLY for the exact three pinned mixed-case demo symbols; the
  // apply step additionally requires the issuer key (`RESERVED_SYMBOLS`).
  if (!/^[A-Z0-9]{2,10}$/.test(symbol) && !OFFICIAL_DEMO_SYMBOLS.has(symbol)) {
    throw new LecError('E-1103', 'SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)');
  }
  if (symbol.normalize('NFKC') !== symbol) {
    throw new LecError('E-1103', 'SYMBOL_INVALID: symbol must equal its NFKC form');
  }
  return symbol;
}

export function validateAssetDescriptionBytes(raw: Uint8Array): string {
  if (raw.length > 256) {
    throw new LecError('E-1103', `TEXT_INVALID: description must be ≤ 256 UTF-8 bytes (got ${raw.length})`);
  }
  let description: string;
  try {
    description = utf8Fatal.decode(raw);
  } catch {
    throw new LecError('E-1103', 'TEXT_INVALID: description is not valid UTF-8');
  }
  if (DESC_FORBIDDEN_RE.test(description)) {
    throw new LecError('E-1103', 'TEXT_INVALID: control/bidi/zero-width characters are not allowed in description');
  }
  return description;
}

// ───────────────────────────── icon validation (§3.6) ─────────────────────────────

export type IconMime = 'image/png' | 'image/webp';

export interface IconValidationResult {
  mime: IconMime;
  width: number;
  height: number;
  byte_len: number;
}

const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const PNG_VALID_PAIRS: Record<number, readonly number[]> = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16],
};

function asciiAt(buf: Uint8Array, off: number, len: number): string {
  let s = '';
  for (let i = 0; i < len; i++) s += String.fromCharCode(buf[off + i] ?? 0);
  return s;
}

function u32beAt(buf: Uint8Array, off: number): number {
  return (((buf[off] ?? 0) << 24) | ((buf[off + 1] ?? 0) << 16) | ((buf[off + 2] ?? 0) << 8) | (buf[off + 3] ?? 0)) >>> 0;
}

function u24leAt(buf: Uint8Array, off: number): number {
  return ((buf[off] ?? 0) | ((buf[off + 1] ?? 0) << 8) | ((buf[off + 2] ?? 0) << 16)) >>> 0;
}

function validatePng(bytes: Uint8Array): { width: number; height: number } {
  if (bytes.length < 8 + 12 + 13 + 12) {
    throw new LecError('E-1103', 'ICON_TRUNCATED: PNG too short');
  }
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: not a PNG signature');
  }
  let o = 8;
  let chunks = 0;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIend = false;
  while (o < bytes.length) {
    if (chunks >= MAX_ICON_CHUNKS_PNG) {
      throw new LecError('E-1103', 'ICON_INVALID_MAGIC: PNG has more than 64 chunks');
    }
    if (o + 12 > bytes.length) throw new LecError('E-1103', 'ICON_TRUNCATED: PNG chunk header overruns file');
    const len = u32beAt(bytes, o);
    const type = asciiAt(bytes, o + 4, 4);
    const dataOff = o + 8;
    if (len > bytes.length || dataOff + len + 4 > bytes.length) {
      throw new LecError('E-1103', 'ICON_TRUNCATED: PNG chunk length overruns file');
    }
    if (!sawIhdr) {
      if (type !== 'IHDR' || len !== 13) {
        throw new LecError('E-1103', 'ICON_INVALID_MAGIC: first PNG chunk must be IHDR(13)');
      }
      width = u32beAt(bytes, dataOff);
      height = u32beAt(bytes, dataOff + 4);
      const bitDepth = bytes[dataOff + 8] ?? 0;
      const colorType = bytes[dataOff + 9] ?? 0;
      const compression = bytes[dataOff + 10] ?? 0;
      const filter = bytes[dataOff + 11] ?? 0;
      const interlace = bytes[dataOff + 12] ?? 0;
      if (width < 1 || height < 1) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: PNG zero dimension');
      if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
        throw new LecError('E-1103', `ICON_DIMENSIONS: PNG ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
      }
      const allowedDepths = PNG_VALID_PAIRS[colorType];
      if (!allowedDepths || !allowedDepths.includes(bitDepth)) {
        throw new LecError('E-1103', 'ICON_INVALID_MAGIC: PNG invalid bit depth/color type pair');
      }
      if (compression !== 0 || filter !== 0 || interlace > 1) {
        throw new LecError('E-1103', 'ICON_INVALID_MAGIC: PNG invalid IHDR method flags');
      }
      sawIhdr = true;
    }
    chunks++;
    const next = dataOff + len + 4;
    if (type === 'IEND') {
      if (len !== 0) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: PNG IEND must be empty');
      if (next !== bytes.length) {
        throw new LecError('E-1103', 'ICON_TRUNCATED: trailing bytes after PNG IEND');
      }
      sawIend = true;
      o = next;
      break;
    }
    o = next;
  }
  if (!sawIhdr || !sawIend) throw new LecError('E-1103', 'ICON_TRUNCATED: PNG missing IEND');
  return { width, height };
}

function validateWebp(bytes: Uint8Array): { width: number; height: number } {
  if (bytes.length < 20) throw new LecError('E-1103', 'ICON_TRUNCATED: WebP too short');
  if (asciiAt(bytes, 0, 4) !== 'RIFF' || asciiAt(bytes, 8, 4) !== 'WEBP') {
    throw new LecError('E-1103', 'ICON_INVALID_MAGIC: not a RIFF/WEBP container');
  }
  const riffSize = readU32LE(bytes, 4);
  if (riffSize + 8 !== bytes.length) {
    throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP RIFF size mismatch');
  }
  const fourcc = asciiAt(bytes, 12, 4);
  const chunkLen = readU32LE(bytes, 16);
  if (20 + chunkLen > bytes.length) {
    throw new LecError('E-1103', 'ICON_TRUNCATED: WebP chunk overruns file');
  }
  const d = 20;
  let width = 0;
  let height = 0;
  if (fourcc === 'VP8 ') {
    if (chunkLen < 10) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8 chunk too short');
    if (bytes[d + 3] !== 0x9d || bytes[d + 4] !== 0x01 || bytes[d + 5] !== 0x2a) {
      throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8 start code missing');
    }
    width = readU16LE(bytes, d + 6) & 0x3fff;
    height = readU16LE(bytes, d + 8) & 0x3fff;
  } else if (fourcc === 'VP8L') {
    if (chunkLen < 5) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8L chunk too short');
    if (bytes[d] !== 0x2f) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8L signature missing');
    const bits = readU32LE(bytes, d + 1);
    width = (bits & 0x3fff) + 1;
    height = ((bits >>> 14) & 0x3fff) + 1;
  } else if (fourcc === 'VP8X') {
    if (chunkLen < 10) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8X chunk too short');
    width = 1 + u24leAt(bytes, d + 4);
    height = 1 + u24leAt(bytes, d + 7);
  } else {
    throw new LecError('E-1103', 'ICON_INVALID_MAGIC: unsupported WebP chunk');
  }
  if (width < 1 || height < 1) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: WebP zero dimension');
  if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
    throw new LecError('E-1103', `ICON_DIMENSIONS: WebP ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
  }
  return { width, height };
}

/**
 * Strict binary icon validation: PNG or WebP ONLY. Anything else (SVG, HTML,
 * XML, JPEG, GIF, BMP, PDF, empty) is rejected at the magic byte, before any
 * parser that could interpret markup exists. Dimensions are read from the
 * header only (no pixel decode).
 */
export function validateIconBytes(bytes: Uint8Array, declaredMime?: string | null): IconValidationResult {
  if (bytes.length > MAX_ICON_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: icon ${bytes.length} B exceeds ${MAX_ICON_BYTES} B`);
  }
  if (bytes.length === 0) throw new LecError('E-1103', 'ICON_INVALID_MAGIC: empty icon body');
  let mime: IconMime;
  let dims: { width: number; height: number };
  if (bytes.length >= 8 && PNG_SIG.every((b, i) => bytes[i] === b)) {
    dims = validatePng(bytes);
    mime = 'image/png';
  } else if (
    bytes.length >= 12 &&
    asciiAt(bytes, 0, 4) === 'RIFF' &&
    asciiAt(bytes, 8, 4) === 'WEBP'
  ) {
    dims = validateWebp(bytes);
    mime = 'image/webp';
  } else {
    throw new LecError('E-1103', 'ICON_INVALID_MAGIC: icon must be a real PNG or WebP binary (SVG/HTML/JPEG rejected)');
  }
  if (declaredMime !== undefined && declaredMime !== null) {
    const norm = declaredMime.split(';')[0]!.trim().toLowerCase();
    if (norm !== mime) {
      throw new LecError('E-1103', `ICON_MIME_MISMATCH: declared ${norm || 'none'} but bytes are ${mime}`);
    }
  }
  return { mime, width: dims.width, height: dims.height, byte_len: bytes.length };
}

export function iconMimeToCode(mime: string | null | undefined): number {
  if (mime === 'image/png') return 1;
  if (mime === 'image/webp') return 2;
  return 0;
}

export function iconCodeToMime(code: number): IconMime | null {
  if (code === 1) return 'image/png';
  if (code === 2) return 'image/webp';
  return null;
}

export function computeAssetMetadataHash(p: {
  name: string;
  description: string;
  iconSha256Hex: string | null;
  iconMimeCode: number;
}): string {
  const iconSha = p.iconSha256Hex ? fromHex(p.iconSha256Hex) : new Uint8Array(32);
  const parts = [
    utf8Encode(ASSET_META_DOMAIN),
    utf8Encode(p.name),
    Uint8Array.of(0),
    utf8Encode(p.description),
    Uint8Array.of(0),
    iconSha,
    Uint8Array.of(p.iconMimeCode & 0xff),
  ];
  return toHex(sha256(concatBytes(parts)));
}

// ───────────────────────────── wire codec ─────────────────────────────

export interface UtxoInput {
  prevTxid: Uint8Array; // 32
  prevVout: number; // u16
}

export interface UtxoOutput {
  valueLem: bigint;
  accountId: Uint8Array; // 20
}

export interface LectK1TxData {
  op: number;
  chainIdHash: Uint8Array; // 8
  genesisHash: Uint8Array; // 32
  networkId: number;
  expiryHeight: bigint;
  signerPk: Uint8Array; // 32
  nonce: bigint;
  signature: Uint8Array; // 64
  // op-specific
  name?: string;
  symbol?: string;
  decimals?: number;
  initialSupply?: bigint;
  maxSupply?: bigint;
  flags?: number;
  iconMimeCode?: number;
  iconSha256?: Uint8Array | null;
  description?: string;
  creationFeeLem?: bigint;
  inputs?: UtxoInput[];
  outputs?: UtxoOutput[];
  assetId?: Uint8Array;
  toAccount?: Uint8Array;
  amount?: bigint;
  targetAccount?: Uint8Array;
  newOwnerPk?: Uint8Array;
  scope?: number;
}

export interface ParsedLectK1Tx extends LectK1TxData {
  version: number;
  raw: Uint8Array;
  canonical: Uint8Array;
  sigHash: Uint8Array;
  txid: Uint8Array;
  txidHex: string;
  signerPkh: Uint8Array;
  inputs: UtxoInput[];
  outputs: UtxoOutput[];
}

function fixOutpointCheck(txidHex: string, vout: number): string {
  return `${txidHex}:${vout}`;
}

function writeUtxoLeg(w: ByteWriter, inputs: UtxoInput[], outputs: UtxoOutput[]): void {
  w.u8(inputs.length);
  for (const inp of inputs) {
    w.bytes(inp.prevTxid);
    w.u16le(inp.prevVout);
  }
  w.u8(outputs.length);
  for (const o of outputs) {
    w.u64le(o.valueLem);
    w.bytes(o.accountId);
  }
}

function readUtxoInputs(r: ByteReader, max: number, label: string, seen: Set<string>): UtxoInput[] {
  const count = r.u8(`${label}.inputs_count`);
  if (count > max) throw new LecError('E-1103', `LECTK1_INVALID: ${label} has ${count} inputs > ${max}`);
  const inputs: UtxoInput[] = [];
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `${label}.inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`${label}.inputs[${i}].prev_vout`);
    const key = `${toHex(prevTxid)}:${prevVout}`;
    if (seen.has(key)) {
      throw new LecError('E-1103', `LECTK1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    }
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}

function readUtxoOutputs(r: ByteReader, max: number, label: string): UtxoOutput[] {
  const count = r.u8(`${label}.outputs_count`);
  if (count > max) throw new LecError('E-1103', `LECTK1_INVALID: ${label} has ${count} outputs > ${max}`);
  const outputs: UtxoOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`${label}.outputs[${i}].value`);
    const accountId = r.bytes(20, `${label}.outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new LecError('E-1103', `LECTK1_INVALID: output ${i} value_lem must be > 0`);
    if (valueLem > LECT1_MAX_VALUE_LEM || valueLem > MAX_SAFE_BIGINT) {
      throw new LecError('E-1103', `LECTK1_INVALID: output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZero20(accountId)) throw new LecError('E-1103', `ACCOUNT_INVALID: output ${i} account_id is zero`);
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new LecError('E-1106', 'LECTK1_INVALID: total output value exceeds MAX_SUPPLY');
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}

function checkFlags(flags: number): void {
  const allowed = LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_OFFICIAL_TESTNET | LECTK1_FLAG_FREEZABLE;
  if ((flags & ~allowed) !== 0) {
    throw new LecError('E-1103', `FLAGS_INVALID: reserved flag bits set (flags=0x${flags.toString(16)})`);
  }
}

function checkDecimals(decimals: number): void {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 9) {
    throw new LecError('E-1103', `DECIMALS_RANGE: decimals ${decimals} outside [0, 9]`);
  }
}

function checkSupply(which: string, v: bigint): void {
  if (v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError('E-1103', `SUPPLY_INVALID: ${which} ${v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
}

function checkAmount(v: bigint | undefined): bigint {
  if (v === undefined || v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new LecError('E-1103', `AMOUNT_INVALID: amount ${v === undefined ? 'missing' : v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
  return v;
}

/** Serialize the signed canonical prefix (magic → end of op body). */
export function canonicalLectK1(tx: LectK1TxData): Uint8Array {
  const w = new ByteWriter();
  w.ascii(LECTK1_MAGIC);
  w.u8(TOKEN_TX_VERSION);
  w.u8(tx.op);
  w.u8(0); // reserved
  if (tx.chainIdHash.length !== 8) throw new LecError('E-1103', 'LECTK1_INVALID: chain_id_hash must be 8 bytes');
  w.bytes(tx.chainIdHash);
  if (tx.genesisHash.length !== 32) throw new LecError('E-1103', 'LECTK1_INVALID: genesis_hash must be 32 bytes');
  w.bytes(tx.genesisHash);
  w.u8(tx.networkId & 0xff);
  w.u64le(tx.expiryHeight);
  if (tx.signerPk.length !== 32) throw new LecError('E-1103', 'LECTK1_INVALID: signer_pk must be 32 bytes');
  w.bytes(tx.signerPk);
  w.u64le(tx.nonce);

  const inputs = tx.inputs ?? [];
  const outputs = tx.outputs ?? [];
  switch (tx.op) {
    case LECTK1_OP_CREATE: {
      const nameBytes = utf8Encode(tx.name ?? '');
      const symbolBytes = utf8Encode(tx.symbol ?? '');
      const descBytes = utf8Encode(tx.description ?? '');
      if (nameBytes.length < 1 || nameBytes.length > 32) throw new LecError('E-1103', 'NAME_INVALID: name must be 1..32 bytes');
      if (symbolBytes.length < 2 || symbolBytes.length > 10) throw new LecError('E-1103', 'SYMBOL_INVALID: symbol must be 2..10 bytes');
      if (descBytes.length > 256) throw new LecError('E-1103', 'TEXT_INVALID: description must be ≤ 256 bytes');
      checkDecimals(tx.decimals ?? -1);
      checkSupply('initial_supply', tx.initialSupply ?? 0n);
      checkSupply('max_supply', tx.maxSupply ?? 0n);
      if ((tx.initialSupply ?? 0n) > (tx.maxSupply ?? 0n)) {
        throw new LecError('E-1103', 'SUPPLY_INVALID: initial_supply > max_supply');
      }
      const flags = tx.flags ?? 0;
      checkFlags(flags);
      const iconMime = tx.iconMimeCode ?? 0;
      const iconSha = tx.iconSha256 ?? new Uint8Array(32);
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new LecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      if (iconSha.length !== 32) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be 32 bytes');
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      const fee = tx.creationFeeLem ?? 0n;
      if (fee !== ASSET_CREATION_FEE_LEM) {
        throw new LecError('E-1103', `FEE_MISMATCH: creation_fee_lem ${fee.toString()} != ${ASSET_CREATION_FEE_LEM.toString()}`);
      }
      if (inputs.length < 1 || inputs.length > MAX_ASSET_OP_INPUTS) {
        throw new LecError('E-1103', `LECTK1_INVALID: CREATE inputs ${inputs.length} outside [1, ${MAX_ASSET_OP_INPUTS}]`);
      }
      if (outputs.length > MAX_ASSET_OP_OUTPUTS) {
        throw new LecError('E-1103', `LECTK1_INVALID: CREATE outputs ${outputs.length} > ${MAX_ASSET_OP_OUTPUTS}`);
      }
      w.u8(nameBytes.length).bytes(nameBytes);
      w.u8(symbolBytes.length).bytes(symbolBytes);
      w.u8(tx.decimals ?? 0);
      w.u64le(tx.initialSupply ?? 0n);
      w.u64le(tx.maxSupply ?? 0n);
      w.u8(flags);
      w.u8(iconMime);
      w.bytes(iconSha);
      w.u16le(descBytes.length).bytes(descBytes);
      w.u64le(fee);
      writeUtxoLeg(w, inputs, outputs);
      break;
    }
    case LECTK1_OP_MINT: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.bytes(tx.toAccount ?? new Uint8Array(20));
      w.u64le(tx.amount ?? 0n);
      break;
    }
    case LECTK1_OP_BURN: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.u64le(tx.amount ?? 0n);
      break;
    }
    case LECTK1_OP_TRANSFER: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.bytes(tx.toAccount ?? new Uint8Array(20));
      w.u64le(tx.amount ?? 0n);
      break;
    }
    case LECTK1_OP_FREEZE:
    case LECTK1_OP_UNFREEZE: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.bytes(tx.targetAccount ?? new Uint8Array(20));
      break;
    }
    case LECTK1_OP_UPDATE_METADATA: {
      const nameBytes = utf8Encode(tx.name ?? '');
      const descBytes = utf8Encode(tx.description ?? '');
      if (nameBytes.length < 1 || nameBytes.length > 32) throw new LecError('E-1103', 'NAME_INVALID: name must be 1..32 bytes');
      if (descBytes.length > 256) throw new LecError('E-1103', 'TEXT_INVALID: description must be ≤ 256 bytes');
      const iconMime = tx.iconMimeCode ?? 0;
      const iconSha = tx.iconSha256 ?? new Uint8Array(32);
      if (iconSha.length !== 32) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be 32 bytes');
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.u8(nameBytes.length).bytes(nameBytes);
      w.u16le(descBytes.length).bytes(descBytes);
      w.u8(iconMime);
      w.bytes(iconSha);
      break;
    }
    case LECTK1_OP_LOCK_METADATA: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      break;
    }
    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.bytes(tx.newOwnerPk ?? new Uint8Array(32));
      break;
    }
    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      w.bytes(tx.assetId ?? new Uint8Array(32));
      w.u8(tx.scope ?? 0);
      break;
    }
    default:
      throw new LecError('E-1103', `LECTK1_INVALID: unknown op ${tx.op}`);
  }
  return w.toBytes();
}

/** `SHA-256(op_domain_with_NUL || canonical_bytes)`. */
export function lectK1SigHash(tx: LectK1TxData): Uint8Array {
  return sha256(concatBytes([utf8Encode(lectK1OpDomain(tx.op)), canonicalLectK1(tx)]));
}

/** `txid = SHA-256("LEC_TXID_V1\0" || op_domain || canonical_bytes)`. */
export function lectK1TxidFromCanonical(op: number, canonical: Uint8Array): Uint8Array {
  return sha256(concatBytes([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lectK1OpDomain(op)), canonical]));
}

export function encodeLectK1Tx(tx: LectK1TxData): Uint8Array {
  const canonical = canonicalLectK1(tx);
  if (tx.signature.length !== 64) throw new LecError('E-1103', 'LECTK1_INVALID: signature must be 64 bytes');
  const total = canonical.length + 64 + 4;
  if (total > LECTK1_MAX_TX_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECTK1 tx ${total} B exceeds ${LECTK1_MAX_TX_BYTES} B`);
  }
  const out = new Uint8Array(total);
  out.set(canonical, 0);
  out.set(tx.signature, canonical.length);
  new DataView(out.buffer).setUint32(total - 4, total, true);
  return out;
}

/**
 * Structural parse + stateless rule validation. Signature verification is
 * separate (`verifyLectK1Signature`) and uses strict RFC 8032 canonical checks.
 */
export function parseLectK1Tx(bytes: Uint8Array): ParsedLectK1Tx {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'LECTK1_INVALID: tx must be bytes');
  if (bytes.length > LECTK1_MAX_TX_BYTES) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: LECTK1 tx ${bytes.length} B exceeds ${LECTK1_MAX_TX_BYTES} B`);
  }
  const OVERHEAD = LECTK1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD) {
    throw new LecError('E-1103', `LECTK1_INVALID: tx truncated (${bytes.length} B < ${OVERHEAD} B)`);
  }
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) {
      throw new LecError('E-1103', 'LECTK1_INVALID: bad magic (expected LECTK1)');
    }
  }
  const r = new ByteReader(bytes, LECTK1_MAGIC_BYTES, 'LECTK1_INVALID');
  const version = r.u8('version');
  if (version !== TOKEN_TX_VERSION) throw new LecError('E-1103', `LECTK1_INVALID: unsupported version ${version}`);
  const op = r.u8('op');
  if (!LECTK1_OP_DOMAINS[op]) throw new LecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  const reserved = r.u8('reserved');
  if (reserved !== 0) throw new LecError('E-1103', 'LECTK1_INVALID: reserved byte must be 0');
  const chainIdHash = r.bytes(8, 'chain_id_hash');
  const genesisHash = r.bytes(32, 'genesis_hash');
  const networkId = r.u8('network_id');
  if (networkId !== LECT1_NETWORK_ID) {
    throw new LecError(
      'E-1103',
      `LECTK1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x${LECT1_NETWORK_ID.toString(16)}`,
    );
  }
  const expiryHeight = r.u64le('expiry_height');
  if (expiryHeight > MAX_SAFE_BIGINT) throw new LecError('E-1103', 'LECTK1_INVALID: expiry_height outside the safe integer range');
  const signerPk = r.bytes(32, 'signer_pk');
  if (isZero32(signerPk)) throw new LecError('E-1103', 'LECTK1_INVALID: signer_pk must not be zero');
  const nonce = r.u64le('nonce');

  const tx: ParsedLectK1Tx = {
    version,
    op,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    signerPk,
    signerPkh: publicAccountId(signerPk),
    nonce,
    signature: new Uint8Array(64),
    raw: bytes,
    canonical: new Uint8Array(0),
    sigHash: new Uint8Array(0),
    txid: new Uint8Array(0),
    txidHex: '',
    inputs: [],
    outputs: [],
  };

  const seenOutpoints = new Set<string>();
  switch (op) {
    case LECTK1_OP_CREATE: {
      const nameLen = r.u8('name_len');
      if (nameLen < 1 || nameLen > 32) throw new LecError('E-1103', `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, 'name'));
      const symLen = r.u8('symbol_len');
      if (symLen < 2 || symLen > 10) throw new LecError('E-1103', `SYMBOL_INVALID: symbol_len ${symLen} outside 2..10`);
      const symbol = validateAssetSymbolBytes(r.bytes(symLen, 'symbol'), true);
      const decimals = r.u8('decimals');
      checkDecimals(decimals);
      const initialSupply = r.u64le('initial_supply');
      const maxSupply = r.u64le('max_supply');
      checkSupply('initial_supply', initialSupply);
      checkSupply('max_supply', maxSupply);
      if (initialSupply > maxSupply) throw new LecError('E-1103', 'SUPPLY_INVALID: initial_supply > max_supply');
      const flags = r.u8('flags');
      checkFlags(flags);
      const iconMime = r.u8('icon_mime');
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new LecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      const iconSha = r.bytes(32, 'icon_sha256');
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      const descLen = r.u16le('description_len');
      if (descLen > 256) throw new LecError('E-1103', `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, 'description'));
      const creationFeeLem = r.u64le('creation_fee_lem');
      if (creationFeeLem !== ASSET_CREATION_FEE_LEM) {
        throw new LecError('E-1103', `FEE_MISMATCH: creation_fee_lem ${creationFeeLem.toString()} != ${ASSET_CREATION_FEE_LEM.toString()}`);
      }
      const inputs = readUtxoInputs(r, MAX_ASSET_OP_INPUTS, 'CREATE', seenOutpoints);
      if (inputs.length < 1) throw new LecError('E-1103', 'LECTK1_INVALID: CREATE requires 1..8 inputs');
      const outputs = readUtxoOutputs(r, MAX_ASSET_OP_OUTPUTS, 'CREATE');
      Object.assign(tx, {
        name, symbol, decimals, initialSupply, maxSupply, flags, iconMimeCode: iconMime,
        iconSha256: isZero32(iconSha) ? null : iconSha, description, creationFeeLem, inputs, outputs,
      });
      break;
    }
    case LECTK1_OP_MINT: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const toAccount = r.bytes(20, 'to_account');
      if (isZero20(toAccount)) throw new LecError('E-1103', 'ACCOUNT_INVALID: to_account is zero');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_BURN: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, amount });
      break;
    }
    case LECTK1_OP_TRANSFER: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const toAccount = r.bytes(20, 'to_account');
      if (isZero20(toAccount)) throw new LecError('E-1103', 'ACCOUNT_INVALID: to_account is zero');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_FREEZE:
    case LECTK1_OP_UNFREEZE: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const targetAccount = r.bytes(20, 'target_account');
      if (isZero20(targetAccount)) throw new LecError('E-1103', 'ACCOUNT_INVALID: target_account is zero');
      Object.assign(tx, { assetId, targetAccount });
      break;
    }
    case LECTK1_OP_UPDATE_METADATA: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const nameLen = r.u8('name_len');
      if (nameLen < 1 || nameLen > 32) throw new LecError('E-1103', `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, 'name'));
      const descLen = r.u16le('description_len');
      if (descLen > 256) throw new LecError('E-1103', `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, 'description'));
      const iconMime = r.u8('icon_mime');
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new LecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      const iconSha = r.bytes(32, 'icon_sha256');
      if (iconMime === 0 && !isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new LecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      Object.assign(tx, { assetId, name, description, iconMimeCode: iconMime, iconSha256: isZero32(iconSha) ? null : iconSha });
      break;
    }
    case LECTK1_OP_LOCK_METADATA: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      Object.assign(tx, { assetId });
      break;
    }
    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const newOwnerPk = r.bytes(32, 'new_owner_pk');
      if (!isCanonicalEd25519Pubkey(newOwnerPk)) {
        throw new LecError('E-1103', 'PUBKEY_INVALID: new_owner_pk must be a canonical non-zero Ed25519 public key');
      }
      Object.assign(tx, { assetId, newOwnerPk });
      break;
    }
    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new LecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const scope = r.u8('scope');
      if (scope < 1 || scope > 7) throw new LecError('E-1103', `RENOUNCE_SCOPE_INVALID: scope ${scope} outside 1..7`);
      Object.assign(tx, { assetId, scope });
      break;
    }
    default:
      throw new LecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  }

  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new LecError(
      'E-1103',
      `LECTK1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd} (trailing bytes rejected)`,
    );
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `LECTK1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256(concatBytes([utf8Encode(lectK1OpDomain(op)), canonical]));
  tx.txid = lectK1TxidFromCanonical(op, canonical);
  tx.txidHex = toHex(tx.txid);
  return tx;
}

/** Strict low-S Ed25519 verification of the single envelope signature. */
export async function verifyLectK1Signature(tx: ParsedLectK1Tx): Promise<{ ok: boolean; reason?: string }> {
  const strict = ed25519StrictCheck(tx.signerPk, tx.signature);
  if (!strict.ok) return { ok: false, reason: strict.reason ?? 'non-canonical signature' };
  const ok = await verifyEd25519(tx.signerPk, tx.signature, tx.sigHash);
  return ok ? { ok: true } : { ok: false, reason: 'Ed25519 signature invalid' };
}

// ───────────────────────────── ledger rows + port ─────────────────────────────

export type IconMimeType = 'image/png' | 'image/webp';

export interface AssetIconMeta {
  sha256: string;
  mime: IconMimeType;
  width: number;
  height: number;
  byte_len: number;
}

export interface AssetRow {
  asset_id: string;
  creator_pkh: string;
  creator_pk: string;
  creation_txid: string;
  symbol: string;
  name: string;
  decimals: number;
  initial_supply: bigint;
  total_supply: bigint;
  max_supply: bigint;
  minted_total: bigint;
  burned_total: bigint;
  mint_authority_pkh: string | null;
  freeze_authority_pkh: string | null;
  metadata_mutable: boolean;
  metadata_locked: boolean;
  official_testnet: boolean;
  icon_sha256: string | null;
  icon_mime: IconMimeType | null;
  description: string;
  metadata_hash: string;
  holders: number;
  created_height: number;
  updated_height: number | null;
  created_at: number;
}

export interface BalanceRow {
  amount: bigint;
  frozen: boolean;
  updated_height: number;
}

export interface PoolRow {
  pair_id: string;
  asset_a: string;
  asset_b: string;
  reserve_a: bigint;
  reserve_b: bigint;
  lp_supply: bigint;
  lp_locked: bigint;
  k_last: string;
  fee_bps: number;
  created_height: number;
  created_at: number;
  last_swap_height: number | null;
  swap_count: number;
  volume_a: bigint;
  volume_b: bigint;
}

export interface LpRow {
  lp: bigint;
  updated_height: number;
}

export interface UtxoView {
  accountIdHex: string;
  valueLem: bigint;
  spent: boolean;
}

/**
 * Storage-agnostic view of the token/AMM ledger. The SQL implementation writes
 * the DO tables (and their undo journals) inside `transactionSync`; the memory
 * implementation runs the exact same apply code for reorg dry-runs and for
 * intake pre-validation without touching SQLite.
 */
export interface LedgerPort {
  getAsset(assetIdHex: string): AssetRow | null;
  countAssets(): number;
  putAsset(row: AssetRow): void;

  getBalance(assetIdHex: string, ownerHex: string): BalanceRow | null;
  putBalance(assetIdHex: string, ownerHex: string, row: BalanceRow): void;
  deleteBalance(assetIdHex: string, ownerHex: string): void;

  getIcon(sha256Hex: string): AssetIconMeta | null;
  countIcons(): number;
  iconStoreBytes(): number;
  putIcon(meta: AssetIconMeta, bytes: Uint8Array, createdAt: number): void;

  getPool(pairIdHex: string): PoolRow | null;
  countPools(): number;
  putPool(row: PoolRow): void;
  deletePool(pairIdHex: string): void;

  getLp(pairIdHex: string, ownerHex: string): LpRow | null;
  putLp(pairIdHex: string, ownerHex: string, row: LpRow): void;
  deleteLp(pairIdHex: string, ownerHex: string): void;
  sumLp(pairIdHex: string): bigint;

  getUtxo(txidHex: string, vout: number): UtxoView | null;
  spendUtxo(txidHex: string, vout: number, spentByTxidHex: string, nowSec: number): void;
  insertUtxo(txidHex: string, vout: number, accountIdHex: string, valueLem: bigint, height: number): void;

  recordFee(txidHex: string, assetIdHex: string, payerPkhHex: string, feeLem: bigint, height: number, nowSec: number): void;
  totalBurnedLem(): bigint;
  ammLecReserveLem(): bigint;
}

export interface ApplyCtx {
  height: number;
  nowSec: number;
  /** Pinned testnet issuer Ed25519 pubkey hex (faucet operator); null if unconfigured. */
  operatorPubkeyHex: string | null;
  /** Full wire txid bytes → hex, needed to derive `asset_id` for CREATE. */
  txidHex: string;
}

export interface AssetApplyResult {
  assetId: string;
  actorPkh: string;
  op: number;
  feeLem?: bigint;
}

// ───────────────────────────── apply ─────────────────────────────

function requireAsset(port: LedgerPort, assetId: Uint8Array): AssetRow {
  const asset = port.getAsset(toHex(assetId));
  if (!asset) {
    throw new LecError('E-0404', `ASSET_NOT_FOUND: asset ${toHex(assetId).slice(0, 16)}… does not exist`);
  }
  return asset;
}

function requireSignerPkh(tx: ParsedLectK1Tx): string {
  return toHex(tx.signerPkh);
}

function requireOwner(asset: AssetRow, signerPkh: string, kind: 'mint' | 'meta' | 'owner'): void {
  if (asset.mint_authority_pkh === null) {
    if (kind === 'mint') throw new LecError('E-1103', `MINT_RENOUNCED: mint authority of ${asset.symbol} is renounced (NULL)`, { httpStatus: 403 });
    if (kind === 'meta') throw new LecError('E-1103', `METADATA_LOCKED: owner authority of ${asset.symbol} is renounced`, { httpStatus: 403 });
    throw new LecError('E-1103', `OWNER_MISMATCH: ${asset.symbol} has no owner authority`, { httpStatus: 403 });
  }
  if (asset.mint_authority_pkh !== signerPkh) {
    if (kind === 'mint') throw new LecError('E-1103', `OWNER_MISMATCH: signer is not the mint authority of ${asset.symbol}`, { httpStatus: 403 });
    throw new LecError('E-1103', `OWNER_MISMATCH: signer is not the owner of ${asset.symbol}`, { httpStatus: 403 });
  }
}

function requireFreezeAuthority(asset: AssetRow, signerPkh: string): void {
  if (asset.freeze_authority_pkh === null) {
    throw new LecError('E-1103', `FREEZE_RENOUNCED: freeze authority of ${asset.symbol} is renounced (NULL)`, { httpStatus: 403 });
  }
  if (asset.freeze_authority_pkh !== signerPkh) {
    throw new LecError('E-1103', `AUTHORITY_MISMATCH: signer is not the freeze authority of ${asset.symbol}`, { httpStatus: 403 });
  }
}

function creditBalance(port: LedgerPort, assetIdHex: string, ownerHex: string, amount: bigint, height: number, asset: AssetRow): void {
  const prev = port.getBalance(assetIdHex, ownerHex);
  if (prev?.frozen) {
    throw new LecError('E-1103', `ACCOUNT_FROZEN: account ${ownerHex.slice(0, 12)}… is frozen for ${asset.symbol}`, { httpStatus: 403 });
  }
  const prevAmount = prev?.amount ?? 0n;
  const nextAmount = prevAmount + amount;
  if (nextAmount > ASSET_MAX_SUPPLY_BASE) throw new LecError('E-1103', 'SUPPLY_INVALID: balance overflow');
  port.putBalance(assetIdHex, ownerHex, { amount: nextAmount, frozen: prev?.frozen ?? false, updated_height: height });
  if (prevAmount === 0n && nextAmount > 0n) {
    port.putAsset({ ...asset, holders: asset.holders + 1 });
  }
}

function debitBalance(port: LedgerPort, assetIdHex: string, ownerHex: string, amount: bigint, height: number, asset: AssetRow): void {
  const prev = port.getBalance(assetIdHex, ownerHex);
  if (prev?.frozen) {
    throw new LecError('E-1103', `ACCOUNT_FROZEN: account ${ownerHex.slice(0, 12)}… is frozen for ${asset.symbol}`, { httpStatus: 403 });
  }
  if (!prev || prev.amount < amount) {
    throw new LecError(
      'E-1103',
      `INSUFFICIENT_ASSET_BALANCE: need ${amount.toString()} ${asset.symbol}, have ${(prev?.amount ?? 0n).toString()}`,
    );
  }
  const nextAmount = prev.amount - amount;
  port.putBalance(assetIdHex, ownerHex, { amount: nextAmount, frozen: prev.frozen, updated_height: height });
  if (prev.amount > 0n && nextAmount === 0n) {
    port.putAsset({ ...asset, holders: Math.max(0, asset.holders - 1) });
  }
}

function settleLecInputs(
  port: LedgerPort,
  inputs: UtxoInput[],
  outputs: UtxoOutput[],
  signerPkhHex: string,
  txidHex: string,
  ctx: ApplyCtx,
): { inSum: bigint; outSum: bigint; net: bigint; spentKeys: string[] } {
  const seen = new Set<string>();
  let inSum = 0n;
  const spentKeys: string[] = [];
  for (const inp of inputs) {
    const txidHexIn = toHex(inp.prevTxid);
    const key = fixOutpointCheck(txidHexIn, inp.prevVout);
    if (seen.has(key)) throw new LecError('E-1103', `LECTK1_INVALID: duplicate input outpoint ${key}`);
    seen.add(key);
    const utxo = port.getUtxo(txidHexIn, inp.prevVout);
    if (!utxo) throw new LecError('E-1104', `UNKNOWN_OUTPOINT: ${key} is not in the public UTXO set`, { httpStatus: 409 });
    if (utxo.spent) throw new LecError('E-1104', `NULLIFIER_SPENT: outpoint ${key} is already spent`, { httpStatus: 409 });
    if (utxo.accountIdHex !== signerPkhHex) {
      throw new LecError('E-1103', `INPUT_OWNER_MISMATCH: input ${key} is not owned by the signer`, { httpStatus: 422 });
    }
    inSum += utxo.valueLem;
    spentKeys.push(key);
  }
  let outSum = 0n;
  for (const o of outputs) outSum += o.valueLem;
  if (inSum > MAX_SUPPLY_LEM) throw new LecError('E-1106', 'VALUE_OVERFLOW: input sum exceeds MAX_SUPPLY');
  for (const inp of inputs) {
    const utxo = port.getUtxo(toHex(inp.prevTxid), inp.prevVout);
    void utxo;
  }
  // Spend inputs and write outputs only after all checks above pass.
  for (const inp of inputs) {
    port.spendUtxo(toHex(inp.prevTxid), inp.prevVout, txidHex, ctx.nowSec);
  }
  for (let vout = 0; vout < outputs.length; vout++) {
    const o = outputs[vout]!;
    port.insertUtxo(txidHex, vout, toHex(o.accountId), o.valueLem, ctx.height);
  }
  return { inSum, outSum, net: inSum - outSum, spentKeys };
}

function checkIconRef(port: LedgerPort, iconMimeCode: number, iconSha: Uint8Array | null): { shaHex: string | null; mime: IconMimeType | null } {
  if (iconMimeCode === 0 || !iconSha) return { shaHex: null, mime: null };
  const shaHex = toHex(iconSha);
  const meta = port.getIcon(shaHex);
  if (!meta) throw new LecError('E-1103', `ICON_NOT_FOUND: icon ${shaHex.slice(0, 16)}… was never uploaded`);
  const expectedMime = iconCodeToMime(iconMimeCode);
  if (meta.mime !== expectedMime) {
    throw new LecError('E-1103', `ICON_MIME_MISMATCH: tx declares ${expectedMime} but stored icon is ${meta.mime}`);
  }
  return { shaHex, mime: meta.mime };
}

/**
 * Apply one stateful `LECTK1` operation to the ledger. Every mutation goes
 * through `port` — inside `ctx.storage.transactionSync` for SQL, or into an
 * in-memory port for dry-runs. Any throw rolls the whole block back.
 */
export function applyLectK1Op(port: LedgerPort, tx: ParsedLectK1Tx, ctx: ApplyCtx): AssetApplyResult {
  const signerPkh = requireSignerPkh(tx);
  if (tx.expiryHeight !== 0n && BigInt(ctx.height) > tx.expiryHeight) {
    throw new LecError('E-1103', `LECTK1_EXPIRED: tx expired at height ${tx.expiryHeight.toString()} (candidate ${ctx.height})`);
  }

  switch (tx.op) {
    case LECTK1_OP_CREATE: {
      if (port.countAssets() >= MAX_ASSETS) {
        throw new LecError('E-1107', `ASSET_CAP_REACHED: free-tier cap ${MAX_ASSETS} assets reached`);
      }
      const symbol = tx.symbol!;
      const signerPkHex = toHex(tx.signerPk);
      const isOperator = ctx.operatorPubkeyHex !== null && signerPkHex === ctx.operatorPubkeyHex.toLowerCase();
      const flags = tx.flags ?? 0;
      if ((flags & LECTK1_FLAG_OFFICIAL_TESTNET) !== 0 && !isOperator) {
        throw new LecError('E-1103', 'OFFICIAL_FLAG_FORBIDDEN: official_testnet flag is reserved for the pinned testnet issuer key', { httpStatus: 403 });
      }
      if (RESERVED_SYMBOLS.has(symbol) && !isOperator) {
        throw new LecError('E-1103', `SYMBOL_RESERVED: symbol ${symbol} is reserved for the pinned testnet issuer`);
      }
      const icon = checkIconRef(port, tx.iconMimeCode ?? 0, tx.iconSha256 ?? null);
      const settled = settleLecInputs(port, tx.inputs ?? [], tx.outputs ?? [], signerPkh, ctx.txidHex, ctx);
      if (settled.inSum !== settled.outSum + ASSET_CREATION_FEE_LEM) {
        throw new LecError(
          'E-1103',
          `VALUE_CONSERVATION: Σin ${settled.inSum.toString()} != Σout ${settled.outSum.toString()} + fee ${ASSET_CREATION_FEE_LEM.toString()}`,
        );
      }
      const creatorPkhBytes = tx.signerPkh;
      const assetIdBytes = deriveAssetId(creatorPkhBytes, tx.txid);
      const assetIdHex = toHex(assetIdBytes);
      if (port.getAsset(assetIdHex)) {
        throw new LecError('E-1104', `DUPLICATE_TXID: asset ${assetIdHex.slice(0, 16)}… already exists`, { httpStatus: 409 });
      }
      const metadataHash = computeAssetMetadataHash({
        name: tx.name!,
        description: tx.description ?? '',
        iconSha256Hex: icon.shaHex,
        iconMimeCode: tx.iconMimeCode ?? 0,
      });
      const initial = tx.initialSupply!;
      const row: AssetRow = {
        asset_id: assetIdHex,
        creator_pkh: signerPkh,
        creator_pk: signerPkHex,
        creation_txid: ctx.txidHex,
        symbol,
        name: tx.name!,
        decimals: tx.decimals!,
        initial_supply: initial,
        total_supply: initial,
        max_supply: tx.maxSupply!,
        minted_total: initial,
        burned_total: 0n,
        mint_authority_pkh: signerPkh,
        freeze_authority_pkh: (flags & LECTK1_FLAG_FREEZABLE) !== 0 ? signerPkh : null,
        metadata_mutable: (flags & LECTK1_FLAG_METADATA_MUTABLE) !== 0,
        metadata_locked: false,
        official_testnet: (flags & LECTK1_FLAG_OFFICIAL_TESTNET) !== 0,
        icon_sha256: icon.shaHex,
        icon_mime: icon.mime,
        description: tx.description ?? '',
        metadata_hash: metadataHash,
        holders: initial > 0n ? 1 : 0,
        created_height: ctx.height,
        updated_height: null,
        created_at: ctx.nowSec,
      };
      port.putAsset(row);
      port.putBalance(assetIdHex, signerPkh, { amount: initial, frozen: false, updated_height: ctx.height });
      port.recordFee(ctx.txidHex, assetIdHex, signerPkh, ASSET_CREATION_FEE_LEM, ctx.height, ctx.nowSec);
      return { assetId: assetIdHex, actorPkh: signerPkh, op: tx.op, feeLem: ASSET_CREATION_FEE_LEM };
    }

    case LECTK1_OP_MINT: {
      const asset = requireAsset(port, tx.assetId!);
      requireOwner(asset, signerPkh, 'mint');
      const amount = tx.amount!;
      const nextSupply = asset.total_supply + amount;
      if (nextSupply > asset.max_supply || nextSupply > ASSET_MAX_SUPPLY_BASE) {
        throw new LecError(
          'E-1103',
          `MAX_SUPPLY_EXCEEDED: total_supply ${asset.total_supply.toString()} + ${amount.toString()} > max_supply ${asset.max_supply.toString()}`,
        );
      }
      const toHexAcct = toHex(tx.toAccount!);
      const updated = {
        ...asset,
        total_supply: nextSupply,
        minted_total: asset.minted_total + amount,
        updated_height: ctx.height,
      };
      const updatedForCredit = updated;
      creditBalance(port, asset.asset_id, toHexAcct, amount, ctx.height, updatedForCredit);
      // creditBalance may bump holders via putAsset; re-read to preserve it.
      const after = port.getAsset(asset.asset_id)!;
      port.putAsset({
        ...updatedForCredit,
        holders: after.holders,
        total_supply: nextSupply,
        minted_total: updatedForCredit.minted_total,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_BURN: {
      const asset = requireAsset(port, tx.assetId!);
      const amount = tx.amount!;
      const bal = port.getBalance(asset.asset_id, signerPkh);
      if (bal?.frozen) {
        throw new LecError('E-1103', `ACCOUNT_FROZEN: frozen account cannot burn ${asset.symbol}`, { httpStatus: 403 });
      }
      if (!bal || bal.amount < amount) {
        throw new LecError(
          'E-1103',
          `INSUFFICIENT_ASSET_BALANCE: cannot burn ${amount.toString()} ${asset.symbol} with balance ${(bal?.amount ?? 0n).toString()}`,
        );
      }
      debitBalance(port, asset.asset_id, signerPkh, amount, ctx.height, asset);
      const after = port.getAsset(asset.asset_id)!;
      port.putAsset({
        ...after,
        total_supply: asset.total_supply - amount,
        burned_total: asset.burned_total + amount,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_TRANSFER: {
      const asset = requireAsset(port, tx.assetId!);
      const amount = tx.amount!;
      const toHexAcct = toHex(tx.toAccount!);
      if (toHexAcct === signerPkh) {
        throw new LecError('E-1103', 'AMOUNT_INVALID: self-transfer is not allowed');
      }
      debitBalance(port, asset.asset_id, signerPkh, amount, ctx.height, asset);
      const afterDebit = port.getAsset(asset.asset_id)!;
      creditBalance(port, asset.asset_id, toHexAcct, amount, ctx.height, afterDebit);
      const after = port.getAsset(asset.asset_id)!;
      port.putAsset({ ...after, updated_height: ctx.height });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_FREEZE: {
      const asset = requireAsset(port, tx.assetId!);
      requireFreezeAuthority(asset, signerPkh);
      const target = toHex(tx.targetAccount!);
      const prev = port.getBalance(asset.asset_id, target);
      port.putBalance(asset.asset_id, target, {
        amount: prev?.amount ?? 0n,
        frozen: true,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_UNFREEZE: {
      const asset = requireAsset(port, tx.assetId!);
      requireFreezeAuthority(asset, signerPkh);
      const target = toHex(tx.targetAccount!);
      const prev = port.getBalance(asset.asset_id, target);
      port.putBalance(asset.asset_id, target, {
        amount: prev?.amount ?? 0n,
        frozen: false,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_UPDATE_METADATA: {
      const asset = requireAsset(port, tx.assetId!);
      if (asset.metadata_locked || !asset.metadata_mutable) {
        throw new LecError('E-1103', `METADATA_LOCKED: metadata of ${asset.symbol} is locked`, { httpStatus: 403 });
      }
      requireOwner(asset, signerPkh, 'meta');
      const icon = checkIconRef(port, tx.iconMimeCode ?? 0, tx.iconSha256 ?? null);
      const metadataHash = computeAssetMetadataHash({
        name: tx.name!,
        description: tx.description ?? '',
        iconSha256Hex: icon.shaHex,
        iconMimeCode: tx.iconMimeCode ?? 0,
      });
      port.putAsset({
        ...asset,
        name: tx.name!,
        description: tx.description ?? '',
        icon_sha256: icon.shaHex,
        icon_mime: icon.mime,
        metadata_hash: metadataHash,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_LOCK_METADATA: {
      const asset = requireAsset(port, tx.assetId!);
      if (asset.metadata_locked) {
        throw new LecError('E-1103', `METADATA_LOCKED: metadata of ${asset.symbol} is already locked`, { httpStatus: 403 });
      }
      requireOwner(asset, signerPkh, 'meta');
      port.putAsset({ ...asset, metadata_mutable: false, metadata_locked: true, updated_height: ctx.height });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      const asset = requireAsset(port, tx.assetId!);
      requireOwner(asset, signerPkh, 'owner');
      const newOwnerPkh = toHex(publicAccountId(tx.newOwnerPk!));
      const freezeAuthority = asset.freeze_authority_pkh === signerPkh ? newOwnerPkh : asset.freeze_authority_pkh;
      port.putAsset({
        ...asset,
        mint_authority_pkh: newOwnerPkh,
        freeze_authority_pkh: freezeAuthority,
        updated_height: ctx.height,
      });
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      const asset = requireAsset(port, tx.assetId!);
      requireOwner(asset, signerPkh, 'owner');
      const scope = tx.scope!;
      const next: AssetRow = { ...asset, updated_height: ctx.height };
      if ((scope & 1) !== 0) next.mint_authority_pkh = null;
      if ((scope & 2) !== 0) next.freeze_authority_pkh = null;
      if ((scope & 4) !== 0) {
        next.metadata_mutable = false;
        next.metadata_locked = true;
      }
      port.putAsset(next);
      return { assetId: asset.asset_id, actorPkh: signerPkh, op: tx.op };
    }

    default:
      throw new LecError('E-1103', `LECTK1_INVALID: unknown op ${tx.op}`);
  }
}

// ───────────────────────────── SQL schema ─────────────────────────────

/** Additive token ledger tables (asset + undo journal). */
export const TOKEN_SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS assets (
    asset_id BLOB PRIMARY KEY CHECK(length(asset_id) = 32),
    creator_pkh BLOB NOT NULL CHECK(length(creator_pkh) = 20),
    creator_pk BLOB NOT NULL CHECK(length(creator_pk) = 32),
    creation_txid BLOB NOT NULL UNIQUE CHECK(length(creation_txid) = 32),
    symbol TEXT NOT NULL CHECK(length(symbol) BETWEEN 2 AND 10),
    name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 32),
    decimals INTEGER NOT NULL CHECK(decimals BETWEEN 0 AND 9),
    initial_supply INTEGER NOT NULL CHECK(initial_supply >= 0 AND initial_supply <= 9000000000000000),
    total_supply INTEGER NOT NULL CHECK(total_supply >= 0 AND total_supply <= 9000000000000000),
    max_supply INTEGER NOT NULL CHECK(max_supply >= 0 AND max_supply <= 9000000000000000),
    minted_total INTEGER NOT NULL DEFAULT 0,
    burned_total INTEGER NOT NULL DEFAULT 0,
    mint_authority_pkh BLOB CHECK(mint_authority_pkh IS NULL OR length(mint_authority_pkh) = 20),
    freeze_authority_pkh BLOB CHECK(freeze_authority_pkh IS NULL OR length(freeze_authority_pkh) = 20),
    metadata_mutable INTEGER NOT NULL DEFAULT 1 CHECK(metadata_mutable IN (0,1)),
    metadata_locked INTEGER NOT NULL DEFAULT 0 CHECK(metadata_locked IN (0,1)),
    official_testnet INTEGER NOT NULL DEFAULT 0 CHECK(official_testnet IN (0,1)),
    icon_sha256 BLOB CHECK(icon_sha256 IS NULL OR length(icon_sha256) = 32),
    icon_mime TEXT CHECK(icon_mime IS NULL OR icon_mime IN ('image/png','image/webp')),
    description TEXT NOT NULL DEFAULT '',
    metadata_hash BLOB NOT NULL CHECK(length(metadata_hash) = 32),
    holders INTEGER NOT NULL DEFAULT 0,
    created_height INTEGER NOT NULL,
    updated_height INTEGER,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS assets_creator ON assets(creator_pkh)`,
  `CREATE INDEX IF NOT EXISTS assets_symbol ON assets(symbol)`,
  `CREATE TABLE IF NOT EXISTS asset_balances (
    asset_id BLOB NOT NULL CHECK(length(asset_id) = 32),
    owner_pkh BLOB NOT NULL CHECK(length(owner_pkh) = 20),
    amount INTEGER NOT NULL CHECK(amount >= 0 AND amount <= 9000000000000000),
    frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0,1)),
    updated_height INTEGER NOT NULL,
    PRIMARY KEY (asset_id, owner_pkh)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS asset_balances_owner ON asset_balances(owner_pkh)`,
  `CREATE TABLE IF NOT EXISTS asset_icons (
    sha256 BLOB PRIMARY KEY CHECK(length(sha256) = 32),
    mime TEXT NOT NULL CHECK(mime IN ('image/png','image/webp')),
    width INTEGER NOT NULL CHECK(width BETWEEN 1 AND 256),
    height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 256),
    byte_len INTEGER NOT NULL CHECK(byte_len > 0 AND byte_len <= 32768),
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS asset_ops (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    op INTEGER NOT NULL,
    asset_id BLOB,
    actor_pkh BLOB,
    height INTEGER NOT NULL,
    raw BLOB NOT NULL CHECK(length(raw) <= 8192),
    received_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS asset_ops_height ON asset_ops(height)`,
  `CREATE INDEX IF NOT EXISTS asset_ops_asset ON asset_ops(asset_id, height)`,
  `CREATE TABLE IF NOT EXISTS asset_fees (
    txid BLOB PRIMARY KEY CHECK(length(txid) = 32),
    asset_id BLOB NOT NULL UNIQUE CHECK(length(asset_id) = 32),
    payer_pkh BLOB NOT NULL CHECK(length(payer_pkh) = 20),
    fee_lem INTEGER NOT NULL CHECK(fee_lem = 500000000),
    height INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS asset_fees_height ON asset_fees(height)`,
  `CREATE TABLE IF NOT EXISTS asset_nonces (
    signer_pkh BLOB NOT NULL CHECK(length(signer_pkh) = 20),
    nonce TEXT NOT NULL,
    txid BLOB NOT NULL CHECK(length(txid) = 32),
    height INTEGER NOT NULL,
    PRIMARY KEY (signer_pkh, nonce)
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS asset_undo (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    height INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    tbl TEXT NOT NULL,
    key_a TEXT NOT NULL,
    key_b TEXT NOT NULL DEFAULT '',
    prev_row TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS asset_undo_height ON asset_undo(height)`,
];

export function isTokenError(err: unknown): err is LecError {
  return err instanceof LecError;
}

// Keep unused import referenced for strict builds (LecErrorCode used in doc typing).
export type _TokenErrorCode = LecErrorCode;
