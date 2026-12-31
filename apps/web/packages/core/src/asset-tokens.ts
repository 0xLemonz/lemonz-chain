/**
 * Phase 10 Wave 2B — browser-side `LECTK1` token-factory codec.
 *
 * Mirrors `apps/cloud/src/tokens.ts` bit-for-bit (canonical wire, domains, txid,
 * asset_id, metadata hash, text/icon validation). SHA-256 is implemented in
 * pure TypeScript here so every builder is synchronous and deterministic in both
 * the browser and Node (vitest golden vectors cross-check against the cloud).
 *
 *   magic/version/op/reserved | chain_id_hash[8] | genesis_hash[32] | network_id u8 |
 *   expiry_height u64le | signer_pk[32] | nonce u64le | op body | signature[64] | tx_len u32le
 *
 * Nothing here is private: tokens are transparent public ledger data (`tut…`).
 */
import {
  LECT1_MAX_VALUE_LEM,
  LECT1_NETWORK_ID,
  MAX_SUPPLY_LEM,
  ed25519StrictCheck,
  type PublicEd25519Keypair,
} from './lect1';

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
export const LECAMM1_MEDIA_TYPE = 'application/lecamm1';
export const LECAMM1_SUBMIT_MAX_BYTES = 4096;

export const LEC_CHAIN_ID_DOMAIN = 'LEC_CHAIN_ID_V1\0';
export const TOKEN_TXID_DOMAIN = 'LEC_TXID_V1\0';
export const ASSET_ID_DOMAIN = 'LEC_ASSET_V1';
export const POOL_ID_DOMAIN = 'LEC_POOL_V1';
export const ASSET_META_DOMAIN = 'LEC_ASSET_META_V1\0';

export const LEC_ASSET_ID_HEX = '00'.repeat(32);
export const DEAD_PKH_HEX = '00'.repeat(20);

export const ASSET_CREATION_FEE_LEM = 500_000_000n;
export const ASSET_MAX_SUPPLY_BASE = 9_000_000_000_000_000n;
export const MAX_ASSETS = 128;
export const MAX_POOLS = 64;
export const MAX_ICON_BYTES = 32768;
export const MAX_ICON_DIMENSION = 256;
export const MAX_ASSET_OP_INPUTS = 8;
export const MAX_ASSET_OP_OUTPUTS = 16;
export const MAX_AMM_DEADLINE_BLOCKS = 720;

export const LECTK1_FLAG_METADATA_MUTABLE = 1 << 0;
export const LECTK1_FLAG_OFFICIAL_TESTNET = 1 << 1;
export const LECTK1_FLAG_FREEZABLE = 1 << 3;

export const RESERVED_SYMBOLS: ReadonlySet<string> = new Set([
  'LEC', 'USDT', 'USDC', 'ETH', 'WETH', 'BTC', 'WBTC',
  'SOL', 'XMR', 'ZEC', 'DAI', 'USD', 'TUSD', 'BUSD', 'FDUSD', 'EUR',
  'tUSDT', 'zETH', 'zBTC',
]);
export const OFFICIAL_DEMO_SYMBOLS: ReadonlySet<string> = new Set(['tUSDT', 'zETH', 'zBTC']);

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

export class TokenCodecError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'TokenCodecError';
  }
}

export function lectK1OpDomain(op: number): string {
  const d = LECTK1_OP_DOMAINS[op];
  if (!d) throw new TokenCodecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  return d;
}

// ───────────────────────────── sha256 (sync, pure TS) ─────────────────────────────

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure TypeScript SHA-256 (sync) — matches WebCrypto/Node SHA-256 bit-for-bit. */
export function sha256Sync(data: Uint8Array): Uint8Array {
  const len = data.length;
  const bitLen = BigInt(len) * 8n;
  const padLen = ((len + 9 + 63) & ~63) as number;
  const buf = new Uint8Array(padLen);
  buf.set(data, 0);
  buf[len] = 0x80;
  for (let i = 0; i < 8; i++) buf[padLen - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      const o = off + i * 4;
      w[i] = ((buf[o]! << 24) | (buf[o + 1]! << 16) | (buf[o + 2]! << 8) | buf[o + 3]!) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!;
      const y = w[i - 2]!;
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = [h[0]!, h[1]!, h[2]!, h[3]!, h[4]!, h[5]!, h[6]!, h[7]!];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0]! + a) >>> 0;
    h[1] = (h[1]! + b) >>> 0;
    h[2] = (h[2]! + c) >>> 0;
    h[3] = (h[3]! + d) >>> 0;
    h[4] = (h[4]! + e) >>> 0;
    h[5] = (h[5]! + f) >>> 0;
    h[6] = (h[6]! + g) >>> 0;
    h[7] = (h[7]! + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i * 4] = (h[i]! >>> 24) & 0xff;
    out[i * 4 + 1] = (h[i]! >>> 16) & 0xff;
    out[i * 4 + 2] = (h[i]! >>> 8) & 0xff;
    out[i * 4 + 3] = h[i]! & 0xff;
  }
  return out;
}

// ───────────────────────────── byte helpers ─────────────────────────────

const utf8Enc = new TextEncoder();
export function utf8Encode(text: string): Uint8Array {
  return utf8Enc.encode(text);
}
export function toHexLower(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}
export function hexToBytesStrict(hex: string, expectedLen?: number): Uint8Array {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new TokenCodecError('E-1103', 'invalid hex');
  }
  if (expectedLen !== undefined && hex.length !== expectedLen * 2) {
    throw new TokenCodecError('E-1103', `hex length mismatch (expected ${expectedLen} bytes)`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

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
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new TokenCodecError('E-1103', 'TOKEN_TX_INVALID: u64 out of range');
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
      throw new TokenCodecError('E-1103', `${this.errPrefix}: truncated at ${label}`);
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

// ───────────────────────────── identity helpers ─────────────────────────────

export function hasLectK1Magic(bytes: Uint8Array): boolean {
  if (bytes.length < LECTK1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

export function chainIdHashOf(chainId: string): Uint8Array {
  return sha256Sync(utf8Encode(`${LEC_CHAIN_ID_DOMAIN}${chainId}`)).slice(0, 8);
}

export function deriveAssetId(creatorPkh: Uint8Array, creationTxid: Uint8Array): Uint8Array {
  if (creatorPkh.length !== 20 || creationTxid.length !== 32) {
    throw new TokenCodecError('E-1103', 'LECTK1_INVALID: deriveAssetId field length mismatch');
  }
  const buf = new Uint8Array(ASSET_ID_DOMAIN.length + 20 + 32);
  buf.set(utf8Encode(ASSET_ID_DOMAIN), 0);
  buf.set(creatorPkh, ASSET_ID_DOMAIN.length);
  buf.set(creationTxid, ASSET_ID_DOMAIN.length + 20);
  return sha256Sync(buf);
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

export function isCanonicalEd25519Pubkey(pk: Uint8Array): boolean {
  if (pk.length !== 32) return false;
  if (isZero32(pk)) return false;
  const dummySig = new Uint8Array(64);
  dummySig[32] = 1;
  return ed25519StrictCheck(pk, dummySig).ok;
}

/** `account_id = SHA-256("LEC_TU_ED25519_V1" || ed25519_pk)[0..20]` (sync mirror of lect1). */
export function publicAccountIdSync(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 32) throw new TokenCodecError('E-1103', 'ed25519 public key must be exactly 32 bytes');
  return sha256Sync(concatBytes([utf8Encode('LEC_TU_ED25519_V1'), publicKey])).slice(0, 20);
}

// ───────────────────────────── text validation ─────────────────────────────

const NAME_FORBIDDEN_RE =
  /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B-\u200D\uFEFF]/;
const DESC_FORBIDDEN_RE =
  /[\u0000-\u001F\u0080-\u009F\u202A-\u202E\u2066-\u2069\u200E\u200F\u200B\u200D\uFEFF]/;
const utf8Fatal = new TextDecoder('utf-8', { fatal: true });

export function validateAssetNameBytes(raw: Uint8Array): string {
  if (raw.length < 1 || raw.length > 32) {
    throw new TokenCodecError('E-1103', `NAME_INVALID: name must be 1..32 UTF-8 bytes (got ${raw.length})`);
  }
  let name: string;
  try {
    name = utf8Fatal.decode(raw);
  } catch {
    throw new TokenCodecError('E-1103', 'NAME_INVALID: name is not valid UTF-8');
  }
  if (NAME_FORBIDDEN_RE.test(name)) {
    throw new TokenCodecError('E-1103', 'NAME_INVALID: bidi/control/zero-width characters are not allowed in name');
  }
  const trimmed = name.trim();
  if (trimmed.length === 0) throw new TokenCodecError('E-1103', 'NAME_INVALID: name must contain a visible character');
  return trimmed;
}

export function validateAssetSymbolBytes(raw: Uint8Array, allowOfficialDemo = false): string {
  if (raw.length < 2 || raw.length > 10) {
    throw new TokenCodecError('E-1103', `SYMBOL_INVALID: symbol must be 2..10 ASCII bytes (got ${raw.length})`);
  }
  let symbol = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    const isDigit = c >= 0x30 && c <= 0x39;
    const isUpper = c >= 0x41 && c <= 0x5a;
    const isLower = c >= 0x61 && c <= 0x7a;
    const mixedCaseAllowed = allowOfficialDemo && isLower;
    if (!isDigit && !isUpper && !mixedCaseAllowed) {
      throw new TokenCodecError('E-1103', 'SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)');
    }
    symbol += String.fromCharCode(c);
  }
  if (!/^[A-Z0-9]{2,10}$/.test(symbol) && !OFFICIAL_DEMO_SYMBOLS.has(symbol)) {
    throw new TokenCodecError('E-1103', 'SYMBOL_INVALID: symbol must match ^[A-Z0-9]{2,10}$ (ASCII uppercase/digits only)');
  }
  if (symbol.normalize('NFKC') !== symbol) {
    throw new TokenCodecError('E-1103', 'SYMBOL_INVALID: symbol must equal its NFKC form');
  }
  return symbol;
}

export function validateAssetDescriptionBytes(raw: Uint8Array): string {
  if (raw.length > 256) {
    throw new TokenCodecError('E-1103', `TEXT_INVALID: description must be ≤ 256 UTF-8 bytes (got ${raw.length})`);
  }
  let description: string;
  try {
    description = utf8Fatal.decode(raw);
  } catch {
    throw new TokenCodecError('E-1103', 'TEXT_INVALID: description is not valid UTF-8');
  }
  if (DESC_FORBIDDEN_RE.test(description)) {
    throw new TokenCodecError('E-1103', 'TEXT_INVALID: control/bidi/zero-width characters are not allowed in description');
  }
  return description;
}

// ───────────────────────────── icon validation ─────────────────────────────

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
  if (bytes.length < 8 + 12 + 13 + 12) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: PNG too short');
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== PNG_SIG[i]) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: not a PNG signature');
  }
  let o = 8;
  let chunks = 0;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIend = false;
  while (o < bytes.length) {
    if (chunks >= 64) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: PNG has more than 64 chunks');
    if (o + 12 > bytes.length) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: PNG chunk header overruns file');
    const len = u32beAt(bytes, o);
    const type = asciiAt(bytes, o + 4, 4);
    const dataOff = o + 8;
    if (len > bytes.length || dataOff + len + 4 > bytes.length) {
      throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: PNG chunk length overruns file');
    }
    if (!sawIhdr) {
      if (type !== 'IHDR' || len !== 13) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: first PNG chunk must be IHDR(13)');
      width = u32beAt(bytes, dataOff);
      height = u32beAt(bytes, dataOff + 4);
      const bitDepth = bytes[dataOff + 8] ?? 0;
      const colorType = bytes[dataOff + 9] ?? 0;
      const compression = bytes[dataOff + 10] ?? 0;
      const filter = bytes[dataOff + 11] ?? 0;
      const interlace = bytes[dataOff + 12] ?? 0;
      if (width < 1 || height < 1) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: PNG zero dimension');
      if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
        throw new TokenCodecError('E-1103', `ICON_DIMENSIONS: PNG ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
      }
      const allowedDepths = PNG_VALID_PAIRS[colorType];
      if (!allowedDepths || !allowedDepths.includes(bitDepth)) {
        throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: PNG invalid bit depth/color type pair');
      }
      if (compression !== 0 || filter !== 0 || interlace > 1) {
        throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: PNG invalid IHDR method flags');
      }
      sawIhdr = true;
    }
    chunks++;
    const next = dataOff + len + 4;
    if (type === 'IEND') {
      if (len !== 0) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: PNG IEND must be empty');
      if (next !== bytes.length) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: trailing bytes after PNG IEND');
      sawIend = true;
      o = next;
      break;
    }
    o = next;
  }
  if (!sawIhdr || !sawIend) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: PNG missing IEND');
  return { width, height };
}

function validateWebp(bytes: Uint8Array): { width: number; height: number } {
  if (bytes.length < 20) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: WebP too short');
  if (asciiAt(bytes, 0, 4) !== 'RIFF' || asciiAt(bytes, 8, 4) !== 'WEBP') {
    throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: not a RIFF/WEBP container');
  }
  const riffSize = readU32LE(bytes, 4);
  if (riffSize + 8 !== bytes.length) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP RIFF size mismatch');
  const fourcc = asciiAt(bytes, 12, 4);
  const chunkLen = readU32LE(bytes, 16);
  if (20 + chunkLen > bytes.length) throw new TokenCodecError('E-1103', 'ICON_TRUNCATED: WebP chunk overruns file');
  const d = 20;
  let width = 0;
  let height = 0;
  if (fourcc === 'VP8 ') {
    if (chunkLen < 10) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8 chunk too short');
    if (bytes[d + 3] !== 0x9d || bytes[d + 4] !== 0x01 || bytes[d + 5] !== 0x2a) {
      throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8 start code missing');
    }
    width = readU16LE(bytes, d + 6) & 0x3fff;
    height = readU16LE(bytes, d + 8) & 0x3fff;
  } else if (fourcc === 'VP8L') {
    if (chunkLen < 5) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8L chunk too short');
    if (bytes[d] !== 0x2f) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8L signature missing');
    const bits = readU32LE(bytes, d + 1);
    width = (bits & 0x3fff) + 1;
    height = ((bits >>> 14) & 0x3fff) + 1;
  } else if (fourcc === 'VP8X') {
    if (chunkLen < 10) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP VP8X chunk too short');
    width = 1 + u24leAt(bytes, d + 4);
    height = 1 + u24leAt(bytes, d + 7);
  } else {
    throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: unsupported WebP chunk');
  }
  if (width < 1 || height < 1) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: WebP zero dimension');
  if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
    throw new TokenCodecError('E-1103', `ICON_DIMENSIONS: WebP ${width}x${height} exceeds ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION}`);
  }
  return { width, height };
}

export function validateIconBytes(bytes: Uint8Array, declaredMime?: string | null): IconValidationResult {
  if (bytes.length > MAX_ICON_BYTES) {
    throw new TokenCodecError('E-1106', `PAYLOAD_TOO_LARGE: icon ${bytes.length} B exceeds ${MAX_ICON_BYTES} B`);
  }
  if (bytes.length === 0) throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: empty icon body');
  let mime: IconMime;
  let dims: { width: number; height: number };
  if (bytes.length >= 8 && PNG_SIG.every((b, i) => bytes[i] === b)) {
    dims = validatePng(bytes);
    mime = 'image/png';
  } else if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === 'RIFF' && asciiAt(bytes, 8, 4) === 'WEBP') {
    dims = validateWebp(bytes);
    mime = 'image/webp';
  } else {
    throw new TokenCodecError('E-1103', 'ICON_INVALID_MAGIC: icon must be a real PNG or WebP binary (SVG/HTML/JPEG rejected)');
  }
  if (declaredMime !== undefined && declaredMime !== null) {
    const norm = declaredMime.split(';')[0]!.trim().toLowerCase();
    if (norm !== mime) throw new TokenCodecError('E-1103', `ICON_MIME_MISMATCH: declared ${norm || 'none'} but bytes are ${mime}`);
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
  const iconSha = p.iconSha256Hex ? hexToBytesStrict(p.iconSha256Hex, 32) : new Uint8Array(32);
  const parts = [
    utf8Encode(ASSET_META_DOMAIN),
    utf8Encode(p.name),
    Uint8Array.of(0),
    utf8Encode(p.description),
    Uint8Array.of(0),
    iconSha,
    Uint8Array.of(p.iconMimeCode & 0xff),
  ];
  return toHexLower(sha256Sync(concatBytes(parts)));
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
  if (count > max) throw new TokenCodecError('E-1103', `LECTK1_INVALID: ${label} has ${count} inputs > ${max}`);
  const inputs: UtxoInput[] = [];
  for (let i = 0; i < count; i++) {
    const prevTxid = r.bytes(32, `${label}.inputs[${i}].prev_txid`);
    const prevVout = r.u16le(`${label}.inputs[${i}].prev_vout`);
    const key = `${toHexLower(prevTxid)}:${prevVout}`;
    if (seen.has(key)) throw new TokenCodecError('E-1103', `LECTK1_INVALID: duplicate input outpoint ${key} inside one transaction`);
    seen.add(key);
    inputs.push({ prevTxid, prevVout });
  }
  return inputs;
}

function readUtxoOutputs(r: ByteReader, max: number, label: string): UtxoOutput[] {
  const count = r.u8(`${label}.outputs_count`);
  if (count > max) throw new TokenCodecError('E-1103', `LECTK1_INVALID: ${label} has ${count} outputs > ${max}`);
  const outputs: UtxoOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < count; i++) {
    const valueLem = r.u64le(`${label}.outputs[${i}].value`);
    const accountId = r.bytes(20, `${label}.outputs[${i}].account_id`);
    if (valueLem <= 0n) throw new TokenCodecError('E-1103', `LECTK1_INVALID: output ${i} value_lem must be > 0`);
    if (valueLem > LECT1_MAX_VALUE_LEM || valueLem > MAX_SAFE_BIGINT) {
      throw new TokenCodecError('E-1103', `LECTK1_INVALID: output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZero20(accountId)) throw new TokenCodecError('E-1103', `ACCOUNT_INVALID: output ${i} account_id is zero`);
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new TokenCodecError('E-1106', 'LECTK1_INVALID: total output value exceeds MAX_SUPPLY');
    outputs.push({ valueLem, accountId });
  }
  return outputs;
}

function checkFlags(flags: number): void {
  const allowed = LECTK1_FLAG_METADATA_MUTABLE | LECTK1_FLAG_OFFICIAL_TESTNET | LECTK1_FLAG_FREEZABLE;
  if ((flags & ~allowed) !== 0) throw new TokenCodecError('E-1103', `FLAGS_INVALID: reserved flag bits set (flags=0x${flags.toString(16)})`);
}
function checkDecimals(decimals: number): void {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 9) {
    throw new TokenCodecError('E-1103', `DECIMALS_RANGE: decimals ${decimals} outside [0, 9]`);
  }
}
function checkSupply(which: string, v: bigint): void {
  if (v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new TokenCodecError('E-1103', `SUPPLY_INVALID: ${which} ${v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
}
function checkAmount(v: bigint | undefined): bigint {
  if (v === undefined || v <= 0n || v > ASSET_MAX_SUPPLY_BASE) {
    throw new TokenCodecError('E-1103', `AMOUNT_INVALID: amount ${v === undefined ? 'missing' : v.toString()} outside (0, ${ASSET_MAX_SUPPLY_BASE.toString()}]`);
  }
  return v;
}

export function canonicalLectK1(tx: LectK1TxData): Uint8Array {
  const w = new ByteWriter();
  w.ascii(LECTK1_MAGIC);
  w.u8(TOKEN_TX_VERSION);
  w.u8(tx.op);
  w.u8(0);
  if (tx.chainIdHash.length !== 8) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: chain_id_hash must be 8 bytes');
  w.bytes(tx.chainIdHash);
  if (tx.genesisHash.length !== 32) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: genesis_hash must be 32 bytes');
  w.bytes(tx.genesisHash);
  w.u8(tx.networkId & 0xff);
  w.u64le(tx.expiryHeight);
  if (tx.signerPk.length !== 32) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: signer_pk must be 32 bytes');
  w.bytes(tx.signerPk);
  w.u64le(tx.nonce);

  const inputs = tx.inputs ?? [];
  const outputs = tx.outputs ?? [];
  switch (tx.op) {
    case LECTK1_OP_CREATE: {
      const nameBytes = utf8Encode(tx.name ?? '');
      const symbolBytes = utf8Encode(tx.symbol ?? '');
      const descBytes = utf8Encode(tx.description ?? '');
      if (nameBytes.length < 1 || nameBytes.length > 32) throw new TokenCodecError('E-1103', 'NAME_INVALID: name must be 1..32 bytes');
      if (symbolBytes.length < 2 || symbolBytes.length > 10) throw new TokenCodecError('E-1103', 'SYMBOL_INVALID: symbol must be 2..10 bytes');
      if (descBytes.length > 256) throw new TokenCodecError('E-1103', 'TEXT_INVALID: description must be ≤ 256 bytes');
      checkDecimals(tx.decimals ?? -1);
      checkSupply('initial_supply', tx.initialSupply ?? 0n);
      checkSupply('max_supply', tx.maxSupply ?? 0n);
      if ((tx.initialSupply ?? 0n) > (tx.maxSupply ?? 0n)) throw new TokenCodecError('E-1103', 'SUPPLY_INVALID: initial_supply > max_supply');
      const flags = tx.flags ?? 0;
      checkFlags(flags);
      const iconMime = tx.iconMimeCode ?? 0;
      const iconSha = tx.iconSha256 ?? new Uint8Array(32);
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      if (iconSha.length !== 32) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be 32 bytes');
      if (iconMime === 0 && !isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      const fee = tx.creationFeeLem ?? 0n;
      if (fee !== ASSET_CREATION_FEE_LEM) {
        throw new TokenCodecError('E-1103', `FEE_MISMATCH: creation_fee_lem ${fee.toString()} != ${ASSET_CREATION_FEE_LEM.toString()}`);
      }
      if (inputs.length < 1 || inputs.length > MAX_ASSET_OP_INPUTS) {
        throw new TokenCodecError('E-1103', `LECTK1_INVALID: CREATE inputs ${inputs.length} outside [1, ${MAX_ASSET_OP_INPUTS}]`);
      }
      if (outputs.length > MAX_ASSET_OP_OUTPUTS) {
        throw new TokenCodecError('E-1103', `LECTK1_INVALID: CREATE outputs ${outputs.length} > ${MAX_ASSET_OP_OUTPUTS}`);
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
      if (nameBytes.length < 1 || nameBytes.length > 32) throw new TokenCodecError('E-1103', 'NAME_INVALID: name must be 1..32 bytes');
      if (descBytes.length > 256) throw new TokenCodecError('E-1103', 'TEXT_INVALID: description must be ≤ 256 bytes');
      const iconMime = tx.iconMimeCode ?? 0;
      const iconSha = tx.iconSha256 ?? new Uint8Array(32);
      if (iconSha.length !== 32) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be 32 bytes');
      if (iconMime === 0 && !isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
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
      throw new TokenCodecError('E-1103', `LECTK1_INVALID: unknown op ${tx.op}`);
  }
  return w.toBytes();
}

export function lectK1SigHash(tx: LectK1TxData): Uint8Array {
  return sha256Sync(concatBytes([utf8Encode(lectK1OpDomain(tx.op)), canonicalLectK1(tx)]));
}

export function lectK1TxidFromCanonical(op: number, canonical: Uint8Array): Uint8Array {
  return sha256Sync(concatBytes([utf8Encode(TOKEN_TXID_DOMAIN), utf8Encode(lectK1OpDomain(op)), canonical]));
}

export function encodeLectK1Tx(tx: LectK1TxData): Uint8Array {
  const canonical = canonicalLectK1(tx);
  if (tx.signature.length !== 64) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: signature must be 64 bytes');
  const total = canonical.length + 64 + 4;
  if (total > LECTK1_MAX_TX_BYTES) {
    throw new TokenCodecError('E-1106', `PAYLOAD_TOO_LARGE: LECTK1 tx ${total} B exceeds ${LECTK1_MAX_TX_BYTES} B`);
  }
  const out = new Uint8Array(total);
  out.set(canonical, 0);
  out.set(tx.signature, canonical.length);
  new DataView(out.buffer).setUint32(total - 4, total, true);
  return out;
}

export function parseLectK1Tx(bytes: Uint8Array): ParsedLectK1Tx {
  if (!(bytes instanceof Uint8Array)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: tx must be bytes');
  if (bytes.length > LECTK1_MAX_TX_BYTES) {
    throw new TokenCodecError('E-1106', `PAYLOAD_TOO_LARGE: LECTK1 tx ${bytes.length} B exceeds ${LECTK1_MAX_TX_BYTES} B`);
  }
  const OVERHEAD = LECTK1_MAGIC_BYTES + 1 + 1 + 1 + 8 + 32 + 1 + 8 + 32 + 8 + 64 + 4;
  if (bytes.length < OVERHEAD) throw new TokenCodecError('E-1103', `LECTK1_INVALID: tx truncated (${bytes.length} B < ${OVERHEAD} B)`);
  for (let i = 0; i < LECTK1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECTK1_MAGIC.charCodeAt(i)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: bad magic (expected LECTK1)');
  }
  const r = new ByteReader(bytes, LECTK1_MAGIC_BYTES, 'LECTK1_INVALID');
  const version = r.u8('version');
  if (version !== TOKEN_TX_VERSION) throw new TokenCodecError('E-1103', `LECTK1_INVALID: unsupported version ${version}`);
  const op = r.u8('op');
  if (!LECTK1_OP_DOMAINS[op]) throw new TokenCodecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  const reserved = r.u8('reserved');
  if (reserved !== 0) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: reserved byte must be 0');
  const chainIdHash = r.bytes(8, 'chain_id_hash');
  const genesisHash = r.bytes(32, 'genesis_hash');
  const networkId = r.u8('network_id');
  if (networkId !== LECT1_NETWORK_ID) {
    throw new TokenCodecError('E-1103', `LECTK1_INVALID: network_id 0x${networkId.toString(16)} != expected testnet 0x${LECT1_NETWORK_ID.toString(16)}`);
  }
  const expiryHeight = r.u64le('expiry_height');
  if (expiryHeight > MAX_SAFE_BIGINT) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: expiry_height outside the safe integer range');
  const signerPk = r.bytes(32, 'signer_pk');
  if (isZero32(signerPk)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: signer_pk must not be zero');
  const nonce = r.u64le('nonce');

  const tx: ParsedLectK1Tx = {
    version,
    op,
    chainIdHash,
    genesisHash,
    networkId,
    expiryHeight,
    signerPk,
    signerPkh: publicAccountIdSync(signerPk),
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
      if (nameLen < 1 || nameLen > 32) throw new TokenCodecError('E-1103', `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, 'name'));
      const symLen = r.u8('symbol_len');
      if (symLen < 2 || symLen > 10) throw new TokenCodecError('E-1103', `SYMBOL_INVALID: symbol_len ${symLen} outside 2..10`);
      const symbol = validateAssetSymbolBytes(r.bytes(symLen, 'symbol'), true);
      const decimals = r.u8('decimals');
      checkDecimals(decimals);
      const initialSupply = r.u64le('initial_supply');
      const maxSupply = r.u64le('max_supply');
      checkSupply('initial_supply', initialSupply);
      checkSupply('max_supply', maxSupply);
      if (initialSupply > maxSupply) throw new TokenCodecError('E-1103', 'SUPPLY_INVALID: initial_supply > max_supply');
      const flags = r.u8('flags');
      checkFlags(flags);
      const iconMime = r.u8('icon_mime');
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      const iconSha = r.bytes(32, 'icon_sha256');
      if (iconMime === 0 && !isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      const descLen = r.u16le('description_len');
      if (descLen > 256) throw new TokenCodecError('E-1103', `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, 'description'));
      const creationFeeLem = r.u64le('creation_fee_lem');
      if (creationFeeLem !== ASSET_CREATION_FEE_LEM) {
        throw new TokenCodecError('E-1103', `FEE_MISMATCH: creation_fee_lem ${creationFeeLem.toString()} != ${ASSET_CREATION_FEE_LEM.toString()}`);
      }
      const inputs = readUtxoInputs(r, MAX_ASSET_OP_INPUTS, 'CREATE', seenOutpoints);
      if (inputs.length < 1) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: CREATE requires 1..8 inputs');
      const outputs = readUtxoOutputs(r, MAX_ASSET_OP_OUTPUTS, 'CREATE');
      Object.assign(tx, {
        name, symbol, decimals, initialSupply, maxSupply, flags, iconMimeCode: iconMime,
        iconSha256: isZero32(iconSha) ? null : iconSha, description, creationFeeLem, inputs, outputs,
      });
      break;
    }
    case LECTK1_OP_MINT: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const toAccount = r.bytes(20, 'to_account');
      if (isZero20(toAccount)) throw new TokenCodecError('E-1103', 'ACCOUNT_INVALID: to_account is zero');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_BURN: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, amount });
      break;
    }
    case LECTK1_OP_TRANSFER: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const toAccount = r.bytes(20, 'to_account');
      if (isZero20(toAccount)) throw new TokenCodecError('E-1103', 'ACCOUNT_INVALID: to_account is zero');
      const amount = checkAmount(r.u64le('amount'));
      Object.assign(tx, { assetId, toAccount, amount });
      break;
    }
    case LECTK1_OP_FREEZE:
    case LECTK1_OP_UNFREEZE: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const targetAccount = r.bytes(20, 'target_account');
      if (isZero20(targetAccount)) throw new TokenCodecError('E-1103', 'ACCOUNT_INVALID: target_account is zero');
      Object.assign(tx, { assetId, targetAccount });
      break;
    }
    case LECTK1_OP_UPDATE_METADATA: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const nameLen = r.u8('name_len');
      if (nameLen < 1 || nameLen > 32) throw new TokenCodecError('E-1103', `NAME_INVALID: name_len ${nameLen} outside 1..32`);
      const name = validateAssetNameBytes(r.bytes(nameLen, 'name'));
      const descLen = r.u16le('description_len');
      if (descLen > 256) throw new TokenCodecError('E-1103', `TEXT_INVALID: description_len ${descLen} > 256`);
      const description = validateAssetDescriptionBytes(r.bytes(descLen, 'description'));
      const iconMime = r.u8('icon_mime');
      if (iconMime !== 0 && iconMime !== 1 && iconMime !== 2) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_mime must be 0, 1 or 2');
      const iconSha = r.bytes(32, 'icon_sha256');
      if (iconMime === 0 && !isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be zero when icon_mime=0');
      if (iconMime !== 0 && isZero32(iconSha)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: icon_sha256 must be non-zero when icon_mime!=0');
      Object.assign(tx, { assetId, name, description, iconMimeCode: iconMime, iconSha256: isZero32(iconSha) ? null : iconSha });
      break;
    }
    case LECTK1_OP_LOCK_METADATA: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      Object.assign(tx, { assetId });
      break;
    }
    case LECTK1_OP_TRANSFER_OWNERSHIP: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const newOwnerPk = r.bytes(32, 'new_owner_pk');
      if (!isCanonicalEd25519Pubkey(newOwnerPk)) {
        throw new TokenCodecError('E-1103', 'PUBKEY_INVALID: new_owner_pk must be a canonical non-zero Ed25519 public key');
      }
      Object.assign(tx, { assetId, newOwnerPk });
      break;
    }
    case LECTK1_OP_RENOUNCE_AUTHORITY: {
      const assetId = r.bytes(32, 'asset_id');
      if (isZero32(assetId)) throw new TokenCodecError('E-1103', 'LECTK1_INVALID: asset_id must not be native LEC');
      const scope = r.u8('scope');
      if (scope < 1 || scope > 7) throw new TokenCodecError('E-1103', `RENOUNCE_SCOPE_INVALID: scope ${scope} outside 1..7`);
      Object.assign(tx, { assetId, scope });
      break;
    }
    default:
      throw new TokenCodecError('E-1103', `LECTK1_INVALID: unknown op ${op}`);
  }

  const canonicalEnd = bytes.length - 68;
  if (r.offset !== canonicalEnd) {
    throw new TokenCodecError(
      'E-1103',
      `LECTK1_INVALID: op body ends at ${r.offset} but canonical prefix must end at ${canonicalEnd} (trailing bytes rejected)`,
    );
  }
  const canonical = bytes.slice(0, canonicalEnd);
  const signature = bytes.slice(canonicalEnd, canonicalEnd + 64);
  const declared = new DataView(bytes.buffer, bytes.byteOffset + canonicalEnd + 64, 4).getUint32(0, true);
  if (declared !== bytes.length) {
    throw new TokenCodecError('E-1103', `LECTK1_INVALID: tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  tx.canonical = canonical;
  tx.signature = signature;
  tx.sigHash = sha256Sync(concatBytes([utf8Encode(lectK1OpDomain(op)), canonical]));
  tx.txid = lectK1TxidFromCanonical(op, canonical);
  tx.txidHex = toHexLower(tx.txid);
  return tx;
}

// ───────────────────────────── signing helpers ─────────────────────────────

function webCrypto(): Crypto {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new TokenCodecError('E-0611', 'WebCrypto is unavailable');
  return c;
}

export interface SignedLectK1 {
  bytes: Uint8Array;
  txid: Uint8Array;
  txidHex: string;
  canonical: Uint8Array;
  sigHash: Uint8Array;
  /** `asset_id` for CREATE (derived from creator pkh + own txid), else null. */
  assetId: string | null;
}

/**
 * Sign a `LECTK1` tx with the wallet's unlocked Ed25519 key and encode the final
 * wire bytes (`signature[64] || tx_len`). Local strict-check before returning.
 */
export async function signLectK1Tx(tx: LectK1TxData, keypair: PublicEd25519Keypair): Promise<SignedLectK1> {
  const canonical = canonicalLectK1(tx);
  const sigHash = sha256Sync(concatBytes([utf8Encode(lectK1OpDomain(tx.op)), canonical]));
  const sigBuf = await webCrypto().subtle.sign(
    { name: 'Ed25519' },
    keypair.privateKey,
    sigHash as unknown as BufferSource,
  );
  const signature = new Uint8Array(sigBuf);
  const strict = ed25519StrictCheck(keypair.publicKey, signature);
  if (!strict.ok) throw new TokenCodecError('E-0204', `local signature self-check failed: ${strict.reason ?? 'non-canonical'}`);
  const signedTx: LectK1TxData = { ...tx, signature };
  const bytes = encodeLectK1Tx(signedTx);
  const txid = lectK1TxidFromCanonical(tx.op, canonical);
  const assetId =
    tx.op === LECTK1_OP_CREATE ? toHexLower(deriveAssetId(keypair.accountId, txid)) : null;
  return { bytes, txid, txidHex: toHexLower(txid), canonical, sigHash, assetId };
}
