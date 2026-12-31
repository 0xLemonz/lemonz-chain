/**
 * Phase 8 Wave 2B — `LECT1`: browser-side public (transparent) LEC UTXO wire,
 * deterministic Ed25519 identity + transfer builder.
 *
 * Byte-for-byte compatibility with the live edge (`apps/cloud/src/lect1.ts`):
 *
 *   canonical_signed_bytes = genesis[32] || version(u8) || kind(u8) || network_id(u8) ||
 *       expiry_u64le || in_count(u8) || out_count(u8) ||
 *       (prev_txid[32] || prev_vout_u16le)×in || (value_u64le || account_id[20])×out
 *   signing_digest = SHA-256("LECT1_SIGN_V1\0" || canonical_signed_bytes)
 *   txid           = SHA-256("LECT1_TXID_V1\0" || canonical_signed_bytes)
 *   account_id     = SHA-256("LEC_TU_ED25519_V1" || ed25519_pk)[0..20]
 *
 * The public pool is explicitly **public**: every input outpoint, spender Ed25519
 * public key and output `(value_lem, account_id)` is visible on chain. Nothing here
 * fakes shielded privacy — the Groth16 path is Phase 8B.
 *
 * All amount math is strict `bigint` (zero floating point) and Ed25519 signatures
 * are produced with WebCrypto (`pkcs8` seed import, canonical RFC 8032 signatures).
 */
import { bech32mDecode, bech32mEncode } from './address';

// ───────────────────────────── Wire constants (mirror apps/cloud/src/types.ts) ─────────────────────────────

export const LECT1_MAGIC = 'LECT1';
export const LECT1_MAGIC_BYTES = 5;
export const LECT1_VERSION = 1;
export const LECT1_KIND_TRANSFER = 1;
export const LECT1_KIND_MINT = 2;
/**
 * Phase 9 Wave 2B — kind=3: `SHIELD` (public `tut…` UTXOs → private BN254 note).
 * Identical wire to `apps/cloud/src/lect1.ts`; signed with the separate
 * `LEC_SHIELD_V1\0` domain over inputs (incl. `spender_pk`), change outputs,
 * `cm_out`, `shield_value_lem` and `fee_lem` (0). On chain only `cm_out` +
 * `shield_value_lem` are published — `rho`/`rcm`/`owner_pk`/`nk` never leave the device.
 */
export const LECT1_KIND_SHIELD = 3;
/** Testnet transparent address network byte (`tut…` payload byte 1). Bound into every signature. */
export const LECT1_NETWORK_ID = 0x54;
export const LECT1_MAX_TX_BYTES = 8192;
export const LECT1_MAX_INPUTS = 8;
export const LECT1_MAX_OUTPUTS = 16;
export const LECT1_BASE_BYTES = 51;
export const LECT1_INPUT_BYTES = 130;
export const LECT1_OUTPUT_BYTES = 28;
export const LECT1_MINT_TAIL_BYTES = 104;
/** kind=3 tail: `cm_out[32] || shield_value_lem u64le[8]`. */
export const LECT1_SHIELD_TAIL_BYTES = 40;
/** Protocol constant for testnet v1 shield txs (still signed + inside the conservation law). */
export const LECT1_SHIELD_FEE_LEM = 0n;
/** Dedicated signature domain for kind=3 (`LEC_SHIELD_V1\0`, NUL-terminated, 14 B). */
export const LECT1_SHIELD_SIGHASH_DOMAIN = 'LEC_SHIELD_V1\0';
export const LECT1_MAX_SHIELD_OUTPUTS = 16;
/** Minimal kind=3 wire: base 51 + 1 input 130 + tail 40 + trailer 4 = 225 B. */
export const LECT1_MIN_SHIELD_BYTES = 51 + 130 + 40 + 4;
/** Stream-enforced body cap for `application/lecshield1` (413 E-1106 before any DO hop). */
export const LECT1_SHIELD_MAX_TX_BYTES = 4096;
/** Dedicated media type for `LECT1` v1 kind=3 (never JSON / octet-stream). */
export const LECSHIELD1_MEDIA_TYPE = 'application/lecshield1';
/** Reserved Stage-2 media type for `Unshield` (z→t) — fail-closed until circuit v2 ships. */
export const LECUNSHIELD1_MEDIA_TYPE = 'application/lecunshield1';
/** BN254 scalar-field modulus `q` (Fr) — `cm_out` must be canonical `0 < cm < q`. */
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const LECT1_TRAILER_BYTES = 4;
export const LECT1_ACCOUNT_ID_BYTES = 20;
export const LECT1_PUBKEY_BYTES = 32;
export const LECT1_SIG_BYTES = 64;
/** Hard per-output ceiling enforced by the live edge (`LECT1_MAX_VALUE_LEM` and `MAX_SAFE_INTEGER`). */
export const LECT1_MAX_VALUE_LEM = 10n ** 16n;
export const LECT1_MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
/** Effective per-output cap accepted by `parseLect1Tx` (`min(LECT1_MAX_VALUE_LEM, MAX_SAFE_INTEGER)`). */
export const LECT1_MAX_OUTPUT_LEM = LECT1_MAX_VALUE_LEM < LECT1_MAX_SAFE_BIGINT ? LECT1_MAX_VALUE_LEM : LECT1_MAX_SAFE_BIGINT;
export const MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;
/** 1 LEC = 10^8 lemoni (same unit as `apps/cloud/src/faucet.ts`). */
export const LECT1_LEM_PER_LEC = 100_000_000n;
export const LECT1_FAUCET_DRIP_LEM = 10n * LECT1_LEM_PER_LEC;
export const LECT1_ACCOUNT_DOMAIN = 'LEC_TU_ED25519_V1';
export const LECT1_SIGHASH_DOMAIN = 'LECT1_SIGN_V1\0';
export const LECT1_TXID_DOMAIN = 'LECT1_TXID_V1\0';
export const PUBLIC_UTXO_ROOT_DOMAIN = 'LEC_PUBLIC_UTXO_ROOT_V1\0';
/**
 * Domain tag for the deterministic Ed25519 seed derived from the wallet's BIP-39
 * phrase (never the raw phrase, never stored in localStorage).
 */
export const PUBLIC_ED25519_SEED_DOMAIN = 'LEC_TU_ED25519_SEED_V1\0';

/** Minimum transfer wire: base(51) + 1 input(130) + 1 output(28) + trailer(4). */
export const LECT1_MIN_TRANSFER_BYTES = LECT1_BASE_BYTES + LECT1_INPUT_BYTES + LECT1_OUTPUT_BYTES + LECT1_TRAILER_BYTES;

/** Transparent HRP ↔ network byte (mirrors `ADDRESS_HRP_NETWORK` in the edge faucet). */
export const PUBLIC_ADDRESS_HRP: Readonly<Record<number, string>> = {
  0x4c: 'tu',
  0x54: 'tut',
  0x44: 'tud',
  0x52: 'tur',
};
export const PUBLIC_ADDRESS_NETWORK_BY_HRP: Readonly<Record<string, number>> = {
  tu: 0x4c,
  tut: 0x54,
  tud: 0x44,
  tur: 0x52,
};

export class Lect1Error extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'Lect1Error';
  }
}

// ───────────────────────────── Byte helpers ─────────────────────────────

function concatBytes(parts: Uint8Array[]): Uint8Array {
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

function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Lect1Error('E-1103', 'invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function writeU64LE(buf: Uint8Array, off: number, v: bigint): void {
  if (v < 0n || v > 0xffff_ffff_ffff_ffffn) throw new Lect1Error('E-1103', 'u64 out of range');
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(off, Number(v & 0xffff_ffffn), true);
  dv.setUint32(off + 4, Number((v >> 32n) & 0xffff_ffffn), true);
}

function readU64LE(buf: Uint8Array, off: number): bigint {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const lo = BigInt(dv.getUint32(off, true));
  const hi = BigInt(dv.getUint32(off + 4, true));
  return lo | (hi << 32n);
}

function base64UrlDecode(input: string): Uint8Array {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const clean = input.replace(/=+$/, '');
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of clean) {
    const v = alphabet.indexOf(ch);
    if (v < 0) throw new Lect1Error('E-1103', 'invalid base64url string');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

function webCrypto(): Crypto {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new Lect1Error('E-0611', 'WebCrypto is unavailable');
  return c;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await webCrypto().subtle.digest('SHA-256', data as unknown as BufferSource);
  return new Uint8Array(digest);
}

function isZeroBytes(b: Uint8Array): boolean {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

// ───────────────────────────── Public Ed25519 identity ─────────────────────────────

/**
 * Deterministic Ed25519 keypair for the wallet's public (`tut…`) LEC account.
 * Derived from the BIP-39 phrase through a domain tag:
 *   ed25519_seed = SHA-256("LEC_TU_ED25519_SEED_V1\0" || phrase_utf8)
 * The seed is imported as PKCS#8 and zeroized; the CryptoKey stays in JS memory
 * only and is never persisted in plaintext (the phrase lives inside the encrypted
 * IndexedDB vault body).
 */
export interface PublicEd25519Keypair {
  publicKey: Uint8Array; // 32 B
  accountId: Uint8Array; // 20 B
  accountIdHex: string;
  privateKey: CryptoKey; // non-extractable? (extractable only during derivation)
}

/** DER prefix for a PKCS#8 Ed25519 private key (RFC 8410) — followed by the 32-byte seed. */
const ED25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/**
 * Derive the wallet's deterministic public Ed25519 keypair from the BIP-39 phrase
 * (string) or a 32-byte master seed (Uint8Array).
 */
export async function derivePublicEd25519KeypairFromSeed(material: string | Uint8Array): Promise<PublicEd25519Keypair> {
  let base: Uint8Array;
  if (typeof material === 'string') {
    const normalized = material.trim().toLowerCase().replace(/\s+/g, ' ');
    if (normalized.length === 0) throw new Lect1Error('E-0904', 'seed phrase is empty');
    base = utf8Encode(normalized);
  } else if (material instanceof Uint8Array) {
    if (material.length === 0) throw new Lect1Error('E-1103', 'seed material is empty');
    base = material;
  } else {
    throw new Lect1Error('E-1103', 'seed material must be a string or Uint8Array');
  }

  const seed = await sha256(concatBytes([utf8Encode(PUBLIC_ED25519_SEED_DOMAIN), base]));
  const pkcs8 = concatBytes([ED25519_PKCS8_PREFIX, seed]);
  try {
    const subtle = webCrypto().subtle;
    // Extractable ONLY long enough to read the JWK `x` (public key) field.
    const tempKey = await subtle.importKey('pkcs8', pkcs8 as unknown as BufferSource, { name: 'Ed25519' }, true, ['sign']);
    const jwk = (await subtle.exportKey('jwk', tempKey)) as JsonWebKey & { x?: string };
    if (!jwk?.x) throw new Lect1Error('E-1103', 'could not derive Ed25519 public key');
    const publicKey = base64UrlDecode(jwk.x);
    if (publicKey.length !== 32) throw new Lect1Error('E-1103', 'derived Ed25519 public key has the wrong length');
    // Re-import as non-extractable for signing (the private key material never leaves WebCrypto).
    const privateKey = await subtle.importKey('pkcs8', pkcs8 as unknown as BufferSource, { name: 'Ed25519' }, false, ['sign']);
    const accountId = await publicAccountId(publicKey);
    return { publicKey, accountId, accountIdHex: bytesToHex(accountId), privateKey };
  } catch (e) {
    if (e instanceof Lect1Error) throw e;
    throw new Lect1Error('E-0611', `Ed25519 key derivation failed: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    seed.fill(0);
    pkcs8.fill(0);
  }
}

/** `account_id = SHA-256("LEC_TU_ED25519_V1" || ed25519_pk)[0..20]`. */
export async function publicAccountId(publicKey: Uint8Array): Promise<Uint8Array> {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== LECT1_PUBKEY_BYTES) {
    throw new Lect1Error('E-1103', 'ed25519 public key must be exactly 32 bytes');
  }
  const digest = await sha256(concatBytes([utf8Encode(LECT1_ACCOUNT_DOMAIN), publicKey]));
  return digest.slice(0, LECT1_ACCOUNT_ID_BYTES);
}

export async function publicAccountIdHex(publicKey: Uint8Array): Promise<string> {
  return bytesToHex(await publicAccountId(publicKey));
}

// ───────────────────────────── Public `tut…` address encoding ─────────────────────────────

/** `bech32m(hrp, version=1 || network_id || account_id[20])` — matches the edge byte-for-byte. */
export function encodePublicAddress(accountId: Uint8Array, networkId: number = LECT1_NETWORK_ID): string {
  if (!(accountId instanceof Uint8Array) || accountId.length !== LECT1_ACCOUNT_ID_BYTES) {
    throw new Lect1Error('E-1103', 'account_id must be exactly 20 bytes');
  }
  const hrp = PUBLIC_ADDRESS_HRP[networkId];
  if (!hrp) throw new Lect1Error('E-1103', `unsupported transparent network id 0x${networkId.toString(16)}`);
  const payload = new Uint8Array(22);
  payload[0] = 1;
  payload[1] = networkId;
  payload.set(accountId, 2);
  return bech32mEncode(hrp, payload);
}

export type PublicAddressCheck =
  | { ok: true; address: string; hrp: string; networkId: number; accountId: Uint8Array; accountIdHex: string }
  | { ok: false; reason: string };

/**
 * Strict testnet transparent `tut…` address decode (version 1, network 0x54,
 * 22-byte payload = 20-byte Ed25519 account id). Shielded `zut…` or mainnet `tu…`
 * addresses are rejected with an actionable reason.
 */
export function decodePublicAddress(input: unknown, expectedNetworkId: number = LECT1_NETWORK_ID): PublicAddressCheck {
  if (typeof input !== 'string') return { ok: false, reason: 'address must be a string' };
  const s = input;
  if (s.length === 0) return { ok: false, reason: 'address is empty' };
  if (s.length > 4096) return { ok: false, reason: 'address is too long' };
  if (/[^!-~]/.test(s) || /\s/.test(s)) return { ok: false, reason: 'address contains invalid characters' };
  if (/[A-Z]/.test(s)) return { ok: false, reason: 'bech32m addresses must be lowercase' };
  const sep = s.lastIndexOf('1');
  if (sep <= 0 || sep + 7 > s.length) return { ok: false, reason: 'not a bech32m address' };
  const hrp = s.slice(0, sep);
  const net = PUBLIC_ADDRESS_NETWORK_BY_HRP[hrp];
  if (net === undefined) {
    if (hrp === 'zut' || hrp === 'zu' || hrp === 'zud' || hrp === 'zur') {
      return { ok: false, reason: 'shielded zu… address has no public account_id; use a transparent tut… address' };
    }
    return { ok: false, reason: 'unknown address prefix' };
  }
  if (net !== expectedNetworkId) {
    return { ok: false, reason: `address is for network 0x${net.toString(16)}, expected 0x${expectedNetworkId.toString(16)}` };
  }
  const dec = bech32mDecode(s);
  if ('error' in dec) return { ok: false, reason: dec.error === 'checksum' ? 'address checksum failed' : 'address payload is malformed' };
  if (dec.hrp !== hrp) return { ok: false, reason: 'address prefix mismatch' };
  const p = dec.payload;
  if (p.length < 2 || p[0] !== 1) return { ok: false, reason: 'unsupported address version' };
  if (p[1] !== net) return { ok: false, reason: 'address network byte does not match its prefix' };
  if (p.length !== 22) return { ok: false, reason: 'transparent address payload has the wrong length' };
  const accountId = p.slice(2, 22);
  if (isZeroBytes(accountId)) return { ok: false, reason: 'account_id must not be zero' };
  return { ok: true, address: s, hrp, networkId: net, accountId, accountIdHex: bytesToHex(accountId) };
}

/** Convert a JSON view amount (`number | string`) into a strict bigint; null on anything malformed. */
export function lemViewToBigInt(v: number | string | bigint | null | undefined): bigint | null {
  if (v === null || v === undefined) return null;
  if (typeof v === 'bigint') return v >= 0n ? v : null;
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || !Number.isInteger(v) || v < 0) return null;
    return BigInt(v);
  }
  if (typeof v === 'string' && /^\d+$/.test(v)) {
    try {
      return BigInt(v);
    } catch {
      return null;
    }
  }
  return null;
}

// ───────────────────────────── Strict BigInt amount parsing ─────────────────────────────

export type Lect1AmountParse =
  | { ok: true; lem: bigint }
  | { ok: false; reason: 'empty' | 'format' | 'precision' | 'zero' | 'overflow' };

/**
 * Parse a decimal LEC amount strictly into `lem` (bigint). Rejects signs (`-1`,
 * `+1`), zero, exponents, commas, whitespace inside, more than 8 decimals, and
 * anything above `maxLem` (default: the edge's per-output cap).
 */
export function parseLect1AmountLem(text: string, maxLem: bigint = LECT1_MAX_OUTPUT_LEM): Lect1AmountParse {
  if (typeof text !== 'string') return { ok: false, reason: 'format' };
  const s = text.trim();
  if (s.length === 0) return { ok: false, reason: 'empty' };
  if (!/^\d+(\.\d+)?$/.test(s)) return { ok: false, reason: 'format' };
  const parts = s.split('.');
  if (parts.length > 2) return { ok: false, reason: 'format' };
  const [wholePart = '', fracPart] = parts;
  if (wholePart.length === 0) return { ok: false, reason: 'format' };
  if (wholePart.length > 1 && wholePart.startsWith('0')) return { ok: false, reason: 'format' };
  if (fracPart !== undefined) {
    if (fracPart.length === 0) return { ok: false, reason: 'format' };
    if (fracPart.length > 8) return { ok: false, reason: 'precision' };
  }
  // Guard against pathologically long digit strings before BigInt work.
  if (wholePart.length > 40) return { ok: false, reason: 'overflow' };
  const whole = BigInt(wholePart);
  const frac = fracPart ? BigInt(fracPart.padEnd(8, '0')) : 0n;
  const lem = whole * LECT1_LEM_PER_LEC + frac;
  if (lem <= 0n) return { ok: false, reason: 'zero' };
  if (lem > maxLem) return { ok: false, reason: 'overflow' };
  return { ok: true, lem };
}

// ───────────────────────────── LECT1 tx shapes + codec ─────────────────────────────

export interface Lect1TxInput {
  prevTxid: Uint8Array; // 32
  prevVout: number; // u16
  spenderPk: Uint8Array; // 32
  signature: Uint8Array; // 64
}

export interface Lect1TxOutput {
  valueLem: bigint;
  accountId: Uint8Array; // 20
}

export interface Lect1Tx {
  version: number;
  kind: typeof LECT1_KIND_TRANSFER | typeof LECT1_KIND_MINT | typeof LECT1_KIND_SHIELD;
  genesisHash: Uint8Array; // 32
  networkId: number;
  expiryHeight: bigint;
  inputs: Lect1TxInput[];
  outputs: Lect1TxOutput[];
  mintNonce?: bigint;
  faucetPk?: Uint8Array;
  faucetSig?: Uint8Array;
  /** kind=3 only: canonical BN254 Fr, 32-byte LE, `0 < cm < q`. */
  cmOut?: Uint8Array;
  /** kind=3 only: amount entering the shielded pool (u64, `> 0`). */
  shieldValueLem?: bigint;
}

export function lect1WireLength(kind: number, inputsCount: number, outputsCount: number): number {
  return (
    LECT1_BASE_BYTES +
    inputsCount * LECT1_INPUT_BYTES +
    outputsCount * LECT1_OUTPUT_BYTES +
    (kind === LECT1_KIND_MINT ? LECT1_MINT_TAIL_BYTES : 0) +
    (kind === LECT1_KIND_SHIELD ? LECT1_SHIELD_TAIL_BYTES : 0) +
    LECT1_TRAILER_BYTES
  );
}

export function hasLect1Magic(bytes: Uint8Array): boolean {
  if (!(bytes instanceof Uint8Array) || bytes.length < LECT1_MAGIC_BYTES) return false;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

/** `canonical_signed_bytes` — exactly what the Ed25519 signature signs and the txid hashes. */
export function canonicalSignedBytes(tx: Lect1Tx): Uint8Array {
  const parts: Uint8Array[] = [];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.from([tx.version & 0xff, tx.kind & 0xff, tx.networkId & 0xff]));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.from([tx.inputs.length & 0xff, tx.outputs.length & 0xff]));
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, inp.prevVout, true);
    parts.push(vout);
  }
  for (const out of tx.outputs) {
    const val = new Uint8Array(8);
    writeU64LE(val, 0, out.valueLem);
    parts.push(val);
    parts.push(out.accountId);
  }
  if (tx.kind === LECT1_KIND_MINT) {
    const nonce = new Uint8Array(8);
    writeU64LE(nonce, 0, tx.mintNonce ?? 0n);
    parts.push(nonce);
  }
  if (tx.kind === LECT1_KIND_SHIELD) {
    if (!tx.cmOut || tx.cmOut.length !== 32) {
      throw new Lect1Error('E-1103', 'shield tx requires a 32-byte cm_out');
    }
    parts.push(tx.cmOut);
    const val = new Uint8Array(8);
    writeU64LE(val, 0, tx.shieldValueLem ?? 0n);
    parts.push(val);
  }
  return concatBytes(parts);
}

/**
 * Phase 9 Wave 2B (Bob #739, D-3) — dedicated kind-3 signing preimage:
 *   `"LEC_SHIELD_V1\0" || genesis_hash || network_id || expiry_height ||
 *    inputs_count || (prev_txid || prev_vout || spender_pk)×inputs ||
 *    outputs_count || (value_lem || account_id)×outputs ||
 *    cm_out[32] || shield_value_lem u64le || fee_lem u64le`
 * Byte-for-byte identical to `shieldV1Preimage` in `apps/cloud/src/lect1.ts`.
 */
export function shieldV1Preimage(tx: Lect1Tx): Uint8Array {
  if (tx.kind !== LECT1_KIND_SHIELD) {
    throw new Lect1Error('E-1103', 'shieldV1Preimage requires a kind=3 tx');
  }
  if (!tx.cmOut || tx.cmOut.length !== 32) {
    throw new Lect1Error('E-1103', 'shield tx requires a 32-byte cm_out');
  }
  const parts: Uint8Array[] = [utf8Encode(LECT1_SHIELD_SIGHASH_DOMAIN)];
  parts.push(tx.genesisHash);
  parts.push(Uint8Array.of(tx.networkId & 0xff));
  const expiry = new Uint8Array(8);
  writeU64LE(expiry, 0, tx.expiryHeight);
  parts.push(expiry);
  parts.push(Uint8Array.of(tx.inputs.length & 0xff));
  for (const inp of tx.inputs) {
    parts.push(inp.prevTxid);
    const vout = new Uint8Array(2);
    new DataView(vout.buffer).setUint16(0, inp.prevVout, true);
    parts.push(vout);
    parts.push(inp.spenderPk);
  }
  parts.push(Uint8Array.of(tx.outputs.length & 0xff));
  for (const o of tx.outputs) {
    const val = new Uint8Array(8);
    writeU64LE(val, 0, o.valueLem);
    parts.push(val);
    parts.push(o.accountId);
  }
  parts.push(tx.cmOut);
  const shieldVal = new Uint8Array(8);
  writeU64LE(shieldVal, 0, tx.shieldValueLem ?? 0n);
  parts.push(shieldVal);
  const fee = new Uint8Array(8);
  writeU64LE(fee, 0, LECT1_SHIELD_FEE_LEM);
  parts.push(fee);
  return concatBytes(parts);
}

/** `signing_digest = SHA-256("LECT1_SIGN_V1\0" || canonical_signed_bytes)` (kind 3: `LEC_SHIELD_V1`). */
export async function lect1SigHash(tx: Lect1Tx): Promise<Uint8Array> {
  if (tx.kind === LECT1_KIND_SHIELD) return sha256(shieldV1Preimage(tx));
  return sha256(concatBytes([utf8Encode(LECT1_SIGHASH_DOMAIN), canonicalSignedBytes(tx)]));
}

/** `txid = SHA-256("LECT1_TXID_V1\0" || canonical_signed_bytes)`. */
export async function lect1Txid(tx: Lect1Tx): Promise<Uint8Array> {
  return sha256(concatBytes([utf8Encode(LECT1_TXID_DOMAIN), canonicalSignedBytes(tx)]));
}

export async function lect1TxidHex(tx: Lect1Tx): Promise<string> {
  return bytesToHex(await lect1Txid(tx));
}

/** Canonical encode (round-trips through `parseLect1Tx`). */
export function encodeLect1Tx(tx: Lect1Tx): Uint8Array {
  const maxOut = tx.kind === LECT1_KIND_SHIELD ? LECT1_MAX_SHIELD_OUTPUTS : LECT1_MAX_OUTPUTS;
  if (tx.inputs.length > LECT1_MAX_INPUTS || tx.outputs.length > maxOut) {
    throw new Lect1Error('E-1103', 'input/output count out of range');
  }
  const total = lect1WireLength(tx.kind, tx.inputs.length, tx.outputs.length);
  if (total > LECT1_MAX_TX_BYTES) throw new Lect1Error('E-1106', `tx is ${total} B > ${LECT1_MAX_TX_BYTES} B`);
  if (!(tx.genesisHash instanceof Uint8Array) || tx.genesisHash.length !== 32) {
    throw new Lect1Error('E-1103', 'genesis_hash must be 32 bytes');
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) out[o++] = LECT1_MAGIC.charCodeAt(i);
  out[o++] = tx.version & 0xff;
  out[o++] = tx.kind & 0xff;
  out[o++] = 0; // reserved
  out.set(tx.genesisHash, o);
  o += 32;
  out[o++] = tx.networkId & 0xff;
  writeU64LE(out, o, tx.expiryHeight);
  o += 8;
  out[o++] = tx.inputs.length & 0xff;
  out[o++] = tx.outputs.length & 0xff;
  for (const inp of tx.inputs) {
    if (inp.prevTxid.length !== 32 || inp.spenderPk.length !== 32 || inp.signature.length !== 64) {
      throw new Lect1Error('E-1103', 'input field length mismatch (txid 32 / pk 32 / sig 64)');
    }
    if (inp.prevVout < 0 || inp.prevVout > 0xffff) throw new Lect1Error('E-1103', 'prev_vout out of u16 range');
    out.set(inp.prevTxid, o);
    o += 32;
    new DataView(out.buffer).setUint16(o, inp.prevVout, true);
    o += 2;
    out.set(inp.spenderPk, o);
    o += 32;
    out.set(inp.signature, o);
    o += 64;
  }
  for (const op of tx.outputs) {
    if (op.accountId.length !== 20) throw new Lect1Error('E-1103', 'account_id must be 20 bytes');
    writeU64LE(out, o, op.valueLem);
    o += 8;
    out.set(op.accountId, o);
    o += 20;
  }
  if (tx.kind === LECT1_KIND_MINT) {
    const pk = tx.faucetPk ?? new Uint8Array(32);
    const sig = tx.faucetSig ?? new Uint8Array(64);
    if (pk.length !== 32 || sig.length !== 64) throw new Lect1Error('E-1103', 'mint tail length mismatch (pk 32 / sig 64)');
    writeU64LE(out, o, tx.mintNonce ?? 0n);
    o += 8;
    out.set(pk, o);
    o += 32;
    out.set(sig, o);
    o += 64;
  }
  if (tx.kind === LECT1_KIND_SHIELD) {
    const cm = tx.cmOut;
    if (!cm || cm.length !== 32) throw new Lect1Error('E-1103', 'shield tx requires a 32-byte cm_out');
    out.set(cm, o);
    o += 32;
    writeU64LE(out, o, tx.shieldValueLem ?? 0n);
    o += 8;
  }
  new DataView(out.buffer).setUint32(o, total, true);
  o += 4;
  if (o !== total) throw new Lect1Error('E-1103', 'internal encoder length mismatch');
  return out;
}

/**
 * Structural parse + rule checks that need no chain state (mirrors the edge
 * `parseLect1Tx` byte-for-byte): magic, lengths, trailer, genesis/network,
 * kind shape, duplicate inputs, value bounds (bigint), conservation ceiling.
 */
export function parseLect1Tx(bytes: Uint8Array): Lect1Tx {
  if (!(bytes instanceof Uint8Array)) throw new Lect1Error('E-1103', 'tx must be bytes');
  if (bytes.length > LECT1_MAX_TX_BYTES) throw new Lect1Error('E-1106', `tx ${bytes.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
  if (bytes.length < LECT1_BASE_BYTES + LECT1_TRAILER_BYTES) {
    throw new Lect1Error('E-1103', `tx truncated (${bytes.length} B)`);
  }
  for (let i = 0; i < LECT1_MAGIC_BYTES; i++) {
    if (bytes[i] !== LECT1_MAGIC.charCodeAt(i)) throw new Lect1Error('E-1103', 'bad magic (expected LECT1)');
  }
  let o = LECT1_MAGIC_BYTES;
  const version = bytes[o++]!;
  const kindRaw = bytes[o++]!;
  const reserved = bytes[o++]!;
  if (version !== LECT1_VERSION) throw new Lect1Error('E-1103', `unsupported version ${version}`);
  if (kindRaw !== LECT1_KIND_TRANSFER && kindRaw !== LECT1_KIND_MINT && kindRaw !== LECT1_KIND_SHIELD) {
    throw new Lect1Error('E-1103', `unknown kind ${kindRaw}`);
  }
  const kind = kindRaw as Lect1Tx['kind'];
  if (reserved !== 0) throw new Lect1Error('E-1103', 'reserved byte must be 0');
  const genesisHash = bytes.slice(o, o + 32);
  o += 32;
  const networkId = bytes[o++]!;
  if (networkId !== LECT1_NETWORK_ID) {
    throw new Lect1Error('E-1103', `network_id 0x${networkId.toString(16)} != testnet 0x54`);
  }
  const expiryHeight = readU64LE(bytes, o);
  o += 8;
  if (expiryHeight > LECT1_MAX_SAFE_BIGINT) throw new Lect1Error('E-1103', 'expiry_height outside the safe integer range');
  const inputsCount = bytes[o++]!;
  const outputsCount = bytes[o++]!;
  if (kind === LECT1_KIND_MINT) {
    if (inputsCount !== 0) throw new Lect1Error('E-1103', 'mint must have 0 inputs');
    if (outputsCount !== 1) throw new Lect1Error('E-1103', 'mint must have exactly 1 output');
  } else if (kind === LECT1_KIND_SHIELD) {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) {
      throw new Lect1Error('E-1103', `shield inputs ${inputsCount} outside [1, ${LECT1_MAX_INPUTS}]`);
    }
    if (outputsCount > LECT1_MAX_SHIELD_OUTPUTS) {
      throw new Lect1Error('E-1103', `shield outputs ${outputsCount} > ${LECT1_MAX_SHIELD_OUTPUTS}`);
    }
  } else {
    if (inputsCount < 1 || inputsCount > LECT1_MAX_INPUTS) throw new Lect1Error('E-1103', 'transfer inputs out of range');
    if (outputsCount < 1 || outputsCount > LECT1_MAX_OUTPUTS) throw new Lect1Error('E-1103', 'transfer outputs out of range');
  }
  const expectedLen = lect1WireLength(kind, inputsCount, outputsCount);
  if (bytes.length !== expectedLen) {
    throw new Lect1Error('E-1103', `wire length ${bytes.length} != expected ${expectedLen} (trailing bytes rejected)`);
  }
  const inputs: Lect1TxInput[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < inputsCount; i++) {
    const prevTxid = bytes.slice(o, o + 32);
    o += 32;
    const prevVout = new DataView(bytes.buffer, bytes.byteOffset + o, 2).getUint16(0, true);
    o += 2;
    const spenderPk = bytes.slice(o, o + 32);
    o += 32;
    const signature = bytes.slice(o, o + 64);
    o += 64;
    const key = `${bytesToHex(prevTxid)}:${prevVout}`;
    if (seen.has(key)) throw new Lect1Error('E-1103', `duplicate input outpoint ${key}`);
    seen.add(key);
    if (isZeroBytes(spenderPk)) throw new Lect1Error('E-1103', 'spender_pk must not be zero');
    inputs.push({ prevTxid, prevVout, spenderPk, signature });
  }
  const outputs: Lect1TxOutput[] = [];
  let outSum = 0n;
  for (let i = 0; i < outputsCount; i++) {
    const valueLem = readU64LE(bytes, o);
    o += 8;
    const accountId = bytes.slice(o, o + 20);
    o += 20;
    if (valueLem <= 0n) throw new Lect1Error('E-1103', `output ${i} value_lem must be > 0`);
    if (valueLem > LECT1_MAX_VALUE_LEM || valueLem > LECT1_MAX_SAFE_BIGINT) {
      throw new Lect1Error('E-1103', `output ${i} value_lem exceeds the allowed cap`);
    }
    if (isZeroBytes(accountId)) throw new Lect1Error('E-1103', `output ${i} account_id is zero`);
    outSum += valueLem;
    if (outSum > MAX_SUPPLY_LEM) throw new Lect1Error('E-1106', 'total output value exceeds MAX_SUPPLY');
    outputs.push({ valueLem, accountId });
  }
  let mintNonce: bigint | undefined;
  let faucetPk: Uint8Array | undefined;
  let faucetSig: Uint8Array | undefined;
  let cmOut: Uint8Array | undefined;
  let shieldValueLem: bigint | undefined;
  if (kind === LECT1_KIND_MINT) {
    mintNonce = readU64LE(bytes, o);
    o += 8;
    faucetPk = bytes.slice(o, o + 32);
    o += 32;
    faucetSig = bytes.slice(o, o + 64);
    o += 64;
    if (isZeroBytes(faucetPk)) throw new Lect1Error('E-1103', 'faucet_pk must not be zero');
    if (outputs[0]!.valueLem !== LECT1_FAUCET_DRIP_LEM) {
      throw new Lect1Error('E-1103', `mint value_lem ${outputs[0]!.valueLem} != FAUCET_DRIP_LEM ${LECT1_FAUCET_DRIP_LEM}`);
    }
  }
  if (kind === LECT1_KIND_SHIELD) {
    cmOut = bytes.slice(o, o + 32);
    o += 32;
    // Canonical BN254 Fr: 32-byte little-endian, strictly `0 < cm < q` (mirrors the edge).
    const cmFr = leBytesToBigInt(cmOut);
    if (cmFr <= 0n || cmFr >= BN254_FR_MODULUS) {
      throw new Lect1Error('E-1103', 'shield cm_out must be a canonical 0 < cm < q');
    }
    shieldValueLem = readU64LE(bytes, o);
    o += 8;
    if (shieldValueLem <= 0n) throw new Lect1Error('E-1103', 'shield_value_lem must be > 0');
    if (shieldValueLem > LECT1_MAX_VALUE_LEM || shieldValueLem > LECT1_MAX_SAFE_BIGINT) {
      throw new Lect1Error('E-1103', 'shield_value_lem exceeds the allowed cap');
    }
    if (outSum + shieldValueLem > MAX_SUPPLY_LEM) {
      throw new Lect1Error('E-1106', 'total output value + shield_value exceeds MAX_SUPPLY');
    }
  }
  const declared = new DataView(bytes.buffer, bytes.byteOffset + o, 4).getUint32(0, true);
  o += 4;
  if (declared !== bytes.length || o !== bytes.length) {
    throw new Lect1Error('E-1103', `tx_len trailer ${declared} != byte length ${bytes.length}`);
  }
  return { version, kind, genesisHash, networkId, expiryHeight, inputs, outputs, mintNonce, faucetPk, faucetSig, cmOut, shieldValueLem };
}

// ───────────────────────────── Ed25519 verify (strict RFC 8032) ─────────────────────────────

const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED25519_P = (1n << 255n) - 19n;

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

export function ed25519StrictCheck(pubkey: Uint8Array, sig: Uint8Array): { ok: boolean; reason?: string } {
  if (!(pubkey instanceof Uint8Array) || pubkey.length !== 32) return { ok: false, reason: 'pubkey must be exactly 32 bytes' };
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return { ok: false, reason: 'signature must be exactly 64 bytes' };
  const s = leBytesToBigInt(sig.subarray(32, 64));
  if (s >= ED25519_L) return { ok: false, reason: 'non-canonical signature: S >= L' };
  const rEnc = sig.slice(0, 32);
  rEnc[31] = rEnc[31]! & 0x7f;
  if (leBytesToBigInt(rEnc) >= ED25519_P) return { ok: false, reason: 'non-canonical signature: R encoding >= p' };
  const pkEnc = pubkey.slice();
  pkEnc[31] = pkEnc[31]! & 0x7f;
  if (leBytesToBigInt(pkEnc) >= ED25519_P) return { ok: false, reason: 'non-canonical public key encoding >= p' };
  return { ok: true };
}

export async function verifyEd25519(pubkey: Uint8Array, sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
  if (!ed25519StrictCheck(pubkey, sig).ok) return false;
  try {
    const key = await webCrypto().subtle.importKey('raw', pubkey as unknown as BufferSource, { name: 'Ed25519' }, false, ['verify']);
    return await webCrypto().subtle.verify(
      { name: 'Ed25519' },
      key,
      sig as unknown as BufferSource,
      msg as unknown as BufferSource,
    );
  } catch {
    return false;
  }
}

/** Verify every input signature of a LECT1 transfer against its `spender_pk`. */
export async function verifyLect1Signatures(tx: Lect1Tx): Promise<{ ok: boolean; reason?: string; failedIndex?: number }> {
  const msg = await lect1SigHash(tx);
  if (tx.kind === LECT1_KIND_MINT) {
    if (!tx.faucetPk || !tx.faucetSig) return { ok: false, reason: 'mint missing faucet signature' };
    const ok = await verifyEd25519(tx.faucetPk, tx.faucetSig, msg);
    return ok ? { ok: true } : { ok: false, reason: 'mint faucet signature invalid' };
  }
  for (let i = 0; i < tx.inputs.length; i++) {
    const inp = tx.inputs[i]!;
    const ok = await verifyEd25519(inp.spenderPk, inp.signature, msg);
    if (!ok) return { ok: false, reason: `input ${i} Ed25519 signature invalid`, failedIndex: i };
  }
  return { ok: true };
}

// ───────────────────────────── Coin selection + transfer builder ─────────────────────────────

export interface Lect1SpendableUtxo {
  txid: string; // 64-char hex
  vout: number;
  valueLem: bigint;
}

export type Lect1PlanResult =
  | {
      ok: true;
      selected: Lect1SpendableUtxo[];
      totalInLem: bigint;
      changeLem: bigint;
      feeLem: 0n;
    }
  | { ok: false; reason: 'invalid_amount' | 'insufficient' | 'too_many_inputs' };

/**
 * Deterministic coin selection (largest-first, fee = 0 on testnet v1).
 * The change output goes back to the sender's own public account.
 */
export function planLect1Transfer(params: {
  utxos: readonly Lect1SpendableUtxo[];
  amountLem: bigint;
  maxInputs?: number;
}): Lect1PlanResult {
  const maxInputs = params.maxInputs ?? LECT1_MAX_INPUTS;
  const amount = params.amountLem;
  if (amount <= 0n || amount > LECT1_MAX_OUTPUT_LEM) return { ok: false, reason: 'invalid_amount' };
  const usable = params.utxos
    .filter((u) => u.valueLem > 0n && /^[0-9a-fA-F]{64}$/.test(u.txid) && Number.isInteger(u.vout) && u.vout >= 0 && u.vout <= 0xffff)
    .slice()
    .sort((a, b) => {
      if (a.valueLem !== b.valueLem) return a.valueLem > b.valueLem ? -1 : 1;
      if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
      return a.vout - b.vout;
    });
  const selected: Lect1SpendableUtxo[] = [];
  let totalInLem = 0n;
  for (const u of usable) {
    if (selected.length >= maxInputs) break;
    selected.push(u);
    totalInLem += u.valueLem;
    if (totalInLem >= amount) break;
  }
  if (totalInLem < amount) {
    const remaining = usable.length > selected.length;
    return { ok: false, reason: selected.length >= maxInputs && remaining ? 'too_many_inputs' : 'insufficient' };
  }
  if (totalInLem > MAX_SUPPLY_LEM) return { ok: false, reason: 'insufficient' };
  const changeLem = totalInLem - amount;
  return { ok: true, selected, totalInLem, changeLem, feeLem: 0n };
}

export interface BuildLect1TransferParams {
  genesisHash: string | Uint8Array;
  keypair: PublicEd25519Keypair;
  recipientAccountId: Uint8Array; // 20
  utxos: readonly Lect1SpendableUtxo[];
  amountLem: bigint;
  senderAccountId?: Uint8Array; // defaults to keypair.accountId
  networkId?: number; // default LECT1_NETWORK_ID (0x54)
  expiryHeight?: bigint; // default 0n (no expiry)
}

export interface BuiltLect1Transfer {
  tx: Lect1Tx;
  bytes: Uint8Array;
  txid: string;
  inputs: Lect1SpendableUtxo[];
  totalInLem: bigint;
  totalOutLem: bigint;
  changeLem: bigint;
  feeLem: 0n;
  outputsCount: number;
}

/**
 * Build, sign (WebCrypto Ed25519) and locally verify a LECT1 transfer.
 * Outputs: recipient amount first, then change back to the sender (if > 0).
 * Fee is 0 (testnet v1). All arithmetic is BigInt.
 */
export async function buildAndSignTransferTx(params: BuildLect1TransferParams): Promise<BuiltLect1Transfer> {
  const genesis = typeof params.genesisHash === 'string' ? hexToBytes(params.genesisHash) : params.genesisHash;
  if (!(genesis instanceof Uint8Array) || genesis.length !== 32) {
    throw new Lect1Error('E-1103', 'genesis_hash must be 32 bytes');
  }
  const netId = params.networkId ?? LECT1_NETWORK_ID;
  if (netId !== LECT1_NETWORK_ID) {
    throw new Lect1Error('E-1103', `LECT1 public transfers are testnet-only (network_id 0x54, got 0x${netId.toString(16)})`);
  }
  const recipient = params.recipientAccountId;
  if (!(recipient instanceof Uint8Array) || recipient.length !== 20 || isZeroBytes(recipient)) {
    throw new Lect1Error('E-1103', 'recipient account_id must be 20 non-zero bytes');
  }
  const sender = params.senderAccountId ?? params.keypair.accountId;
  if (!(sender instanceof Uint8Array) || sender.length !== 20 || isZeroBytes(sender)) {
    throw new Lect1Error('E-1103', 'sender account_id must be 20 non-zero bytes');
  }
  const amountLem = params.amountLem;
  if (typeof amountLem !== 'bigint' || amountLem <= 0n || amountLem > LECT1_MAX_OUTPUT_LEM) {
    throw new Lect1Error('E-1103', `amount_lem must be 1..${LECT1_MAX_OUTPUT_LEM} lem`);
  }
  const plan = planLect1Transfer({ utxos: params.utxos, amountLem, maxInputs: LECT1_MAX_INPUTS });
  if (!plan.ok) {
    const code = plan.reason === 'insufficient' || plan.reason === 'too_many_inputs' ? 'E-0102' : 'E-1103';
    const msg =
      plan.reason === 'too_many_inputs'
        ? `insufficient funds within ${LECT1_MAX_INPUTS} inputs (largest-first coin selection)`
        : plan.reason === 'insufficient'
          ? 'insufficient spendable public UTXOs for this amount'
          : 'invalid transfer amount';
    throw new Lect1Error(code, msg);
  }
  const outputs: Lect1TxOutput[] = [{ valueLem: amountLem, accountId: new Uint8Array(recipient) }];
  if (plan.changeLem > 0n) {
    if (plan.changeLem > LECT1_MAX_OUTPUT_LEM) throw new Lect1Error('E-1103', 'change output exceeds the per-output cap');
    outputs.push({ valueLem: plan.changeLem, accountId: new Uint8Array(sender) });
  }
  if (outputs.length > LECT1_MAX_OUTPUTS) throw new Lect1Error('E-1103', 'too many outputs');

  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_TRANSFER,
    genesisHash: new Uint8Array(genesis),
    networkId: netId,
    expiryHeight: params.expiryHeight ?? 0n,
    inputs: plan.selected.map((u) => ({
      prevTxid: hexToBytes(u.txid),
      prevVout: u.vout,
      spenderPk: new Uint8Array(params.keypair.publicKey),
      signature: new Uint8Array(64),
    })),
    outputs,
  };

  const digest = await lect1SigHash(tx);
  const sigBuf = await webCrypto().subtle.sign({ name: 'Ed25519' }, params.keypair.privateKey, digest as unknown as BufferSource);
  const signature = new Uint8Array(sigBuf);
  if (signature.length !== 64) throw new Lect1Error('E-0611', 'Ed25519 signer returned an unexpected signature length');
  for (const inp of tx.inputs) inp.signature = new Uint8Array(signature);

  // Local self-verification before anything leaves the device.
  const verified = await verifyLect1Signatures(tx);
  if (!verified.ok) throw new Lect1Error('E-0204', `local signature self-check failed: ${verified.reason ?? 'invalid'}`);

  const bytes = encodeLect1Tx(tx);
  if (bytes.length > LECT1_MAX_TX_BYTES) throw new Lect1Error('E-1106', `tx ${bytes.length} B exceeds ${LECT1_MAX_TX_BYTES} B`);
  const txid = bytesToHex(await lect1Txid(tx));
  return {
    tx,
    bytes,
    txid,
    inputs: plan.selected,
    totalInLem: plan.totalInLem,
    totalOutLem: amountLem + plan.changeLem,
    changeLem: plan.changeLem,
    feeLem: 0n,
    outputsCount: outputs.length,
  };
}

// ───────────────────────────── Phase 9 Wave 2B — Shield (Public → Private) builder ─────────────────────────────

/** True when `hex` is a 64-char lowercase little-endian BN254 Fr with `0 < v < q`. */
export function isCanonicalNonZeroFrHex(hex: string): boolean {
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/.test(hex)) return false;
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  return v > 0n && v < BN254_FR_MODULUS;
}

export interface BuildLect1ShieldParams {
  genesisHash: string | Uint8Array;
  keypair: PublicEd25519Keypair;
  /** Real spendable public `tut…` UTXOs (from `GET /v1/public/account`). */
  utxos: readonly Lect1SpendableUtxo[];
  /** Amount entering the shielded pool (`shield_value_lem`, > 0). */
  amountLem: bigint;
  /** Client-computed note commitment: 32-byte LE canonical Fr hex (`0 < cm < q`). */
  cmHex: string;
  /** Change goes back to the wallet's own public account (defaults to `keypair.accountId`). */
  changeAccountId?: Uint8Array;
  networkId?: number; // default LECT1_NETWORK_ID (0x54)
  expiryHeight?: bigint; // default 0n (no expiry)
}

export interface BuiltLect1Shield {
  tx: Lect1Tx;
  bytes: Uint8Array;
  txid: string;
  inputs: Lect1SpendableUtxo[];
  totalInLem: bigint;
  shieldValueLem: bigint;
  /** Public change output back to self (0 when the whole input is shielded). */
  changeLem: bigint;
  feeLem: 0n;
  /** 0 (full shield) or 1 (change back to self). */
  outputsCount: number;
}

export interface Lect1ShieldTxParts {
  genesisHash: string | Uint8Array;
  keypair: PublicEd25519Keypair;
  /** Explicit inputs in wire order (1..8). */
  inputs: readonly Lect1SpendableUtxo[];
  /** Change outputs back to public (0..16; 0 = full shield). */
  outputs: readonly Lect1TxOutput[];
  /** Client-computed note commitment: 32-byte LE canonical Fr hex (`0 < cm < q`). */
  cmHex: string;
  /** Amount entering the shielded pool (`shield_value_lem`, > 0). */
  shieldValueLem: bigint;
  networkId?: number; // default LECT1_NETWORK_ID (0x54)
  expiryHeight?: bigint; // default 0n (no expiry)
}

export interface SignedLect1Shield {
  tx: Lect1Tx;
  bytes: Uint8Array;
  txid: string;
}

/**
 * Assemble, sign (WebCrypto Ed25519 over `LEC_SHIELD_V1\0`), strict-low-S check,
 * self-verify and canonically encode an explicit `LECT1` v1 kind=3 SHIELD tx.
 * Byte-for-byte identical to `apps/cloud/src/lect1.ts` (`encodeLect1Tx` / `shieldV1Preimage`).
 */
export async function signLect1ShieldTx(parts: Lect1ShieldTxParts): Promise<SignedLect1Shield> {
  const genesis = typeof parts.genesisHash === 'string' ? hexToBytes(parts.genesisHash) : parts.genesisHash;
  if (!(genesis instanceof Uint8Array) || genesis.length !== 32) {
    throw new Lect1Error('E-1103', 'genesis_hash must be 32 bytes');
  }
  const netId = parts.networkId ?? LECT1_NETWORK_ID;
  if (netId !== LECT1_NETWORK_ID) {
    throw new Lect1Error('E-1103', `LECT1 shield is testnet-only (network_id 0x54, got 0x${netId.toString(16)})`);
  }
  if (parts.inputs.length < 1 || parts.inputs.length > LECT1_MAX_INPUTS) {
    throw new Lect1Error('E-1103', `shield inputs ${parts.inputs.length} outside [1, ${LECT1_MAX_INPUTS}]`);
  }
  if (parts.outputs.length > LECT1_MAX_SHIELD_OUTPUTS) {
    throw new Lect1Error('E-1103', `shield outputs ${parts.outputs.length} > ${LECT1_MAX_SHIELD_OUTPUTS}`);
  }
  const shieldValueLem = parts.shieldValueLem;
  if (typeof shieldValueLem !== 'bigint' || shieldValueLem <= 0n || shieldValueLem > LECT1_MAX_OUTPUT_LEM) {
    throw new Lect1Error('E-1103', `shield amount_lem must be 1..${LECT1_MAX_OUTPUT_LEM} lem`);
  }
  const cmHex = typeof parts.cmHex === 'string' ? parts.cmHex.toLowerCase() : '';
  if (!isCanonicalNonZeroFrHex(cmHex)) {
    throw new Lect1Error('E-1103', 'cm_hex must be a 64-hex canonical non-zero BN254 Fr');
  }
  let inSum = 0n;
  for (const u of parts.inputs) inSum += u.valueLem;
  let outSum = 0n;
  for (const o of parts.outputs) {
    if (o.valueLem <= 0n || o.valueLem > LECT1_MAX_OUTPUT_LEM) throw new Lect1Error('E-1103', 'change output value out of range');
    if (!(o.accountId instanceof Uint8Array) || o.accountId.length !== 20 || isZeroBytes(o.accountId)) {
      throw new Lect1Error('E-1103', 'change output account_id must be 20 non-zero bytes');
    }
    outSum += o.valueLem;
  }
  if (inSum !== outSum + shieldValueLem + LECT1_SHIELD_FEE_LEM) {
    throw new Lect1Error('E-1103', `VALUE_CONSERVATION: Σin ${inSum} != Σchange ${outSum} + shield ${shieldValueLem} + fee 0`);
  }

  const tx: Lect1Tx = {
    version: LECT1_VERSION,
    kind: LECT1_KIND_SHIELD,
    genesisHash: new Uint8Array(genesis),
    networkId: netId,
    expiryHeight: parts.expiryHeight ?? 0n,
    inputs: parts.inputs.map((u) => ({
      prevTxid: hexToBytes(u.txid),
      prevVout: u.vout,
      spenderPk: new Uint8Array(parts.keypair.publicKey),
      signature: new Uint8Array(64),
    })),
    outputs: parts.outputs.map((o) => ({ valueLem: o.valueLem, accountId: new Uint8Array(o.accountId) })),
    cmOut: hexToBytes(cmHex),
    shieldValueLem,
  };

  const digest = await lect1SigHash(tx); // kind=3 ⇒ SHA-256(shieldV1Preimage(tx))
  const sigBuf = await webCrypto().subtle.sign({ name: 'Ed25519' }, parts.keypair.privateKey, digest as unknown as BufferSource);
  const signature = new Uint8Array(sigBuf);
  if (signature.length !== 64) throw new Lect1Error('E-0611', 'Ed25519 signer returned an unexpected signature length');
  // Strict RFC 8032 low-S check on our own signature before it leaves the device.
  const strict = ed25519StrictCheck(parts.keypair.publicKey, signature);
  if (!strict.ok) throw new Lect1Error('E-0204', `local Ed25519 strict check failed: ${strict.reason ?? 'invalid'}`);
  for (const inp of tx.inputs) inp.signature = new Uint8Array(signature);

  // Local self-verification before anything leaves the device.
  const verified = await verifyLect1Signatures(tx);
  if (!verified.ok) throw new Lect1Error('E-0204', `local signature self-check failed: ${verified.reason ?? 'invalid'}`);

  const bytes = encodeLect1Tx(tx);
  if (bytes.length > LECT1_SHIELD_MAX_TX_BYTES) {
    throw new Lect1Error('E-1106', `shield tx ${bytes.length} B exceeds ${LECT1_SHIELD_MAX_TX_BYTES} B`);
  }
  const txid = bytesToHex(await lect1Txid(tx));
  return { tx, bytes, txid };
}

/**
 * Build, sign (WebCrypto Ed25519 over `LEC_SHIELD_V1\0`) and locally verify a
 * `LECT1` v1 `kind=3` SHIELD transaction via largest-first coin selection.
 *
 * Wire rule (mirrors `apps/cloud/src/lect1.ts` bit-for-bit):
 *   inputs 1..8, change outputs 0..16, `0 < cm < q`, `shield_value_lem > 0`,
 *   `fee = 0`, `Σin == Σout_change + shield_value_lem`.
 * The tx only carries `cm_out` + `shield_value_lem` — never `rho`/`rcm`/`owner_pk`/`nk`.
 */
export async function buildAndSignShieldTx(params: BuildLect1ShieldParams): Promise<BuiltLect1Shield> {
  const netId = params.networkId ?? LECT1_NETWORK_ID;
  if (netId !== LECT1_NETWORK_ID) {
    throw new Lect1Error('E-1103', `LECT1 shield is testnet-only (network_id 0x54, got 0x${netId.toString(16)})`);
  }
  const sender = params.changeAccountId ?? params.keypair.accountId;
  if (!(sender instanceof Uint8Array) || sender.length !== 20 || isZeroBytes(sender)) {
    throw new Lect1Error('E-1103', 'change account_id must be 20 non-zero bytes');
  }
  const amountLem = params.amountLem;
  if (typeof amountLem !== 'bigint' || amountLem <= 0n || amountLem > LECT1_MAX_OUTPUT_LEM) {
    throw new Lect1Error('E-1103', `shield amount_lem must be 1..${LECT1_MAX_OUTPUT_LEM} lem`);
  }
  const cmHex = typeof params.cmHex === 'string' ? params.cmHex.toLowerCase() : '';
  if (!isCanonicalNonZeroFrHex(cmHex)) {
    throw new Lect1Error('E-1103', 'cm_hex must be a 64-hex canonical non-zero BN254 Fr');
  }
  const plan = planLect1Transfer({ utxos: params.utxos, amountLem, maxInputs: LECT1_MAX_INPUTS });
  if (!plan.ok) {
    const code = plan.reason === 'insufficient' || plan.reason === 'too_many_inputs' ? 'E-0102' : 'E-1103';
    const msg =
      plan.reason === 'too_many_inputs'
        ? `insufficient funds within ${LECT1_MAX_INPUTS} inputs (largest-first coin selection)`
        : plan.reason === 'insufficient'
          ? 'insufficient spendable public UTXOs for this shield amount'
          : 'invalid shield amount';
    throw new Lect1Error(code, msg);
  }
  // Change output back to the sender's own public account (0 outputs = full shield).
  const outputs: Lect1TxOutput[] = [];
  if (plan.changeLem > 0n) {
    if (plan.changeLem > LECT1_MAX_OUTPUT_LEM) throw new Lect1Error('E-1103', 'change output exceeds the per-output cap');
    outputs.push({ valueLem: plan.changeLem, accountId: new Uint8Array(sender) });
  }
  const signed = await signLect1ShieldTx({
    genesisHash: params.genesisHash,
    keypair: params.keypair,
    inputs: plan.selected,
    outputs,
    cmHex,
    shieldValueLem: amountLem,
    networkId: netId,
    expiryHeight: params.expiryHeight,
  });
  return {
    tx: signed.tx,
    bytes: signed.bytes,
    txid: signed.txid,
    inputs: plan.selected,
    totalInLem: plan.totalInLem,
    shieldValueLem: amountLem,
    changeLem: plan.changeLem,
    feeLem: 0n,
    outputsCount: outputs.length,
  };
}
