/**
 * Phase 8B Wave 7C-4 — deterministic BN254 shielded identity + note helpers for
 * the browser wallet (byte-for-byte identical to `crates/lec-shielded-prover-wasm/src/keys.rs`):
 *
 *   seed     = SHA-256("LEC_SHIELDED_BN254_SEED_V1\0" || phrase_utf8)
 *   okm      = HKDF-SHA256(ikm = seed, salt = none, info = "LEC_SHIELDED_BN254_KEYS_V1" || account_u32 LE)
 *   nsk      = Fr::from_le_bytes_mod_order(okm[0..32])
 *   nk       = Poseidon1(Ivk, [nsk, 0])
 *   owner_pk = Poseidon1(Ivk, [nk,  1])
 *   cm       = Poseidon1(Cm,  [value_lem, owner_pk, rho, rcm])
 *
 * ⚠️ Off-circuit testnet convention (single-party testnet setup): the v1 circuit
 * does not bind `owner_pk ↔ nk`. Nothing here is mainnet-grade; no secret ever
 * leaves the device.
 */
import {
  BN254_FR_MODULUS,
  bytesToHex,
  frToLeHex,
  hashCm,
  hashIvk,
  leBytesToBigInt,
  leHexToFrCanonical,
} from './shielded-poseidon';

/** Domain separating the shielded seed from the transparent Ed25519 seed. */
export const SHIELDED_SEED_DOMAIN = 'LEC_SHIELDED_BN254_SEED_V1\0';
/** HKDF info label (mirrors `SHIELDED_KEYS_INFO_LABEL` in keys.rs). */
export const SHIELDED_KEYS_INFO_LABEL = 'LEC_SHIELDED_BN254_KEYS_V1';
/** Fixed testnet shielded faucet drip: 10 LEC = 1,000,000,000 lemoni. */
export const SHIELDED_FAUCET_DRIP_LEM = 1_000_000_000n;
/** Honest public label carried by `POST /v1/faucet/shielded` (fallback). */
export const SHIELDED_MINT_LABEL = 'Public Mint → Private Spend (testnet only)';
/** 1 LEC = 10^8 lemoni. */
export const LEM_PER_LEC = 100_000_000n;

export class ShieldedKeyError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'ShieldedKeyError';
  }
}

function webCrypto(): Crypto {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new ShieldedKeyError('E-0611', 'WebCrypto is unavailable');
  return c;
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await webCrypto().subtle.digest('SHA-256', data as unknown as BufferSource);
  return new Uint8Array(digest);
}

function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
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

function hexToBytesStrict(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new ShieldedKeyError('E-1103', 'invalid hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export interface ShieldedIdentity {
  /** `nsk` — kept in memory only, never persisted or displayed. */
  nskHex: string;
  /** `nk` — Poseidon1(Ivk, [nsk, 0]), used for nullifiers in the witness. */
  nkHex: string;
  /** `owner_pk` — Poseidon1(Ivk, [nk, 1]); the public shielded receiving key. */
  ownerPkHex: string;
}

/**
 * HKDF-SHA256 (RFC 5869, salt = none ⇒ HashLen zero bytes, matching Rust
 * `Hkdf::<Sha256>::new(None, ikm)`) + Poseidon1-Ivk chain.
 */
export async function deriveShieldedKeysFromSeed(seed: Uint8Array, account: number = 0): Promise<ShieldedIdentity> {
  if (!(seed instanceof Uint8Array) || seed.length < 16 || seed.length > 64) {
    throw new ShieldedKeyError('E-1103', `seed must be 16..=64 bytes, got ${seed?.length ?? 0}`);
  }
  if (!Number.isInteger(account) || account < 0 || account > 0xffffffff) {
    throw new ShieldedKeyError('E-1103', 'account must be a u32');
  }
  const subtle = webCrypto().subtle;
  const info = new Uint8Array(SHIELDED_KEYS_INFO_LABEL.length + 4);
  info.set(utf8(SHIELDED_KEYS_INFO_LABEL), 0);
  new DataView(info.buffer).setUint32(SHIELDED_KEYS_INFO_LABEL.length, account >>> 0, true);
  const key = await subtle.importKey('raw', seed as unknown as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info as unknown as BufferSource },
    key,
    512,
  );
  const okm = new Uint8Array(bits);
  try {
    const nsk = leBytesToBigInt(okm.subarray(0, 32)) % BN254_FR_MODULUS;
    const nk = hashIvk(nsk, 0n);
    const ownerPk = hashIvk(nk, 1n);
    return { nskHex: frToLeHex(nsk), nkHex: frToLeHex(nk), ownerPkHex: frToLeHex(ownerPk) };
  } finally {
    okm.fill(0);
  }
}

/**
 * Deterministic shielded identity from the wallet's BIP-39 phrase (same normalization
 * as the public Ed25519 identity): `seed = SHA-256(domain || phrase_utf8)`.
 */
export async function deriveShieldedIdentityFromPhrase(phrase: string, account: number = 0): Promise<ShieldedIdentity> {
  const normalized = String(phrase ?? '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, ' ');
  if (normalized.length === 0) throw new ShieldedKeyError('E-0904', 'seed phrase is empty');
  const seed = await sha256(concatBytes([utf8(SHIELDED_SEED_DOMAIN), utf8(normalized)]));
  try {
    return await deriveShieldedKeysFromSeed(seed, account);
  } finally {
    seed.fill(0);
  }
}

/** True when `hex` is a canonical 32-byte LE BN254 Fr (`< q`). */
export function isCanonicalFrHex(hex: string): boolean {
  return typeof hex === 'string' && /^[0-9a-fA-F]{64}$/.test(hex) && leHexToFrCanonical(hex) !== null;
}

/** Random canonical non-zero Fr element (rejection sampling from WebCrypto CSPRNG). */
export function randomFrHex(): string {
  const c = webCrypto();
  const buf = new Uint8Array(32);
  for (let attempt = 0; attempt < 1024; attempt++) {
    c.getRandomValues(buf);
    const v = leBytesToBigInt(buf);
    if (v > 0n && v < BN254_FR_MODULUS) return bytesToHex(buf);
  }
  throw new ShieldedKeyError('E-0611', 'CSPRNG unavailable');
}

/**
 * `note_cm(value_lem, owner_pk_hex, rho_hex, rcm_hex)` → 32-byte LE `cm` hex
 * (`Poseidon1(Cm, [value_lem, owner_pk, rho, rcm])`), identical to the wasm export.
 */
export function noteCommitmentHex(valueLem: bigint, ownerPkHex: string, rhoHex: string, rcmHex: string): string {
  if (typeof valueLem !== 'bigint' || valueLem < 0n || valueLem >= 1n << 64n) {
    throw new ShieldedKeyError('E-1103', 'value_lem must be a u64');
  }
  const ownerPk = leHexToFrCanonical(ownerPkHex);
  const rho = leHexToFrCanonical(rhoHex);
  const rcm = leHexToFrCanonical(rcmHex);
  if (ownerPk === null || rho === null || rcm === null) {
    throw new ShieldedKeyError('E-1103', 'owner_pk / rho / rcm must be canonical 32-byte LE BN254 Fr hex');
  }
  return frToLeHex(hashCm(valueLem, ownerPk, rho, rcm));
}

/** Parse a decimal LEC amount (`1`–`8` decimals) into lemoni (strict bigint, > 0). */
export function parseShieldedAmountLem(text: string): bigint | null {
  const t = String(text ?? '').trim();
  if (!/^\d+(\.\d{1,8})?$/.test(t)) return null;
  const [w = '', f = ''] = t.split('.');
  const v = BigInt(w) * LEM_PER_LEC + BigInt(f ? f.padEnd(8, '0') : '0');
  return v > 0n ? v : null;
}

export { hexToBytesStrict };
