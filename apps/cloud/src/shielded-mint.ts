/**
 * Phase 8B Wave 7C-3 — **Client-Blind Mint** shielded faucet record (`LECSM1`) and
 * helper codec for the `LECBLK4` shielded-mint block section.
 *
 * The mint itself is a **public system issuance** (like the `LECT1` faucet mint): the
 * operator signs an Ed25519 authorization over the client-computed note commitment
 * `cm = Poseidon1(Cm, [value, owner_pk, rho, rcm])`. The client keeps `value, rho,
 * rcm, nsk, nk` strictly local (encrypted IndexedDB) — **zero secrets cross the
 * wire**; only `{ "cm_hex": "<64 hex>" }` is sent to `POST /v1/faucet/shielded`.
 * The note becomes genuinely private only when it is later spent with a real
 * `LECS1` BN254 Groth16 proof (honest label: `Public Mint → Private Spend`).
 *
 * `LECSM1` canonical record (exactly **144 bytes**, little-endian):
 *
 *   cm[32]          canonical BN254 Fr (`0 < cm < q`) — the note commitment
 *   value_lem u64   fixed `SHIELDED_FAUCET_DRIP_LEM` = 1,000,000,000 (10 LEC)
 *   nonce     u64   unique faucet sequence (faucet_state.claim_seq), `> 0`
 *   faucet_pk[32]   Ed25519 operator public key (must equal the pinned operator key)
 *   sig[64]         Ed25519 signature over `shieldedMintDigest(...)`
 *
 * Signing digest (binary, domain-separated, never JSON):
 *
 *   digest = SHA-256( utf8("LEC_SHIELDED_MINT_V1") || utf8(chain_id) || u8(network_id)
 *                     || genesis_hash[32] || cm[32] || u64le(value_lem) || u64le(nonce) )
 *
 * `value_lem` is fixed by policy (never caller-chosen): a record with any other value
 * is rejected at parse time, so an attacker cannot inflate the minted amount even
 * with a validly signed payload for another value.
 *
 * Block wire: `LECBLK4` appends `mint_count(u8 ∈ [1, 8]) | (u32le len = 144 | record)*`
 * after the shielded-bundle section. `body_root` switches to domain
 * `LEC_BODY_ROOT_V2` only when a block carries mints, so every existing
 * `LECBLK1/2/3` block keeps its exact `body_root` / `block_id`.
 */

import { sha256, toHex, utf8Encode } from './crypto';
import { LecError } from './types';
import { BN254_FR_MODULUS, frToLe32, le32ToFrCanonical } from './poseidon-bn254';
import { verifyEd25519 } from './lect1';

// ───────────────────────────── Pinned constants ─────────────────────────────

/** Domain tag of the Ed25519 mint authorization digest. */
export const SHIELDED_MINT_DOMAIN = 'LEC_SHIELDED_MINT_V1';
/** Fixed testnet shielded faucet drip: 10 LEC = 1,000,000,000 lemoni (same as LECT1). */
export const SHIELDED_FAUCET_DRIP_LEM = 1_000_000_000n;
/** `cm(32) | value u64le(8) | nonce u64le(8) | faucet_pk(32) | sig(64)`. */
export const SHIELDED_MINT_RECORD_BYTES = 144;
/** Mempool offer cap: how many pending mint records `GET /v1/work` exposes. */
export const SHIELDED_MAX_MINTS_PER_BLOCK = 4;
/** Wire ceiling for the `mint_count` byte of `LECBLK4` (`1..8`). */
export const SHIELDED_MAX_MINTS_WIRE = 8;
/** Strict JSON body cap of `POST /v1/faucet/shielded` (`{"cm_hex":"<64>"}` ≈ 80 B). */
export const MAX_SHIELDED_FAUCET_BODY_BYTES = 256;
/** Hard cap on pending (reserved, unsigned or signed-but-unmined) shielded mints. */
export const MAX_SHIELDED_PENDING_MINTS = 256;
/** Unsigned reservations older than this are pruned before a new reservation. */
export const SHIELDED_PENDING_UNSIGNED_TTL_SECONDS = 600;
/** `GET /v1/shielded/leaves` pagination. */
export const SHIELDED_LEAVES_DEFAULT_LIMIT = 128;
export const SHIELDED_LEAVES_MAX_LIMIT = 512;
/** Honest public label carried in the faucet response. */
export const SHIELDED_MINT_LABEL = 'Public Mint → Private Spend (testnet only)';

// ───────────────────────────── Binary helpers ─────────────────────────────

function readU64LE(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]!);
  return v;
}

function writeU64LE(out: Uint8Array, off: number, v: bigint): void {
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function concatParts(parts: readonly Uint8Array[]): Uint8Array {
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

// ───────────────────────────── Record codec ─────────────────────────────

export interface ParsedShieldedMintRecord {
  raw: Uint8Array;
  cm: Uint8Array;
  cmHex: string;
  cmFr: bigint;
  valueLem: bigint;
  nonce: bigint;
  faucetPk: Uint8Array;
  faucetPkHex: string;
  sig: Uint8Array;
}

/**
 * Strict `LECSM1` record parser (pure, synchronous): exact 144 B length, canonical
 * `0 < cm < BN254 Fr modulus`, `value_lem == SHIELDED_FAUCET_DRIP_LEM`, `nonce > 0`,
 * 32-byte `faucet_pk`, 64-byte Ed25519 signature. Does NOT verify the signature
 * (call `verifyShieldedMintRecord`).
 */
export function parseShieldedMintRecord(bytes: Uint8Array): ParsedShieldedMintRecord {
  if (!(bytes instanceof Uint8Array) || bytes.length !== SHIELDED_MINT_RECORD_BYTES) {
    throw new LecError(
      'E-1103',
      `SHIELDED_MINT: record must be exactly ${SHIELDED_MINT_RECORD_BYTES} B, got ${bytes instanceof Uint8Array ? bytes.length : typeof bytes}`,
    );
  }
  const cm = bytes.slice(0, 32);
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null || cmFr === 0n) {
    throw new LecError('E-1103', 'SHIELDED_MINT: cm must be a non-zero canonical BN254 Fr element (< q)');
  }
  const valueLem = readU64LE(bytes, 32);
  if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) {
    throw new LecError(
      'E-1103',
      `SHIELDED_MINT_VALUE_INVALID: record value_lem ${valueLem.toString()} != fixed drip ${SHIELDED_FAUCET_DRIP_LEM.toString()}`,
    );
  }
  const nonce = readU64LE(bytes, 40);
  if (nonce === 0n) {
    throw new LecError('E-1103', 'SHIELDED_MINT: nonce must be > 0');
  }
  const faucetPk = bytes.slice(48, 80);
  const sig = bytes.slice(80, 144);
  return {
    raw: bytes,
    cm,
    cmHex: toHex(cm),
    cmFr,
    valueLem,
    nonce,
    faucetPk,
    faucetPkHex: toHex(faucetPk),
    sig,
  };
}

export interface ShieldedMintRecordFields {
  cm: Uint8Array;
  valueLem: bigint;
  nonce: bigint;
  faucetPk: Uint8Array;
  sig: Uint8Array;
}

/** Encode a canonical 144-byte `LECSM1` record (used by the Worker signer + tests). */
export function encodeShieldedMintRecord(fields: ShieldedMintRecordFields): Uint8Array {
  const { cm, valueLem, nonce, faucetPk, sig } = fields;
  if (!(cm instanceof Uint8Array) || cm.length !== 32) throw new Error('shielded mint: cm must be 32 B');
  if (!(faucetPk instanceof Uint8Array) || faucetPk.length !== 32) throw new Error('shielded mint: faucet_pk must be 32 B');
  if (!(sig instanceof Uint8Array) || sig.length !== 64) throw new Error('shielded mint: sig must be 64 B');
  if (valueLem !== SHIELDED_FAUCET_DRIP_LEM) throw new Error('shielded mint: value_lem must equal the fixed drip');
  if (nonce <= 0n || nonce > (1n << 64n) - 1n) throw new Error('shielded mint: nonce outside u64 / zero');
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null || cmFr === 0n) throw new Error('shielded mint: cm is not a non-zero canonical Fr');
  const out = new Uint8Array(SHIELDED_MINT_RECORD_BYTES);
  out.set(cm, 0);
  writeU64LE(out, 32, valueLem);
  writeU64LE(out, 40, nonce);
  out.set(faucetPk, 48);
  out.set(sig, 80);
  return out;
}

// ───────────────────────────── Signing digest ─────────────────────────────

export interface ShieldedMintDigestInput {
  chainId: string;
  networkId: number;
  genesisHashHex: string;
  cm: Uint8Array;
  valueLem: bigint;
  nonce: bigint;
}

/** `SHA-256("LEC_SHIELDED_MINT_V1" || chain_id || u8(network_id) || genesis[32] || cm[32] || u64le(value) || u64le(nonce))`. */
export function shieldedMintDigest(input: ShieldedMintDigestInput): Uint8Array {
  const { chainId, networkId, genesisHashHex, cm, valueLem, nonce } = input;
  if (typeof chainId !== 'string' || chainId.length === 0) throw new Error('shielded mint digest: chainId required');
  if (!Number.isInteger(networkId) || networkId < 0 || networkId > 255) {
    throw new Error('shielded mint digest: networkId must be u8');
  }
  if (!/^[0-9a-f]{64}$/i.test(genesisHashHex)) throw new Error('shielded mint digest: genesis hash must be 32-byte hex');
  if (!(cm instanceof Uint8Array) || cm.length !== 32) throw new Error('shielded mint digest: cm must be 32 B');
  if (valueLem < 0n || valueLem > (1n << 64n) - 1n) throw new Error('shielded mint digest: value out of u64');
  if (nonce <= 0n || nonce > (1n << 64n) - 1n) throw new Error('shielded mint digest: nonce out of u64 / zero');
  const genesis = new Uint8Array(32);
  for (let i = 0; i < 32; i++) genesis[i] = parseInt(genesisHashHex.slice(i * 2, i * 2 + 2), 16);
  const valueLe = new Uint8Array(8);
  writeU64LE(valueLe, 0, valueLem);
  const nonceLe = new Uint8Array(8);
  writeU64LE(nonceLe, 0, nonce);
  return sha256(
    concatParts([
      utf8Encode(SHIELDED_MINT_DOMAIN),
      utf8Encode(chainId),
      Uint8Array.of(networkId),
      genesis,
      cm,
      valueLe,
      nonceLe,
    ]),
  );
}

export interface ShieldedMintVerifyContext {
  chainId: string;
  networkId: number;
  genesisHashHex: string;
  faucetOperatorPubkeyHex: string | null;
}

export type ShieldedMintVerifyResult = { ok: true } | { ok: false; reason: string };

/**
 * Verify one `LECSM1` record against the chain context and the pinned faucet operator
 * public key: operator key must match the record's `faucet_pk`, and the Ed25519
 * signature over `shieldedMintDigest(...)` must verify (strict canonical checks).
 */
export async function verifyShieldedMintRecord(
  record: ParsedShieldedMintRecord,
  ctx: ShieldedMintVerifyContext,
): Promise<ShieldedMintVerifyResult> {
  const pinned = ctx.faucetOperatorPubkeyHex?.toLowerCase() ?? null;
  if (!pinned || !/^[0-9a-f]{64}$/.test(pinned)) {
    return { ok: false, reason: 'faucet operator public key is not configured' };
  }
  if (record.faucetPkHex !== pinned) {
    return { ok: false, reason: 'faucet_pk does not match the pinned operator key' };
  }
  let digest: Uint8Array;
  try {
    digest = shieldedMintDigest({
      chainId: ctx.chainId,
      networkId: ctx.networkId,
      genesisHashHex: ctx.genesisHashHex,
      cm: record.cm,
      valueLem: record.valueLem,
      nonce: record.nonce,
    });
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
  const ok = await verifyEd25519(record.faucetPk, record.sig, digest);
  return ok ? { ok: true } : { ok: false, reason: 'Ed25519 signature invalid' };
}

/** Stable 32-byte txid of a mint record: `SHA-256("LECSM1_TXID_V1" || record)`. */
export function shieldedMintTxid(recordBytes: Uint8Array): Uint8Array {
  return sha256(concatParts([utf8Encode('LECSM1_TXID_V1'), recordBytes]));
}

// ───────────────────────────── Faucet body parser ─────────────────────────────

export interface ParsedShieldedMintBody {
  cmHex: string;
  cm: Uint8Array;
  cmFr: bigint;
}

/**
 * Strict `POST /v1/faucet/shielded` body: exactly `{"cm_hex":"<64 hex>"}`, no extra
 * fields, hex normalized to lowercase, `0 < cm < BN254 Fr modulus`.
 */
export function parseShieldedMintBody(raw: unknown): ParsedShieldedMintBody {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new LecError('E-1103', 'INVALID_BODY: body must be a JSON object {"cm_hex":"<64 hex>"}');
  }
  const keys = Object.keys(raw as Record<string, unknown>);
  if (keys.length !== 1 || keys[0] !== 'cm_hex') {
    throw new LecError('E-1103', 'INVALID_BODY: body must be exactly {"cm_hex":"<64 hex>"} with no extra fields');
  }
  const value = (raw as { cm_hex?: unknown }).cm_hex;
  if (typeof value !== 'string' || !/^[0-9a-fA-F]{64}$/.test(value)) {
    throw new LecError('E-1103', 'INVALID_CM: cm_hex must be 64 hex characters (32-byte little-endian BN254 Fr)');
  }
  const hex = value.toLowerCase();
  const cm = new Uint8Array(32);
  for (let i = 0; i < 32; i++) cm[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const cmFr = le32ToFrCanonical(cm);
  if (cmFr === null) {
    throw new LecError('E-1103', `INVALID_CM: cm is not a canonical BN254 Fr element (< q = ${BN254_FR_MODULUS.toString().slice(0, 12)}…)`);
  }
  if (cmFr === 0n) {
    throw new LecError('E-1103', 'INVALID_CM: cm must not be zero');
  }
  return { cmHex: hex, cm, cmFr };
}

/** Helper for tests/wallets: canonical 32-byte LE hex of a `Fr` (rejects out-of-range). */
export function frHex(v: bigint): string {
  return toHex(frToLe32(v));
}
