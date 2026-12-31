/**
 * Phase 9B Wave 2C — **Circuit v2 (`LECS2` / `LECW2`)** client codec, canonical
 * `ext_data_hash` binding and the browser-side witness encoder.
 *
 * Mirrors `apps/cloud/src/shielded-v2.ts` (Wave 2B) and the Rust
 * `lec_groth16_shielded::v2` codec bit-for-bit (cross-checked in vitest):
 *
 *   LECS2 wire (little-endian throughout) — 484 B (K=2) / 1,252 B (K=8):
 *     magic                  5 B   "LECS2"
 *     wire_version           1 B   = 1
 *     bundle_kind            1 B   K ∈ {2, 8}
 *     flags                  1 B   = 0 (must be 0)
 *     fee_lem                8 B   u64 LE  (testnet policy: must be 0)
 *     proof                128 B   compressed BN254 Groth16 (a|b|c)
 *     action[0..K]         128 B each: anchor(32) | nf(32) | cm_out(32) | value_balance(32)
 *     ext_data_hash         32 B   masked 253-bit SHA-256 digest (top 3 bits zero)
 *     recipient_pkh_32      32 B   account_id[20] ‖ 0^12   (0^32 for z→z)
 *     unshield_amount_lem    8 B   u64 LE  (gross exit; 0 for z→z)
 *     deadline_height        8 B   u64 LE  (0 = no deadline)
 *     total_len              4 B   u32 LE == total byte length
 *   Total: 228 + 128·K bytes (K=2 → 484 B, K=8 → 1,252 B).
 *
 * Public inputs (`4K + 2` = 10 / 34 words, canonical 32-byte LE):
 *     [0]        domain_id_v2 = 5,505,026 = 0x540002
 *     [4i+1..4]  anchor_i, nf_i, cm_out_i, value_balance_i
 *     [4K+1]     ext_data_hash
 *
 * `action_kind` is **derived** (`unshield_amount_lem > 0 ? 0x01 : 0x00`).
 * `txid = SHA-256("LECS2_TXID_V1" ‖ raw)`.
 *
 * Canonical `ext_data_hash` (Jack `#755`, 74-byte preimage, no NUL):
 *   preimage = utf8("LEC_EXT_DATA_V2") ‖ u8(1) ‖ u8(0x54) ‖ u8(action_kind)
 *            ‖ recipient_pkh_32[32] ‖ u64le(unshield_lem) ‖ u64le(fee_lem)
 *            ‖ u64le(deadline_height)
 *   ext_data_hash = int_le(SHA-256(preimage)) & ((1 << 253) - 1)   (< 2^253 < q)
 *
 *   LECW2 witness (v2, K=2, 2,667 B):
 *     "LECW2"(5) | ver 1 | kind 2 | reserved u16 0
 *       | fee_lem u64 LE | unshield_amount_lem u64 LE | deadline_height u64 LE
 *       | recipient_pkh_32[32]
 *       | K × ActionWitnessV2 (1,301 B each):
 *           flags u8 (bit0 is_dummy, bit1 is_static, bits 2..7 = 0)
 *           anchor[32] | value_in u64 LE | value_out u64 LE
 *           rcm_in[32] | owner_pk_in[32] | nk[32] | rho[32]
 *           merkle_path[32][32] | merkle_index u32 LE
 *           rcm_out[32] | owner_pk_out[32] | d[32]
 */
import { sha256Sync } from './asset-tokens';

// ───────────────────────────── Pinned constants ─────────────────────────────

export const SHIELDED_V2_MAGIC = 'LECS2';
export const SHIELDED_V2_MAGIC_BYTES = 5;
export const SHIELDED_V2_WIRE_VERSION = 1;
export const SHIELDED_V2_CIRCUIT_VERSION = 2;
/** Testnet chain id bound into `domain_id_v2` (0x54 = 84). */
export const SHIELDED_V2_CHAIN_ID = 0x54;
/** `domain_id_v2 = chain_id · 2^16 + circuit_version` = 5,505,026 = 0x540002. */
export const SHIELDED_V2_DOMAIN_ID = SHIELDED_V2_CHAIN_ID * 0x10000 + SHIELDED_V2_CIRCUIT_VERSION;
export const SHIELDED_V2_PROOF_BYTES = 128;
export const SHIELDED_V2_ACTION_PUBLIC_BYTES = 128;
export const SHIELDED_V2_HEADER_BYTES = 16; // magic(5)+version(1)+kind(1)+flags(1)+fee(8)
export const SHIELDED_V2_EXIT_META_BYTES = 80; // ext(32)+recipient(32)+amount(8)+deadline(8)
export const SHIELDED_V2_TRAILER_BYTES = 4;
export const SHIELDED_V2_K2_BYTES = 484;
export const SHIELDED_V2_K8_BYTES = 1252;
export const SHIELDED_V2_MAX_BUNDLE_BYTES = SHIELDED_V2_K8_BYTES;
export const SHIELDED_V2_BUNDLE_KINDS = [2, 8] as const;
export type ShieldedV2BundleKind = (typeof SHIELDED_V2_BUNDLE_KINDS)[number];
export const SHIELDED_V2_PUBLIC_INPUT_COUNTS: Record<ShieldedV2BundleKind, number> = { 2: 10, 8: 34 };

/** `ext_data_hash` preimage domain (15 B, no NUL). */
export const EXT_DATA_DOMAIN = 'LEC_EXT_DATA_V2';
export const EXT_DATA_DOMAIN_BYTES = 15;
export const ACTION_KIND_SHIELDED_TRANSFER = 0x00;
export const ACTION_KIND_UNSHIELD = 0x01;
/** `ext_data_hash` is masked to 253 bits (always < 2^253 < q). */
export const EXT_DATA_HASH_BITS = 253;
export const EXT_DATA_HASH_MASK = (1n << 253n) - 1n;
/** Poseidon domain tag `Div = 0x07` for one-time diversified addresses (v2). */
export const SHIELDED_V2_TAG_DIV = 7n;
/** `LECS2` txid domain separation label (`LECS2_TXID_V1`, no NUL). */
export const LECS2_TXID_DOMAIN = 'LECS2_TXID_V1';
/** Maximum supply on the LEC testnet (`21,000,000 LEC × 10^8 lemoni`). */
export const SHIELDED_V2_MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;

/** Media types carried on `POST /v1/submit` (strict media ↔ kind match). */
export const LECUNSHIELD2_MEDIA_TYPE = 'application/lecunshield2';
export const LECS2_MEDIA_TYPE = 'application/lecs2';

/** Wallet default unshield deadline offset over the current tip height. */
export const UNSHIELD_DEFAULT_DEADLINE_OFFSET = 720n;

/** BN254 scalar-field modulus `q` (Fr). */
const BN254_FR_Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// ───────────────────────────── LECW2 constants ─────────────────────────────

export const LECW2_MAGIC = 'LECW2';
export const LECW2_VERSION = 1;
export const LECW2_KIND_K2 = 2;
export const LECW2_HEADER_BYTES = 65;
export const LECW2_ACTION_BYTES = 1301;
export const LECW2_K2_BYTES = LECW2_HEADER_BYTES + 2 * LECW2_ACTION_BYTES; // 2,667
export const LECW2_MERKLE_DEPTH = 32;

// ───────────────────────────── Byte helpers ─────────────────────────────

function writeU64LE(out: Uint8Array, off: number, v: bigint): void {
  if (v < 0n || v >= 1n << 64n) throw new Error('u64 out of range');
  let x = v;
  for (let i = 0; i < 8; i++) {
    out[off + i] = Number(x & 0xffn);
    x >>= 8n;
  }
}

function readU64LE(bytes: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]!);
  return v;
}

function readU32LE(bytes: Uint8Array, off: number): number {
  return (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0;
}

function writeU32LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

function u64leBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(8);
  writeU64LE(out, 0, v);
  return out;
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

function hexToBytesStrict(hex: string, what: string): Uint8Array {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error(`${what}: invalid hex`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function leBytesToBigIntUnsigned(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

function bigIntToLe32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Canonical 32-byte LE Fr decode: `v < q`, otherwise `null`. */
export function le32ToFrCanonicalV2(bytes: Uint8Array): bigint | null {
  if (bytes.length !== 32) return null;
  const v = leBytesToBigIntUnsigned(bytes);
  return v < BN254_FR_Q ? v : null;
}

/** 64-hex lowercase LE canonical Fr → bigint (`null` if malformed or `>= q`). */
export function frHexToBigIntV2(hex: string): bigint | null {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  const v = leBytesToBigIntUnsigned(hexToBytesStrict(hex, 'fr'));
  return v < BN254_FR_Q ? v : null;
}

/** True when `bytes` starts with the 5-byte `LECS2` magic. */
export function hasShieldedV2Magic(bytes: Uint8Array): boolean {
  if (bytes.length < SHIELDED_V2_MAGIC_BYTES) return false;
  for (let i = 0; i < SHIELDED_V2_MAGIC_BYTES; i++) {
    if (bytes[i] !== SHIELDED_V2_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

// ───────────────────────────── ext_data_hash ─────────────────────────────

export interface ExtDataHashArgs {
  /** 0x00 z→z / 0x01 unshield (derived from `unshieldAmountLem > 0` by callers). */
  actionKind: number;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  feeLem: bigint;
  deadlineHeight: bigint;
  chainId?: number;
}

/** Exact 74-byte `ext_data_hash` preimage (Jack `#755` canonical order, no NUL). */
export function extDataHashPreimageV2(args: ExtDataHashArgs): Uint8Array {
  if (!(args.recipientPkh32 instanceof Uint8Array) || args.recipientPkh32.length !== 32) {
    throw new Error('recipient_pkh_32 must be 32 B');
  }
  if (args.actionKind !== ACTION_KIND_UNSHIELD && args.actionKind !== ACTION_KIND_SHIELDED_TRANSFER) {
    throw new Error(`invalid action_kind ${args.actionKind}`);
  }
  const chainId = args.chainId ?? SHIELDED_V2_CHAIN_ID;
  if (!Number.isInteger(chainId) || chainId < 0 || chainId > 0xff) {
    throw new Error('chain_id must fit in one byte');
  }
  if (args.unshieldAmountLem < 0n || args.unshieldAmountLem >= 1n << 64n) {
    throw new Error('unshield_amount_lem out of u64 range');
  }
  if (args.feeLem < 0n || args.feeLem >= 1n << 64n) throw new Error('fee_lem out of u64 range');
  if (args.deadlineHeight < 0n || args.deadlineHeight >= 1n << 64n) {
    throw new Error('deadline_height out of u64 range');
  }
  const out = new Uint8Array(EXT_DATA_DOMAIN_BYTES + 1 + 1 + 1 + 32 + 8 + 8 + 8); // 74
  let o = 0;
  for (let i = 0; i < EXT_DATA_DOMAIN.length; i++) out[o++] = EXT_DATA_DOMAIN.charCodeAt(i);
  out[o++] = 0x01; // chain_id_len
  out[o++] = chainId;
  out[o++] = args.actionKind;
  out.set(args.recipientPkh32, o);
  o += 32;
  out.set(u64leBytes(args.unshieldAmountLem), o);
  o += 8;
  out.set(u64leBytes(args.feeLem), o);
  o += 8;
  out.set(u64leBytes(args.deadlineHeight), o);
  return out;
}

/** Canonical `ext_data_hash`: `int_le(SHA-256(preimage)) & ((1 << 253) - 1)`. */
export function computeExtDataHashV2(args: ExtDataHashArgs): bigint {
  return leBytesToBigIntUnsigned(sha256Sync(extDataHashPreimageV2(args))) & EXT_DATA_HASH_MASK;
}

/** 32-byte LE hex of a canonical `ext_data_hash` (top 3 bits of byte 31 are zero). */
export function extDataHashHexV2(args: ExtDataHashArgs): string {
  return bytesToHexLower(bigIntToLe32(computeExtDataHashV2(args)));
}

/** `recipient_pkh_32 = account_id[20] ‖ 0^12` (canonical exit recipient layout). */
export function buildRecipientPkh32(accountId: Uint8Array): Uint8Array {
  if (!(accountId instanceof Uint8Array) || accountId.length !== 20) {
    throw new Error('account_id must be 20 bytes');
  }
  const out = new Uint8Array(32);
  out.set(accountId, 0);
  return out;
}

/** `LECS2` txid = `SHA-256("LECS2_TXID_V1" ‖ raw)`. */
export function computeShieldedV2Txid(raw: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode(LECS2_TXID_DOMAIN);
  const buf = new Uint8Array(domain.length + raw.length);
  buf.set(domain, 0);
  buf.set(raw, domain.length);
  return sha256Sync(buf);
}

// ───────────────────────────── LECS2 wire codec ─────────────────────────────

export interface Lecs2ActionMeta {
  index: number;
  anchorHex: string;
  nfHex: string;
  cmOutHex: string;
  valueBalanceHex: string;
  anchorFr: bigint;
  nfFr: bigint;
  cmOutFr: bigint;
  valueBalanceFr: bigint;
  /** `nf == 0` ⇒ dummy / output-only action. */
  isDummy: boolean;
}

export interface Lecs2Meta {
  version: 2;
  raw: Uint8Array;
  byteLength: number;
  wireVersion: number;
  kind: ShieldedV2BundleKind;
  actionWeight: number;
  flags: number;
  feeLem: bigint;
  proofHex: string;
  actions: Lecs2ActionMeta[];
  extDataHashFr: bigint;
  extDataHashHex: string;
  recipientPkh32Hex: string;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
  actionKind: number;
  publicInputs: Uint8Array;
  spendNullifiersHex: string[];
  totalLenTrailer: number;
}

export type Lecs2ParseResult =
  | { ok: true; bytes: Uint8Array; meta: Lecs2Meta }
  | { ok: false; code: string; message: string };

const LECS2_MIN_LEN =
  SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES + SHIELDED_V2_EXIT_META_BYTES + SHIELDED_V2_TRAILER_BYTES; // 228

const DOMAIN_V2_LE32 = bigIntToLe32(BigInt(SHIELDED_V2_DOMAIN_ID));

/**
 * Strict `LECS2` wire parser (mirrors `parseShieldedBundleV2` in
 * `apps/cloud/src/shielded-v2.ts`): magic, versions, flags, exact length/trailer,
 * canonical `< q` words, `ext_data_hash < 2^253`. Does NOT run the value/exit
 * policy (`checkShieldedV2Policy`) and never verifies the Groth16 proof.
 */
export function parseShieldedBundleV2(bytes: Uint8Array): Lecs2ParseResult {
  if (!(bytes instanceof Uint8Array)) {
    return { ok: false, code: 'E-1103', message: 'LECS2 bundle must be raw bytes' };
  }
  if (bytes.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
    return {
      ok: false,
      code: 'E-1106',
      message: `PAYLOAD_TOO_LARGE: LECS2 bundle ${bytes.length} B exceeds ${SHIELDED_V2_MAX_BUNDLE_BYTES} B`,
    };
  }
  if (bytes.length < LECS2_MIN_LEN) {
    return { ok: false, code: 'E-1103', message: `LECS2 bundle truncated (${bytes.length} B < ${LECS2_MIN_LEN} B)` };
  }
  if (!hasShieldedV2Magic(bytes)) {
    return { ok: false, code: 'E-1103', message: 'invalid magic — expected LECS2' };
  }
  const wireVersion = bytes[5]!;
  if (wireVersion !== SHIELDED_V2_WIRE_VERSION) {
    return {
      ok: false,
      code: 'E-1109',
      message: `unsupported LECS2 wire version ${wireVersion} (expected ${SHIELDED_V2_WIRE_VERSION})`,
    };
  }
  const kindRaw = bytes[6]!;
  if (kindRaw !== 2 && kindRaw !== 8) {
    return { ok: false, code: 'E-1103', message: `unsupported LECS2 bundle kind ${kindRaw} (expected 2 or 8)` };
  }
  const kind = kindRaw as ShieldedV2BundleKind;
  const flags = bytes[7]!;
  if (flags !== 0) {
    return { ok: false, code: 'E-1103', message: `LECS2 reserved flags byte must be 0, got ${flags}` };
  }
  const expectedLen = 228 + 128 * kind;
  if (bytes.length !== expectedLen) {
    return {
      ok: false,
      code: 'E-1103',
      message: `LECS2 bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`,
    };
  }
  const trailer = readU32LE(bytes, bytes.length - 4);
  if (trailer !== bytes.length) {
    return {
      ok: false,
      code: 'E-1103',
      message: `LECS2 total_len trailer ${trailer} != byte length ${bytes.length}`,
    };
  }
  const feeLem = readU64LE(bytes, 8);
  const proof = bytes.slice(SHIELDED_V2_HEADER_BYTES, SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES);
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[kind];
  const publicInputs = new Uint8Array(nInputs * 32);
  publicInputs.set(DOMAIN_V2_LE32, 0);
  const actions: Lecs2ActionMeta[] = [];
  const spendNullifiersHex: string[] = [];
  let cursor = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES;
  for (let i = 0; i < kind; i++) {
    const fieldBytes: Uint8Array[] = [];
    for (let f = 0; f < 4; f++) fieldBytes.push(bytes.slice(cursor + f * 32, cursor + f * 32 + 32));
    cursor += 128;
    const names = ['anchor', 'nf', 'cm_out', 'value_balance'] as const;
    const frs: bigint[] = [];
    for (let f = 0; f < 4; f++) {
      const fr = le32ToFrCanonicalV2(fieldBytes[f]!);
      if (fr === null) {
        return {
          ok: false,
          code: 'E-1103',
          message: `action[${i}].${names[f]} is not a canonical BN254 Fr element (< q required)`,
        };
      }
      frs.push(fr);
    }
    const off = (4 * i + 1) * 32;
    for (let f = 0; f < 4; f++) publicInputs.set(fieldBytes[f]!, off + f * 32);
    const isDummy = frs[1] === 0n;
    actions.push({
      index: i,
      anchorHex: bytesToHexLower(fieldBytes[0]!),
      nfHex: bytesToHexLower(fieldBytes[1]!),
      cmOutHex: bytesToHexLower(fieldBytes[2]!),
      valueBalanceHex: bytesToHexLower(fieldBytes[3]!),
      anchorFr: frs[0]!,
      nfFr: frs[1]!,
      cmOutFr: frs[2]!,
      valueBalanceFr: frs[3]!,
      isDummy,
    });
    if (!isDummy) spendNullifiersHex.push(bytesToHexLower(fieldBytes[1]!));
  }
  // Exit metadata: ext(32) ‖ recipient_pkh_32(32) ‖ amount u64 ‖ deadline u64.
  const extBytes = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  if ((extBytes[31]! & 0xe0) !== 0) {
    return {
      ok: false,
      code: 'E-1103',
      message: 'NON_CANONICAL ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)',
    };
  }
  const extFr = le32ToFrCanonicalV2(extBytes);
  if (extFr === null) {
    return { ok: false, code: 'E-1103', message: 'ext_data_hash is not a canonical BN254 Fr element' };
  }
  publicInputs.set(extBytes, (4 * kind + 1) * 32);
  const recipientPkh32 = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  const unshieldAmountLem = readU64LE(bytes, cursor);
  cursor += 8;
  const deadlineHeight = readU64LE(bytes, cursor);
  const actionKind = unshieldAmountLem > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER;
  return {
    ok: true,
    bytes,
    meta: {
      version: 2,
      raw: bytes,
      byteLength: bytes.length,
      wireVersion,
      kind,
      actionWeight: kind,
      flags,
      feeLem,
      proofHex: bytesToHexLower(proof),
      actions,
      extDataHashFr: extFr,
      extDataHashHex: bytesToHexLower(extBytes),
      recipientPkh32Hex: bytesToHexLower(recipientPkh32),
      recipientPkh32,
      unshieldAmountLem,
      deadlineHeight,
      actionKind,
      publicInputs,
      spendNullifiersHex,
      totalLenTrailer: trailer,
    },
  };
}

export interface Lecs2ActionInput {
  anchor: Uint8Array;
  nf: Uint8Array;
  cmOut: Uint8Array;
  valueBalance: Uint8Array;
}

/** Encode a canonical `LECS2` bundle from explicit fields (tests / tools only — never fabricates a proof). */
export function encodeShieldedBundleV2(args: {
  kind: ShieldedV2BundleKind;
  feeLem: bigint;
  proof: Uint8Array;
  actions: ReadonlyArray<Lecs2ActionInput>;
  extDataHash: Uint8Array | bigint;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
}): Uint8Array {
  const { kind, feeLem, proof, actions } = args;
  if (kind !== 2 && kind !== 8) throw new Error(`unsupported LECS2 kind ${String(kind)}`);
  if (actions.length !== kind) throw new Error(`kind ${kind} requires ${kind} actions`);
  if (!(proof instanceof Uint8Array) || proof.length !== SHIELDED_V2_PROOF_BYTES) {
    throw new Error('proof must be 128 B');
  }
  if (!(args.recipientPkh32 instanceof Uint8Array) || args.recipientPkh32.length !== 32) {
    throw new Error('recipient_pkh_32 must be 32 B');
  }
  const extBytes = typeof args.extDataHash === 'bigint' ? bigIntToLe32(args.extDataHash) : new Uint8Array(args.extDataHash);
  if (extBytes.length !== 32) throw new Error('ext_data_hash must be 32 B');
  const total = 228 + 128 * kind;
  const out = new Uint8Array(total);
  for (let i = 0; i < SHIELDED_V2_MAGIC_BYTES; i++) out[i] = SHIELDED_V2_MAGIC.charCodeAt(i);
  out[5] = SHIELDED_V2_WIRE_VERSION;
  out[6] = kind;
  out[7] = 0;
  writeU64LE(out, 8, feeLem);
  out.set(proof, SHIELDED_V2_HEADER_BYTES);
  let cursor = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES;
  for (const a of actions) {
    for (const [label, field] of [
      ['anchor', a.anchor],
      ['nf', a.nf],
      ['cm_out', a.cmOut],
      ['value_balance', a.valueBalance],
    ] as const) {
      if (!(field instanceof Uint8Array) || field.length !== 32) throw new Error(`${label} must be 32 B`);
      out.set(field, cursor);
      cursor += 32;
    }
  }
  out.set(extBytes, cursor);
  cursor += 32;
  out.set(args.recipientPkh32, cursor);
  cursor += 32;
  writeU64LE(out, cursor, args.unshieldAmountLem);
  cursor += 8;
  writeU64LE(out, cursor, args.deadlineHeight);
  cursor += 8;
  writeU32LE(out, total - 4, total);
  return out;
}

/** Signed-64 decode of canonical `value_balance` (H-1); `null` when out of range. */
export function valueBalanceSigned64V2(v: bigint): bigint | null {
  const TWO_64 = 1n << 64n;
  if (v === 0n) return 0n;
  if (v < TWO_64) return v;
  if (v > BN254_FR_Q - TWO_64) return v - BN254_FR_Q;
  return null;
}

export type ShieldedV2PolicyErrorCode =
  | 'DOMAIN_ID'
  | 'NON_CANONICAL'
  | 'VALUE_BALANCE'
  | 'FEE_NONZERO'
  | 'RECIPIENT_INVALID'
  | 'EXT_DATA_MISMATCH';

export type ShieldedV2PolicyResult =
  | { ok: true; actionKind: number; payoutLem: bigint; extDataHash: bigint }
  | { ok: false; code: ShieldedV2PolicyErrorCode; message: string };

/**
 * Client-side mirror of `checkShieldedV2Policy` (`apps/cloud/src/shielded-v2.ts`).
 * The edge re-runs this plus the Groth16 gate; this copy lets the UI fail closed
 * before proving/POSTing and powers the pre-sign `ext_data_hash` summary.
 */
export function checkShieldedV2PolicyV2(bundle: Lecs2Meta): ShieldedV2PolicyResult {
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[bundle.kind];
  if (bundle.publicInputs.length !== nInputs * 32) {
    return { ok: false, code: 'NON_CANONICAL', message: 'public-input length mismatch' };
  }
  const domain = le32ToFrCanonicalV2(bundle.publicInputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_V2_DOMAIN_ID)) {
    return {
      ok: false,
      code: 'DOMAIN_ID',
      message: `SHIELDED_V2_DOMAIN: public input[0] != SHIELDED_V2_DOMAIN_ID ${SHIELDED_V2_DOMAIN_ID}`,
    };
  }
  if ((bundle.extDataHashFr & ~EXT_DATA_HASH_MASK) !== 0n) {
    return { ok: false, code: 'NON_CANONICAL', message: 'ext_data_hash must be < 2^253' };
  }
  let signedSum = 0n;
  for (const a of bundle.actions) {
    const signed = valueBalanceSigned64V2(a.valueBalanceFr);
    if (signed === null) {
      return { ok: false, code: 'VALUE_BALANCE', message: `action[${a.index}] value_balance is not signed-64` };
    }
    signedSum += signed;
  }
  if (signedSum !== bundle.unshieldAmountLem) {
    return {
      ok: false,
      code: 'VALUE_BALANCE',
      message: `Σ value_balance (signed) != unshield_amount_lem`,
    };
  }
  if (bundle.feeLem !== 0n) {
    return { ok: false, code: 'FEE_NONZERO', message: 'testnet LECS2 fee_lem must be 0' };
  }
  const pkh = bundle.recipientPkh32;
  if (bundle.unshieldAmountLem === 0n) {
    let anyPkh = false;
    for (let i = 0; i < 32; i++) if (pkh[i] !== 0) anyPkh = true;
    if (anyPkh || bundle.feeLem !== 0n || bundle.deadlineHeight !== 0n) {
      return { ok: false, code: 'RECIPIENT_INVALID', message: 'z→z bundle requires recipient_pkh_32 = 0^32, fee = 0, deadline = 0' };
    }
  } else {
    for (let i = 20; i < 32; i++) {
      if (pkh[i] !== 0) return { ok: false, code: 'RECIPIENT_INVALID', message: 'recipient_pkh_32[20..32] must be 0^12' };
    }
    let anyAccount = false;
    for (let i = 0; i < 20; i++) if (pkh[i] !== 0) anyAccount = true;
    if (!anyAccount) return { ok: false, code: 'RECIPIENT_INVALID', message: 'recipient_pkh_32[0..20] must be non-zero' };
    if (bundle.feeLem > bundle.unshieldAmountLem) {
      return { ok: false, code: 'VALUE_BALANCE', message: 'fee must be ≤ amount' };
    }
    if (bundle.unshieldAmountLem > SHIELDED_V2_MAX_SUPPLY_LEM) {
      return { ok: false, code: 'VALUE_BALANCE', message: 'unshield_amount_lem exceeds MAX_SUPPLY_LEM' };
    }
  }
  const expected = computeExtDataHashV2({
    actionKind: bundle.actionKind,
    recipientPkh32: pkh,
    unshieldAmountLem: bundle.unshieldAmountLem,
    feeLem: bundle.feeLem,
    deadlineHeight: bundle.deadlineHeight,
  });
  if (bundle.extDataHashFr !== expected) {
    return {
      ok: false,
      code: 'EXT_DATA_MISMATCH',
      message: 'wire ext_data_hash != recomputed SHA-256("LEC_EXT_DATA_V2" ‖ fields) & (2^253−1)',
    };
  }
  return {
    ok: true,
    actionKind: bundle.actionKind,
    payoutLem: bundle.unshieldAmountLem - bundle.feeLem,
    extDataHash: bundle.extDataHashFr,
  };
}

// ───────────────────────────── LECW2 witness codec ─────────────────────────────

export interface Lecw2ActionInput {
  isDummy: boolean;
  isStatic: boolean;
  anchorHex: string;
  valueIn: bigint;
  valueOut: bigint;
  rcmInHex: string;
  ownerPkInHex: string;
  nkHex: string;
  rhoHex: string;
  /** 32 sibling node hexes, level 0 (leaf) … level 31. */
  merklePathHex: readonly string[];
  merkleIndex: number;
  rcmOutHex: string;
  ownerPkOutHex: string;
  /** 32-byte LE Fr hex of `d_fr` (0 when `isStatic` or dummy). */
  dHex: string;
}

export interface Lecw2K2Input {
  feeLem: bigint;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
  recipientPkh32: Uint8Array;
  actions: [Lecw2ActionInput, Lecw2ActionInput];
}

function frHex32ToBytes(hex: string, what: string): Uint8Array {
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error(`${what}: expected 64-hex canonical Fr`);
  const v = le32ToFrCanonicalV2(hexToBytesStrict(hex, what));
  if (v === null) throw new Error(`${what}: not a canonical BN254 Fr (< q)`);
  return bigIntToLe32(v);
}

export type Lecw2ParseResult =
  | { ok: true; bytes: Uint8Array; meta: Lecw2Meta }
  | { ok: false; code: string; message: string };

export interface Lecw2ActionMeta {
  isDummy: boolean;
  isStatic: boolean;
  anchorHex: string;
  valueIn: bigint;
  valueOut: bigint;
  rcmInHex: string;
  ownerPkInHex: string;
  nkHex: string;
  rhoHex: string;
  merklePathHex: string[];
  merkleIndex: number;
  rcmOutHex: string;
  ownerPkOutHex: string;
  dHex: string;
}

export interface Lecw2Meta {
  feeLem: bigint;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
  recipientPkh32Hex: string;
  recipientPkh32: Uint8Array;
  actionKind: number;
  actions: [Lecw2ActionMeta, Lecw2ActionMeta];
}

/**
 * Canonical K=2 `LECW2` witness encoder (2,667 B) — byte-for-byte identical to
 * `encode_lecw2_k2` in `crates/lec-groth16-shielded/src/v2/witness.rs`.
 */
export function encodeLecw2K2(input: Lecw2K2Input): Uint8Array {
  if (!(input.recipientPkh32 instanceof Uint8Array) || input.recipientPkh32.length !== 32) {
    throw new Error('recipient_pkh_32 must be 32 B');
  }
  if (input.actions.length !== 2) throw new Error('LECW2 K=2 requires exactly 2 actions');
  const out = new Uint8Array(LECW2_K2_BYTES);
  for (let i = 0; i < LECW2_MAGIC.length; i++) out[i] = LECW2_MAGIC.charCodeAt(i);
  out[5] = LECW2_VERSION;
  out[6] = LECW2_KIND_K2;
  out[7] = 0;
  out[8] = 0;
  writeU64LE(out, 9, input.feeLem);
  writeU64LE(out, 17, input.unshieldAmountLem);
  writeU64LE(out, 25, input.deadlineHeight);
  out.set(input.recipientPkh32, 33);
  let off = LECW2_HEADER_BYTES;
  for (let idx = 0; idx < 2; idx++) {
    const a = input.actions[idx]!;
    let flags = 0;
    if (a.isDummy) flags |= 0x01;
    if (!a.isDummy && a.isStatic) flags |= 0x02;
    out[off] = flags;
    off += 1;
    out.set(frHex32ToBytes(a.anchorHex, `action[${idx}].anchor`), off);
    off += 32;
    writeU64LE(out, off, a.valueIn);
    off += 8;
    writeU64LE(out, off, a.valueOut);
    off += 8;
    out.set(frHex32ToBytes(a.rcmInHex, `action[${idx}].rcm_in`), off);
    off += 32;
    out.set(frHex32ToBytes(a.ownerPkInHex, `action[${idx}].owner_pk_in`), off);
    off += 32;
    out.set(frHex32ToBytes(a.nkHex, `action[${idx}].nk`), off);
    off += 32;
    out.set(frHex32ToBytes(a.rhoHex, `action[${idx}].rho`), off);
    off += 32;
    if (!Array.isArray(a.merklePathHex) || a.merklePathHex.length !== LECW2_MERKLE_DEPTH) {
      throw new Error(`action[${idx}].merkle_path must have ${LECW2_MERKLE_DEPTH} nodes`);
    }
    for (let level = 0; level < LECW2_MERKLE_DEPTH; level++) {
      out.set(frHex32ToBytes(a.merklePathHex[level]!, `action[${idx}].merkle_path[${level}]`), off);
      off += 32;
    }
    if (!Number.isInteger(a.merkleIndex) || a.merkleIndex < 0 || a.merkleIndex > 0xffffffff) {
      throw new Error(`action[${idx}].merkle_index must be a u32`);
    }
    writeU32LE(out, off, a.merkleIndex);
    off += 4;
    out.set(frHex32ToBytes(a.rcmOutHex, `action[${idx}].rcm_out`), off);
    off += 32;
    out.set(frHex32ToBytes(a.ownerPkOutHex, `action[${idx}].owner_pk_out`), off);
    off += 32;
    out.set(frHex32ToBytes(a.dHex, `action[${idx}].d`), off);
    off += 32;
  }
  if (off !== LECW2_K2_BYTES) throw new Error('internal LECW2 length drift');
  return out;
}

/** Strict K=2 `LECW2` parser mirroring `parse_lecw2_k2` (Rust). */
export function parseLecw2K2(bytes: Uint8Array): Lecw2ParseResult {
  if (!(bytes instanceof Uint8Array) || bytes.length !== LECW2_K2_BYTES) {
    return {
      ok: false,
      code: 'E-1113',
      message: `LECW2 K=2 witness must be exactly ${LECW2_K2_BYTES} B, got ${bytes?.length ?? 0} B`,
    };
  }
  for (let i = 0; i < LECW2_MAGIC.length; i++) {
    if (bytes[i] !== LECW2_MAGIC.charCodeAt(i)) {
      return { ok: false, code: 'E-1113', message: 'invalid LECW2 magic' };
    }
  }
  if (bytes[5] !== LECW2_VERSION) return { ok: false, code: 'E-1113', message: 'unsupported LECW2 version' };
  if (bytes[6] !== LECW2_KIND_K2) return { ok: false, code: 'E-1113', message: 'LECW2 kind must be K=2' };
  if (bytes[7] !== 0 || bytes[8] !== 0) return { ok: false, code: 'E-1113', message: 'LECW2 reserved u16 must be 0' };
  const feeLem = readU64LE(bytes, 9);
  const unshieldAmountLem = readU64LE(bytes, 17);
  const deadlineHeight = readU64LE(bytes, 25);
  const recipientPkh32 = bytes.slice(33, 65);
  const actions: Lecw2ActionMeta[] = [];
  let off = LECW2_HEADER_BYTES;
  for (let idx = 0; idx < 2; idx++) {
    const flags = bytes[off]!;
    if ((flags & ~0x03) !== 0) {
      return { ok: false, code: 'E-1113', message: `action[${idx}] reserved flag bits must be 0` };
    }
    const isDummy = (flags & 0x01) !== 0;
    const isStatic = (flags & 0x02) !== 0;
    off += 1;
    const takeFr = (label: string): string => {
      const slice = bytes.slice(off, off + 32);
      off += 32;
      if (le32ToFrCanonicalV2(slice) === null) {
        throw Object.assign(new Error(`${label} is not a canonical BN254 Fr`), { lecCode: 'E-1113' });
      }
      return bytesToHexLower(slice);
    };
    try {
      const anchorHex = takeFr(`action[${idx}].anchor`);
      const valueIn = readU64LE(bytes, off);
      off += 8;
      const valueOut = readU64LE(bytes, off);
      off += 8;
      const rcmInHex = takeFr(`action[${idx}].rcm_in`);
      const ownerPkInHex = takeFr(`action[${idx}].owner_pk_in`);
      const nkHex = takeFr(`action[${idx}].nk`);
      const rhoHex = takeFr(`action[${idx}].rho`);
      const merklePathHex: string[] = [];
      for (let level = 0; level < LECW2_MERKLE_DEPTH; level++) {
        merklePathHex.push(takeFr(`action[${idx}].merkle_path[${level}]`));
      }
      const merkleIndex = readU32LE(bytes, off);
      off += 4;
      const rcmOutHex = takeFr(`action[${idx}].rcm_out`);
      const ownerPkOutHex = takeFr(`action[${idx}].owner_pk_out`);
      const dHex = takeFr(`action[${idx}].d`);
      actions.push({
        isDummy,
        isStatic,
        anchorHex,
        valueIn,
        valueOut,
        rcmInHex,
        ownerPkInHex,
        nkHex,
        rhoHex,
        merklePathHex,
        merkleIndex,
        rcmOutHex,
        ownerPkOutHex,
        dHex,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return { ok: false, code: 'E-1113', message: msg };
    }
  }
  if (feeLem !== 0n) return { ok: false, code: 'E-1113', message: 'FEE_NONZERO: testnet LECW2 fee_lem must be 0' };
  if (unshieldAmountLem > 0n) {
    for (let i = 20; i < 32; i++) {
      if (recipientPkh32[i] !== 0) return { ok: false, code: 'E-1113', message: 'recipient_pkh_32[20..32] must be 0^12' };
    }
    let any = false;
    for (let i = 0; i < 20; i++) if (recipientPkh32[i] !== 0) any = true;
    if (!any) return { ok: false, code: 'E-1113', message: 'recipient_pkh_32[0..20] must be non-zero' };
  } else {
    for (let i = 0; i < 32; i++) {
      if (recipientPkh32[i] !== 0) return { ok: false, code: 'E-1113', message: 'z→z witness requires recipient_pkh_32 = 0^32' };
    }
  }
  const sum =
    actions[0]!.valueIn - actions[0]!.valueOut + actions[1]!.valueIn - actions[1]!.valueOut;
  if (sum !== unshieldAmountLem) {
    return {
      ok: false,
      code: 'E-1113',
      message: `VALUE_BALANCE: Σ (value_in − value_out) = ${sum} != unshield_amount_lem ${unshieldAmountLem}`,
    };
  }
  return {
    ok: true,
    bytes,
    meta: {
      feeLem,
      unshieldAmountLem,
      deadlineHeight,
      recipientPkh32,
      recipientPkh32Hex: bytesToHexLower(recipientPkh32),
      actionKind: unshieldAmountLem > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER,
      actions: [actions[0]!, actions[1]!],
    },
  };
}
