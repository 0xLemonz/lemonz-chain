/**
 * Phase 9B Wave 2B — **`LECS2` circuit-v2 shielded bundle** wire codec, canonical
 * `ext_data_hash` binding, verification policy and the dedicated
 * `lec-groth16-gate-v2.wasm` bridge (Unshield z→t + v2 z→z transfer).
 *
 * The v1 module (`shielded-v1.ts`, `LECS1`, domain `5,505,025`) stays byte-for-byte
 * untouched: dual-track coexistence, the three live `v1` notes (`30 LEC`) stay valid.
 *
 *   LECS2 wire (little-endian throughout):
 *     magic                  5 B   "LECS2"
 *     wire_version           1 B   = 1
 *     bundle_kind            1 B   K ∈ {2, 8}
 *     flags                  1 B   = 0 (must be 0)
 *     fee_lem                8 B   u64 LE  (testnet policy: must be 0)
 *     proof                128 B   compressed BN254 Groth16 (a|b|c)
 *     action[0..K]         128 B each: anchor(32) | nf(32) | cm_out(32) | value_balance(32)
 *                                      — canonical BN254 Fr, 32-byte LE, strictly < q
 *     ext_data_hash         32 B   masked 253-bit SHA-256 digest (top 3 bits zero, < q)
 *     recipient_pkh_32      32 B   account_id[20] ‖ 0^12   (0^32 for z→z)
 *     unshield_amount_lem    8 B   u64 LE  (gross exit; 0 for z→z)
 *     deadline_height        8 B   u64 LE  (0 = no deadline)
 *     total_len              4 B   u32 LE == total byte length
 *   Total: 228 + 128·K bytes (K=2 → 484 B, K=8 → 1,252 B).
 *
 * Public inputs (`4K + 2` = 10 / 34 words, canonical 32-byte LE):
 *     [0]        domain_id_v2 = 5,505,026 = 0x540002 (chain 0x54, circuit v2)
 *     [4i+1..4]  anchor_i, nf_i, cm_out_i, value_balance_i
 *     [4K+1]     ext_data_hash
 *
 * `action_kind` is **derived** (`unshield_amount_lem > 0 ? 0x01 : 0x00`) and never
 * travels on the wire. `txid = SHA-256("LECS2_TXID_V1" ‖ raw)`.
 *
 * Canonical `ext_data_hash` (Jack `#755`, bit-for-bit identical to the Rust
 * `compute_ext_data_hash_v2` and the gate-v2 wasm):
 *   preimage = utf8("LEC_EXT_DATA_V2") ‖ u8(1) ‖ u8(0x54) ‖ u8(action_kind)
 *            ‖ recipient_pkh_32[32] ‖ u64le(unshield_lem) ‖ u64le(fee_lem)
 *            ‖ u64le(deadline_height)                                      (74 B, no NUL)
 *   ext_data_hash = int_le(SHA-256(preimage)) & ((1 << 253) - 1)   (< 2^253 < q)
 */
import { sha256 } from './crypto';
import { LecError } from './types';
import { GATE_ERROR_CODES } from './verifier';
import {
  BN254_FR_MODULUS,
  frToLe32,
  le32ToFrCanonical,
} from './poseidon-bn254';
import {
  SHIELDED_VK2_V2_SHA256,
  SHIELDED_VK8_V2_SHA256,
  SHIELDED_VK2_V2_BYTES_LEN,
  SHIELDED_VK8_V2_BYTES_LEN,
} from './shielded-vk-embedded';

// ───────────────────────────── Pinned constants ─────────────────────────────

export const SHIELDED_V2_MAGIC = 'LECS2';
export const SHIELDED_V2_MAGIC_BYTES = 5;
export const SHIELDED_V2_WIRE_VERSION = 1;
export const SHIELDED_V2_CIRCUIT_VERSION = 2;
/** Testnet chain id bound into `domain_id_v2` (0x54 = 84). */
export const SHIELDED_V2_CHAIN_ID = 0x54;
/** `domain_id_v2 = chain_id · 2^16 + circuit_version` = 5,505,026 = 0x540002. */
export const SHIELDED_V2_DOMAIN_ID = SHIELDED_V2_CHAIN_ID * 0x10000 + SHIELDED_V2_CIRCUIT_VERSION; // 5505026
export const SHIELDED_V2_SETUP_LABEL = 'single-party testnet setup (NOT mainnet MPC ceremony)';
export const SHIELDED_V2_PROOF_BYTES = 128;
export const SHIELDED_V2_ACTION_PUBLIC_BYTES = 128;
export const SHIELDED_V2_HEADER_BYTES = 16; // magic(5)+version(1)+kind(1)+flags(1)+fee(8)
export const SHIELDED_V2_EXIT_META_BYTES = 80; // ext(32)+recipient(32)+amount(8)+deadline(8)
export const SHIELDED_V2_TRAILER_BYTES = 4;
export const SHIELDED_V2_K2_BYTES = 484;
export const SHIELDED_V2_K8_BYTES = 1252;
export const SHIELDED_V2_MAX_BUNDLE_BYTES = SHIELDED_V2_K8_BYTES;
export const SHIELDED_V2_KIND_VALUES = [2, 8] as const;
export type ShieldedV2BundleKind = (typeof SHIELDED_V2_KIND_VALUES)[number];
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
export const SHIELDED_V2_TAG_DIV = 7;
/** Maximum supply on the LEC testnet (`21,000,000 LEC × 10^8 lemoni`). */
export const SHIELDED_V2_MAX_SUPPLY_LEM = 21_000_000n * 100_000_000n;
/** `LECS2` txid domain separation label (`LECS2_TXID_V1`, no NUL). */
export const LECS2_TXID_DOMAIN = 'LECS2_TXID_V1';

/** Official v2 pins (must equal `crates/lec-groth16-shielded/fixtures/manifest_v2.json`). */
export const SHIELDED_VK2_V2_PIN = SHIELDED_VK2_V2_SHA256; // 0e246ab9… (584 B)
export const SHIELDED_VK8_V2_PIN = SHIELDED_VK8_V2_SHA256; // 1c84a90c… (1,352 B)
export const SHIELDED_VK2_V2_PIN_BYTES = SHIELDED_VK2_V2_BYTES_LEN;
export const SHIELDED_VK8_V2_PIN_BYTES = SHIELDED_VK8_V2_BYTES_LEN;

const DOMAIN_V2_LE32 = frToLe32(BigInt(SHIELDED_V2_DOMAIN_ID));

// ───────────────────────────── Helpers ─────────────────────────────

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

function readU32LE(bytes: Uint8Array, off: number): number {
  return (
    (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0
  );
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

function leBytesToBigIntUnsigned(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/** `true` iff `bytes` starts with the 5-byte `LECS2` magic. */
export function hasShieldedV2Magic(bytes: Uint8Array): boolean {
  if (bytes.length < SHIELDED_V2_MAGIC_BYTES) return false;
  for (let i = 0; i < SHIELDED_V2_MAGIC_BYTES; i++) {
    if (bytes[i] !== SHIELDED_V2_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

/**
 * Canonical `ext_data_hash` (Jack `#755`): 74-byte preimage →
 * `SHA-256` → 253-bit masked little-endian integer (`< 2^253 < q`).
 */
export function computeExtDataHashV2(args: {
  /** 0x00 z→z / 0x01 unshield. Derived from `unshieldAmountLem > 0` by the callers. */
  actionKind: number;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  feeLem: bigint;
  deadlineHeight: bigint;
  chainId?: number;
}): bigint {
  const pre = extDataHashPreimageV2(args);
  return leBytesToBigIntUnsigned(sha256(pre)) & EXT_DATA_HASH_MASK;
}

/** The exact 74-byte `ext_data_hash` preimage (exported for tests / parity vectors). */
export function extDataHashPreimageV2(args: {
  actionKind: number;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  feeLem: bigint;
  deadlineHeight: bigint;
  chainId?: number;
}): Uint8Array {
  if (args.recipientPkh32.length !== 32) throw new Error('recipient_pkh_32 must be 32 B');
  if (args.actionKind !== ACTION_KIND_UNSHIELD && args.actionKind !== ACTION_KIND_SHIELDED_TRANSFER) {
    throw new Error(`invalid action_kind ${args.actionKind}`);
  }
  const chainId = args.chainId ?? SHIELDED_V2_CHAIN_ID;
  if (!Number.isInteger(chainId) || chainId < 0 || chainId > 0xff) {
    throw new Error('chain_id must fit in one byte (chain_id_len = 1)');
  }
  if (args.unshieldAmountLem < 0n || args.unshieldAmountLem > 0xffffffffffffffffn) {
    throw new Error('unshield_amount_lem out of u64 range');
  }
  if (args.feeLem < 0n || args.feeLem > 0xffffffffffffffffn) throw new Error('fee_lem out of u64 range');
  if (args.deadlineHeight < 0n || args.deadlineHeight > 0xffffffffffffffffn) {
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

/** `LECS2` txid = `SHA-256("LECS2_TXID_V1" ‖ raw)`. */
export function computeShieldedV2Txid(raw: Uint8Array): Uint8Array {
  const domain = new TextEncoder().encode(LECS2_TXID_DOMAIN);
  const buf = new Uint8Array(domain.length + raw.length);
  buf.set(domain, 0);
  buf.set(raw, domain.length);
  return sha256(buf);
}

// ───────────────────────────── Wire codec ─────────────────────────────

export interface ShieldedV2ActionPublic {
  /** 32-byte LE canonical fields. */
  anchor: Uint8Array;
  nf: Uint8Array;
  cmOut: Uint8Array;
  valueBalance: Uint8Array;
  /** Decoded canonical values. */
  anchorFr: bigint;
  nfFr: bigint;
  cmOutFr: bigint;
  valueBalanceFr: bigint;
  /** `nf == 0` ⇒ dummy output action (never enters `seenNf` / IMT). */
  isDummy: boolean;
}

export interface ParsedShieldedBundleV2 {
  version: 2;
  raw: Uint8Array;
  wireVersion: number;
  kind: ShieldedV2BundleKind;
  actionWeight: number;
  feeLem: bigint;
  proof: Uint8Array;
  actions: ShieldedV2ActionPublic[];
  /** Public input `4K + 1`: masked 253-bit `ext_data_hash`. */
  extDataHashFr: bigint;
  extDataHashBytes: Uint8Array;
  /** Raw 32-byte `recipient_pkh_32` (account_id[20] ‖ 0^12; zero for z→z). */
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
  /** Derived `action_kind` (`0x01` unshield / `0x00` shielded transfer). */
  actionKind: number;
  /** `(4K + 2) × 32` canonical LE public-input bytes ([0]=domain, [4K+1]=ext_data_hash). */
  publicInputs: Uint8Array;
  /** Non-zero nullifiers (dummy actions contribute none). */
  spendNullifiers: Uint8Array[];
}

function parseFieldCanonical(bytes: Uint8Array, label: string): bigint {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError(
      'E-1103',
      `SHIELDED_V2_WIRE: ${label} is not a canonical BN254 Fr element (< q required)`,
    );
  }
  return v;
}

/**
 * Strict `LECS2` wire parser: magic, versions, exact length/trailer, canonical
 * `< q` words, `ext_data_hash < 2^253`. Does NOT run the policy checks
 * (call `checkShieldedV2Policy`) and does not verify the proof.
 */
export function parseShieldedBundleV2(bytes: Uint8Array): ParsedShieldedBundleV2 {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'SHIELDED_V2_WIRE: bundle must be bytes');
  if (bytes.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
    throw new LecError(
      'E-1106',
      `PAYLOAD_TOO_LARGE: LECS2 bundle ${bytes.length} B exceeds ${SHIELDED_V2_MAX_BUNDLE_BYTES} B`,
    );
  }
  const minLen = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES + SHIELDED_V2_EXIT_META_BYTES + SHIELDED_V2_TRAILER_BYTES;
  if (bytes.length < minLen) {
    throw new LecError('E-1103', `SHIELDED_V2_WIRE: bundle truncated (${bytes.length} B < ${minLen} B)`);
  }
  if (!hasShieldedV2Magic(bytes)) {
    throw new LecError('E-1103', 'SHIELDED_V2_WIRE: invalid magic, expected LECS2');
  }
  const wireVersion = bytes[5]!;
  if (wireVersion !== SHIELDED_V2_WIRE_VERSION) {
    throw new LecError(
      'E-1109',
      `SHIELDED_V2_WIRE_VERSION: wire version ${wireVersion} != supported ${SHIELDED_V2_WIRE_VERSION}`,
    );
  }
  const kindRaw = bytes[6]!;
  if (kindRaw !== 2 && kindRaw !== 8) {
    throw new LecError('E-1103', `SHIELDED_V2_WIRE: unsupported bundle kind ${kindRaw} (expected 2 or 8)`);
  }
  const kind = kindRaw as ShieldedV2BundleKind;
  if (bytes[7] !== 0) {
    throw new LecError('E-1103', `SHIELDED_V2_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  }
  const expectedLen =
    SHIELDED_V2_HEADER_BYTES +
    SHIELDED_V2_PROOF_BYTES +
    kind * SHIELDED_V2_ACTION_PUBLIC_BYTES +
    SHIELDED_V2_EXIT_META_BYTES +
    SHIELDED_V2_TRAILER_BYTES;
  if (bytes.length !== expectedLen) {
    throw new LecError(
      'E-1103',
      `SHIELDED_V2_WIRE: bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`,
    );
  }
  const declared = readU32LE(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `SHIELDED_V2_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const feeLem = readU64LE(bytes, 8);
  const proof = bytes.slice(SHIELDED_V2_HEADER_BYTES, SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES);
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[kind];
  const publicInputs = new Uint8Array(nInputs * 32);
  publicInputs.set(DOMAIN_V2_LE32, 0);
  const actions: ShieldedV2ActionPublic[] = [];
  const spendNullifiers: Uint8Array[] = [];
  let cursor = SHIELDED_V2_HEADER_BYTES + SHIELDED_V2_PROOF_BYTES;
  for (let i = 0; i < kind; i++) {
    const anchor = bytes.slice(cursor, cursor + 32);
    const nf = bytes.slice(cursor + 32, cursor + 64);
    const cmOut = bytes.slice(cursor + 64, cursor + 96);
    const valueBalance = bytes.slice(cursor + 96, cursor + 128);
    cursor += 128;
    const anchorFr = parseFieldCanonical(anchor, `action[${i}].anchor`);
    const nfFr = parseFieldCanonical(nf, `action[${i}].nf`);
    const cmOutFr = parseFieldCanonical(cmOut, `action[${i}].cm_out`);
    const valueBalanceFr = parseFieldCanonical(valueBalance, `action[${i}].value_balance`);
    const off = (4 * i + 1) * 32;
    publicInputs.set(anchor, off);
    publicInputs.set(nf, off + 32);
    publicInputs.set(cmOut, off + 64);
    publicInputs.set(valueBalance, off + 96);
    const isDummy = nfFr === 0n;
    actions.push({
      anchor,
      nf,
      cmOut,
      valueBalance,
      anchorFr,
      nfFr,
      cmOutFr,
      valueBalanceFr,
      isDummy,
    });
    if (!isDummy) spendNullifiers.push(nf);
  }
  // Exit metadata: ext(32) ‖ recipient_pkh_32(32) ‖ amount u64 ‖ deadline u64.
  const extDataHashBytes = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  if ((extDataHashBytes[31]! & 0xe0) !== 0) {
    throw new LecError(
      'E-1103',
      'SHIELDED_V2_WIRE: NON_CANONICAL ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)',
    );
  }
  const extDataHashFr = parseFieldCanonical(extDataHashBytes, 'ext_data_hash');
  publicInputs.set(extDataHashBytes, (4 * kind + 1) * 32);
  const recipientPkh32 = bytes.slice(cursor, cursor + 32);
  cursor += 32;
  const unshieldAmountLem = readU64LE(bytes, cursor);
  cursor += 8;
  const deadlineHeight = readU64LE(bytes, cursor);
  const actionKind = unshieldAmountLem > 0n ? ACTION_KIND_UNSHIELD : ACTION_KIND_SHIELDED_TRANSFER;
  return {
    version: 2,
    raw: bytes,
    wireVersion,
    kind,
    actionWeight: kind,
    feeLem,
    proof,
    actions,
    extDataHashFr,
    extDataHashBytes,
    recipientPkh32,
    unshieldAmountLem,
    deadlineHeight,
    actionKind,
    publicInputs,
    spendNullifiers,
  };
}

/** Encode a canonical `LECS2` bundle from explicit fields (tests / wallets). */
export function encodeShieldedBundleV2(args: {
  kind: ShieldedV2BundleKind;
  feeLem: bigint;
  proof: Uint8Array;
  actions: ReadonlyArray<{
    anchor: Uint8Array;
    nf: Uint8Array;
    cmOut: Uint8Array;
    valueBalance: Uint8Array;
  }>;
  extDataHash: Uint8Array | bigint;
  recipientPkh32: Uint8Array;
  unshieldAmountLem: bigint;
  deadlineHeight: bigint;
}): Uint8Array {
  const { kind, feeLem, proof, actions } = args;
  if (kind !== 2 && kind !== 8) throw new Error(`unsupported LECS2 kind ${String(kind)}`);
  if (actions.length !== kind) throw new Error(`kind ${kind} requires ${kind} actions`);
  if (proof.length !== SHIELDED_V2_PROOF_BYTES) throw new Error('proof must be 128 B');
  if (args.recipientPkh32.length !== 32) throw new Error('recipient_pkh_32 must be 32 B');
  const extBytes =
    typeof args.extDataHash === 'bigint' ? frToLe32(args.extDataHash) : args.extDataHash.slice();
  if (extBytes.length !== 32) throw new Error('ext_data_hash must be 32 B');
  const total =
    SHIELDED_V2_HEADER_BYTES +
    SHIELDED_V2_PROOF_BYTES +
    kind * SHIELDED_V2_ACTION_PUBLIC_BYTES +
    SHIELDED_V2_EXIT_META_BYTES +
    SHIELDED_V2_TRAILER_BYTES;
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
      if (field.length !== 32) throw new Error(`${label} must be 32 B`);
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

// ───────────────────────────── Verification policy ─────────────────────────────

export type ShieldedV2PolicyErrorCode =
  | 'DOMAIN_ID'
  | 'NON_CANONICAL'
  | 'VALUE_BALANCE'
  | 'FEE_NONZERO'
  | 'RECIPIENT_INVALID'
  | 'EXT_DATA_MISMATCH';

export type ShieldedV2PolicyResult =
  | {
      ok: true;
      actionKind: number;
      spendNullifiers: Uint8Array[];
      unshieldAmountLem: bigint;
      payoutLem: bigint;
    }
  | { ok: false; code: ShieldedV2PolicyErrorCode; message: string };

/** Decode canonical `value_balance` as signed-64 (H-1); `null` when out of range. */
export function valueBalanceSigned64(v: bigint): bigint | null {
  const TWO_64 = 1n << 64n;
  if (v === 0n) return 0n;
  if (v < TWO_64) return v;
  if (v > BN254_FR_MODULUS - TWO_64) return v - BN254_FR_MODULUS;
  return null;
}

/**
 * `checkShieldedV2Policy` (blueprint Appendix B) over a strictly parsed bundle:
 *  1. public inputs canonical `< q`, `[0] == domain_id_v2`, `ext < 2^253`;
 *  2. signed-64 H-1 per action, `Σ vb_signed == unshield_amount_lem`;
 *  3. exit rules: `amount == 0 ⇒ pkh == 0^32 ∧ fee == 0 ∧ deadline == 0`;
 *     `amount > 0 ⇒ pkh[20..32] == 0^12 ∧ pkh[0..20] ≠ 0^20 ∧ fee ≤ amount ∧
 *      amount − fee ≥ 1 ∧ amount ≤ MAX_SUPPLY_LEM`;
 *  4. testnet `fee_lem == 0`;
 *  5. `ext_data_hash == recomputed` (Jack `#755` canonical order).
 * Deadline expiry is height-dependent and enforced by callers BEFORE Groth16.
 */
export function checkShieldedV2Policy(bundle: ParsedShieldedBundleV2): ShieldedV2PolicyResult {
  const nInputs = SHIELDED_V2_PUBLIC_INPUT_COUNTS[bundle.kind];
  if (bundle.publicInputs.length !== nInputs * 32) {
    return {
      ok: false,
      code: 'NON_CANONICAL',
      message: `SHIELDED_V2_POLICY: public-input length ${bundle.publicInputs.length} != ${nInputs * 32}`,
    };
  }
  for (let i = 0; i < nInputs; i++) {
    if (le32ToFrCanonical(bundle.publicInputs.subarray(i * 32, i * 32 + 32)) === null) {
      return {
        ok: false,
        code: 'NON_CANONICAL',
        message: `SHIELDED_V2_POLICY: public input[${i}] is not < BN254 Fr modulus`,
      };
    }
  }
  const domain = le32ToFrCanonical(bundle.publicInputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_V2_DOMAIN_ID)) {
    return {
      ok: false,
      code: 'DOMAIN_ID',
      message: `SHIELDED_V2_DOMAIN: public input[0] ${String(domain)} != SHIELDED_V2_DOMAIN_ID ${SHIELDED_V2_DOMAIN_ID}`,
    };
  }
  if ((bundle.extDataHashBytes[31]! & 0xe0) !== 0 || bundle.extDataHashFr >= 1n << 253n) {
    return {
      ok: false,
      code: 'NON_CANONICAL',
      message: 'SHIELDED_V2_POLICY: NON_CANONICAL ext_data_hash must be < 2^253',
    };
  }
  // H-1: signed-64 per action, integer Σ == unshield_amount_lem.
  let signedSum = 0n;
  for (let i = 0; i < bundle.actions.length; i++) {
    const vb = bundle.actions[i]!.valueBalanceFr;
    const signed = valueBalanceSigned64(vb);
    if (signed === null) {
      return {
        ok: false,
        code: 'VALUE_BALANCE',
        message: `SHIELDED_V2_VALUE_BALANCE: action[${i}].value_balance ${vb.toString()} does not fit in signed 64 bits (H-1)`,
      };
    }
    signedSum += signed;
  }
  if (signedSum !== bundle.unshieldAmountLem) {
    return {
      ok: false,
      code: 'VALUE_BALANCE',
      message: `SHIELDED_V2_VALUE_BALANCE: Σ value_balance (signed) = ${signedSum.toString()} != unshield_amount_lem ${bundle.unshieldAmountLem.toString()}`,
    };
  }
  if (bundle.feeLem !== 0n) {
    return {
      ok: false,
      code: 'FEE_NONZERO',
      message: `SHIELDED_V2_FEE_NONZERO: testnet LECS2 fee_lem must be 0, got ${bundle.feeLem.toString()}`,
    };
  }
  const pkh = bundle.recipientPkh32;
  if (bundle.unshieldAmountLem === 0n) {
    // Canonical z→z null exit: 0^32, 0, 0, 0.
    let anyPkh = false;
    for (let i = 0; i < 32; i++) if (pkh[i] !== 0) anyPkh = true;
    if (anyPkh || bundle.feeLem !== 0n || bundle.deadlineHeight !== 0n) {
      return {
        ok: false,
        code: 'RECIPIENT_INVALID',
        message: 'SHIELDED_V2_RECIPIENT_INVALID: z→z bundle requires recipient_pkh_32 = 0^32, fee = 0, deadline = 0',
      };
    }
  } else {
    for (let i = 20; i < 32; i++) {
      if (pkh[i] !== 0) {
        return {
          ok: false,
          code: 'RECIPIENT_INVALID',
          message: 'SHIELDED_V2_RECIPIENT_INVALID: recipient_pkh_32[20..32] must be 0^12',
        };
      }
    }
    let anyAccount = false;
    for (let i = 0; i < 20; i++) if (pkh[i] !== 0) anyAccount = true;
    if (!anyAccount) {
      return {
        ok: false,
        code: 'RECIPIENT_INVALID',
        message: 'SHIELDED_V2_RECIPIENT_INVALID: recipient_pkh_32[0..20] must be non-zero',
      };
    }
    if (bundle.feeLem > bundle.unshieldAmountLem || bundle.unshieldAmountLem - bundle.feeLem < 1n) {
      return {
        ok: false,
        code: 'VALUE_BALANCE',
        message: 'SHIELDED_V2_VALUE_BALANCE: fee must be ≤ amount and payout (amount − fee) ≥ 1',
      };
    }
    if (bundle.unshieldAmountLem > SHIELDED_V2_MAX_SUPPLY_LEM) {
      return {
        ok: false,
        code: 'VALUE_BALANCE',
        message: 'SHIELDED_V2_VALUE_BALANCE: unshield_amount_lem exceeds MAX_SUPPLY_LEM',
      };
    }
  }
  const expectedExt = computeExtDataHashV2({
    actionKind: bundle.actionKind,
    recipientPkh32: pkh,
    unshieldAmountLem: bundle.unshieldAmountLem,
    feeLem: bundle.feeLem,
    deadlineHeight: bundle.deadlineHeight,
  });
  if (bundle.extDataHashFr !== expectedExt) {
    return {
      ok: false,
      code: 'EXT_DATA_MISMATCH',
      message:
        'SHIELDED_V2_EXT_DATA_MISMATCH: wire ext_data_hash != recomputed SHA-256("LEC_EXT_DATA_V2" ‖ fields) & (2^253−1)',
    };
  }
  const payoutLem = bundle.unshieldAmountLem - bundle.feeLem;
  return {
    ok: true,
    actionKind: bundle.actionKind,
    spendNullifiers: bundle.spendNullifiers,
    unshieldAmountLem: bundle.unshieldAmountLem,
    payoutLem,
  };
}

/** `true` iff the bundle deadline expired at `currentHeight` (`0` = no deadline). */
export function isShieldedV2DeadlineExpired(bundle: ParsedShieldedBundleV2, currentHeight: number | bigint): boolean {
  if (bundle.deadlineHeight === 0n) return false;
  return BigInt(currentHeight) > bundle.deadlineHeight;
}

// ───────────────────────────── WASM gate-v2 bridge ─────────────────────────────

export interface GateV2WasmExports {
  memory: WebAssembly.Memory;
  lec_gate_v2_abi_version(): number;
  lec_gate_v2_alloc(len: number): number;
  lec_gate_v2_ptr(): number;
  verify_lecs2(len: number): number;
  lec_gate_v2_input_count(kind: number): number;
}

export const GATE_V2_ABI_VERSION = 1;

/** Extra (v2 policy) gate codes layered on top of the shared v1 gate codes. */
export const GATE_V2_POLICY_ERROR_CODES = {
  DomainId: -20,
  ExtDataMismatch: -21,
  ValueBalance: -22,
  FeeNonzero: -23,
  RecipientInvalid: -24,
  NonCanonical: -25,
  WitnessInvalid: -26,
} as const;

export function gateV2ErrorTag(code: number): string {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) {
    if (value === code) return name;
  }
  for (const [name, value] of Object.entries(GATE_V2_POLICY_ERROR_CODES)) {
    if (value === code) return name;
  }
  return 'UnknownError';
}

export interface ShieldedV2GateResult {
  ok: boolean;
  code: number;
  tag: string;
}

/**
 * Dedicated `lec_groth16_gate_v2.wasm` instance (zero imports, embedded pinned
 * `vk2_v2_shielded.bin` / `vk8_v2_shielded.bin`, `circuit_version = 2`). Separate
 * from the v1 `ShieldedVerifier` — a v1 proof never verifies here and vice-versa.
 */
export class ShieldedV2Verifier {
  /** Count of `verify_lecs2` wasm invocations (gate-order adversarial tests). */
  wasmVerifyCalls = 0;

  private constructor(private readonly exports: GateV2WasmExports) {}

  static async create(source: WebAssembly.Module | Uint8Array | ArrayBuffer): Promise<ShieldedV2Verifier> {
    let mod: WebAssembly.Module;
    if (typeof WebAssembly.Module === 'function' && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source as unknown as BufferSource);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error('lec-groth16-gate-v2 wasm: unsupported source');
    }
    if (WebAssembly.Module.imports(mod).length !== 0) {
      throw new Error('lec-groth16-gate-v2 wasm: expected zero imports');
    }
    const instance = (await WebAssembly.instantiate(mod, {})) as unknown as WebAssembly.Instance;
    const ex = instance.exports as unknown as Partial<GateV2WasmExports>;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error('lec-groth16-gate-v2 wasm: missing exported memory');
    }
    for (const fn of [
      'lec_gate_v2_abi_version',
      'lec_gate_v2_alloc',
      'lec_gate_v2_ptr',
      'verify_lecs2',
      'lec_gate_v2_input_count',
    ] as const) {
      if (typeof (ex as unknown as Record<string, unknown>)[fn] !== 'function') {
        throw new Error(`lec-groth16-gate-v2 wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_v2_abi_version!() !== GATE_V2_ABI_VERSION) {
      throw new Error(
        `lec-groth16-gate-v2 wasm: ABI ${ex.lec_gate_v2_abi_version!()} != ${GATE_V2_ABI_VERSION}`,
      );
    }
    return new ShieldedV2Verifier(ex as GateV2WasmExports);
  }

  /** Expected public-input count of the pinned v2 circuit for `kind` (10 / 34). */
  inputCount(kind: ShieldedV2BundleKind): number {
    return this.exports.lec_gate_v2_input_count(kind);
  }

  /**
   * Verify a parsed `LECS2` bundle: policy (domain, signed-64 H-1, exit rules,
   * testnet fee, canonical ext_data_hash recompute) then the real 128 B BN254
   * Groth16 proof through the pinned gate-v2 wasm.
   */
  verifyBundle(bundle: ParsedShieldedBundleV2): ShieldedV2GateResult {
    const policy = checkShieldedV2Policy(bundle);
    if (!policy.ok) {
      throw new LecError('E-1103', policy.message);
    }
    return this.verifyRaw(bundle.raw);
  }

  /** Raw `verify_lecs2(len)` on the exact bundle bytes (parse + policy + pairing). */
  verifyRaw(raw: Uint8Array): ShieldedV2GateResult {
    if (raw.length === 0 || raw.length > SHIELDED_V2_MAX_BUNDLE_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    this.wasmVerifyCalls += 1;
    const ptr = this.exports.lec_gate_v2_alloc(raw.length) >>> 0;
    if (ptr === 0) {
      return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    }
    new Uint8Array(this.exports.memory.buffer, ptr, raw.length).set(raw);
    const code = this.exports.verify_lecs2(raw.length);
    return { ok: code === 0, code, tag: gateV2ErrorTag(code) };
  }
}

/** Map a gate-v2 failure to the canonical fail-closed `LecError`. */
export function shieldedV2GateError(result: ShieldedV2GateResult): LecError {
  if (
    result.code === GATE_ERROR_CODES.NotInitialized ||
    result.code === GATE_ERROR_CODES.BadArgument
  ) {
    return new LecError('E-1114', `VERIFIER_UNAVAILABLE: gate-v2 error ${result.tag}`);
  }
  if (
    result.code === GATE_ERROR_CODES.TooManyPublicInputs ||
    result.code === GATE_ERROR_CODES.PublicInputCountMismatch ||
    result.code === GATE_ERROR_CODES.PvkHashMismatch
  ) {
    return new LecError('E-1109', `SHIELDED_V2_GATE: ${result.tag} (code ${result.code})`);
  }
  if (result.code === GATE_V2_POLICY_ERROR_CODES.ExtDataMismatch) {
    return new LecError('E-1103', 'SHIELDED_V2_EXT_DATA_MISMATCH: ext_data_hash does not bind these exit fields');
  }
  if (
    result.code === GATE_V2_POLICY_ERROR_CODES.FeeNonzero ||
    result.code === GATE_V2_POLICY_ERROR_CODES.ValueBalance ||
    result.code === GATE_V2_POLICY_ERROR_CODES.RecipientInvalid ||
    result.code === GATE_V2_POLICY_ERROR_CODES.DomainId ||
    result.code === GATE_V2_POLICY_ERROR_CODES.NonCanonical ||
    result.code === GATE_V2_POLICY_ERROR_CODES.WitnessInvalid
  ) {
    return new LecError('E-1103', `SHIELDED_V2_POLICY: gate-v2 rejected (${result.tag}, code ${result.code})`);
  }
  return new LecError('E-1103', `PROOF_INVALID: gate-v2 rejected the LECS2 proof (${result.tag})`);
}

/** Stable `GET /v1/shielded/params` v2 additions (all v1 fields stay untouched). */
export function shieldedV2ParamsStatic() {
  return {
    circuit_version_v2: SHIELDED_V2_CIRCUIT_VERSION,
    vk2_v2_sha256: SHIELDED_VK2_V2_PIN,
    vk8_v2_sha256: SHIELDED_VK8_V2_PIN,
    unshield_v2_enabled: true as const,
    shielded_v2_circuit_version: SHIELDED_V2_CIRCUIT_VERSION,
    shielded_v2_chain_id: SHIELDED_V2_CHAIN_ID,
    shielded_v2_domain_id: SHIELDED_V2_DOMAIN_ID,
    shielded_v2_setup_label: SHIELDED_V2_SETUP_LABEL,
    shielded_v2_wire_magic: SHIELDED_V2_MAGIC,
    shielded_v2_wire_version: SHIELDED_V2_WIRE_VERSION,
    shielded_v2_bundle_kinds: [...SHIELDED_V2_KIND_VALUES],
    shielded_v2_public_inputs: {
      '2': SHIELDED_V2_PUBLIC_INPUT_COUNTS[2],
      '8': SHIELDED_V2_PUBLIC_INPUT_COUNTS[8],
    },
    shielded_v2_media: { unshield: 'application/lecunshield2', transfer: 'application/lecs2' },
    shielded_v2_bundle_bytes: { '2': SHIELDED_V2_K2_BYTES, '8': SHIELDED_V2_K8_BYTES },
    ext_data_hash_domain: EXT_DATA_DOMAIN,
    ext_data_hash_bits: EXT_DATA_HASH_BITS,
    poseidon_tag_div: SHIELDED_V2_TAG_DIV,
  };
}
