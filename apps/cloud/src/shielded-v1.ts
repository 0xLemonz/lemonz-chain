/**
 * Phase 8B Wave 2 — **`LECS1` real shielded (BN254 Groth16 `ShieldedActionCircuit`)**
 * bundle wire codec, verification policy and `lec-groth16-gate` WASM bridge.
 *
 * Distinct from `LECT1` public (transparent, Ed25519) txs and from the legacy
 * `LECB1` dev-fixture bundles:
 *
 *   LECS1 wire (little-endian throughout):
 *     magic             5 B   "LECS1"
 *     wire_version      1 B   = 1
 *     bundle_kind       1 B   K ∈ {2, 8} actions
 *     flags             1 B   = 0 (reserved; must be 0)
 *     fee_lem           8 B   u64 LE (public fee; must equal Σ value_balance mod q)
 *     proof           128 B   compressed BN254 Groth16 (a, b, c)
 *     action[0..K]    128 B each: anchor(32) | nf(32) | cm_out(32) | value_balance(32)
 *                             — canonical BN254 Fr, 32-byte LE, strictly < q
 *     total_len         4 B   u32 LE == total byte length
 *   Total: 148 + 128·K bytes (K=2 → 404 B, K=8 → 1,172 B).
 *
 * Public input vector (`1 + 4·K` = 9 or 33 canonical 32-byte LE words):
 *     [0]  domain_id = SHIELDED_DOMAIN_ID = 5505025 = 0x540001 (chain_id 0x54, circuit v1)
 *     [4i+1] anchor_i, [4i+2] nf_i, [4i+3] cm_out_i, [4i+4] value_balance_i
 *
 * Policy (enforced here + ChainDO):
 *   - every public input is a canonical `Fr` (`< q`; `q` and `x + q` rejected)
 *   - `inputs[0] == SHIELDED_DOMAIN_ID`
 *   - `Σ value_balance_i mod q == fee_lem`
 *   - `nf == 0` ⇒ dummy output action (never inserted into `seenNf` / IMT);
 *     `nf != 0` ⇒ double-spend checked by ChainDO (`409 NULLIFIER_SPENT`)
 *   - anchor must be in the canonical anchor history (`BAD_ANCHOR` otherwise)
 *
 * Pinned keys (single-party testnet setup — NOT a mainnet MPC ceremony):
 *   vk2_shielded.bin 552 B  sha256 7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f
 *   vk8_shielded.bin 1320 B sha256 f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b
 */

import { sha256, toHex } from './crypto';
import { LecError } from './types';
import { GateWasm, GATE_ERROR_CODES, gateErrorTag, decodeBase64 } from './verifier';
import {
  BN254_FR_MODULUS,
  EMPTY_ROOT_BN254_HEX,
  EMPTY_ROOTS_BN254_VECTOR_SHA256,
  POSEIDON1_BN254_PARAMS_SHA256,
  frToLe32,
  le32ToFrCanonical,
} from './poseidon-bn254';
import {
  SHIELDED_VK2_B64,
  SHIELDED_VK2_BYTES_LEN,
  SHIELDED_VK2_SHA256,
  SHIELDED_VK8_B64,
  SHIELDED_VK8_BYTES_LEN,
  SHIELDED_VK8_SHA256,
} from './shielded-vk-embedded';

// ───────────────────────────── Pinned constants ─────────────────────────────

export const SHIELDED_MAGIC = 'LECS1';
export const SHIELDED_MAGIC_BYTES = 5;
export const SHIELDED_WIRE_VERSION = 1;
export const SHIELDED_CIRCUIT_VERSION = 1;
/** Testnet chain id bound into `domain_id` (0x54 = 84). */
export const SHIELDED_CHAIN_ID = 0x54;
/** `domain_id = chain_id · 2^16 + circuit_version` = 5,505,025 = 0x540001. */
export const SHIELDED_DOMAIN_ID = SHIELDED_CHAIN_ID * 0x10000 + SHIELDED_CIRCUIT_VERSION; // 5505025
export const SHIELDED_SETUP_LABEL = 'single-party testnet setup (NOT mainnet MPC ceremony)';
export const SHIELDED_PROOF_BYTES = 128;
export const SHIELDED_ACTION_PUBLIC_BYTES = 128;
export const SHIELDED_HEADER_BYTES = SHIELDED_MAGIC_BYTES + 1 + 1 + 1 + 8; // 16
export const SHIELDED_TRAILER_BYTES = 4;
export const SHIELDED_MAX_BUNDLE_BYTES = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + 8 * SHIELDED_ACTION_PUBLIC_BYTES + SHIELDED_TRAILER_BYTES; // 1,172
export const SHIELDED_KIND_VALUES = [2, 8] as const;
export type ShieldedBundleKind = (typeof SHIELDED_KIND_VALUES)[number];
export const SHIELDED_PUBLIC_INPUT_COUNTS: Record<ShieldedBundleKind, number> = { 2: 9, 8: 33 };
export const SHIELDED_MAX_ACTION_WEIGHT = 8;
export const SHIELDED_MAX_BUNDLES_PER_BLOCK = 2;

/** Official pins (must equal `crates/lec-groth16-shielded/fixtures/manifest.json`). */
export const SHIELDED_VK2_PIN = '7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f';
export const SHIELDED_VK8_PIN = 'f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b';

/** Lowercase hex SHA-256 of the embedded `vk2_shielded.bin` / `vk8_shielded.bin`. */
export const shieldedVk2Sha256Hex = SHIELDED_VK2_SHA256;
export const shieldedVk8Sha256Hex = SHIELDED_VK8_SHA256;

const DOMAIN_ID_LE32 = frToLe32(BigInt(SHIELDED_DOMAIN_ID));

// ───────────────────────────── Wire codec ─────────────────────────────

export interface ShieldedActionPublic {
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
  /** `nf == 0` ⇒ output-only dummy action (never enters `seenNf`/IMT). */
  isDummy: boolean;
}

export interface ParsedShieldedBundle {
  raw: Uint8Array;
  wireVersion: number;
  kind: ShieldedBundleKind;
  actionWeight: number;
  feeLem: bigint;
  proof: Uint8Array;
  actions: ShieldedActionPublic[];
  /** `(1 + 4·K) × 32` canonical LE public-input bytes (domain_id first). */
  publicInputs: Uint8Array;
}

export function hasShieldedMagic(bytes: Uint8Array): boolean {
  if (bytes.length < SHIELDED_MAGIC_BYTES) return false;
  for (let i = 0; i < SHIELDED_MAGIC_BYTES; i++) {
    if (bytes[i] !== SHIELDED_MAGIC.charCodeAt(i)) return false;
  }
  return true;
}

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

function parseFieldCanonical(bytes: Uint8Array, label: string): bigint {
  const v = le32ToFrCanonical(bytes);
  if (v === null) {
    throw new LecError(
      'E-1103',
      `SHIELDED_WIRE: ${label} is not a canonical BN254 Fr element (< q required; from_bigint semantics)`,
    );
  }
  return v;
}

/**
 * Strict `LECS1` wire parser: magic, versions, exact length/trailer, canonical
 * `< q` public input decode (`from_bigint`; rejects `q` and `x + q`). Does NOT
 * verify the proof (call `ShieldedVerifier`) and does not touch chain state.
 */
export function parseShieldedBundle(bytes: Uint8Array): ParsedShieldedBundle {
  if (!(bytes instanceof Uint8Array)) throw new LecError('E-1103', 'SHIELDED_WIRE: bundle must be bytes');
  if (bytes.length > 32768) {
    throw new LecError('E-1106', `PAYLOAD_TOO_LARGE: shielded bundle ${bytes.length} B exceeds 32768 B`);
  }
  if (bytes.length < SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + SHIELDED_TRAILER_BYTES) {
    throw new LecError('E-1103', `SHIELDED_WIRE: bundle truncated (${bytes.length} B)`);
  }
  if (!hasShieldedMagic(bytes)) {
    throw new LecError('E-1103', 'SHIELDED_WIRE: invalid magic, expected LECS1');
  }
  const wireVersion = bytes[5]!;
  if (wireVersion !== SHIELDED_WIRE_VERSION) {
    throw new LecError(
      'E-1109',
      `SHIELDED_WIRE_VERSION: wire version ${wireVersion} != supported ${SHIELDED_WIRE_VERSION}`,
    );
  }
  const kindRaw = bytes[6]!;
  if (kindRaw !== 2 && kindRaw !== 8) {
    throw new LecError('E-1103', `SHIELDED_WIRE: unsupported bundle kind ${kindRaw} (expected 2 or 8)`);
  }
  const kind = kindRaw as ShieldedBundleKind;
  if (bytes[7] !== 0) {
    throw new LecError('E-1103', `SHIELDED_WIRE: reserved flags byte must be 0, got ${bytes[7]}`);
  }
  const expectedLen = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + kind * SHIELDED_ACTION_PUBLIC_BYTES + SHIELDED_TRAILER_BYTES;
  if (bytes.length !== expectedLen) {
    throw new LecError(
      'E-1103',
      `SHIELDED_WIRE: bundle length ${bytes.length} B != ${expectedLen} B for kind ${kind}`,
    );
  }
  const declared = readU32LE(bytes, bytes.length - 4);
  if (declared !== bytes.length) {
    throw new LecError('E-1103', `SHIELDED_WIRE: total_len trailer ${declared} != byte length ${bytes.length}`);
  }
  const feeLem = readU64LE(bytes, 8);
  if (feeLem >= BN254_FR_MODULUS) {
    throw new LecError('E-1103', 'SHIELDED_WIRE: fee_lem must be < BN254 Fr modulus');
  }
  const proof = bytes.slice(SHIELDED_HEADER_BYTES, SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES);
  const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
  const publicInputs = new Uint8Array(nInputs * 32);
  publicInputs.set(DOMAIN_ID_LE32, 0);
  const actions: ShieldedActionPublic[] = [];
  let cursor = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES;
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
    actions.push({
      anchor,
      nf,
      cmOut,
      valueBalance,
      anchorFr,
      nfFr,
      cmOutFr,
      valueBalanceFr,
      isDummy: nfFr === 0n,
    });
  }
  return {
    raw: bytes,
    wireVersion,
    kind,
    actionWeight: kind,
    feeLem,
    proof,
    actions,
    publicInputs,
  };
}

export interface ShieldedActionInputs {
  anchor: Uint8Array;
  nf: Uint8Array;
  cmOut: Uint8Array;
  valueBalance: Uint8Array;
}

/** Encode a canonical `LECS1` bundle (used by tests/wallets from proof + public inputs). */
export function encodeShieldedBundle(args: {
  kind: ShieldedBundleKind;
  feeLem: bigint;
  proof: Uint8Array;
  actions: readonly ShieldedActionInputs[];
}): Uint8Array {
  const { kind, feeLem, proof, actions } = args;
  if (!SHIELDED_KIND_VALUES.includes(kind)) throw new Error(`unsupported shielded kind ${String(kind)}`);
  if (actions.length !== kind) throw new Error(`kind ${kind} requires ${kind} actions`);
  if (proof.length !== SHIELDED_PROOF_BYTES) throw new Error('proof must be 128 B');
  if (feeLem < 0n || feeLem >= BN254_FR_MODULUS) throw new Error('feeLem out of range');
  const total = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES + kind * 128 + SHIELDED_TRAILER_BYTES;
  const out = new Uint8Array(total);
  for (let i = 0; i < SHIELDED_MAGIC_BYTES; i++) out[i] = SHIELDED_MAGIC.charCodeAt(i);
  out[5] = SHIELDED_WIRE_VERSION;
  out[6] = kind;
  out[7] = 0;
  writeU64LE(out, 8, feeLem);
  out.set(proof, SHIELDED_HEADER_BYTES);
  let cursor = SHIELDED_HEADER_BYTES + SHIELDED_PROOF_BYTES;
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
  writeU32LE(out, total - 4, total);
  return out;
}

/**
 * Convert a raw fixture `(proof, public inputs)` pair (as exported by the Rust
 * crate: `proof2_shielded.bin` + `inputs2_shielded.bin`) into a `LECS1` bundle.
 * Validates the fixture input layout and canonical encodings.
 */
export function shieldedFixtureToBundle(proof: Uint8Array, inputs: Uint8Array): Uint8Array {
  if (inputs.length % 32 !== 0) throw new Error('inputs length must be a multiple of 32');
  const nInputs = inputs.length / 32;
  const kind = (nInputs - 1) / 4;
  if (kind !== 2 && kind !== 8) throw new Error(`inputs count ${nInputs} is not K=2 (9) or K=8 (33)`);
  const domain = le32ToFrCanonical(inputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_DOMAIN_ID)) {
    throw new Error(`fixture domain_id ${String(domain)} != ${SHIELDED_DOMAIN_ID}`);
  }
  const actions: ShieldedActionInputs[] = [];
  let sumMod = 0n;
  for (let i = 0; i < kind; i++) {
    const base = (4 * i + 1) * 32;
    const anchor = inputs.slice(base, base + 32);
    const nf = inputs.slice(base + 32, base + 64);
    const cmOut = inputs.slice(base + 64, base + 96);
    const vb = inputs.slice(base + 96, base + 128);
    for (const [label, f] of [['anchor', anchor], ['nf', nf], ['cm_out', cmOut], ['value_balance', vb]] as const) {
      if (le32ToFrCanonical(f) === null) throw new Error(`fixture action[${i}].${label} non-canonical`);
    }
    sumMod = (sumMod + le32ToFrCanonical(vb)!) % BN254_FR_MODULUS;
    actions.push({ anchor, nf, cmOut, valueBalance: vb });
  }
  return encodeShieldedBundle({ kind: kind as ShieldedBundleKind, feeLem: sumMod, proof, actions });
}

// ───────────────────────────── Verification policy ─────────────────────────────

export type ShieldedPolicyResult =
  | { ok: true; feeLem: bigint; sumValueBalanceModQ: bigint; spendNullifiers: Uint8Array[] }
  | { ok: false; code: 'DOMAIN_ID' | 'NON_CANONICAL' | 'VALUE_BALANCE'; message: string };

/**
 * Pure-TS policy checks (run before the already-verified proof result is trusted):
 * `inputs[0] == SHIELDED_DOMAIN_ID`, every public input strictly `< q`,
 * `Σ value_balance_i mod q == fee_lem`. Returns the non-zero nullifiers to insert
 * into `seenNf` (dummy `nf == 0` actions are skipped).
 *
 * H-1 (Phase 9 Wave 2A, Bob #739 / defense-in-depth): every `value_balance` must be a
 * canonical **signed-64** encoding (`0`, `0 < x < 2^64`, or `q − 2^64 < x < q`) and the
 * INTEGER sum of the signed values must equal `fee_lem` — modular wrap-around alone
 * (e.g. `vb = q − 1` or a sum exceeding `q`) is rejected fail-closed. Honest proofs
 * always satisfy this (in-circuit 64-bit range check + `vb = value_in − value_out`).
 */
export function checkShieldedPolicy(bundle: ParsedShieldedBundle): ShieldedPolicyResult {
  const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[bundle.kind];
  if (bundle.publicInputs.length !== nInputs * 32) {
    return { ok: false, code: 'NON_CANONICAL', message: `SHIELDED_POLICY: public-input length ${bundle.publicInputs.length} != ${nInputs * 32}` };
  }
  for (let i = 0; i < nInputs; i++) {
    const v = le32ToFrCanonical(bundle.publicInputs.subarray(i * 32, i * 32 + 32));
    if (v === null) {
      return { ok: false, code: 'NON_CANONICAL', message: `SHIELDED_POLICY: public input[${i}] is not < BN254 Fr modulus` };
    }
  }
  const domain = le32ToFrCanonical(bundle.publicInputs.subarray(0, 32));
  if (domain !== BigInt(SHIELDED_DOMAIN_ID)) {
    return {
      ok: false,
      code: 'DOMAIN_ID',
      message: `SHIELDED_DOMAIN: public input[0] ${String(domain)} != SHIELDED_DOMAIN_ID ${SHIELDED_DOMAIN_ID}`,
    };
  }
  const TWO_64 = 1n << 64n;
  let sum = 0n;
  let signedSum = 0n;
  const spendNullifiers: Uint8Array[] = [];
  for (const a of bundle.actions) {
    sum = (sum + a.valueBalanceFr) % BN254_FR_MODULUS;
    const vb = a.valueBalanceFr;
    let signed: bigint;
    if (vb === 0n) signed = 0n;
    else if (vb < TWO_64) signed = vb;
    else if (vb > BN254_FR_MODULUS - TWO_64) signed = vb - BN254_FR_MODULUS;
    else {
      return {
        ok: false,
        code: 'VALUE_BALANCE',
        message: `SHIELDED_VALUE_BALANCE: value_balance ${vb.toString()} is outside the signed-64 range (H-1)`,
      };
    }
    signedSum += signed;
    if (!a.isDummy) spendNullifiers.push(a.nf);
  }
  if (sum !== bundle.feeLem % BN254_FR_MODULUS) {
    return {
      ok: false,
      code: 'VALUE_BALANCE',
      message: `SHIELDED_VALUE_BALANCE: Σ value_balance mod q = ${sum.toString()} != fee_lem ${bundle.feeLem.toString()}`,
    };
  }
  if (signedSum !== bundle.feeLem) {
    return {
      ok: false,
      code: 'VALUE_BALANCE',
      message: `SHIELDED_VALUE_BALANCE: integer Σ value_balance ${signedSum.toString()} != fee_lem ${bundle.feeLem.toString()} (H-1: modular wraparound rejected)`,
    };
  }
  return { ok: true, feeLem: bundle.feeLem, sumValueBalanceModQ: sum, spendNullifiers };
}

// ───────────────────────────── WASM gate bridge ─────────────────────────────

export interface ShieldedGateResult {
  ok: boolean;
  code: number;
  tag: string;
}

function pinBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`bad pin ${hex}`);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export interface ShieldedKeyMaterial {
  kind: ShieldedBundleKind;
  artifact: Uint8Array;
  pinSha256: string;
}

/** Decode the embedded `vk2_shielded.bin` / `vk8_shielded.bin` and validate exact pins. */
export function embeddedShieldedKeyMaterial(): ShieldedKeyMaterial[] {
  const vk2 = decodeBase64(SHIELDED_VK2_B64);
  const vk8 = decodeBase64(SHIELDED_VK8_B64);
  if (vk2.length !== SHIELDED_VK2_BYTES_LEN || vk8.length !== SHIELDED_VK8_BYTES_LEN) {
    throw new Error('embedded shielded VK length drift');
  }
  if (toHex(sha256(vk2)) !== SHIELDED_VK2_PIN || SHIELDED_VK2_SHA256 !== SHIELDED_VK2_PIN) {
    throw new Error('embedded vk2_shielded.bin does not match pinned SHA-256');
  }
  if (toHex(sha256(vk8)) !== SHIELDED_VK8_PIN || SHIELDED_VK8_SHA256 !== SHIELDED_VK8_PIN) {
    throw new Error('embedded vk8_shielded.bin does not match pinned SHA-256');
  }
  return [
    { kind: 2, artifact: vk2, pinSha256: SHIELDED_VK2_PIN },
    { kind: 8, artifact: vk8, pinSha256: SHIELDED_VK8_PIN },
  ];
}

export const SHIELDED_KEY_SLOT: Record<ShieldedBundleKind, 0 | 1> = { 2: 0, 8: 1 };

/**
 * Dedicated `lec-groth16-gate` WASM instance for the shielded VKs. A separate
 * instantiation is used for shielded keys so the legacy `LECB1` gate slots
 * (kind 2 → 23 inputs, kind 8 → 71 inputs) are never disturbed.
 */
export class ShieldedVerifier {
  private readonly failed = new Map<ShieldedBundleKind, { code: number; tag: string }>();
  private readonly ready = new Set<ShieldedBundleKind>();

  private constructor(private readonly wasm: GateWasm) {}

  static async create(wasmSource: WebAssembly.Module | Uint8Array | ArrayBuffer): Promise<ShieldedVerifier> {
    const wasm = await GateWasm.instantiate(wasmSource);
    return new ShieldedVerifier(wasm);
  }

  get wasmCallCount(): number {
    return this.wasm.wasmCalls;
  }

  private ensureKey(kind: ShieldedBundleKind): boolean {
    if (this.ready.has(kind)) return true;
    const failed = this.failed.get(kind);
    if (failed) return false;
    try {
      const key = embeddedShieldedKeyMaterial().find((k) => k.kind === kind);
      if (!key) throw new Error(`no embedded shielded VK for kind ${kind}`);
      const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
      const code = this.wasm.initKey(
        SHIELDED_KEY_SLOT[kind],
        SHIELDED_CIRCUIT_VERSION,
        nInputs,
        'vk',
        key.artifact,
        pinBytes(key.pinSha256),
      );
      if (code !== GATE_ERROR_CODES.OK) {
        this.failed.set(kind, { code, tag: gateErrorTag(code) });
        return false;
      }
      const count = this.wasm.inputCount(SHIELDED_KEY_SLOT[kind]);
      if (count !== nInputs) {
        this.failed.set(kind, { code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: 'PublicInputCountMismatch' });
        return false;
      }
      this.ready.add(kind);
      return true;
    } catch {
      this.failed.set(kind, { code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' });
      return false;
    }
  }

  private initFailure(kind: ShieldedBundleKind): LecError {
    const f = this.failed.get(kind);
    return new LecError(
      'E-1114',
      `VERIFIER_UNAVAILABLE: shielded gate init failed for kind ${kind}: ${f?.tag ?? 'UnknownError'}`,
    );
  }

  /**
   * Verify a parsed `LECS1` bundle: policy (domain id, canonical `< q`, value sum)
   * then the real `128 B` BN254 Groth16 proof through the pinned gate.
   */
  verifyBundle(bundle: ParsedShieldedBundle): ShieldedGateResult {
    const policy = checkShieldedPolicy(bundle);
    if (!policy.ok) {
      throw new LecError('E-1103', policy.message);
    }
    return this.verifyRaw(bundle.kind, bundle.proof, bundle.publicInputs);
  }

  /** Raw proof verification against `(1 + 4·K) × 32` canonical LE public inputs. */
  verifyRaw(kind: ShieldedBundleKind, proof: Uint8Array, publicInputs: Uint8Array): ShieldedGateResult {
    if (!this.ensureKey(kind)) throw this.initFailure(kind);
    if (proof.length !== SHIELDED_PROOF_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.InvalidEncoding, tag: 'InvalidEncoding' };
    }
    const nInputs = SHIELDED_PUBLIC_INPUT_COUNTS[kind];
    if (publicInputs.length !== nInputs * 32) {
      return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: 'MalformedPublicInput' };
    }
    const code = this.wasm.verifyRaw(SHIELDED_KEY_SLOT[kind], nInputs, proof, publicInputs);
    return { ok: code === GATE_ERROR_CODES.OK, code, tag: gateErrorTag(code) };
  }
}

/** Map a shield gate failure code to the canonical fail-closed `LecError`. */
export function shieldedGateError(result: ShieldedGateResult): LecError {
  if (result.code === GATE_ERROR_CODES.NotInitialized || result.code === GATE_ERROR_CODES.BadArgument) {
    return new LecError('E-1114', `VERIFIER_UNAVAILABLE: shielded gate error ${result.tag}`);
  }
  if (
    result.code === GATE_ERROR_CODES.TooManyPublicInputs ||
    result.code === GATE_ERROR_CODES.PublicInputCountMismatch ||
    result.code === GATE_ERROR_CODES.PvkHashMismatch
  ) {
    return new LecError('E-1109', `SHIELDED_GATE: ${result.tag} (code ${result.code})`);
  }
  return new LecError('E-1103', `PROOF_INVALID: shielded Groth16 gate rejected the proof (${result.tag})`);
}

/** Stable `GET /v1/shielded/params` payload (pinned metadata, no chain state). */
export function shieldedParamsStatic() {
  return {
    ok: true as const,
    shielded_circuit_version: SHIELDED_CIRCUIT_VERSION,
    shielded_chain_id: SHIELDED_CHAIN_ID,
    shielded_domain_id: SHIELDED_DOMAIN_ID,
    shielded_setup_label: SHIELDED_SETUP_LABEL,
    shielded_wire_magic: SHIELDED_MAGIC,
    shielded_wire_version: SHIELDED_WIRE_VERSION,
    shielded_bundle_kinds: [...SHIELDED_KIND_VALUES],
    shielded_public_inputs: { '2': SHIELDED_PUBLIC_INPUT_COUNTS[2], '8': SHIELDED_PUBLIC_INPUT_COUNTS[8] },
    vk2_shielded_sha256: SHIELDED_VK2_PIN,
    vk8_shielded_sha256: SHIELDED_VK8_PIN,
    empty_root_bn254: EMPTY_ROOT_BN254_HEX,
    empty_roots_vector_sha256: EMPTY_ROOTS_BN254_VECTOR_SHA256,
    poseidon_params_sha256: POSEIDON1_BN254_PARAMS_SHA256,
    value_model: 'v1 explicit value_balance public input per action; Σ value_balance mod q == fee_lem',
  };
}
