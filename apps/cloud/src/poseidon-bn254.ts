/**
 * Phase 8B Wave 2 — **Poseidon1-BN254-LEC-v1** in pure TypeScript (`BigInt` over
 * BN254 `Fr`), bit-for-bit identical to `crates/lec-groth16-shielded/src/poseidon.rs`
 * and the in-circuit `ark-r1cs-std` gadget.
 *
 * Parameters (pinned by `params_sha256`, embedded from `poseidon1_bn254.json`):
 *   field  BN254 Fr  q = 21888242871839275222246405745257275088548364400416034343698204186575808495617
 *   width 3 (rate 2, capacity 1), S-box x^5, R_F = 8 (4 + 4), R_P = 56, 64 rounds
 *   MDS    3×3 Cauchy M[i][j] = 1/(i + 3 + j)
 *   RC     192 values (64 × 3) rejection-sampled from SHAKE256 seed in Rust
 *   tags   Cm=1, Nf=2, Merkle=3, Ivk=4, Imt=5 (capacity slot)
 *
 * Sponge: state = [rate0, rate1, capacity=tag]; absorb 2 words per block (odd
 * block pads slot 1 with 1); permute each block; output rate0.
 * Therefore `poseidonHash2(a,b) = permute([a,b,0])[0]` and
 * `merkleNode(level,l,r) = poseidonHashDomain(3, [level,l,r])` (2 permutations).
 *
 * No floating point, no runtime fetches, no Node built-ins (Workers-safe).
 */

import { sha256 } from './crypto';
import {
  POSEIDON1_BN254_MDS,
  POSEIDON1_BN254_MDS_SHA256,
  POSEIDON1_BN254_PARAMS_SHA256,
  POSEIDON1_BN254_ROUND_CONSTANTS,
} from './poseidon1-bn254-params';
import {
  EMPTY_ROOTS_BN254_LE_HEX,
  EMPTY_ROOTS_BN254_VECTOR_SHA256,
  EMPTY_ROOT_BN254_HEX,
} from './shielded-vk-embedded';

export const POSEIDON_WIDTH = 3;
export const POSEIDON_RATE = 2;
export const POSEIDON_CAPACITY = 1;
export const POSEIDON_FULL_ROUNDS = 8;
export const POSEIDON_PARTIAL_ROUNDS = 56;
export const POSEIDON_TOTAL_ROUNDS = 64;
export const POSEIDON_ALPHA = 5;

/** BN254 scalar-field modulus `q`. */
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
/** Brief-facing alias of `BN254_FR_MODULUS`. */
export const POSEIDON1_BN254_MODULUS = BN254_FR_MODULUS;

/** Domain tags (Bob #693 numbering — capacity-slot values). */
export const POSEIDON_TAG = {
  Cm: 1n,
  Nf: 2n,
  Merkle: 3n,
  Ivk: 4n,
  Imt: 5n,
} as const;

export { POSEIDON1_BN254_PARAMS_SHA256, POSEIDON1_BN254_MDS_SHA256 };
export { EMPTY_ROOTS_BN254_LE_HEX, EMPTY_ROOTS_BN254_VECTOR_SHA256, EMPTY_ROOT_BN254_HEX };

const MDS: readonly (readonly bigint[])[] = POSEIDON1_BN254_MDS.map((row) => row.map((v) => BigInt(v)));
const RC: readonly (readonly bigint[])[] = POSEIDON1_BN254_ROUND_CONSTANTS.map((row) =>
  row.map((v) => BigInt(v)),
);

// Flatten for the hot loop.
const M00 = MDS[0]![0]!;
const M01 = MDS[0]![1]!;
const M02 = MDS[0]![2]!;
const M10 = MDS[1]![0]!;
const M11 = MDS[1]![1]!;
const M12 = MDS[1]![2]!;
const M20 = MDS[2]![0]!;
const M21 = MDS[2]![1]!;
const M22 = MDS[2]![2]!;

const RC0 = RC.map((r) => r[0]!);
const RC1 = RC.map((r) => r[1]!);
const RC2 = RC.map((r) => r[2]!);

const q = BN254_FR_MODULUS;

function sbox(x: bigint): bigint {
  const x2 = (x * x) % q;
  const x4 = (x2 * x2) % q;
  return (x4 * x) % q;
}

/** Poseidon1-BN254 permutation (64 rounds: 4 full, 56 partial, 4 full). */
export function poseidon1Permute(state: readonly [bigint, bigint, bigint]): [bigint, bigint, bigint] {
  let s0 = ((state[0] % q) + q) % q;
  let s1 = ((state[1] % q) + q) % q;
  let s2 = ((state[2] % q) + q) % q;
  const half = POSEIDON_FULL_ROUNDS / 2;
  for (let r = 0; r < POSEIDON_TOTAL_ROUNDS; r++) {
    s0 = (s0 + RC0[r]!) % q;
    s1 = (s1 + RC1[r]!) % q;
    s2 = (s2 + RC2[r]!) % q;
    const full = r < half || r >= half + POSEIDON_PARTIAL_ROUNDS;
    if (full) {
      s0 = sbox(s0);
      s1 = sbox(s1);
      s2 = sbox(s2);
    } else {
      s0 = sbox(s0);
    }
    const n0 = (M00 * s0 + M01 * s1 + M02 * s2) % q;
    const n1 = (M10 * s0 + M11 * s1 + M12 * s2) % q;
    const n2 = (M20 * s0 + M21 * s1 + M22 * s2) % q;
    s0 = n0;
    s1 = n1;
    s2 = n2;
  }
  return [s0, s1, s2];
}

/** Raw 2-to-1 compression `permute([a, b, 0])[0]` (zero capacity, not domain-separated). */
export function poseidonHash2(a: bigint, b: bigint): bigint {
  return poseidon1Permute([a % q, b % q, 0n])[0];
}

/** Two-to-one tagged compression: `permute([left, right, tag])[0]`. */
export function compress(tag: bigint, left: bigint, right: bigint): bigint {
  return poseidon1Permute([left % q, right % q, tag % q])[0];
}

/**
 * Domain-separated Poseidon sponge hash: state = [0, 0, tag]; absorb two words per
 * block (odd block pads slot 1 with 1); permute after each block; return state[0].
 */
export function poseidonHashDomain(tag: bigint, inputs: readonly bigint[]): bigint {
  const cap = tag % q;
  let s0 = 0n;
  let s1 = 0n;
  let s2 = cap;
  if (inputs.length === 0) {
    s0 = 1n;
    return poseidon1Permute([s0, s1, s2])[0];
  }
  let i = 0;
  while (i < inputs.length) {
    s0 = (s0 + inputs[i]!) % q;
    if (i + 1 < inputs.length) s1 = (s1 + inputs[i + 1]!) % q;
    else s1 = (s1 + 1n) % q;
    const out = poseidon1Permute([s0, s1, s2]);
    s0 = out[0];
    s1 = out[1];
    s2 = out[2];
    i += 2;
  }
  return s0;
}

/** `cm = Poseidon1(Cm, [v, owner_pk_x, rho, rcm])`. */
export function hashCm(v: bigint, ownerPkX: bigint, rho: bigint, rcm: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Cm, [v, ownerPkX, rho, rcm]);
}

/** `nf = Poseidon1(Nf, [nk, rho, pos])`. */
export function hashNf(nk: bigint, rho: bigint, pos: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Nf, [nk, rho, pos]);
}

/**
 * Level-bound NCT node hash: `Poseidon1(Merkle, [level, left, right])`.
 * `level ∈ 0..31` is the height of the two children (0 = two leaves).
 */
export function merkleNode(level: number, left: bigint, right: bigint): bigint {
  if (!Number.isInteger(level) || level < 0 || level > 31) {
    throw new RangeError(`merkleNode: level must be an integer in 0..31, got ${String(level)}`);
  }
  return poseidonHashDomain(POSEIDON_TAG.Merkle, [BigInt(level), left, right]);
}

/** Brief-facing alias: `poseidonMerkleNode(level, left, right) = Poseidon1(Merkle, [level,left,right])`. */
export const poseidonMerkleNode = merkleNode;

/** `ivk = Poseidon1(Ivk, [nk, ak_x])`. */
export function hashIvk(nk: bigint, akX: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Ivk, [nk, akX]);
}

/** IMT node compression `compress(Imt, left, right)` (reserved). */
export function hashImtNode(left: bigint, right: bigint): bigint {
  return compress(POSEIDON_TAG.Imt, left, right);
}

/** 32-byte little-endian encoding of a canonical Fr element (`0 <= v < q`). */
export function frToLe32(v: bigint): Uint8Array {
  if (v < 0n || v >= q) throw new RangeError('frToLe32: value is not a canonical BN254 Fr element');
  const out = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** Decode 32 little-endian bytes to `bigint` without reducing (any 256-bit value). */
export function leBytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
  return v;
}

/**
 * Canonical `from_bigint` decode: returns the value iff `0 <= v < q`, else `null`.
 * Rejects `q`, `x + q` and any non-canonical encoding (never `from_le_bytes_mod_order`).
 */
export function le32ToFrCanonical(bytes: Uint8Array): bigint | null {
  if (bytes.length !== 32) return null;
  const v = leBytesToBigInt(bytes);
  return v < q ? v : null;
}

export function frToLeHex(v: bigint): string {
  return Array.from(frToLe32(v), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function leHexToFrCanonical(hex: string): bigint | null {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return le32ToFrCanonical(bytes);
}

let cachedEmptyRoots: readonly bigint[] | null = null;

/**
 * Canonical `EMPTY_ROOTS_BN254[0..=32]`: `roots[0] = 0`,
 * `roots[level+1] = merkleNode(level, roots[level], roots[level])`, `roots[32]` =
 * empty depth-32 tree root. Computed once (32 merkle nodes) and cached.
 */
export function emptyRootsBn254(): readonly bigint[] {
  if (cachedEmptyRoots) return cachedEmptyRoots;
  const roots: bigint[] = new Array<bigint>(33);
  roots[0] = 0n;
  for (let level = 0; level < 32; level++) {
    const r = roots[level]!;
    roots[level + 1] = merkleNode(level, r, r);
  }
  cachedEmptyRoots = roots;
  return roots;
}

/** Canonical empty depth-32 BN254 NCT root as `bigint`. */
export function emptyRootBn254(): bigint {
  return emptyRootsBn254()[32]!;
}

/** Brief-facing name for `emptyRootsBn254()`: `EMPTY_ROOTS_BN254[0..=32]` as `bigint[]`. */
export function computeEmptyRootsBn254(): readonly bigint[] {
  return emptyRootsBn254();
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

/** `SHA-256("LEC_POSEIDON_BN254_V1/PARAMS" || M(9×32 LE) || RC(192×32 LE))`. */
export function computePoseidonParamsSha256Hex(): string {
  const parts: Uint8Array[] = [new TextEncoder().encode('LEC_POSEIDON_BN254_V1/PARAMS')];
  for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) parts.push(frToLe32(MDS[i]![j]!));
  for (let r = 0; r < POSEIDON_TOTAL_ROUNDS; r++) {
    for (let j = 0; j < 3; j++) parts.push(frToLe32(RC[r]![j]!));
  }
  return Array.from(sha256(concatBytes(parts)), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** `SHA-256("LEC_POSEIDON_BN254_V1/MDS" || M(9×32 LE))`. */
export function computePoseidonMdsSha256Hex(): string {
  const parts: Uint8Array[] = [new TextEncoder().encode('LEC_POSEIDON_BN254_V1/MDS')];
  for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) parts.push(frToLe32(MDS[i]![j]!));
  return Array.from(sha256(concatBytes(parts)), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** `SHA-256("LEC_EMPTY_ROOTS_BN254_V1" || 33 × 32-byte LE values)`. */
export function computeEmptyRootsVectorSha256Hex(roots?: readonly bigint[]): string {
  const rs = roots ?? emptyRootsBn254();
  const parts: Uint8Array[] = [new TextEncoder().encode('LEC_EMPTY_ROOTS_BN254_V1')];
  for (let i = 0; i < 33; i++) parts.push(frToLe32(rs[i]!));
  return Array.from(sha256(concatBytes(parts)), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Serialize `EMPTY_ROOTS_BN254[0..=32]` to the 32-byte LE hex vector. */
export function emptyRootsLeHex(roots?: readonly bigint[]): string[] {
  const rs = roots ?? emptyRootsBn254();
  return Array.from(rs, (r) => frToLeHex(r));
}

let paramsChecked = false;

/**
 * Fail-closed self-check (cached): the embedded MDS/RC must hash to the pinned
 * `params_sha256` / `mds_sha256`. Throws if the embedded parameters were tampered with.
 */
export function assertPoseidonParamsPinned(): void {
  if (paramsChecked) return;
  const paramsSha = computePoseidonParamsSha256Hex();
  if (paramsSha !== POSEIDON1_BN254_PARAMS_SHA256) {
    throw new Error(`Poseidon1-BN254 params_sha256 mismatch: ${paramsSha} != ${POSEIDON1_BN254_PARAMS_SHA256}`);
  }
  const mdsSha = computePoseidonMdsSha256Hex();
  if (mdsSha !== POSEIDON1_BN254_MDS_SHA256) {
    throw new Error(`Poseidon1-BN254 mds_sha256 mismatch: ${mdsSha} != ${POSEIDON1_BN254_MDS_SHA256}`);
  }
  paramsChecked = true;
}
