/**
 * Phase 8B Wave 7C-4 — **Poseidon1-BN254-LEC-v1** for the browser wallet
 * (`BigInt` over BN254 `Fr`), bit-for-bit identical to
 * `crates/lec-groth16-shielded/src/poseidon.rs`, `apps/cloud/src/poseidon-bn254.ts`
 * and the in-circuit `ark-r1cs-std` gadget.
 *
 * Used to:
 *  - derive `nk` / `owner_pk` (Ivk tag) and `cm` / `nf` (Cm / Nf tags) client-side;
 *  - rebuild the depth-32 level-bound NCT Merkle path from `GET /v1/shielded/leaves`
 *    so the real `LECW1` witness can be proved in the dedicated Web Worker.
 *
 * Parameters are embedded decimal constants (`shielded-poseidon-params.ts`); no
 * floating point, no runtime fetches, no Node built-ins.
 */
import {
  POSEIDON1_BN254_MDS,
  POSEIDON1_BN254_MDS_SHA256,
  POSEIDON1_BN254_PARAMS_SHA256,
  POSEIDON1_BN254_ROUND_CONSTANTS,
} from './shielded-poseidon-params';

export { POSEIDON1_BN254_MDS_SHA256, POSEIDON1_BN254_PARAMS_SHA256 };

export const POSEIDON_WIDTH = 3;
export const POSEIDON_RATE = 2;
export const POSEIDON_CAPACITY = 1;
export const POSEIDON_FULL_ROUNDS = 8;
export const POSEIDON_PARTIAL_ROUNDS = 56;
export const POSEIDON_TOTAL_ROUNDS = 64;
export const POSEIDON_ALPHA = 5;

/** BN254 scalar-field modulus `q` (Fr). */
export const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Domain tags (capacity-slot values). */
export const POSEIDON_TAG = {
  Cm: 1n,
  Nf: 2n,
  Merkle: 3n,
  Ivk: 4n,
  Imt: 5n,
} as const;

/** NCT depth (level 0 = leaves … level 32 = root). */
export const NCT_DEPTH = 32;

const MDS: readonly (readonly bigint[])[] = POSEIDON1_BN254_MDS.map((row) => row.map((v) => BigInt(v)));
const RC: readonly (readonly bigint[])[] = POSEIDON1_BN254_ROUND_CONSTANTS.map((row) => row.map((v) => BigInt(v)));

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

/** Domain-separated Poseidon sponge hash: state = [0, 0, tag]; 2 words per block. */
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
    s0 = (s0 + (inputs[i]! % q)) % q;
    if (i + 1 < inputs.length) s1 = (s1 + (inputs[i + 1]! % q)) % q;
    else s1 = (s1 + 1n) % q;
    const out = poseidon1Permute([s0, s1, s2]);
    s0 = out[0];
    s1 = out[1];
    s2 = out[2];
    i += 2;
  }
  return s0;
}

/** `cm = Poseidon1(Cm, [v, owner_pk, rho, rcm])`. */
export function hashCm(v: bigint, ownerPk: bigint, rho: bigint, rcm: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Cm, [v, ownerPk, rho, rcm]);
}

/** `nf = Poseidon1(Nf, [nk, rho, pos])` (pos = leaf index). */
export function hashNf(nk: bigint, rho: bigint, pos: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Nf, [nk, rho, pos]);
}

/** Level-bound NCT node hash: `Poseidon1(Merkle, [level, left, right])`, level 0..31. */
export function merkleNode(level: number, left: bigint, right: bigint): bigint {
  if (!Number.isInteger(level) || level < 0 || level > 31) {
    throw new RangeError(`merkleNode: level must be an integer in 0..31, got ${String(level)}`);
  }
  return poseidonHashDomain(POSEIDON_TAG.Merkle, [BigInt(level), left, right]);
}

/** `ivk = Poseidon1(Ivk, [nk, ak_x])` — also the off-circuit key-derivation helper. */
export function hashIvk(nk: bigint, akX: bigint): bigint {
  return poseidonHashDomain(POSEIDON_TAG.Ivk, [nk, akX]);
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

/** Canonical `from_bigint` decode: returns the value iff `0 <= v < q`, else `null`. */
export function le32ToFrCanonical(bytes: Uint8Array): bigint | null {
  if (bytes.length !== 32) return null;
  const v = leBytesToBigInt(bytes);
  return v < q ? v : null;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function frToLeHex(v: bigint): string {
  return bytesToHex(frToLe32(v));
}

/** Decode a 64-hex little-endian canonical Fr (returns null when malformed or `>= q`). */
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
  const roots: bigint[] = new Array<bigint>(NCT_DEPTH + 1);
  roots[0] = 0n;
  for (let level = 0; level < NCT_DEPTH; level++) {
    const r = roots[level]!;
    roots[level + 1] = merkleNode(level, r, r);
  }
  cachedEmptyRoots = roots;
  return roots;
}

export interface NctMerklePath {
  /** 32 sibling nodes, level 0 (leaf level) … level 31. */
  path: bigint[];
  /** Depth-32 NCT root recomputed from the leaves. */
  root: bigint;
}

/**
 * Rebuild the exact depth-32 level-bound BN254 Poseidon Merkle path for `index`
 * from the canonical leaf list (`leaves[pos] = cm`, little-endian Fr hex decoded).
 * Missing leaves are the canonical empty subtree roots `EMPTY_ROOTS_BN254[level]`.
 * Mirrors `crates/lec-groth16-shielded/src/merkle.rs` (positions LSB-first).
 */
export function buildMerklePath(leaves: readonly bigint[], index: number): NctMerklePath {
  if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length) {
    throw new RangeError(`buildMerklePath: leaf index ${String(index)} out of range (${leaves.length} leaves)`);
  }
  const roots = emptyRootsBn254();
  let nodes: bigint[] = leaves.slice();
  let pos = index;
  const path: bigint[] = new Array<bigint>(NCT_DEPTH);
  for (let level = 0; level < NCT_DEPTH; level++) {
    const missing = roots[level]!;
    const sibPos = pos ^ 1;
    path[level] = sibPos < nodes.length ? nodes[sibPos]! : missing;
    const next: bigint[] = new Array<bigint>(Math.max(1, Math.ceil(nodes.length / 2)));
    for (let i = 0; i < next.length; i++) {
      const left = nodes[i * 2] ?? missing;
      const right = nodes[i * 2 + 1] ?? missing;
      next[i] = merkleNode(level, left, right);
    }
    nodes = next;
    pos = Math.floor(pos / 2);
  }
  return { path, root: nodes[0]! };
}

/** Recompute the depth-32 NCT root from a complete leaf list (empty list ⇒ empty root). */
export function computeNctRoot(leaves: readonly bigint[]): bigint {
  const roots = emptyRootsBn254();
  if (leaves.length === 0) return roots[NCT_DEPTH]!;
  let nodes: bigint[] = leaves.slice();
  for (let level = 0; level < NCT_DEPTH; level++) {
    const missing = roots[level]!;
    const next: bigint[] = new Array<bigint>(Math.max(1, Math.ceil(nodes.length / 2)));
    for (let i = 0; i < next.length; i++) {
      next[i] = merkleNode(level, nodes[i * 2] ?? missing, nodes[i * 2 + 1] ?? missing);
    }
    nodes = next;
  }
  return nodes[0]!;
}
