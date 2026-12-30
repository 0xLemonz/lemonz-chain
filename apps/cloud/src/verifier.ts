/**
 * Cloud-LEC edge Groth16 verifier bridge (`lec-groth16-gate` WASM ↔ `worker.ts`).
 *
 * Layers:
 * 1. **`preWasmFastFail`** — synchronous pure-TypeScript rejection *before any WASM
 *    call*: bundle wire length / proof length ≠ 128, `circuit_version` ≠ active,
 *    over-weight or non-canonical bundle shapes (`[2,8]`, `[8,8]`, kind ∉ {2,8}),
 *    exact public-input count mismatch (23 for kind 2, 71 for kind 8), and
 *    missing/mismatched `EXPECTED_PVK_SHA256` pin (constant-time comparison of
 *    `SHA-256(pinned key artifact)` against the pin).
 * 2. **WASM gate (`lec_groth16_gate.wasm`)** — the 7-point `lec-groth16-gate` crate:
 *    constant-time pin re-check, canonical compressed deserialization without trailing
 *    bytes, subgroup + on-curve checks, non-identity points, `gamma_g2 != delta_g2`,
 *    exact public-input count, canonical `< Fr` inputs, and the BN254 pairing check.
 *    The gate is initialized once per isolate per bundle kind; if initialization fails
 *    the verifier stays fail-closed (`503 E-1114 VERIFIER_UNAVAILABLE`).
 * 3. **Public-input derivation** — maps a parsed `LECB1` bundle to the normative 23/71
 *    public inputs (blueprint §3.3):
 *      header (7): `network_id, consensus_branch, padded_count, anchor, fee_lem,
 *                  value_balance_mag, value_balance_neg`
 *      per action (8): `cv_x, cv_y, nullifier, rk_x, rk_y, cmx, epk_x, view_tag`
 *    `cv`/`rk` are compressed BN254 G1 points on the wire and are decompressed (checked,
 *    non-identity) by the WASM helper; `nullifier`/`cmx`/`epk_x`/`anchor` are canonical
 *    `Fr` bytes. The v2 wire has no fee/value-balance fields, so header inputs 4–6 are
 *    bound to zero (documented in the Wave 2 report as an artifact-lock item).
 */

import {
  ACTION_V1_CV_BYTES,
  ACTION_V1_CV_OFFSET,
  ACTION_V1_CMX_OFFSET,
  ACTION_V1_EPK_OFFSET,
  ACTION_V1_NF_OFFSET,
  ACTION_V1_RK_OFFSET,
  ACTION_V1_RK_BYTES,
  ACTION_V1_VIEW_TAG_OFFSET,
  ACTION_V1_WIRE,
  BUNDLE_KIND_2,
  BUNDLE_KIND_8,
  BUNDLE_OVERHEAD_BYTES,
  BUNDLE_PROOF_BYTES,
  CLOUD_CONSENSUS_BRANCH,
  MAX_ACTION_WEIGHT,
  MAX_PUBLIC_INPUTS_2,
  MAX_PUBLIC_INPUTS_8,
  MAX_TX_BODY_BYTES,
  VERIFIER_INPUT_COUNTS,
  LecError,
} from './types';
import { sha256, toHex, fromHex } from './crypto';
import type { ParsedBundle } from './bundle';

// ───────────────────────────── WASM ABI ─────────────────────────────

export const GATE_ABI_VERSION = 1;
export const GATE_KEY_SLOT_BY_KIND: Record<2 | 8, 0 | 1> = { 2: 0, 8: 1 };

export const GATE_ERROR_CODES = {
  OK: 0,
  InvalidEncoding: -1,
  TrailingBytes: -2,
  SubgroupCheckFailed: -3,
  IdentityPoint: -4,
  DegenerateVerifyingKey: -5,
  EmptyGammaAbc: -6,
  TooManyPublicInputs: -7,
  MalformedPublicInput: -8,
  NonCanonicalScalar: -9,
  PublicInputCountMismatch: -10,
  PvkHashMismatch: -11,
  VerificationFailed: -12,
  VerifyError: -13,
  BadArgument: -14,
  NotInitialized: -15,
} as const;

export type GateErrorTag = Exclude<keyof typeof GATE_ERROR_CODES, 'OK'>;

export function gateErrorTag(code: number): keyof typeof GATE_ERROR_CODES | 'UnknownError' {
  for (const [name, value] of Object.entries(GATE_ERROR_CODES)) {
    if (value === code) return name as keyof typeof GATE_ERROR_CODES;
  }
  return 'UnknownError';
}

/** Slot numbers inside the WASM linear memory (mirrors `crates/lec-groth16-gate/src/wasm.rs`). */
const SLOT_VK = 0;
const SLOT_PROOF = 1;
const SLOT_INPUTS = 2;
const SLOT_EXPECTED = 3;
const SLOT_G1_IN = 4;
const SLOT_G1_OUT = 5;
const FR_BYTES = 32;

export interface GateWasmExports {
  memory: WebAssembly.Memory;
  lec_gate_abi_version(): number;
  lec_gate_alloc(slot: number, len: number): number;
  lec_gate_ptr(slot: number): number;
  lec_gate_init(keySlot: number, circuitVersion: number, nPublicInputs: number, artifactKind: number): number;
  lec_gate_input_count(keySlot: number): number;
  lec_gate_verify(keySlot: number, nPublicInputs: number): number;
  lec_gate_decompress_g1(): number;
}

export class GateError extends Error {
  readonly code: number;
  readonly tag: string;
  constructor(tag: string, code: number) {
    super(`Groth16 gate error ${tag} (code ${code})`);
    this.name = 'GateError';
    this.code = code;
    this.tag = tag;
  }
}

/** Typed wrapper around the instantiated `lec-groth16-gate` WASM module. */
export class GateWasm {
  readonly exports: GateWasmExports;
  wasmCalls = 0;

  private constructor(instance: WebAssembly.Instance) {
    const ex = instance.exports as unknown as GateWasmExports;
    if (!(ex.memory instanceof WebAssembly.Memory)) {
      throw new Error('lec-groth16-gate wasm: missing exported memory');
    }
    for (const fn of [
      'lec_gate_abi_version',
      'lec_gate_alloc',
      'lec_gate_ptr',
      'lec_gate_init',
      'lec_gate_input_count',
      'lec_gate_verify',
      'lec_gate_decompress_g1',
    ] as const) {
      if (typeof (ex as unknown as Record<string, unknown>)[fn] !== 'function') {
        throw new Error(`lec-groth16-gate wasm: missing export ${fn}`);
      }
    }
    if (ex.lec_gate_abi_version() !== GATE_ABI_VERSION) {
      throw new Error(`lec-groth16-gate wasm: ABI ${ex.lec_gate_abi_version()} != ${GATE_ABI_VERSION}`);
    }
    this.exports = ex;
  }

  static async instantiate(source: WebAssembly.Module | Uint8Array | ArrayBuffer): Promise<GateWasm> {
    let mod: WebAssembly.Module;
    if (typeof WebAssembly.Module === 'function' && source instanceof WebAssembly.Module) {
      mod = source;
    } else if (source instanceof Uint8Array) {
      mod = await WebAssembly.compile(source as unknown as BufferSource);
    } else if (source instanceof ArrayBuffer) {
      mod = await WebAssembly.compile(source);
    } else {
      throw new Error('lec-groth16-gate wasm: unsupported source (expected WebAssembly.Module or byte array)');
    }
    const instance = await WebAssembly.instantiate(mod, {});
    return new GateWasm(instance as unknown as WebAssembly.Instance);
  }

  private writeSlot(slot: number, bytes: Uint8Array): void {
    const ptr = this.exports.lec_gate_alloc(slot, bytes.length) >>> 0;
    if (ptr === 0) throw new Error(`lec-groth16-gate: alloc failed for slot ${slot} (${bytes.length} B)`);
    new Uint8Array(this.exports.memory.buffer, ptr, bytes.length).set(bytes);
  }

  private readSlot(slot: number, len: number): Uint8Array {
    const ptr = this.exports.lec_gate_ptr(slot) >>> 0;
    if (ptr === 0) throw new Error(`lec-groth16-gate: ptr failed for slot ${slot}`);
    return new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
  }

  /** Write the pinned artifact + expected digest and initialize `keySlot`. Returns the gate code. */
  initKey(
    keySlot: 0 | 1,
    circuitVersion: number,
    nPublicInputs: number,
    artifactKind: 'vk' | 'pvk',
    artifact: Uint8Array,
    expectedSha256: Uint8Array,
  ): number {
    this.wasmCalls++;
    this.writeSlot(SLOT_VK, artifact);
    this.writeSlot(SLOT_EXPECTED, expectedSha256);
    return this.exports.lec_gate_init(keySlot, circuitVersion, nPublicInputs, artifactKind === 'vk' ? 0 : 1);
  }

  inputCount(keySlot: 0 | 1): number {
    return this.exports.lec_gate_input_count(keySlot);
  }

  /** Verify a proof against `nPublicInputs × 32` canonical LE public-input bytes. */
  verifyRaw(keySlot: 0 | 1, nPublicInputs: number, proof: Uint8Array, publicInputs: Uint8Array): number {
    this.wasmCalls++;
    this.writeSlot(SLOT_PROOF, proof);
    this.writeSlot(SLOT_INPUTS, publicInputs);
    return this.exports.lec_gate_verify(keySlot, nPublicInputs);
  }

  /** Decompress a compressed BN254 G1 point (32 B) into `x || y` (64 B, LE). */
  decompressG1(compressed: Uint8Array): { code: number; coords: Uint8Array | null } {
    if (compressed.length !== 32) return { code: GATE_ERROR_CODES.BadArgument, coords: null };
    this.wasmCalls++;
    this.writeSlot(SLOT_G1_IN, compressed);
    this.writeSlot(SLOT_G1_OUT, new Uint8Array(64));
    const code = this.exports.lec_gate_decompress_g1();
    if (code !== 0) return { code, coords: null };
    return { code, coords: this.readSlot(SLOT_G1_OUT, 64) };
  }
}

// ───────────────────────────── Pinned keys / config ─────────────────────────────

export interface PinnedCircuitKey {
  kind: 2 | 8;
  /** Exact public-input count of the pinned key (23 for kind 2, 71 for kind 8). */
  nPublicInputs: number;
  artifactKind?: 'vk' | 'pvk';
  /** Compressed `VerifyingKey` (or `PreparedVerifyingKey`) bytes. */
  artifact: Uint8Array;
  /** Lowercase hex SHA-256 of `artifact` — the runtime `EXPECTED_PVK_SHA256` pin. */
  pinSha256: string;
}

export interface Groth16VerifierConfig {
  /** Active circuit version (must equal env `CIRCUIT_VERSION`, Phase 1: 3). */
  circuitVersion: number;
  /** Chain network id bound into public input #0. */
  networkId: number;
  consensusBranch?: number;
  keys: PinnedCircuitKey[];
  logger?: (line: string) => void;
}

export interface VerifierStats {
  fastFailRejections: number;
  pinMismatches: number;
  wasmInits: number;
  wasmVerifyCalls: number;
  accepted: number;
  rejected: number;
}

interface NormalizedKey {
  kind: 2 | 8;
  keySlot: 0 | 1;
  nPublicInputs: number;
  artifactKind: 'vk' | 'pvk';
  artifact: Uint8Array;
  pinSha256: string;
  pinBytes: Uint8Array | null;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function parsePinHex(pin: string | undefined): Uint8Array | null {
  if (typeof pin !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pin)) return null;
  try {
    return fromHex(pin.toLowerCase());
  } catch {
    return null;
  }
}

function u64ToFrBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(FR_BYTES);
  let x = v;
  for (let i = 0; i < 8 && x > 0n; i++) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

// ───────────────────────────── Verifier ─────────────────────────────

export class CloudProofVerifier {
  readonly stats: VerifierStats = {
    fastFailRejections: 0,
    pinMismatches: 0,
    wasmInits: 0,
    wasmVerifyCalls: 0,
    accepted: 0,
    rejected: 0,
  };

  private readonly keys = new Map<2 | 8, NormalizedKey>();
  private readonly initialized = new Set<2 | 8>();
  private readonly initFailures = new Map<2 | 8, { code: number; tag: string }>();
  private readonly circuitVersion: number;
  private readonly networkId: number;
  private readonly consensusBranch: number;
  private readonly logger: ((line: string) => void) | undefined;

  private constructor(
    private readonly wasm: GateWasm,
    cfg: Groth16VerifierConfig,
  ) {
    if (!Number.isInteger(cfg.circuitVersion) || cfg.circuitVersion < 0 || cfg.circuitVersion > 0xffff) {
      throw new Error('verifier config: circuitVersion must be a u16');
    }
    if (!Number.isInteger(cfg.networkId) || cfg.networkId < 0 || cfg.networkId > 255) {
      throw new Error('verifier config: networkId must be a u8');
    }
    this.circuitVersion = cfg.circuitVersion;
    this.networkId = cfg.networkId;
    this.consensusBranch = cfg.consensusBranch ?? CLOUD_CONSENSUS_BRANCH;
    this.logger = cfg.logger;
    for (const k of cfg.keys) {
      if (k.kind !== BUNDLE_KIND_2 && k.kind !== BUNDLE_KIND_8) {
        throw new Error(`verifier config: unsupported bundle kind ${String(k.kind)}`);
      }
      if (this.keys.has(k.kind)) throw new Error(`verifier config: duplicate key for kind ${k.kind}`);
      if (!(k.artifact instanceof Uint8Array) || k.artifact.length === 0) {
        throw new Error(`verifier config: empty artifact for kind ${k.kind}`);
      }
      this.keys.set(k.kind, {
        kind: k.kind,
        keySlot: GATE_KEY_SLOT_BY_KIND[k.kind],
        nPublicInputs: k.nPublicInputs,
        artifactKind: k.artifactKind ?? 'vk',
        artifact: k.artifact,
        pinSha256: (k.pinSha256 ?? '').toLowerCase(),
        pinBytes: parsePinHex(k.pinSha256),
      });
    }
  }

  static async create(
    wasmSource: WebAssembly.Module | Uint8Array | ArrayBuffer,
    cfg: Groth16VerifierConfig,
  ): Promise<CloudProofVerifier> {
    const wasm = await GateWasm.instantiate(wasmSource);
    return new CloudProofVerifier(wasm, cfg);
  }

  get wasmCallCount(): number {
    return this.wasm.wasmCalls;
  }

  /**
   * Pure-TS, synchronous pre-WASM fast-fail. Throws `LecError` (E-1103/E-1109/E-1112)
   * without invoking WASM. Returns the matched pinned key on success.
   */
  preWasmFastFail(bundle: ParsedBundle): NormalizedKey {
    const reject = (err: LecError): never => {
      this.stats.fastFailRejections++;
      throw err;
    };
    // 1) Exact wire length: body ≤ 32,768 B; proof exactly 128 B; actions exactly 1,529 B.
    if (!(bundle.raw instanceof Uint8Array) || bundle.raw.length > MAX_TX_BODY_BYTES) {
      return reject(new LecError('E-1106', `PAYLOAD_TOO_LARGE: bundle exceeds ${MAX_TX_BODY_BYTES} B`));
    }
    if (bundle.proof.length !== BUNDLE_PROOF_BYTES) {
      return reject(
        new LecError('E-1103', `BAD_WIRE_LEN: proof must be ${BUNDLE_PROOF_BYTES} B, got ${bundle.proof.length} B`),
      );
    }
    const kind = bundle.kind;
    if (kind !== BUNDLE_KIND_2 && kind !== BUNDLE_KIND_8) {
      return reject(new LecError('E-1112', `BUNDLE_WEIGHT_EXCEEDED: bundle kind ${String(kind)} is not allowed`));
    }
    if (bundle.actionWeight > MAX_ACTION_WEIGHT) {
      return reject(
        new LecError('E-1112', `BUNDLE_WEIGHT_EXCEEDED: action weight ${bundle.actionWeight} > ${MAX_ACTION_WEIGHT}`),
      );
    }
    const expectedLen = BUNDLE_OVERHEAD_BYTES + kind * ACTION_V1_WIRE + bundle.memo.length;
    if (bundle.raw.length !== expectedLen) {
      const actionBytes = bundle.raw.length - BUNDLE_OVERHEAD_BYTES - bundle.memo.length;
      return reject(
        new LecError(
          'E-1103',
          `BAD_WIRE_LEN: ACTION_V1_WIRE length must be ${kind * ACTION_V1_WIRE} B (${ACTION_V1_WIRE} B each), got ${actionBytes} B`,
        ),
      );
    }
    for (let i = 0; i < bundle.actions.length; i++) {
      if (bundle.actions[i]!.length !== ACTION_V1_WIRE) {
        return reject(
          new LecError('E-1103', `BAD_WIRE_LEN: action ${i} is ${bundle.actions[i]!.length} B != ${ACTION_V1_WIRE} B`),
        );
      }
    }
    // 2) circuit_version must equal the active version (fail-closed E-1109).
    if (!Number.isInteger(bundle.circuitVersion) || bundle.circuitVersion !== this.circuitVersion) {
      return reject(
        new LecError(
          'E-1109',
          `UNKNOWN_CIRCUIT_VERSION: bundle circuit_version ${bundle.circuitVersion} != active ${this.circuitVersion}`,
        ),
      );
    }
    // 3) Exact public-input count: 23 for kind 2, 71 for kind 8.
    const expectedInputs = VERIFIER_INPUT_COUNTS[kind];
    const key = this.keys.get(kind);
    if (!key || key.nPublicInputs !== expectedInputs) {
      return reject(
        new LecError(
          'E-1109',
          `CIRCUIT_VERSION_MISMATCH: no pinned key with N_PUBLIC_INPUTS=${expectedInputs} for kind ${kind}`,
        ),
      );
    }
    if (expectedInputs !== (kind === BUNDLE_KIND_2 ? MAX_PUBLIC_INPUTS_2 : MAX_PUBLIC_INPUTS_8)) {
      return reject(new LecError('E-1109', 'CIRCUIT_VERSION_MISMATCH: public-input lock drift'));
    }
    // 4) Pin presence + constant-time SHA-256 match — BEFORE any WASM call.
    if (!key.pinBytes) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: 'pvk_pin_mismatch', reason: 'missing_pin', kind }));
      throw new LecError('E-1109', `PVK_PIN_MISMATCH: missing EXPECTED_PVK_SHA256 pin for kind ${kind}`);
    }
    if (key.pinBytes.every((b) => b === 0)) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: 'pvk_pin_mismatch', reason: 'zero_pin', kind }));
      throw new LecError('E-1109', `PVK_PIN_MISMATCH: zero EXPECTED_PVK_SHA256 pin for kind ${kind}`);
    }
    const actualDigest = sha256(key.artifact);
    if (!constantTimeEqualBytes(actualDigest, key.pinBytes)) {
      this.stats.pinMismatches++;
      this.stats.fastFailRejections++;
      this.logger?.(JSON.stringify({ event: 'pvk_pin_mismatch', reason: 'digest_mismatch', kind }));
      throw new LecError(
        'E-1109',
        `PVK_PIN_MISMATCH: sha256(pinned key artifact for kind ${kind}) = ${toHex(actualDigest).slice(0, 16)}… != pinned ${key.pinSha256.slice(0, 16)}…`,
      );
    }
    return key;
  }

  /** Initialize the pinned gate for `key` once per isolate; fail-closed on any error. */
  private ensureInitialized(key: NormalizedKey): void {
    if (this.initialized.has(key.kind)) return;
    const failed = this.initFailures.get(key.kind);
    if (failed) {
      throw new LecError(
        'E-1114',
        `VERIFIER_UNAVAILABLE: gate init previously failed for kind ${key.kind} (${failed.tag})`,
      );
    }
    this.stats.wasmInits++;
    const code = this.wasm.initKey(
      key.keySlot,
      this.circuitVersion,
      key.nPublicInputs,
      key.artifactKind,
      key.artifact,
      key.pinBytes!,
    );
    if (code !== GATE_ERROR_CODES.OK) {
      const tag = gateErrorTag(code);
      this.initFailures.set(key.kind, { code, tag });
      this.logger?.(JSON.stringify({ event: 'verifier_unavailable', kind: key.kind, code, tag }));
      throw new LecError('E-1114', `VERIFIER_UNAVAILABLE: Groth16 gate init failed for kind ${key.kind}: ${tag}`);
    }
    const count = this.wasm.inputCount(key.keySlot);
    if (count !== key.nPublicInputs) {
      this.initFailures.set(key.kind, { code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: 'PublicInputCountMismatch' });
      throw new LecError(
        'E-1114',
        `VERIFIER_UNAVAILABLE: gate reports ${count} public inputs, pinned key expects ${key.nPublicInputs}`,
      );
    }
    this.initialized.add(key.kind);
  }

  /**
   * Derive the 23/71 normative public inputs (concatenated 32-byte LE Fr words) from a
   * parsed bundle. Uses the WASM G1 decompressor for `cv`/`rk`; rejects off-curve,
   * identity or invalid encodings with `E-1103 PROOF_INVALID`.
   */
  derivePublicInputs(bundle: ParsedBundle): Uint8Array {
    const kind = bundle.kind;
    const nInputs = VERIFIER_INPUT_COUNTS[kind];
    const out = new Uint8Array(nInputs * FR_BYTES);
    let off = 0;
    const write = (bytes: Uint8Array): void => {
      if (bytes.length !== FR_BYTES) throw new LecError('E-1103', `PROOF_INVALID: public input must be ${FR_BYTES} B`);
      out.set(bytes, off);
      off += FR_BYTES;
    };
    write(u64ToFrBytes(BigInt(this.networkId)));
    write(u64ToFrBytes(BigInt(this.consensusBranch)));
    write(u64ToFrBytes(BigInt(kind)));
    write(bundle.anchor);
    write(new Uint8Array(FR_BYTES)); // fee_lem = 0 (v2 wire has no fee field)
    write(new Uint8Array(FR_BYTES)); // value_balance_mag = 0
    write(new Uint8Array(FR_BYTES)); // value_balance_neg = 0
    for (let i = 0; i < bundle.actions.length; i++) {
      const action = bundle.actions[i]!;
      const cvCompressed = action.slice(ACTION_V1_CV_OFFSET, ACTION_V1_CV_OFFSET + ACTION_V1_CV_BYTES);
      const rkCompressed = action.slice(ACTION_V1_RK_OFFSET, ACTION_V1_RK_OFFSET + ACTION_V1_RK_BYTES);
      const cv = this.wasm.decompressG1(cvCompressed);
      if (cv.code !== 0 || !cv.coords) {
        throw new LecError(
          'E-1103',
          `PROOF_INVALID: action ${i} cv is not a valid non-identity BN254 G1 point (${gateErrorTag(cv.code)})`,
        );
      }
      const rk = this.wasm.decompressG1(rkCompressed);
      if (rk.code !== 0 || !rk.coords) {
        throw new LecError(
          'E-1103',
          `PROOF_INVALID: action ${i} rk is not a valid non-identity BN254 G1 point (${gateErrorTag(rk.code)})`,
        );
      }
      write(cv.coords.subarray(0, 32)); // cv_x
      write(cv.coords.subarray(32, 64)); // cv_y
      write(action.slice(ACTION_V1_NF_OFFSET, ACTION_V1_NF_OFFSET + 32)); // nullifier
      write(rk.coords.subarray(0, 32)); // rk_x
      write(rk.coords.subarray(32, 64)); // rk_y
      write(action.slice(ACTION_V1_CMX_OFFSET, ACTION_V1_CMX_OFFSET + 32)); // cmx
      write(action.slice(ACTION_V1_EPK_OFFSET, ACTION_V1_EPK_OFFSET + 32)); // epk_x
      write(u64ToFrBytes(BigInt(action[ACTION_V1_VIEW_TAG_OFFSET]!))); // view_tag (1 byte @160)
    }
    if (off !== nInputs * FR_BYTES) {
      throw new LecError('E-1103', `PROOF_INVALID: derived ${off} public-input bytes, expected ${nInputs * FR_BYTES}`);
    }
    return out;
  }

  /** Raw proof verify (after pin/length checks) — used by tests and `verifyBundle`. */
  private verifyDerived(key: NormalizedKey, proof: Uint8Array, publicInputs: Uint8Array): number {
    this.ensureInitialized(key);
    this.stats.wasmVerifyCalls++;
    return this.wasm.verifyRaw(key.keySlot, key.nPublicInputs, proof, publicInputs);
  }

  /**
   * Full bundle verification: pre-WASM fast-fail → gate init (once) → public-input
   * derivation → WASM pairing check. Returns `true` only when the gate accepts.
   * Throws `LecError` for fast-fail/config failures.
   */
  async verifyBundle(bundle: ParsedBundle): Promise<boolean> {
    const key = this.preWasmFastFail(bundle);
    const publicInputs = this.derivePublicInputs(bundle);
    const code = this.verifyDerived(key, bundle.proof, publicInputs);
    if (code === GATE_ERROR_CODES.OK) {
      this.stats.accepted++;
      return true;
    }
    this.stats.rejected++;
    this.logger?.(JSON.stringify({ event: 'proof_rejected', kind: key.kind, code, tag: gateErrorTag(code) }));
    return false;
  }

  /** Direct proof verification against raw public inputs (array or concatenated bytes). */
  async verifyProof(
    kind: 2 | 8,
    proof: Uint8Array,
    publicInputs: Uint8Array | Uint8Array[],
  ): Promise<{ ok: boolean; code: number; tag: string }> {
    const key = this.keys.get(kind);
    if (!key) return { ok: false, code: GATE_ERROR_CODES.BadArgument, tag: 'BadArgument' };
    if (!key.pinBytes || key.pinBytes.every((b) => b === 0)) {
      this.stats.pinMismatches++;
      return { ok: false, code: GATE_ERROR_CODES.PvkHashMismatch, tag: 'PvkHashMismatch' };
    }
    const actual = sha256(key.artifact);
    if (!constantTimeEqualBytes(actual, key.pinBytes)) {
      this.stats.pinMismatches++;
      return { ok: false, code: GATE_ERROR_CODES.PvkHashMismatch, tag: 'PvkHashMismatch' };
    }
    if (proof.length !== BUNDLE_PROOF_BYTES) {
      return { ok: false, code: GATE_ERROR_CODES.InvalidEncoding, tag: 'InvalidEncoding' };
    }
    let packed: Uint8Array;
    if (Array.isArray(publicInputs)) {
      if (publicInputs.length !== key.nPublicInputs) {
        return { ok: false, code: GATE_ERROR_CODES.PublicInputCountMismatch, tag: 'PublicInputCountMismatch' };
      }
      packed = new Uint8Array(publicInputs.length * FR_BYTES);
      for (let i = 0; i < publicInputs.length; i++) {
        if (publicInputs[i]!.length !== FR_BYTES) {
          return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: 'MalformedPublicInput' };
        }
        packed.set(publicInputs[i]!, i * FR_BYTES);
      }
    } else {
      if (publicInputs.length !== key.nPublicInputs * FR_BYTES) {
        return { ok: false, code: GATE_ERROR_CODES.MalformedPublicInput, tag: 'MalformedPublicInput' };
      }
      packed = publicInputs;
    }
    const code = this.verifyDerived(key, proof, packed);
    if (code === GATE_ERROR_CODES.OK) this.stats.accepted++;
    else this.stats.rejected++;
    return { ok: code === GATE_ERROR_CODES.OK, code, tag: gateErrorTag(code) };
  }
}

/** Decode standard base64 (Works in Workers and Node 22 via global `atob`). */
export function decodeBase64(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new Error('invalid base64 string');
  }
  const atobFn = (globalThis as unknown as { atob?: (s: string) => string }).atob;
  if (typeof atobFn !== 'function') throw new Error('atob() unavailable in this runtime');
  const bin = atobFn(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Build the `PROOF_VERIFIER` function slot expected by `worker.ts`. */
export function proofVerifierFn(verifier: CloudProofVerifier): (bundle: ParsedBundle) => Promise<boolean> {
  return (bundle: ParsedBundle) => verifier.verifyBundle(bundle);
}
