/**
 * Phase 8B Wave 7C-4 — shared protocol/constants for the dedicated prover Web Worker
 * (`prover.worker.ts`) + its main-thread client (`prover-client.ts`).
 *
 * All artifacts are served same-origin from `/prover/` (never a CDN):
 *  - `lec_shielded_prover_wasm.js` / `_bg.wasm` (1.07 MB, SHA-pinned vk2 embedded)
 *  - `pk2_shielded_compressed.bin` (7,496,816 B, SHA-256 pinned below; lazy-fetched
 *    ONLY when the user starts their first shielded proof).
 */

export const PROVER_WASM_JS_URL = '/prover/lec_shielded_prover_wasm.js';
export const PROVER_WASM_BIN_URL = '/prover/lec_shielded_prover_wasm_bg.wasm';
export const PROVER_PK_URL = '/prover/pk2_shielded_compressed.bin';
/** Phase 9B — Circuit v2 compressed K=2 proving key (7,688,976 B, SHA-256 pinned). */
export const PROVER_PK_V2_URL = '/prover/pk2_v2_shielded_compressed.bin';

/** Compile-time pins from `crates/lec-shielded-prover-wasm` (README / pk_store.rs). */
export const PK2_SHA256_PIN = 'e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877';
export const PK2_UNCOMPRESSED_SHA256_PIN = 'c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a';
export const VK2_SHA256_PIN = '7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f';
export const PK2_COMPRESSED_BYTES = 7_496_816;
export const PK2_UNCOMPRESSED_BYTES = 14_993_584;
/** Exact canonical K=2 `LECW1` witness size (17 + 2 × 1,269). */
export const LECW1_K2_WITNESS_BYTES = 2555;
/** Exact canonical K=2 `LECS1` bundle size (16 + 128 + 2 × 128 + 4). */
export const LECS1_K2_BUNDLE_BYTES = 404;

/** Cache API slot holding `sha256(uncompressed) (32 B) || uncompressed_pk` (≈ 66 ms warm load). */
export const PK2_CACHE_NAME = 'lec-shielded-prover-v1';
export const PK2_CACHE_URL = '/__lec-prover-cache/pk2-shielded-uncompressed-v1';

// ── Phase 9B Wave 2A/2C — Circuit v2 prover pins (pk2_v2, vk2_v2, LECW2/LECS2) ──────────
/** SHA-256 of `pk2_v2_shielded_compressed.bin` (7,688,976 B) — compile-time wasm pin. */
export const PK2_V2_SHA256_PIN = '205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457';
export const PK2_V2_UNCOMPRESSED_SHA256_PIN = 'aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e';
/** SHA-256 of the embedded `vk2_v2_shielded.bin` (584 B, VK2_V2_PIN). */
export const VK2_V2_SHA256_PIN = '0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4';
export const PK2_V2_COMPRESSED_BYTES = 7_688_976;
export const PK2_V2_UNCOMPRESSED_BYTES = 15_377_904;
/** Exact canonical K=2 `LECW2` v2 witness size (65 + 2 × 1,301). */
export const LECW2_K2_WITNESS_BYTES = 2667;
/** Exact canonical K=2 `LECS2` v2 bundle size (228 + 2 × 128). */
export const LECS2_K2_BUNDLE_BYTES = 484;
/** SHA-256 of the rebuilt `lec_shielded_prover_wasm_bg.wasm` (v1 + v2 exports). */
export const PROVER_WASM_SHA256_PIN = 'fff6ab5eaa300d125dee46b30672bfadec993394e83e4d3ee12b9aac4a8ebe58';
export const PROVER_WASM_BYTES = 1_193_319;
/** Cache API slot for the v2 uncompressed pk frame (separate namespace from v1). */
export const PK2_V2_CACHE_NAME = 'lec-shielded-prover-v2';
export const PK2_V2_CACHE_URL = '/__lec-prover-cache/pk2-v2-shielded-uncompressed';
/** Maximum admissible v2 bundle bytes accepted on the wire (K=8 cap mirrors the proxy). */
export const LECS2_MAX_BUNDLE_BYTES = 1252;

/** The 4 real stages of a browser shielded send (plus done/error on the UI). */
export type ProverStage = 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs1';
/** v2 (LECS2) adds its own submit stage label. */
export type ProverStageV2 = 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs2';

export interface ProverProgress {
  stage: ProverStage | ProverStageV2;
  /** Wall-clock elapsed since the send started (live timer). */
  elapsedMs: number;
  /** Real streamed bytes for `downloading_pk` (compressed pk). */
  loaded?: number;
  total?: number;
  /** `cache` = Cache API warm hit (~66 ms); `network` = cold lazy fetch + decompress (~14 s). */
  source?: 'cache' | 'network';
  message?: string;
}

export class ProverError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'ProverError';
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Lowercase hex SHA-256 of arbitrary bytes via WebCrypto (independent of the wasm). */
export async function sha256HexOf(bytes: Uint8Array): Promise<string> {
  const c = (globalThis as unknown as { crypto?: Crypto }).crypto;
  if (!c?.subtle) throw new ProverError('E-0611', 'WebCrypto is unavailable');
  const digest = await c.subtle.digest('SHA-256', bytes as unknown as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Cache frame: `sha256(uncompressed_pk) (32 raw bytes) || uncompressed_pk`.
 * Integrity is re-verified on every cache read before the bytes reach the wasm.
 */
export function encodePkCacheFrame(uncompressedSha256Hex: string, payload: Uint8Array): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(uncompressedSha256Hex)) throw new ProverError('E-1109', 'bad cache frame digest');
  const digest = hexToBytes(uncompressedSha256Hex);
  const out = new Uint8Array(32 + payload.length);
  out.set(digest, 0);
  out.set(payload, 32);
  return out;
}

export interface DecodedPkCacheFrame {
  digestHex: string;
  payload: Uint8Array;
}

/** Parse a cache frame; rejects wrong length / wrong payload size (never trusts the prefix). */
export function decodePkCacheFrame(frame: Uint8Array): DecodedPkCacheFrame | null {
  if (!(frame instanceof Uint8Array) || frame.length !== 32 + PK2_UNCOMPRESSED_BYTES) return null;
  const digestHex = bytesToHex(frame.subarray(0, 32));
  const payload = frame.slice(32);
  if (payload.length !== PK2_UNCOMPRESSED_BYTES) return null;
  return { digestHex, payload };
}

/** Verify a decoded cache frame: prefix digest == SHA-256(payload) == pinned uncompressed pin. */
export async function verifyPkCacheFrame(frame: Uint8Array): Promise<Uint8Array | null> {
  const decoded = decodePkCacheFrame(frame);
  if (!decoded) return null;
  if (decoded.digestHex !== PK2_UNCOMPRESSED_SHA256_PIN) return null;
  const actual = await sha256HexOf(decoded.payload);
  if (actual !== decoded.digestHex || actual !== PK2_UNCOMPRESSED_SHA256_PIN) return null;
  return decoded.payload;
}

// ---------------------------------------------------------------------------------------------
// Worker message protocol
// ---------------------------------------------------------------------------------------------

export interface ProverRequestMsg {
  id: number;
  type: 'prove';
  /** Circuit version: 1 (`LECW1` → `LECS1`, default) or 2 (`LECW2` → `LECS2`). */
  version?: 1 | 2;
  /** 2,555 B `LECW1` (v1) or 2,667 B `LECW2` (v2) witness transferred from the main thread. */
  witness: ArrayBuffer;
}

export type ProverStageMsg = {
  id: number;
  type: 'stage';
  stage: 'downloading_pk' | 'preparing_witness' | 'proving_groth16';
  elapsedMs: number;
  loaded?: number;
  total?: number;
  source?: 'cache' | 'network';
  message?: string;
};

export type ProverDoneMsg = {
  id: number;
  type: 'done';
  /** 404 B canonical `LECS1` bundle (v1) or 484 B canonical `LECS2` bundle (v2), transferred back. */
  bundle: ArrayBuffer;
  elapsedMs: number;
};

export type ProverErrorMsg = {
  id: number;
  type: 'error';
  code: string;
  message: string;
  elapsedMs?: number;
};

export type ProverEventMsg = ProverStageMsg | ProverDoneMsg | ProverErrorMsg;

/** Minimal structural type of the wasm-bindgen `--target web` module. */
export interface ProverWasmModule {
  default: (input?: { module_or_path: string | URL | Request | BufferSource }) => Promise<unknown>;
  prover_version(): string;
  pk_sha256_pin(): string;
  pk_uncompressed_sha256_pin(): string;
  vk2_sha256_pin(): string;
  pk_compressed_bytes(): number;
  pk_uncompressed_bytes(): number;
  sha256_hex(bytes: Uint8Array): string;
  decompress_and_serialize_pk(compressed_pk: Uint8Array): Uint8Array;
  load_pk_uncompressed_unchecked(uncompressed_pk: Uint8Array): void;
  prove_shielded_bundle_lecs1(witness_lecw1: Uint8Array): Uint8Array;
  verify_lecs1(bundle: Uint8Array): boolean;
  derive_shielded_keys(seed_hex: string, account: number): string;
  note_cm(value_lem: bigint, owner_pk_hex: string, rho_hex: string, rcm_hex: string): string;
  // ---- Phase 9B Circuit v2 exports (same wasm binary) ----
  prover_version_v2(): string;
  pk_sha256_pin_v2(): string;
  pk_uncompressed_sha256_pin_v2(): string;
  vk2_sha256_pin_v2(): string;
  pk_compressed_bytes_v2(): number;
  pk_uncompressed_bytes_v2(): number;
  prover_init_pk_v2(kind: number, pk_bytes: Uint8Array, compressed: boolean): string;
  prover_pk_uncompressed_v2(kind: number): Uint8Array;
  prover_drop_pk_v2(kind: number): void;
  prove_shielded_bundle_lecs2(witness_lecw2: Uint8Array): Uint8Array;
  verify_lecs2(bundle: Uint8Array): boolean;
  derive_diversified_pk(nk_hex: string, d_hex: string): string;
}
