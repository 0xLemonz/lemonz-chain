/**
 * Phase 8B Wave 7C-4 — shared protocol/constants for the dedicated prover Web Worker
 * (`prover.worker.ts`) + its main-thread client (`prover-client.ts`).
 *
 * All artifacts are served same-origin from `/prover/` (never a CDN):
 *  - `lec_shielded_prover_wasm.js` / `_bg.wasm` (1.07 MB, SHA-pinned vk2 embedded)
 *  - `pk2_shielded_compressed.bin` (7,496,816 B, SHA-256 pinned below; lazy-fetched
 *    ONLY when the user starts their first shielded proof).
 */

/** SHA-256 of the rebuilt `lec_shielded_prover_wasm_bg.wasm` (v1 + v2 + Phase 14B v3 + Phase 14F generic `prove_mint_note` exports). */
export const PROVER_WASM_SHA256_PIN = 'f80a9003dd8f841e97bd3a1b09f71a3430559717c8dab5be73e949595235cbc7';
/**
 * Content-hash cache-buster for the prover wasm + its glue JS (first 8 hex chars of the wasm
 * digest). The wasm and JS are served from stable filenames, so without this query string a
 * device that cached the old binary under an immutable `_headers` rule kept running it forever
 * (E-1109 `PROVER_MINT_NOTE_UNAVAILABLE` on phones that loaded the wallet before
 * `prove_mint_note` existed). Bumping `PROVER_WASM_SHA256_PIN` changes the URL automatically.
 */
export const PROVER_WASM_VERSION = PROVER_WASM_SHA256_PIN.slice(0, 8);
export const PROVER_WASM_JS_URL = `/prover/lec_shielded_prover_wasm.js?v=${PROVER_WASM_VERSION}`;
export const PROVER_WASM_BIN_URL = `/prover/lec_shielded_prover_wasm_bg.wasm?v=${PROVER_WASM_VERSION}`;
export const PROVER_PK_URL = '/prover/pk2_shielded_compressed.bin';
/** Phase 9B — Circuit v2 compressed K=2 proving key (7,688,976 B, SHA-256 pinned). */
export const PROVER_PK_V2_URL = '/prover/pk2_v2_shielded_compressed.bin';
/** Phase 14D — MASP v3 compressed K=2 proving key (8,007,376 B, slot 0: LECW3/LECW3F). */
export const PROVER_PK_V3_URL = '/prover/pk2_v3_compressed.bin';
/** Phase 14D — MintNoteCircuit compressed proving key (368,880 B, slot 1: LEMW3). */
export const PROVER_PK_MINT_V3_URL = '/prover/pk_mint_v3_compressed.bin';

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
export const PROVER_WASM_BYTES = 1_435_327;
/** Cache API slot for the v2 uncompressed pk frame (separate namespace from v1). */
export const PK2_V2_CACHE_NAME = 'lec-shielded-prover-v2';
export const PK2_V2_CACHE_URL = '/__lec-prover-cache/pk2-v2-shielded-uncompressed';
/** Maximum admissible v2 bundle bytes accepted on the wire (K=8 cap mirrors the proxy). */
export const LECS2_MAX_BUNDLE_BYTES = 1252;

// ── Phase 14D — MASP v3 prover pins (pk2_v3 slot 0, pk_mint_v3 slot 1, vk2_v3, vk_mint_v3) ──
/** Compressed K=2 v3 proving key (8,007,376 B, `pk2_v3_compressed.bin`). */
export const PK2_V3_SHA256_PIN = '0f0d17c9f92c8c999256a055fb9e088881d9c922075a53f5dede9b026c37146d';
export const PK2_V3_COMPRESSED_BYTES = 8_007_376;
export const PK2_V3_UNCOMPRESSED_SHA256_PIN = '6ca1403065d3cd2fa6bdad115d3eb2934ffe3142061a12938c19c48fb6dc2852';
export const PK2_V3_UNCOMPRESSED_BYTES = 16_014_704;
export const VK2_V3_SHA256_PIN = '03d137e3d88bc53eab026e46530b69a521b3db2cc5fa91023a2da6e17e7bf315';
/** Compressed MintNoteCircuit proving key (368,880 B, `pk_mint_v3_compressed.bin`). */
export const PK_MINT_V3_SHA256_PIN = 'c154469935e0cfce7897d0984e894c16cfae8bf1d4ed75cb60f4be3e31834b18';
export const PK_MINT_V3_COMPRESSED_BYTES = 368_880;
export const PK_MINT_V3_UNCOMPRESSED_SHA256_PIN = '8ba0ef2071bd048485eb9e1ee25f7b1da0838b9ab3a5b8c3fbc6d3e7b03e0b4f';
export const PK_MINT_V3_UNCOMPRESSED_BYTES = 737_712;
export const VK_MINT_V3_SHA256_PIN = '66cb9bee914c71a6c1188e8928393caedcc2c543648039d12541c614cd20b30f';
export const PK2_V3_CACHE_NAME = 'lec-shielded-prover-v3';
export const PK2_V3_CACHE_URL = '/__lec-prover-cache/pk2-v3-shielded-uncompressed';
export const PK_MINT_V3_CACHE_NAME = 'lec-shielded-prover-v3-mint';
export const PK_MINT_V3_CACHE_URL = '/__lec-prover-cache/pk-mint-v3-uncompressed';
/** Exact canonical K=2 v3 witness sizes: `LECW3` 2,795 B, `LECW3F` 2,859 B, `LEMW3` 368 B. */
export const LECW3_K2_WITNESS_BYTES = 2795;
export const LECW3F_K2_WITNESS_BYTES = 2859;
export const LEMW3_WITNESS_BYTES = 368;
/** Exact canonical v3 bundle sizes: 420 B `LECS3`, 388 B `LECM3`, 264 B embedded mint bundle. */
export const LECS3_K2_BUNDLE_BYTES = 420;
export const LECM3_BUNDLE_BYTES = 388;
/** Exact canonical embedded `LECMA1` `MintNoteCircuit` bundle size (`prove_mint_note`). */
export const MINT_NOTE_BUNDLE_BYTES = 264;
export type ProverCircuit = 'lecs1' | 'lecs2' | 'lecs3' | 'lecm3' | 'mint_note';

/** The real stages of a browser shielded flow (plus done/error on the UI). */
export type ProverStage = 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs1';
/** v2 / v3 (LECS2 / LECS3 / LECM3) add their own submit stage labels. */
export type ProverStageV2 = 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs2' | 'submitting_lecs3' | 'submitting_lecm3' | 'submitting_lecma1';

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
  /** Legacy circuit selector: 1 (`LECW1` → `LECS1`, default) or 2 (`LECW2` → `LECS2`). */
  version?: 1 | 2 | 3;
  /** Phase 14D — explicit circuit selector (`lecs3` = LECW3/LECW3F → LECS3, `lecm3` = LEMW3 → LECM3, `mint_note` = generic LEMW3 → 264 B embedded mint bundle). */
  circuit?: ProverCircuit;
  /** 2,555 B `LECW1`, 2,667 B `LECW2`, 2,795/2,859 B `LECW3`/`LECW3F` or 368 B `LEMW3` witness. */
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
  // ---- Phase 14B MASP v3 exports (same wasm binary) ----
  prover_version_v3(): string;
  pk_v3_sha256_pin(slot: number): string;
  pk_v3_uncompressed_sha256_pin(slot: number): string;
  vk_v3_sha256_pin(slot: number): string;
  pk_v3_compressed_bytes(slot: number): number;
  pk_v3_uncompressed_bytes(slot: number): number;
  prover_init_pk_v3(slot: number, pk_bytes: Uint8Array, compressed: boolean): string;
  prover_pk_uncompressed_v3(slot: number): Uint8Array;
  prover_drop_pk_v3(slot: number): void;
  prove_lecs3(witness: Uint8Array): Uint8Array;
  prove_lecm3(witness: Uint8Array): Uint8Array;
  prove_mint_note(witness: Uint8Array): Uint8Array;
  verify_lecs3(bundle: Uint8Array): boolean;
  verify_lecm3(bundle: Uint8Array, genesis_hash_hex: string): boolean;
  verify_mint_note(bundle: Uint8Array): boolean;
}
