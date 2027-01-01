/* tslint:disable */
/* eslint-disable */

/**
 * Cold path: pin-check + validated-deserialize the compressed K = 2 proving key,
 * keep it in Worker RAM, and return the canonical 14,993,584 B uncompressed bytes
 * for the Cache API.
 */
export function decompress_and_serialize_pk(compressed_pk: Uint8Array): Uint8Array;

/**
 * Blueprint §5.6 `derive_diversified_pk(nk_hex, d_hex)` → 32-byte LE hex of
 * `pk_d = Poseidon1(TAG_DIV = 0x07, [nk, d_fr])` (`d_hex` = 11-byte diversifier).
 */
export function derive_diversified_pk(nk_hex: string, d_hex: string): string;

/**
 * Blueprint §3.4 key helper → JSON `{"nk":"<hex>","owner_pk":"<hex>"}`.
 */
export function derive_shielded_keys(seed_hex: string, account: number): string;

/**
 * Warm path: pin-check the cached uncompressed K = 2 proving key and load it
 * unchecked (53 ms in wasm) into Worker RAM.
 */
export function load_pk_uncompressed_unchecked(uncompressed_pk: Uint8Array): void;

/**
 * Blueprint §3.4 commitment helper → 32-byte LE `cm` hex.
 */
export function note_cm(value_lem: bigint, owner_pk_hex: string, rho_hex: string, rcm_hex: string): string;

/**
 * Exact compressed K = 2 proving-key byte length (7,496,816).
 */
export function pk_compressed_bytes(): number;

/**
 * Exact compressed K = 2 v2 proving-key byte length (7,688,976).
 */
export function pk_compressed_bytes_v2(): number;

/**
 * Compile-time SHA-256 pin of the compressed K = 2 proving key.
 */
export function pk_sha256_pin(): string;

/**
 * Compile-time SHA-256 pin of the compressed K = 2 v2 proving key.
 */
export function pk_sha256_pin_v2(): string;

/**
 * Exact uncompressed K = 2 proving-key byte length (14,993,584).
 */
export function pk_uncompressed_bytes(): number;

/**
 * Exact uncompressed K = 2 v2 proving-key byte length (15,377,904).
 */
export function pk_uncompressed_bytes_v2(): number;

/**
 * Compile-time SHA-256 pin of the canonical uncompressed K = 2 proving key.
 */
export function pk_uncompressed_sha256_pin(): string;

/**
 * Compile-time SHA-256 pin of the canonical uncompressed K = 2 v2 proving key.
 */
export function pk_uncompressed_sha256_pin_v2(): string;

/**
 * Exact compressed PK byte length for `slot` (0 → 8,007,376, 1 → 368,880).
 */
export function pk_v3_compressed_bytes(slot: number): number;

/**
 * Compile-time SHA-256 pin of the compressed v3 PK for `slot` (0 = v3, 1 = mint).
 */
export function pk_v3_sha256_pin(slot: number): string;

/**
 * Exact uncompressed PK byte length for `slot` (0 → 16,014,704, 1 → 737,712).
 */
export function pk_v3_uncompressed_bytes(slot: number): number;

/**
 * Compile-time SHA-256 pin of the uncompressed v3 PK for `slot`.
 */
export function pk_v3_uncompressed_sha256_pin(slot: number): string;

/**
 * Prove a canonical `LEMW3` faucet voucher witness (368 B) → canonical 388-byte
 * `LECM3` bundle (real CSPRNG proof, self-verified against `vk_mint_v3`).
 */
export function prove_lecm3(witness: Uint8Array): Uint8Array;

/**
 * Blueprint §3.4 alias of [`prove_shielded_bundle_lecs1`].
 */
export function prove_lecs1(witness: Uint8Array): Uint8Array;

/**
 * Blueprint §5.6 alias of [`prove_shielded_bundle_lecs2`].
 */
export function prove_lecs2(witness: Uint8Array): Uint8Array;

/**
 * Prove a canonical v3 witness (`LECW3` 2,795 B or `LECW3F` 2,859 B) → canonical
 * 420-byte `LECS3` bundle (real CSPRNG proof, self-verified against `vk2_v3`).
 */
export function prove_lecs3(witness: Uint8Array): Uint8Array;

/**
 * Prove a generic `LEMW3` mint witness (368 B, arbitrary asset_id / pool_in /
 * auth_digest) → canonical 264-byte embedded `LECMA1` mint bundle (real CSPRNG
 * `MintNoteCircuit` proof, self-verified against `vk_mint_v3`).
 */
export function prove_mint_note(witness: Uint8Array): Uint8Array;

/**
 * Prove a canonical K = 2 `LECW1` witness (2,555 B) → canonical 404-byte `LECS1`
 * bundle (real CSPRNG Groth16 proof, internally self-verified).
 */
export function prove_shielded_bundle_lecs1(witness_lecw1: Uint8Array): Uint8Array;

/**
 * Prove a canonical K = 2 `LECW2` witness (2,667 B) → canonical 484-byte `LECS2`
 * bundle (real CSPRNG v2 Groth16 proof, internally self-verified against `vk2_v2`).
 */
export function prove_shielded_bundle_lecs2(witness_lecw2: Uint8Array): Uint8Array;

/**
 * Blueprint §3.4 `prover_drop_pk(kind)`.
 */
export function prover_drop_pk(kind: number): void;

/**
 * Blueprint §5.6 `prover_drop_pk_v2(kind)`.
 */
export function prover_drop_pk_v2(kind: number): void;

/**
 * `prover_drop_pk_v3(slot)` — drop the v3 proving key from Worker RAM.
 */
export function prover_drop_pk_v3(slot: number): void;

/**
 * Blueprint §3.4 `prover_init_pk(kind, pk_bytes, compressed)` → JSON
 * `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…}`.
 */
export function prover_init_pk(kind: number, pk_bytes: Uint8Array, compressed: boolean): string;

/**
 * Blueprint §5.6 `prover_init_pk_v2(kind, pk_bytes, compressed)` → JSON
 * `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…,"v":2}`.
 */
export function prover_init_pk_v2(kind: number, pk_bytes: Uint8Array, compressed: boolean): string;

/**
 * `prover_init_pk_v3(slot, pk_bytes, compressed)` → JSON
 * `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…,"v":3,"slot":…}`.
 */
export function prover_init_pk_v3(slot: number, pk_bytes: Uint8Array, compressed: boolean): string;

/**
 * Blueprint §3.4 `prover_pk_uncompressed(kind)` → 14,993,584 B for the Cache API.
 */
export function prover_pk_uncompressed(kind: number): Uint8Array;

/**
 * Blueprint §5.6 `prover_pk_uncompressed_v2(kind)` → 15,377,904 B for the Cache API.
 */
export function prover_pk_uncompressed_v2(kind: number): Uint8Array;

/**
 * `prover_pk_uncompressed_v3(slot)` → canonical uncompressed PK bytes for Cache API.
 */
export function prover_pk_uncompressed_v3(slot: number): Uint8Array;

/**
 * `"lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d…, pk e7107e87…)"`.
 */
export function prover_version(): string;

/**
 * `"lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9…, pk 205fa4b3…)"`.
 */
export function prover_version_v2(): string;

/**
 * `"lec-shielded-prover-wasm/3 (v3 K=2 vk 03d137e3…, mint vk 66cb9bee…, slots 0|1)"`.
 */
export function prover_version_v3(): string;

/**
 * Lowercase hex SHA-256 of arbitrary bytes (utility for pin checks / cache frames).
 */
export function sha256_hex(bytes: Uint8Array): string;

/**
 * Local self-check of a `LECM3` faucet voucher bundle against the embedded pinned
 * `vk_mint_v3` + faucet policy for `genesis_hash_hex` (64 hex chars).
 */
export function verify_lecm3(bundle: Uint8Array, genesis_hash_hex: string): boolean;

/**
 * Local self-check of a `LECS1` bundle against the embedded pinned `vk2` + policy.
 */
export function verify_lecs1(bundle: Uint8Array): boolean;

/**
 * Local self-check of a `LECS2` K = 2 bundle against the embedded pinned `vk2_v2`
 * + v2 policy (domain 5,505,026, ext recompute, Σvb signed == amount, fee 0).
 */
export function verify_lecs2(bundle: Uint8Array): boolean;

/**
 * Local self-check of a `LECS3` bundle against the embedded pinned `vk2_v3` +
 * v3 policy.
 */
export function verify_lecs3(bundle: Uint8Array): boolean;

/**
 * Local self-check of a 264-byte embedded `LECMA1` mint bundle against the embedded
 * pinned `vk_mint_v3` (strict parse + 6 public inputs + Groth16 pairing check).
 */
export function verify_mint_note(bundle: Uint8Array): boolean;

/**
 * Hash the embedded `vk2_shielded.bin` and compare with the pinned SHA-256.
 */
export function verify_vk_pin(): void;

/**
 * Hash the embedded `vk2_v2_shielded.bin` and compare with the pinned SHA-256.
 */
export function verify_vk_pin_v2(): void;

/**
 * Hash the embedded v3 VK for `slot` and compare with the pinned SHA-256.
 */
export function verify_vk_pin_v3(slot: number): void;

/**
 * Compile-time SHA-256 pin of the embedded `vk2_shielded.bin`.
 */
export function vk2_sha256_pin(): string;

/**
 * Compile-time SHA-256 pin of the embedded `vk2_v2_shielded.bin`.
 */
export function vk2_sha256_pin_v2(): string;

/**
 * Compile-time SHA-256 pin of the embedded v3 VK for `slot`.
 */
export function vk_v3_sha256_pin(slot: number): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly decompress_and_serialize_pk: (a: number, b: number) => [number, number, number, number];
    readonly derive_diversified_pk: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly derive_shielded_keys: (a: number, b: number, c: number) => [number, number, number, number];
    readonly load_pk_uncompressed_unchecked: (a: number, b: number) => [number, number];
    readonly note_cm: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly pk_compressed_bytes: () => number;
    readonly pk_compressed_bytes_v2: () => number;
    readonly pk_sha256_pin: () => [number, number];
    readonly pk_sha256_pin_v2: () => [number, number];
    readonly pk_uncompressed_bytes: () => number;
    readonly pk_uncompressed_bytes_v2: () => number;
    readonly pk_uncompressed_sha256_pin: () => [number, number];
    readonly pk_uncompressed_sha256_pin_v2: () => [number, number];
    readonly pk_v3_compressed_bytes: (a: number) => [number, number, number];
    readonly pk_v3_sha256_pin: (a: number) => [number, number, number, number];
    readonly pk_v3_uncompressed_bytes: (a: number) => [number, number, number];
    readonly pk_v3_uncompressed_sha256_pin: (a: number) => [number, number, number, number];
    readonly prove_lecm3: (a: number, b: number) => [number, number, number, number];
    readonly prove_lecs1: (a: number, b: number) => [number, number, number, number];
    readonly prove_lecs2: (a: number, b: number) => [number, number, number, number];
    readonly prove_lecs3: (a: number, b: number) => [number, number, number, number];
    readonly prove_mint_note: (a: number, b: number) => [number, number, number, number];
    readonly prover_drop_pk: (a: number) => void;
    readonly prover_drop_pk_v2: (a: number) => void;
    readonly prover_drop_pk_v3: (a: number) => void;
    readonly prover_init_pk: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prover_init_pk_v2: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prover_init_pk_v3: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prover_pk_uncompressed: (a: number) => [number, number, number, number];
    readonly prover_pk_uncompressed_v2: (a: number) => [number, number, number, number];
    readonly prover_pk_uncompressed_v3: (a: number) => [number, number, number, number];
    readonly prover_version: () => [number, number];
    readonly prover_version_v2: () => [number, number];
    readonly prover_version_v3: () => [number, number];
    readonly sha256_hex: (a: number, b: number) => [number, number];
    readonly verify_lecm3: (a: number, b: number, c: number, d: number) => number;
    readonly verify_lecs1: (a: number, b: number) => number;
    readonly verify_lecs2: (a: number, b: number) => number;
    readonly verify_lecs3: (a: number, b: number) => number;
    readonly verify_mint_note: (a: number, b: number) => number;
    readonly verify_vk_pin: () => [number, number];
    readonly verify_vk_pin_v2: () => [number, number];
    readonly verify_vk_pin_v3: (a: number) => [number, number];
    readonly vk2_sha256_pin: () => [number, number];
    readonly vk2_sha256_pin_v2: () => [number, number];
    readonly vk_v3_sha256_pin: (a: number) => [number, number, number, number];
    readonly prove_shielded_bundle_lecs1: (a: number, b: number) => [number, number, number, number];
    readonly prove_shielded_bundle_lecs2: (a: number, b: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
