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
 * Blueprint §3.4 alias of [`prove_shielded_bundle_lecs1`].
 */
export function prove_lecs1(witness: Uint8Array): Uint8Array;

/**
 * Blueprint §5.6 alias of [`prove_shielded_bundle_lecs2`].
 */
export function prove_lecs2(witness: Uint8Array): Uint8Array;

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
 * Blueprint §3.4 `prover_pk_uncompressed(kind)` → 14,993,584 B for the Cache API.
 */
export function prover_pk_uncompressed(kind: number): Uint8Array;

/**
 * Blueprint §5.6 `prover_pk_uncompressed_v2(kind)` → 15,377,904 B for the Cache API.
 */
export function prover_pk_uncompressed_v2(kind: number): Uint8Array;

/**
 * `"lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d…, pk e7107e87…)"`.
 */
export function prover_version(): string;

/**
 * `"lec-shielded-prover-wasm/2 (K=2 v2, vk 0e246ab9…, pk 205fa4b3…)"`.
 */
export function prover_version_v2(): string;

/**
 * Lowercase hex SHA-256 of arbitrary bytes (utility for pin checks / cache frames).
 */
export function sha256_hex(bytes: Uint8Array): string;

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
 * Hash the embedded `vk2_shielded.bin` and compare with the pinned SHA-256.
 */
export function verify_vk_pin(): void;

/**
 * Hash the embedded `vk2_v2_shielded.bin` and compare with the pinned SHA-256.
 */
export function verify_vk_pin_v2(): void;

/**
 * Compile-time SHA-256 pin of the embedded `vk2_shielded.bin`.
 */
export function vk2_sha256_pin(): string;

/**
 * Compile-time SHA-256 pin of the embedded `vk2_v2_shielded.bin`.
 */
export function vk2_sha256_pin_v2(): string;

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
    readonly prove_lecs1: (a: number, b: number) => [number, number, number, number];
    readonly prove_lecs2: (a: number, b: number) => [number, number, number, number];
    readonly prover_drop_pk: (a: number) => void;
    readonly prover_drop_pk_v2: (a: number) => void;
    readonly prover_init_pk: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prover_init_pk_v2: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prover_pk_uncompressed: (a: number) => [number, number, number, number];
    readonly prover_pk_uncompressed_v2: (a: number) => [number, number, number, number];
    readonly prover_version: () => [number, number];
    readonly prover_version_v2: () => [number, number];
    readonly sha256_hex: (a: number, b: number) => [number, number];
    readonly verify_lecs1: (a: number, b: number) => number;
    readonly verify_lecs2: (a: number, b: number) => number;
    readonly verify_vk_pin: () => [number, number];
    readonly verify_vk_pin_v2: () => [number, number];
    readonly vk2_sha256_pin: () => [number, number];
    readonly vk2_sha256_pin_v2: () => [number, number];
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
