/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const decompress_and_serialize_pk: (a: number, b: number) => [number, number, number, number];
export const derive_shielded_keys: (a: number, b: number, c: number) => [number, number, number, number];
export const load_pk_uncompressed_unchecked: (a: number, b: number) => [number, number];
export const note_cm: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
export const pk_compressed_bytes: () => number;
export const pk_sha256_pin: () => [number, number];
export const pk_uncompressed_bytes: () => number;
export const pk_uncompressed_sha256_pin: () => [number, number];
export const prove_lecs1: (a: number, b: number) => [number, number, number, number];
export const prover_drop_pk: (a: number) => void;
export const prover_init_pk: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const prover_pk_uncompressed: (a: number) => [number, number, number, number];
export const prover_version: () => [number, number];
export const sha256_hex: (a: number, b: number) => [number, number];
export const verify_lecs1: (a: number, b: number) => number;
export const verify_vk_pin: () => [number, number];
export const vk2_sha256_pin: () => [number, number];
export const prove_shielded_bundle_lecs1: (a: number, b: number) => [number, number, number, number];
export const __wbindgen_exn_store: (a: number) => void;
export const __externref_table_alloc: () => number;
export const __wbindgen_externrefs: WebAssembly.Table;
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
export const __wbindgen_start: () => void;
