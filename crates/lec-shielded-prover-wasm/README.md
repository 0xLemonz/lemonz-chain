# `lec-shielded-prover-wasm` — Phase 8B Wave 7C-2

Real **client-side shielded prover** for the LEC shielded circuit
(`lec-groth16-shielded::ShieldedActionCircuit<K=2>`, BN254 Groth16, 33,671
constraints), compiled to `wasm32-unknown-unknown` with `wasm-bindgen = "=0.2.108"`
(single-threaded stable Rust, runs inside a dedicated Web Worker — no
`SharedArrayBuffer`).

> ⚠️ **Single-party testnet setup (NOT mainnet MPC ceremony)** — the K=2 setup seed is
> public (`lec-groth16-shielded::DEV_SETUP_SEED_K2`); these keys are for testnet/dev.

## Artifacts / pins (compile-time constants)

| artifact | bytes | SHA-256 |
|---|---|---|
| `pk2_shielded_compressed.bin` | 7,496,816 | `e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877` |
| `pk2_shielded_uncompressed.bin` | 14,993,584 | `c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a` |
| `vk2_shielded.bin` (embedded in the wasm) | 552 | `7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f` |

`domain_id = 5,505,025` (`chain_id 0x54 << 16 | circuit_version 1`).

## Build

```bash
crates/lec-shielded-prover-wasm/build.sh
```

uses `CARGO_PROFILE_RELEASE_PANIC=abort CARGO_PROFILE_RELEASE_LTO=fat
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1` (same settings measured in Wave 7B) and runs
`wasm-bindgen --target web --out-dir crates/lec-shielded-prover-wasm/pkg`.
Output (`pkg/`):

| file | bytes |
|---|---|
| `lec_shielded_prover_wasm_bg.wasm` | **1,070,365** (raw, not size-optimized; Wave 7B probe without the LECS1 self-verifier/keys helpers was 924,333) |
| `lec_shielded_prover_wasm.js` (ES module, `--target web`) | 20,835 |
| `lec_shielded_prover_wasm.d.ts` | 5,824 |
| `lec_shielded_prover_wasm_bg.wasm.d.ts` | 1,950 |

The CLI `wasm-bindgen` must be **0.2.108** — the crate pins `=0.2.108` (mismatched CLI
versions fail with “schema version … vs binary …”).

## JS API (wasm exports)

Pinned values / version:

* `pk_sha256_pin() -> string`, `vk2_sha256_pin() -> string`,
  `pk_uncompressed_sha256_pin() -> string`
* `pk_compressed_bytes() -> u32` (7,496,816), `pk_uncompressed_bytes() -> u32`
  (14,993,584)
* `prover_version() -> string` → `"lec-shielded-prover-wasm/1 (K=2, vk 7fb92c5d…, pk e7107e87…)"`
* `sha256_hex(bytes: Uint8Array) -> string`
* `verify_vk_pin()` → throws `E-1109 VK_PIN_MISMATCH: …` on drift

Proving-key load (Worker RAM handle = `thread_local! { PK2_HANDLE }`,
`ProverPkHandle { pk: Option<ProvingKey<Bn254>> }`):

* `decompress_and_serialize_pk(compressed_pk: Uint8Array) -> Uint8Array`
  (cold path; checks the SHA-256 pin **before** deserializing, `Validate::Yes`,
  checks `pk.vk == vk2_shielded.bin`, stores the PK, returns the canonical
  14,993,584 B uncompressed bytes for the Cache API)
* `load_pk_uncompressed_unchecked(uncompressed_pk: Uint8Array) -> void`
  (warm path; checks `sha256 == PK2_UNCOMPRESSED_SHA256` in constant time, then
  `Compress::No + Validate::No` unchecked deserialize, then re-checks `pk.vk`,
  stores the PK)
* `prover_init_pk(kind: u8, pk_bytes: Uint8Array, compressed: bool) -> string`
  (blueprint §3.4; returns JSON `{"ok":true,"ms":…,"mode":"compressed"|"cache","bytes":…}`)
* `prover_pk_uncompressed(kind: u8) -> Uint8Array` (14,993,584 B of the loaded PK)
* `prover_drop_pk(kind: u8)` (drops the PK; next `prove_*` fails with
  `E-1109 PK_NOT_INITIALIZED`)

Prove / verify:

* `prove_shielded_bundle_lecs1(witness_lecw1: Uint8Array) -> Uint8Array` (404 B)
* `prove_lecs1(witness: Uint8Array) -> Uint8Array` (alias)
* `verify_lecs1(bundle: Uint8Array) -> boolean` (strict parse + policy + Groth16
  verification against the embedded pinned `vk2`)

Key/commitment helpers (blueprint §3.4 / §3.6, off-circuit convention pending team
sign-off):

* `derive_shielded_keys(seed_hex: string, account: u32) -> string` JSON
  `{"nk":"<64 hex>","owner_pk":"<64 hex>"}` (32-byte LE canonical `Fr` hex).
  `okm = HKDF-SHA256(ikm = seed, salt = none, info = "LEC_SHIELDED_BN254_KEYS_V1" || account_u32 LE)`,
  `nsk = Fr::from_le_bytes_mod_order(okm[0..32])`, `nk = Poseidon1(Ivk,[nsk,0])`,
  `owner_pk = Poseidon1(Ivk,[nk,1])`.
* `note_cm(value_lem: u64 /* BigInt in JS */, owner_pk_hex, rho_hex, rcm_hex) -> string`
  (`Poseidon1(Cm,[value,owner_pk,rho,rcm])` as 64 hex chars, LE).

All errors are JS `Error`s whose message is `<code> <KIND>: <detail>`:
`E-1109 PK_PIN_MISMATCH`, `E-1109 PK_DESERIALIZE`, `E-1109 VK_PIN_MISMATCH`,
`E-1109 PK_NOT_INITIALIZED`, `E-1109 UNSUPPORTED_KIND`,
`E-1113 WITNESS_INVALID`, `E-1113 VALUE_BALANCE`, `E-1113 UNSATISFIABLE`,
`E-1113 RNG_UNAVAILABLE`, `E-1113 PROOF_INVALID`.

## `LECW1` K=2 witness (2,555 B) and `LECS1` bundle (404 B)

`LECW1` (little-endian; every 32-byte field is a canonical BN254 `Fr` LE, rejected
if `>= q` via `Fr::from_bigint`):

```text
"LECW1" (5) | ver u8 = 1 | kind u8 = 2 | reserved u16 = 0 | fee_lem u64 LE
  | K x ActionWitness            (K = 2 → 17 + 2 * 1,269 = 2,555 B)

ActionWitness (1,269 B):
  flags u8 (bit0 = is_dummy; bits1..7 must be 0)
  anchor[32]
  value_in u64 LE | value_out u64 LE
  rcm_in[32] | owner_pk_in[32] | nk[32] | rho[32]
  merkle_path[32][32]          (level 0 = leaf level … 31 = root level)
  merkle_index u32 LE
  rcm_out[32] | owner_pk_out[32]
```

Strict rules: exact length; magic/version/kind/reserved; flags bits 1..7 = 0;
canonical `< q` for all 32-byte words; a **dummy** action must zero its unused
witness fields (`value_in`, `rcm_in`, `owner_pk_in`, `nk`, `rho`, `merkle_path`,
`merkle_index`); `Σ value_balance mod q == fee_lem` (`E-1113 VALUE_BALANCE`).
`ActionWitness::spend` / `ActionWitness::dummy` (from `lec-groth16-shielded`) derive
`nf`, `cm_out = Poseidon1(Cm,[value_out, owner_pk_out, nf, rcm_out])`,
`value_balance` exactly like the circuit.

`LECS1` output is byte-identical to `apps/cloud/src/shielded-v1.ts`
`parseShieldedBundle` / `encodeShieldedBundle` (and wallet `parseLecs1Wire`):

```text
"LECS1" (5) | wire_version 1 | kind 2 | flags 0 | fee_lem u64 LE | proof (128)
  | 2 x [anchor(32) | nf(32) | cm_out(32) | value_balance(32)] | total_len u32 LE = 404
```

The wasm also self-verifies the produced bundle against the embedded `vk2` before
returning (`E-1113 PROOF_INVALID` if it ever failed).

## CSPRNG / secret wiping

* Groth16 `r, s` come from **`getrandom` with the `js` feature** (WebCrypto
  `crypto.getRandomValues` on wasm32, `getrandom(2)` natively) wrapped as
  `OsCsprng: RngCore + CryptoRng`, pre-flighted with `E-1113 RNG_UNAVAILABLE`.
  There is **no** seeded/`prove_bundle_seeded` export here — deterministic proving
  remains a test-only helper in `lec-groth16-shielded`. Two proofs of the same
  witness differ (verified in `tests/native.rs` and the Node e2e).
* The witness bytes are copied once into an owned buffer, zeroized immediately after
  parsing, and every parsed private field (`value_in/out`, `rcm_in`, `owner_pk_in`,
  `rho`, `nk`, `merkle_path`, `rcm_out`, `owner_pk_out`) plus the circuit copy is
  overwritten with volatile zero stores after proving (`witness::wipe_fr`).
  Intermediate clones synthesized inside `ark-groth16` live in the Worker's wasm
  linear memory and are reclaimed when the Worker is terminated (`cancel()`).

## Measured numbers (this build, 2026-12-31)

Native host (workspace dev profile, `cargo test -- --nocapture`), K=2:

| step | ms |
|---|---|
| cold: pin + `Validate::Yes` deserialize + uncompressed export (`decompress_and_serialize_pk`) | 5,621 |
| warm: `prover_init_pk(2, uncompressed, false)` (unchecked) | 52 |
| `prover_init_pk(2, compressed, true)` | 5,420 |
| prove #1 (fixture witness, real CSPRNG) | 2,953 |
| forged anchor reject (`E-1113 UNSATISFIABLE`) | 95 |

Wasm in Node **v22.14.0** (V8, single-thread, `pkg/lec_shielded_prover_wasm_bg.wasm`
1,070,365 B; `scripts/e2e_wasm_prove.mjs`):

| step | ms |
|---|---|
| `init()` instantiate | 13.8 |
| `decompress_and_serialize_pk` (cold, pin + Validate::Yes + 15 MB export) | 14,374.8 |
| `prover_pk_uncompressed(2)` (serialize + hash) | 75.9 |
| `prover_init_pk(2, uncompressed, false)` (warm, unchecked; JSON `ms: 66`) | 67.4 |
| `prove_shielded_bundle_lecs1` (prove + self-verify) | 7,577.5 |
| `prove_lecs1` (#2, same witness) | 6,967.3 |

Real wasm run (32/32 checks green, `prove_without_pk_fails` … `prove_after_drop_fails`):

* produced a 404-byte `LECS1` bundle (`sha256 e37a1c3959d82acc0747024ff973862333649ac4d8c5b88601e16d4e514ba79f`)
  whose proof prefix differs from the second proof (`3cef1cfb…` vs `b326dc87…`) with
  identical public inputs — fresh CSPRNG confirmed;
* the bundle verified through `lec-groth16-shielded::ShieldedVerifier` (native test)
  **and** through the real `apps/cloud` verifier stack —
  `parseShieldedBundle` → `checkShieldedPolicy` → `ShieldedVerifier` over
  `apps/cloud/wasm/lec_groth16_gate.wasm` with the embedded pinned `vk2`
  → `{ ok: true, code: 0, tag: 'OK' }`; tampered proof and tampered `value_balance`
  both rejected.

## Tests

```bash
cargo test -p lec-shielded-prover-wasm --offline        # 4 native tests (~16 s)
cargo clippy -p lec-shielded-prover-wasm --offline --all-targets -- -D warnings
# wasm-side checks (pkg/ must be built first)
cargo run --release -p lec-shielded-prover-wasm --example lecw1_k2_fixture > /tmp/witness.hex
node crates/lec-shielded-prover-wasm/scripts/e2e_wasm_prove.mjs \
  /tmp/witness.hex research/params/proving_key/pk2_shielded_compressed.bin \
  /tmp/lecs1_bundle.bin /tmp/wasm_e2e_report.json
```

`tests/native.rs` covers: pins/constants + fixture bundle → 404 B `LECS1` byte layout;
strict `LECW1` parser (every header/flag/non-canonical `q`/`q+1`/dummy-secret mutation);
`VALUE_BALANCE` and `PK_NOT_INITIALIZED`/`UNSUPPORTED_KIND` fail-closed errors;
key/commitment helpers vs an independent HKDF+Poseidon recomputation; and the full
real K=2 flow (cold → export → warm → prove → verify vs fixture `inputs2_shielded.bin`
and `proof2_shielded.bin`, two fresh-CSPRNG proofs differ, forged anchor rejected).

## Notes for Wave 7C-3 (wallet Worker)

* `pkg/` is `--target web`; copy or re-export it under the wallet's `prover/pkg/`
  and `await init({ module_or_path: wasmBytesOrUrl })`.
* Cache frame suggestion: `sha256(uncompressed) || uncompressed` in
  `caches.open('lec-shielded-prover-v1')` keyed by the pk SHA-256; on hit verify the
  prefix then call `load_pk_uncompressed_unchecked(payload)`.
* Cold first run: fetch pk → check `bytes.length === pk_compressed_bytes()` and
  `crypto.subtle.digest('SHA-256') === pk_sha256_pin()` → `decompress_and_serialize_pk`
  (or `prover_init_pk(2, bytes, true)` + `prover_pk_uncompressed(2)`).

---

## Phase 9B circuit **v2** exports (additive; every v1 export unchanged)

New v2 exports: `prover_version_v2`, `pk_sha256_pin_v2`, `pk_uncompressed_sha256_pin_v2`,
`vk2_sha256_pin_v2`, `pk_compressed_bytes_v2`, `pk_uncompressed_bytes_v2`, `verify_vk_pin_v2`,
`prover_init_pk_v2(kind, pk, compressed)`, `prover_pk_uncompressed_v2(kind)`, `prover_drop_pk_v2(kind)`,
`prove_shielded_bundle_lecs2(lecw2)`, `prove_lecs2`, `verify_lecs2(bundle)`,
`derive_diversified_pk(nk_hex, d_hex)`.

Pins (embedded `vk2_v2` 584 B + compile-time PK pins):

| artifact | bytes | SHA-256 |
|---|---|---|
| `vk2_v2_shielded.bin` | 584 | `0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4` |
| `pk2_v2_shielded_compressed.bin` | 7,688,976 | `205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457` |
| `pk2_v2_shielded_uncompressed.bin` | 15,377,904 | `aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e` |

Tests: `tests/native.rs` (4 v1 tests, untouched) + `tests/native_v2.rs` (6 v2 tests).
Node 22 V8 e2e (`scripts/e2e_wasm_prove_v2.mjs`, report in
`research/lebridge-phase9b/WAVE2A-WASM-V2-E2E-REPORT.json`):

* rebuilt `.wasm` **1,193,319 B** sha256 `fff6ab5e…04a8ebe58` (was 1,070,365 B v1-only)
* cold `prover_init_pk_v2(compressed)` **14,643 ms**; uncompressed export 86 ms; warm init **66.8 ms**
* `prove_shielded_bundle_lecs2` (Unshield, static branch): **7,146.5 ms** → 484 B `LECS2`,
  `verify_lecs2 == true`; 2nd prove 6,641.4 ms differs; z→z 6,628.8 ms; diversified 6,659.4 ms
* tampered proof/ext → `false`; `nk_B != nk_A` → `E-1113 UNSATISFIABLE` (58.5 ms);
  witness errors `FEE_NONZERO` / `WITNESS_INVALID` / `VALUE_BALANCE`
* wasm memory high-water after prove **142,344,192 B (≈135.7 MiB)** < 512 MiB cap
