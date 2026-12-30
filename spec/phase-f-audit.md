# Phase F — Final Hardening, Fuzzing, Full-Stack E2E & Audit

Status: **complete** (executed on 2026-12-29, workspace `/workspace/lemonz-chain`).

This document records the Phase F deliverables, the exact verified measurements, and the
honest residual limitations. All numbers below come from actual command runs on this host
(4 vCPUs, offline crate registry, `. /workspace/.toolchains/env.sh`).

---

## 1. P0 Mainnet blocker fixed: in-circuit Pedersen `cv = [v]·V + [rcv]·R` (`lec-circuits`)

### Implementation

* `ActionBundleCircuit` (`crates/lec-circuits/src/action.rs`) no longer merely binds `cv_x`/`cv_y`
  as unconstrained public fields. For every action it now synthesizes a real Pallas ECC
  gadget that proves `cv == [out_value]·V + [out_rcv]·R` in-circuit:
  * **Complete affine point addition** (Orchard/RCB complete formula with `λ`, `x_r`, `y_r`,
    exceptional-case coverage + `bit·(bit−1) = 0` booleanity) with fixed-base point multiples
    `[2^j]·V` and `[2^j]·R` supplied in **fixed columns** (row-constant `cx, cy` per row) and a
    shared `bit` selector column; 1 row per conditional add.
  * **`[out_value]·V`**: 64 conditional adds over the range-checked 64-bit `out_value` bits
    (`V` generator from `lec_crypto::pedersen::generator_v`).
  * **`[out_rcv]·R`**: 255 conditional adds over 255 bits of `out_rcv` (`R` generator from
    `lec_crypto::pedersen::generator_r`).
  * **Canonical blinding scalar range + non-zero**: 255-bit ripple-borrow comparator against
    the Pallas scalar modulus `q` (`borrow_next ∈ {0,1}`, final `borrow = 0`) plus `seen`/`neq`
    flags enforcing `1 ≤ out_rcv < q` (rejects `rcv = 0`, `rcv = q` alias, and any non-canonical
    scalar).
  * **Non-identity output**: a final `nonzero` gate on `cv_x` rejects the identity point.
  * The final accumulator cells are copied to the public instance bindings `base/base+1`
    (`cv_x`, `cv_y`), so the instance `cv` is now cryptographically constrained to the witnessed
    value and blinding.
* `ActionWitness` gained `out_rcv: Fq` (the Pedersen blinding for `cv` over `out_value`), matching
  the existing wallet/pool `value_commit_bytes(out_value, rcv)` convention.
* `CIRCUIT_VERSION` bumped **1 → 2** in `crates/lec-circuits/src/prover.rs`; `VK_ID` (which mixes
  `CIRCUIT_VERSION` and VK content) therefore changes, invalidating old v1 proving/verifying
  material. Circuit names stay `action_bundle_2_v1` / `action_bundle_8_v1` for the `VK_ID` registry.
* Public exports added: `EccConfig`, `RCV_SCALAR_BITS` (`= 255`), `CIRCUIT_VERSION` (2).

> Note: offline crates do not include `halo2_gadgets`; the ECC gadget is a self-contained
> implementation using the complete affine addition equations from the reference Orchard/
> Halo2 gadget design, with tests against real proofs on both `k = 13` and `k = 15`.

### Measured proof & frame sizes (re-measured after the change)

Command: `cargo test -p lec-circuits --offline --test circuits real_proof_size -- --nocapture`

| Circuit | k | Proof bytes (Phase F) | Max proof budget | Proof headroom | Worst-case frame | Bucket | Frame headroom | Phase A baseline proof / frame |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `action_bundle_2_v1` (2-Action) | 13 | **4,512 B** | 10,178 B | 5,666 B | **10,718 B** | 16,384 B | **5,666 B** | 2,528 B / 8,734 B |
| `action_bundle_8_v1` (8-Action) | 15 | **4,640 B** | 9,132 B | 4,492 B | **28,276 B** | 32,768 B | **4,492 B** | 2,656 B / 26,292 B |

* Row usage: ~3,483 rows/action (ECC block: 319 conditional adds + 256 comparator/boundary +
  1 nonzero = 576); 2-Action ≈ 7,109 rows (k=13 usable 8,186); 8-Action ≈ 28,019 rows
  (k=15 usable 32,762).
* Both circuits still fit comfortably inside the single-frame buckets: 2-Action frame uses
  65.4 % of 16,384 B; 8-Action uses 86.3 % of 32,768 B. No splitting, no bucket change needed.

### Steering checklist — negative tests (all pass)

`crates/lec-circuits/tests/circuits.rs` (7 tests total, all passing):

* `pedersen_cv_rejects_zero_rcv_and_identity_point` — `rcv = 0` rejected (2-Action and 8-Action),
  identity `cv` rejected; boundary `rcv = 1` and `rcv = q − 1` accepted.
* `pedersen_cv_rejects_overflow_tampered_base_and_tampered_rcv` — `out_value = 2^64` rejected by
  range check/constraint; tampered `V`/`R` generator base (swapped V↔R) rejected; Pallas base
  point `G` substituted for `V`/`R` rejected; tampered witness `out_rcv`; tampered `out_value`
  (with recomputed `cmx`/value-balance) rejected.
* `action_circuit_negative_value_balance_and_tamper_checks` + new
  `action_circuit_rejects_tampered_nullifier_cmx_anchor_and_index` — tampered nk/public
  nullifier, out_rcm/public cmx, anchor, merkle index, merkle path, and public instance
  fields (`rk`, `epk`, `view_tag`) all fail `verify_proof`.
* Wallet side (`crates/lec-wallet-core/tests/wallet.rs`): replacing a valid `cv` with an attacker
  `cv` breaks the RedPallas `binding_sig` over the bundle effecting digest and makes
  `verify_transfer_local` return `E-0204`; tampered `binding_sig` bytes also fail local verify.

### SRS/VK cache version bump (web core)

* Added `apps/web/packages/core/src/proving-cache.ts`:
  * `SRS_VK_CACHE_VERSION = 2` (was v1 conceptually; v2 accompanies `CIRCUIT_VERSION = 2` and the
    in-circuit Pedersen `cv` constraint).
  * Versioned key builders `srsCacheKey`, `vkCacheKey`, helpers `parseProvingCacheVersion`,
    `isStaleProvingCacheKey` (to evict v1 SRS/VK entries), exported from `@lec/core`.
* Bumped the wallet service worker shell cache: `lec-wallet-shell-v1` → **`lec-wallet-shell-v2`**
  (`apps/web/apps/wallet-pwa/public/sw.js`) so no stale cached WASM survives the upgrade.
* Added `apps/web/packages/core/tests/proving-cache.test.ts` (3 tests).

---

## 2. Adversarial / property / fuzz tests added

All new suites are real tests (no stubs, deterministic xorshift fuzzers, no external crates):

| Crate | New test file | Tests | Coverage highlights |
|---|---|---:|---|
| `lec-crypto` | `tests/adversarial.rs` | 4 | Poseidon permutation/sponge properties; Kemeleon ML-KEM encode/decode tamper + random fuzz; Pedersen commitment properties & malformed points; note/encryption tamper adversarial. |
| `lec-pow` | `tests/adversarial.rs` | 2 | Malformed Equihash (wrong lengths, duplicate indices, 800 single-bit flips rejected, 200 random solutions, 100 random inputs, target boundaries); header wire truncation/trailing bytes/solution-length tamper, PoW rejections (`DuplicateIndex`, wrong/zero target, bad encoding, nonce tamper). |
| `lec-finality` | `tests/adversarial.rs` | 2 | `SlashTx` field tampering, non-precommit, wrong signer index, epoch/network/round rules, Surround-Vote rules, 64 random signatures, double-vote capture; reorg/fork-choice rules, conflicting finality, wrong parent, snapshot codec truncation/byte flips. |
| `lec-net` | `tests/adversarial.rs` | 2 | OHTTP oversized/malformed frames (> 16,384 / 32,768 buckets rejected `E-0201`, never split), bucket frame magic/padding/oversize/concatenation fuzz, tampered request/response decapsulation, header stripping (`set-cookie`/`x-forwarded-for`/`forwarded`, `cache-control: no-store`, padded 413); Dandelion++ private stempool isolation: embargo timing, duplicate/loop/hop-limit/fluff-roll, misbehavior >= 20 exclusion, eviction, deterministic jitter, fluff roll boundary. |
| `lec-pool` | `tests/pool_adversarial.rs` | 2 | Nonce=0 / ±300 s window boundaries / exact replay / replay across paths / resume-with-same-nonce rejection; per-device + global rate limit `E-0806`; nested/array/uppercase/hyphenated secret-field rejection `E-0903`; malformed JSON bodies; transparent `tu/tut/tud/tur` payout rejection `E-0401` on registration, payout request (including attacker `zu` mismatch), lease request and payout-address change. |
| `lec-compliance` | `tests/adversarial.rs` | 2 | ZK-PoR public statement zero leakage (no nullifier/rseed/rho/pk_d/diversifier/blinding/txid keywords), expiry boundaries, statement tamper (13 cases), witness/merkle/IMT/range-proof tamper (22 cases), spent-note rejection, duplicate/empty/too-many notes, range-proof 0/1/2^63/u64::MAX boundaries, codec malformed/random fuzz (no panic, never accepts); ASP policy fee cap 500/501, root ring rate limit 1/h + 16-root ring eviction, root expiry/lifetime > 24 h, attestation tamper/key/disabled checks, ragequit fee/double-spend/field tampering. |
| `lec-wallet-core` | `tests/adversarial.rs` | 2 | Subtree graft mismatch `E-0402` (missing/wrong-length/wrong leaves at `VERIFY_EVERY=16`, tampered root, out-of-order/skip, dirty subtree, non-canonical root, partially filled frontier, random 64 malformed entries — no panic, frontier stays consistent); decrypt failure `Observed::Unknown("E-0301")` across wrong key/view tag/EPK/ciphertext positions/cmx/context/dummy note + 32 random action fuzz (never `Decrypted`, never zero). |
| `lec-circuits` | `tests/circuits.rs` (+1) | 1 | Tampered nullifier/cmx/anchor/merkle index/path and public instances rejected. |
| `lec-pool` | `tests/pool.rs` (+0 new files) | — | cv↔binding_sig mismatch assertions added to the wallet 2-action E2E test (see §1). |

New test totals: **+20 Rust tests** (157 → 177) and **+3 Vitest tests** (68 → 71).

---

## 3. Full-stack live E2E (`crates/lec-indexer/tests/full_stack_e2e.rs`)

Test: `full_stack_pool_mining_indexer_wallet_k13_transfer_e2e` — **passes** (114.58 s in the
workspace run; 118.93 s standalone).

Live components connected on real loopback sockets:

1. **`lemonzd`**: real `Node` on devnet + real loopback authenticated JSON-RPC `RpcServer`.
2. **`lec-pool`**: `PoolCoordinator` wired to the node via real `lec_pool::NodeClient` RPC;
   device registered with Bob's real `zu…` address (ZIP-32 `WalletAccount`), Ed25519 signed API
   calls through `handle_api_request`:
   * Block 1: real Equihash(144,5) share solved for a refreshed pool job and submitted via
     `submit_share` → block accepted (`blocks_found = 1`), lease accrues **343,000,000 lem**
     (3.43 LEC net of 200 bps pool fee).
   * Payout ticket #1 via signed `/v1/pool/payout` request + real `flush_payouts` → real 2-action
     padded `ActionBundle` payout (transparent→shielded shield tx, exact ZIP-317 fee 800,000 lem)
     broadcast through RPC into the node mempool.
   * Block 2: `refresh_job` template includes payout #1 + real share solution → block accepted;
     payout note appended at leaf 0 (`note_tree.size() = 1`).
   * Second lease accrual → payout ticket #2 via signed API + `flush_payouts` → payout tx #2.
   * Block 3: `refresh_job` template includes payout #2 + real share solution → block accepted;
     second note appended at leaf 1 (`note_tree.size() = 2`).
   * Blocks 4 and 5: mined empty real Equihash blocks (finality lag 2 blocks).
   * Total: **5 real Equihash solutions**, all blocks accepted by `lemonzd`.
3. **`lec-indexer`**: `FetchBackend` over the node's real RPC + `Indexer::sync_from` (tip 5,
   6 blocks ingested) + real `IndexerServer` HTTP on loopback.
4. **`lec-wallet-core`**: `WalletScanner` synced purely over HTTP from the live indexer:
   * `GET /v1/compact?start=0&count=16` (HTTP 200) + `GET /v1/subtrees?pool=1&start=0&count=16`
     (HTTP 200, empty subtrees at 2 leaves) → `parse_compact_response` /
     `parse_subtrees_response` → `apply_subtrees` + `scan_page`.
   * Notes found = **2**, decrypt failures = **0**, frontier size 2, frontier root == node
     `note_tree.root()` at height 5, `scan_complete = true`, balances `Known(686,000,000)`
     spendable, both notes `FINALIZED_QC` → `spendable_inputs` returns 2 real inputs.
   * Builds a real **2-Action `k = 13`** shielded transfer Bob → Alice (`amount = 1,250,000 lem`,
     fee 320,000 lem, change 684,430,000 lem) with the new in-circuit Pedersen `cv` proof:
     `proof_bytes = 4,512 B ≤ MAX_PROOF_2_ACTION_BYTES (10,178 B)`, bundle and envelope pass
     `check_frame_budget()` (≤ 16,384 B), `verify_transfer_local(&built, Some((5, tip_time)))` OK.
   * Negative check: replacing `actions[0].cv` with an attacker commitment and flipping a proof
     byte both return `E-0204` from `verify_transfer_local`.

Scaffolding explicitly documented in the test header (not product shortcuts):
* Live devnet has no BFT QC (a QC requires a 60-block epoch with 64-validator votes). After
  syncing the real blocks, the test injects the equivalent `FinalizedRecord` checkpoint at
  height 5 into the indexer store (`apply_finalized`, the same path used when a real QC arrives)
  to exercise the wallet `FINALIZED_QC` spendability path.
* On-chain compact blocks carry only the 64-byte ciphertext prefix by design; full note
  ciphertexts are delivered out-of-band by the pool artifact (`FlushedPayout::built.envelope`).
  The test hydrates the HTTP compact page with those real full ciphertexts before
  `WalletScanner::scan_page`. Prefix-only matching without the artifact is `incomplete` /
  `E-0403`, never zero (covered in `lec-wallet-core/tests/wallet.rs`).

---

## 4. Verification matrix (exact results)

All commands run with `. /workspace/.toolchains/env.sh`; crates offline.

| Check | Command | Result |
|---|---|---|
| Rust tests | `cargo test --workspace --offline` (run per-package to stay under the 300 s tool limit; identical binaries built by `cargo test --workspace --offline --no-run`) | **177 passed, 0 failed** |
| Clippy | `cargo clippy --workspace --all-targets --offline` | **0 warnings**, finished clean |
| Formatting | `cargo fmt --all -- --check` | **clean** |
| TypeScript | `npx tsc -p tsconfig.json --noEmit` (in `apps/web`) | **exit 0** |
| Vitest | `npx vitest run` (in `apps/web`) | **5 files, 71 tests passed** |
| Web build | `npm run build` (wallet-pwa + explorer + portal) | **all 3 built** |
| Preview headers | `npx vite preview` (wallet-pwa, port 45873) + `curl -sI` | **200 OK**, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`; `_headers` present in all 3 `dist/` dirs |
| Android static | `node apps/android-cloud-miner/tools/verify_static.mjs` | **259/259 checks passed** (34 Kotlin files, 4,943 lines, 37 @Test) |
| WASM sync | `cargo build --profile wasm-dev --target wasm32-unknown-unknown -p lec-wasm -j 2 --offline` + `wasm-bindgen --target web --out-dir apps/web/packages/core/src/wasm/pkg target/wasm32-unknown-unknown/wasm-dev/lec_wasm.wasm` | `lec_wasm_bg.wasm` **4,220,755 B**, SHA-256 `403e758202322790321b3e6491cbfad932b49bbded4c6ce49b76b9a29e817d70`; identical hash in `apps/wallet-pwa/dist/assets/lec_wasm_bg-SkC36lWr.wasm` |
| Windows cross-build | `cargo build --target x86_64-pc-windows-gnu --offline --bin lemonzd --bin lemonz-miner --bin lec-indexer --bin lec-pool` | **4 PE32+ x86-64 console binaries** built |

### Rust test breakdown (177 total)

| Package | Tests | Notes |
|---|---:|---|
| `lec-primitives` | 18 | |
| `lec-crypto` | 19 | 4 new adversarial |
| `lec-json` | 3 | |
| `lec-state` | 12 | |
| `lec-pow` | 15 | 8 unit + 5 equihash + 2 new adversarial |
| `lec-finality` | 9 | 7 + 2 new adversarial |
| `lec-storage` | 3 | |
| `lec-circuits` | 7 | 6 + 1 new tamper; includes real proof-size tests |
| `lec-net` | 9 | 7 + 2 new adversarial |
| `lec-node` | 8 | 6 node + 2 phase_c |
| `lec-indexer` | 5 | 1 new full-stack E2E + 3 store + 1 multinode |
| `lec-pool` | 25 | 14 unit + 9 pool (incl. 1-solve E2E) + 2 new adversarial |
| `lec-compliance` | 15 | 13 + 2 new adversarial |
| `lec-wallet-core` | 16 | 1 unit + 13 wallet + 2 new adversarial |
| `lec-wasm` | 5 | |
| `lec-mobile-ffi` | 5 | |
| `lemonzd` | 1 | CLI test |
| `lemonz-miner` | 2 | E2E |
| `lec-indexer-cli` / `lec-pool-cli` | 0 / 0 | binaries are exercised through lib tests |

### Windows binary paths & sizes (GNU target, `dev` profile optimized)

* `target/x86_64-pc-windows-gnu/debug/lemonzd.exe` — 243,473,408 B
* `target/x86_64-pc-windows-gnu/debug/lemonz-miner.exe` — 13,569,536 B
* `target/x86_64-pc-windows-gnu/debug/lec-indexer.exe` — 247,259,136 B
* `target/x86_64-pc-windows-gnu/debug/lec-pool.exe` — 253,820,928 B

---

## 5. Honest residual limitations

1. **No Android SDK / Gradle on host** — the Android app was verified with the static verifier
   (`259/259`) and embedded Kotlin test vectors only; no APK build, emulator or instrumentation
   run was possible here.
2. **No live browser / Playwright on host** — web verification is `tsc --noEmit`, Vitest
   (jsdom-free node render tests + WASM `LecVault`), production `vite build` and a `vite preview`
   HTTP header check; no real browser E2E (WebAuthn PRF, OPFS/IndexedDB, service-worker runtime).
3. **Devnet QC in the full-stack E2E** — real devnet BFT finality requires a 60-block epoch and
   64-validator votes, so the E2E injects the equivalent `FinalizedRecord` checkpoint at height 5
   into the indexer store to exercise `FINALIZED_QC` spendability. Block production, share
   verification, payout construction, indexing, HTTP sync, note decryption and the `k = 13`
   transfer proof are all real.
4. **Compact-block ciphertext prefix** — on-chain `StateAction`s carry only the 64-byte
   `enc_ciphertext_prefix`; full-note recovery requires an out-of-band full-ciphertext artifact
   (the pool's `FlushedPayout::built` envelope in the E2E). Wallet scanning of prefix-only
   compact data reports `incomplete` / `Observed::Unknown("E-0403")`, never zero; a production
   artifact-delivery endpoint/UX is future work.
5. **ZK-PoR audit finding (not fixed in Phase F, no leakage)** — in `lec-compliance` `verify_reserves`,
   `PorNoteWitness.nullifier` is only checked for IMT non-membership inside the proven neighbor
   gap; it is not cryptographically bound to the note opening (no `nk`/nullifier derivation in the
   witness). A malicious prover could substitute any unspent nullifier inside the same gap. The
   public statement still leaks no nullifier/key_image/txid/address; binding the nullifier to the
   note derivation (e.g., via an `nk` commitment or derivation proof) is recommended for the next
   PoR version and would be a breaking change to the proof statement.
6. **Windows binaries are debug-profile GNU cross-builds** (not release, not code-signed, not
   executed on Windows here).
7. **Full-stack E2E runtime** — `full_stack_pool_mining_indexer_wallet_k13_transfer_e2e` performs
   5 real Equihash(144,5) solves (~115 s on 4 vCPUs) and is part of the default workspace test
   suite.
