# `lec-groth16-shielded` — Phase 8B Wave 1

**Real private shielded (`zu…`) BN254 Groth16 circuit crate** for Cloud-LEC
(`ShieldedActionCircuit<K>` + `Poseidon1-BN254`), incorporating the Phase 8B team
constraints from **Bob #693**, **Suçuk #694** and **Jack #695**.

> ⚠️ **Setup label:** *single-party testnet setup (NOT mainnet MPC ceremony)* — the
> deterministic dev/testnet setup uses a public seed (public toxic waste). Mainnet
> requires a multi-party trusted-setup ceremony.

---

## 1. Poseidon1-BN254-LEC-v1 (`src/poseidon.rs`)

| Parameter | Value |
|---|---|
| Field | BN254 scalar field `Fr` (`q = 21888242871839275222246405745257275088548364400416034343698204186575808495617`) |
| Width / rate / capacity | `t = 3`, `r = 2`, `c = 1` |
| S-box | `x ↦ x^5` (α = 5) |
| Rounds | `R_F = 8` (4 full at start, 4 full at end) + `R_P = 56` partial = 64 |
| MDS | 3×3 Cauchy `M[i][j] = 1/(x_i + y_j)`, `x = [0,1,2]`, `y = [3,4,5]` (MDS, branch number 4) |
| Round constants | 192 `Fr` values, rejection-sampled from `SHAKE256("LEC_POSEIDON_BN254_V1/ROUND_CONSTANTS")` (32 LE bytes per draw, accept iff `< q`) |
| `params_sha256` | `1bfa5f1379b5ba72dfed97670b8c4d75599a5dac26fad7e68c01775c791fdcb5` |
| `mds_sha256` | `18a064b41a870aa82560ee57795e83798bc5521ef73b04d1572e7817292bdf89` |

Parameters + vectors are pinned in `research/params/poseidon1-bn254.json` (copied from
`fixtures/poseidon1_bn254.json`).

**Sponge convention:** `state = [rate0, rate1, capacity]`, `capacity = tag`, initial
rate = 0; absorb 2 words per block (odd block pads slot 1 with `1`), permute each block,
output `rate0`. Therefore `hash(tag, &[a, b]) == permute([a, b, tag])[0] == compress(tag, a, b)`
(1 permutation), 3–4 inputs cost 2 permutations.

### Domain tags (Bob #693)

| Tag | Value | Hash |
|---|---|---|
| `Cm` | `0x01` | `cm = Poseidon1(Cm, [v, owner_pk_x, rho, rcm])` |
| `Nf` | `0x02` | `nf = Poseidon1(Nf, [nk, rho, pos])` |
| `Merkle` | `0x03` | `merkle_node(level, left, right) = Poseidon1(Merkle, [level, left, right])` (**level included**) |
| `Ivk` | `0x04` | `ivk = Poseidon1(Ivk, [nk, ak_x])` (key chain, Wave 2) |
| `Imt` | `0x05` | Nullifier Indexed Merkle Tree (reserved) |

`level ∈ 0..32` is the height of the two children (0 = leaves → height-1 node; 31 =
height-31 nodes → root at height 32). Including `level` blocks depth-swap /
second-preimage attacks.

Native API (`lec_groth16_shielded::`) and the in-circuit gadget (`circuit::*_gadget`,
`FpVar<Fr>`) are **bit-for-bit identical** — see `native_vs_gadget_hash_parity`.

### Canonical `EMPTY_ROOTS_BN254[0..=32]` (Jack #695)

`roots[0] = 0` (empty leaf), `roots[level+1] = merkle_node(level, roots[level], roots[level])`,
`roots[32]` = empty tree root = `690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308`
(32-byte LE hex). Vector SHA-256: `9ab1a9d842ae70a3ca9c5ffb62436153fbae4b072f84c361f2f8de1b7383fc59`.
Exported as `fixtures/empty_roots_bn254.json` and `fixtures/empty_roots_bn254.rs` — Rust ↔
TS ↔ WASM must use this exact vector (`E-0402`).

---

## 2. `ShieldedActionCircuit<K>` (`src/circuit.rs`)

One action = **1 private spend + 1 output** (or `is_dummy = 1` output-only for
mint/shield/change). A bundle `K ∈ {1, 2, 8}` actions is proven in one Groth16 proof.

### Public inputs — `1 + 4·K`, canonical `Fr`, 32-byte little-endian on the wire

```text
index 0                 domain_id = chain_id·2^16 + circuit_version
                        (testnet: chain_id 0x54, circuit_version 1 → 5,505,025 = 0x540001;
                         le_hex 0100540000000000000000000000000000000000000000000000000000000000)
for action i in 0..K:
  4*i + 1   anchor_i           NCT root (depth-32, level-bound)
  4*i + 2   nf_i               nullifier; 0 iff is_dummy
  4*i + 3   cm_out_i           output note commitment
  4*i + 4   value_balance_i    value_in − value_out (mod q, canonical; negative = q − |d|)
```

`K = 1 → 5`, `K = 2 → 9`, `K = 8 → 33` public inputs (all ≤ `lec-groth16-gate::MAX_PUBLIC_INPUTS = 128`).

Every public input MUST be decoded with an explicit canonical check (`Fr::from_bigint`,
reject `≥ q`); **never** `from_le_bytes_mod_order` (it silently aliases `x + q` to `x`).
`prover::parse_public_input` / `public_inputs_from_bytes` do this; the gate already does
too.

`domain_id` is both (a) public input 0 bound in-circuit to the circuit's configured
`domain_id` **constant** (so the R1CS matrices and the pinned VK depend on it), and
(b) checked by the verifier against the deployed chain config: a proof for one chain or
circuit version cannot replay on another.

### Constraints enforced per action

1. **Note commitments** — `cm_in = Poseidon1(Cm, [value_in, owner_pk_in, rho, rcm_in])`
   (private), `cm_out = Poseidon1(Cm, [value_out, owner_pk_out, rho_out, rcm_out])`
   compared to public `cm_out_i`.
2. **`rho_out` binding (Suçuk #694, anti-Faerie-Gold)** — `rho_out = nf_i` of the same
   action, so `cm_out = Poseidon1(Cm, [value_out, owner_pk_out, nf_i, rcm_out])`.
   Duplicate `cm_out` is blocked for every real spend because `nf` is unique; dummy
   actions use `rho_out = 0` and a fresh `rcm_out` from the wallet.
3. **Nullifier** — `nf_calc = Poseidon1(Nf, [nk, rho, pos])`,
   `nf_calc · (1 − is_dummy) == nf_pub` (dummy ⇒ public `nf = 0`).
4. **`pos` binding** — `pos` is reconstructed from the same 32 boolean index bits that
   drive the Merkle path (`Σ 2^level·bit_level == pos`), so tampering any bit of `pos` or
   the path breaks the nullifier or the root.
5. **Merkle membership, depth 32, level-bound** — when `!is_dummy && value_in > 0`,
   `cm_in` is hashed up 32 levels with `Poseidon1(Merkle, [level, left, right])`
   (`left = bit ? sibling : cur`, `right = bit ? cur : sibling`, bit = index bit `level`,
   LSB first) and `(root − anchor)·active == 0` with `active = (value_in ≠ 0) ∧ ¬is_dummy`.
6. **Strict 64-bit boolean range checks** on BOTH `value_in` and `value_out`
   (`b·(1−b) == 0` + `Σ 2^i b_i == value`); `2^64` or larger is unsatisfiable — no field
   wraparound.
7. **Value conservation** — `value_in − value_out == value_balance` (public).
8. **Dummy safety (Bob #693)** — `is_dummy` is a boolean-constrained bit
   (`is_dummy·(1−is_dummy) == 0`) and `is_dummy · value_in == 0`.

### Value-conservation model (v1) — explicit `value_balance`, **not** Pedersen `cv`

This circuit version **v1** commits `value_balance = value_in − value_out` as a public
input per action and the bundle verifier checks `Σ value_balance_i ≡ fee_lem (mod q)`.
Each balance is in `(−2^64, 2^64)` and the sum over `K ≤ 8` actions in `(−8·2^64, 8·2^64)`
≪ `q/2`, so the modular sum is unambiguous (negative values are canonical `q − |d|`).

**Not** in v1: Pedersen `cv = [v]·V + [rcv]·R` value commitments over NUMS
hash-to-curve generators with `binding_sig`. Individual note values/owners are private;
the per-action net balance is public. Value-hiding `cv`/`binding_sig` is deferred to a
later circuit version (v2) and nothing here is labelled more private than that.

### Exact constraint counts (measured)

| | constraints | witness vars | instance vars (incl. leading `One`) |
|---|---|---|---|
| per action | **16,835** | — | — |
| K = 1 | **16,836** | 16,868 | 6 (1 + 5 inputs) |
| K = 2 | **33,671** | 33,736 | 10 (1 + 9 inputs) |
| K = 8 | **134,681** | 134,944 | 34 (1 + 33 inputs) |

Breakdown per action: 3 hash gadgets × 2 permutations (4-input `cm_in`, 4-input `cm_out`,
3-input `nf`) = 477×3 = 1,431; 32 level-bound Merkle nodes × 474 = 15,168 (70
permutations: 240 mult constraints each minus opening-round constants); + 32 path-bit
booleanity + 64 conditional swaps + 2×65 range checks + 10 flag/equality constraints.
Bundle header = 1 constraint (`domain_id`).

---

## 3. Setup, prover, verifier (`src/prover.rs`)

```rust
// single-party testnet setup (NOT mainnet MPC ceremony)
let setup = dev_setup::<2>(DEV_SETUP_SEED_K2, testnet_domain_id())?; // (pk, vk, pvk)
let circuit = ShieldedActionCircuit::<2>::new(testnet_domain_id(), actions);
let proof = prove_bundle_seeded(&setup.pk, &circuit, prove_seed)?;   // checks satisfaction first
let ok = ShieldedVerifier::from_vk(&setup.vk).verify(&proof, &circuit.public_inputs())?;
```

* `dev_setup::<K>(seed, domain_id)` — deterministic `ark-groth16` circuit-specific setup;
  the VK **binds** `domain_id` (constant in public input 0's constraint).
* `prove_bundle` / `prove_bundle_seeded` — synthesizes into a fresh constraint system and
  returns `Err(ProveError::Unsatisfiable)` if any constraint fails (ark-groth16 itself
  only `debug_assert!`s satisfaction, so release builds would emit garbage proofs).
* `dev_setup_seed::<K>()` — fixed seeds `DEV_SETUP_SEED_K1 / K2 / K8`.

### Measured performance (native release, x86_64, single thread)

| | setup | prove | verify | proof | vk | pvk |
|---|---|---|---|---|---|---|
| K = 2 | **1,940.9 ms** | **1,719.3 ms** | **1.28 ms** | 128 B | **552 B** | 34,362 B |
| K = 8 | **8,007.4 ms** | **6,546.8 ms** | **2.57 ms** | 128 B | **1,320 B** | 35,130 B |

(Run-to-run variance ≈ ±10%; numbers recorded in `fixtures/manifest.json`.)

### VK pins (`vk*_sha256`)

| arity | `vk` SHA-256 (pin for `PvkPin` / `PVK_SHA256`) | `pvk` SHA-256 |
|---|---|---|
| K = 2 | `7fb92c5dcfbf6657d96036c28fd5aee784115a0a827a439d43b601c91a02832f` | `5c5e032fc2abbcdfd5cd6c8104dccdaf8cf8811df87621c7a980c90da9427ef4` |
| K = 8 | `f558bf1b1341844e48958cc7da1e91013a92e21f63a4ade2e14d13ab3e733f1b` | `d5c08366636114909a76f8cea7b2cc170f50475101d98d0ade4f1ccf5927e5df` |

---

## 4. Fixtures (`fixtures/`, exported by `export_shielded_vk`)

```sh
cargo run -p lec-groth16-shielded --release --offline --example export_shielded_vk -- [out_dir]
```

| file | content |
|---|---|
| `vk2_shielded.bin` / `.sha256`, `pvk2_shielded.bin` / `.sha256` | K=2 VK (552 B) + PVK + pins |
| `vk8_shielded.bin` / `.sha256`, `pvk8_shielded.bin` / `.sha256` | K=8 VK (1,320 B) + PVK + pins |
| `proof2_shielded.bin`, `inputs2_shielded.bin` | valid K=2 proof (128 B) + 9 public inputs (288 B): action 0 spend 10 LEC → 6.5 LEC (+3.5), action 1 dummy 3.5 LEC (−3.5), fee 0 |
| `proof8_shielded.bin`, `inputs8_shielded.bin` | valid K=8 proof + 33 public inputs (1,056 B): 7 spends 2 → 1.5 LEC (+0.5 each) + 1 dummy 3.5 LEC (−3.5), fee 0 |
| `bad_inputs2_{domain_id,anchor,nf,cm_out,value_balance}_plus1.bin` | valid proof + one tampered public input → verify false |
| `bad_proof2_wrong_instance.bin` | valid proof for a different witness (same VK) → verify false |
| `bad_proof2_neg_c.bin` | negated `C` (canonical point) → verify false |
| `bad_proof2_bitflip.bin` | first proof byte XOR 0xFF (non-canonical / wrong) |
| `bad_proof2_truncated.bin` (127 B), `bad_proof2_trailing_byte.bin` (129 B) | must fail strict decode |
| `poseidon1_bn254.json` | full parameters, constants, tags, vectors (`params_sha256`) |
| `empty_roots_bn254.json`, `empty_roots_bn254.rs` | canonical `EMPTY_ROOTS_BN254[0..=32]` |
| `manifest.json` | all pins, sizes, counts, timings, layout |

The K=2 valid inputs (hex LE): `[0]` = `01005400…` (domain_id 0x540001), `[4]` =
`8093dc1400…` (+350,000,000), `[6]` = all-zero (dummy `nf`), `[8]` = `816c23db…`
(−350,000,000 mod q); `[4] + [8] == 0 (mod q)`.

`dev/testnet` proving keys are **not** exported (large; never sent to the edge).

---

## 5. Test matrix (`cargo test -p lec-groth16-shielded --release --offline`)

27 integration tests (`tests/shielded.rs`) + 5 unit tests:

* **Positive:** K=1 real spend 10→6.5 LEC (vb 3.5); K=2 spend+spend; K=1 dummy output
  10 LEC; K=2 spend+dummy fee 0; K=8 (7 spends + dummy) prove+verify; value-balance
  modular sum (incl. 1-lem fee); serialization roundtrip; setup/proof determinism.
* **Soundness (witness tampering ⇒ unsatisfiable AND `ProveError::Unsatisfiable`):**
  wrong Merkle sibling (level 3, 31); forged anchor / empty root anchor; wrong `nk` for
  `nf`; overflow `value_out = 2^64`; overflow `value_in = 2^64`; value bit 63 tamper
  (`v_in`, `v_out`); tampered `rho_out` (cm_out with `nf+1`) and `rho_in`; tampered `pos`
  bits (bit 0, bit 17, `nf` for `pos+1`); dummy with `value_in ≠ 0`; spend with `nf = 0`;
  `value_balance+1` / `cm_out+1` / `nf+1`.
* **Exhaustive single-bit tamper (Suçuk #694 matrix):**
  `reject_tampering_any_single_bit_of_critical_inputs` flips **every** bit of `v_in` (64)
  and `v_out` (64), **every** bit of `pos`/`merkle_index` (32), and selected low/high bits
  of `anchor`, `nf` (= `rho_out`), `cm_out`, `value_balance`, `rho_in` → all unsatisfiable.
* **Verifier side:** `reject_tampering_any_public_input_bit` flips 11 bit positions in
  each of the 9 K=2 public inputs (domain_id included) → verify false; wrong input
  count → false; domain replay (other chain id, other circuit version, other-domain
  setup) → false; wrong proof / wrong key / corrupt proof (bitflip, truncated, trailing
  byte, negated C) → rejected.
* **Parity:** native ↔ gadget for `poseidon_hash_2`, `cm`, `nf`, level-bound `merkle_node`
  (levels 0, 1, 17, 31), `ivk`, empty/odd/5-input sponge.
* **Canonical inputs:** `parse_public_input` rejects `q` and `x + q` (no
  `from_le_bytes_mod_order` aliasing), wrong lengths.
* **Exports:** `exported_fixtures_verify_against_pinned_vks` checks every fixture above.
* **Canonical vector:** `EMPTY_ROOTS_BN254` recursion + JSON/Rust export + pins.

---

## 6. Wave 2 integration steps

### 6.1 `lec-groth16-gate` + `apps/cloud` verifier

1. Ship `vk2_shielded.bin` (552 B) / `vk8_shielded.bin` (1,320 B) with the edge bundle
   (e.g. `apps/cloud/keys/`), pin:
   `SHIELDED_CIRCUIT_VERSION=1`, `SHIELDED_CHAIN_ID=0x54`, `SHIELDED_DOMAIN_ID=5505025`,
   `VK2_SHIELDED_SHA256=7fb92c5d…a02832f`, `VK8_SHIELDED_SHA256=f558bf1b…e733f1b`.
   A standard compressed `VerifyingKey<Bn254>` — `Groth16Gate::from_pinned_vk(version,
   vk_bytes, sha)` accepts it unchanged (`MAX_PUBLIC_INPUTS = 128 ≥ 33`).
2. In `verifier.ts` derive the shielded public-input vector (replaces the old 23/71 DEV
   layout for shielded bundles): `[domain_id, (anchor_i, nf_i, cm_out_i,
   value_balance_i) × K]` → 9 (K=2) or 33 (K=8) 32-byte LE canonical Fr values (reject
   `≥ q` before verify).
3. Verify policy: `public_inputs[0] == SHIELDED_DOMAIN_ID`; `Σ value_balance_i mod q ==
   fee_lem` (|-sum| < 8·2^64 ≪ q/2); `nf == 0` ⇒ dummy output action, never inserted into
   `seenNf`; non-zero `nf` ⇒ duplicate / anchor-history checks (W2-4: `E-1104`, `E-1105`).
4. `PVK_SHA256` / `/v1/status.pvk_sha256`: set to the pinned shield VK hash (per arity
   pin; if status carries one digest, publish the active K=2 pin and list both in the
   manifest).
5. Wave 2 gate tests: the `bad_*` fixtures must map to the existing negative classes
   (`E-1103` public-input decode, `E-1104` double-spend, `E-1105` stale anchor, `E-1109`
   wrong VK pin).

### 6.2 `ChainDO` NCT (real depth-32 tree)

1. Replace `canonicalNoteRoot` counter with a Poseidon1-BN254 depth-32 tree using
   `merkle_node(level, l, r)` with `EMPTY_ROOTS_BN254[0..=32]` (both files in
   `fixtures/`) — TS/WASM node hash must match `research/params/poseidon1-bn254.json`
   vectors and `EMPTY_ROOTS_BN254_SHA256` (`E-0402`).
2. Append leaves `cm_out` per action (BatchFrontier: 32 level hashes per leaf, each 2
   Poseidon permutations; budget per blueprint §3.7); write `subtree_roots` every 2^16
   leaves; update `value_pools_root` / `turnstile_root` for the shielded pool.
3. Nullifiers: insert non-zero `nf` into `seenNf` / IMT (reserved tag `Imt = 0x05`);
   skip `nf = 0` dummies.
4. Wallet note construction must set `rho_out = nf` of the spent note in the same action
   (Faerie-Gold binding) and `pos` = leaf index (LSB-first path bits).

### 6.3 Browser WebWorker prover (Wave 3)

1. `ark-groth16` prover compiled to `wasm32` (or snarkjs-style bundle) in a dedicated
   WebWorker (fixes Bob #681-4); a proving key artifact is needed (not exported here —
   K=2 pk is ~2–4 MB compressed; export/measure in Wave 3, or run `dev_setup` in-worker
   for testnet only: 2.1 s native K=2 / 8.4 s K=8 → expect ~3–10× slower in wasm).
2. Native prove 1.9 s (K=2) / 7.0 s (K=8) → wasm single-thread estimate 6–20 s (K=2);
   run in WebWorker with progress %, enforce `WEB_WASM_MEMORY_CAP_BYTES = 512 MB`; if
   K=8 cannot fit, ship desktop-only prover and state it.
3. Testnet only: single-party setup (public toxic waste). Mainnet requires an MPC
   ceremony before any real value is shielded.

---

## Phase 9B circuit **v2** (`v2` module — additive, v1 untouched)

`lec_groth16_shielded::v2` implements `ShieldedActionCircuitV2<K>` (blueprint
`research/PHASE9B-CIRCUIT-V2-UNSHIELD-STEALTH-BLUEPRINT.md`):

* **Ownership**: `owner_pk_in == Poseidon1(TAG_PK = 0x04, [nk])` (static, `== hash_ivk(nk,1)`)
  **or** `== Poseidon1(TAG_DIV = 0x07, [nk, d])` (one-time diversified), selected by a private
  `is_static` bit, on the **same single `nk` wire** as `nf = Poseidon1(Nf, [nk, rho, pos])`.
* **`ext_data_hash` public input `4K + 1`**: `ext_pub·ext_pub == ext_sq` (`square_equals`,
  one non-eliminable constraint) + 253-bit range check → `IC[4K+1] ≠ O`;
  `ext_data_hash = int_le(SHA-256("LEC_EXT_DATA_V2" ‖ u8(1) ‖ u8(0x54) ‖ u8(action_kind) ‖
  recipient_pkh_32 ‖ u64le(unshield_lem) ‖ u64le(fee_lem) ‖ u64le(deadline_height))) & ((1<<253)-1)`.
* **H-2**: `(value_in ≠ 0) == ¬is_dummy` (non-dummy ⇒ `value_in > 0`, Merkle always active).
* **`LECS2` wire** (`v2::lecs2`): K=2 **484 B** / K=8 **1,252 B**, `domain_id_v2 = 5,505,026`,
  `txid = SHA-256("LECS2_TXID_V1" ‖ raw)`; policy: signed-64 `Σ vb == unshield_amount_lem`,
  canonical exit / z→z tuple, testnet `fee == 0`, `ext_data_hash` recompute.
* **`LECW2` witness** (`v2::witness`): K=2 **2,667 B** (header 65 B + 2 × 1,301 B).

Measured (native release, `cargo run -p lec-groth16-shielded --release --offline --example export_shielded_v2`):

| metric | v2 K=2 | v2 K=8 |
|---|---|---|
| constraints | **34,874** | **138,728** |
| witness variables | 34,936 | 138,982 |
| instance variables | 11 | 35 |
| VK compressed | **584 B** `0e246ab9…1ef6d4` | **1,352 B** `1c84a90c…19dd1` |
| PVK | 34,394 B | 35,162 B |
| PK compressed | **7,688,976 B** `205fa4b3…36a457` | 30,631,632 B |
| PK uncompressed | **15,377,904 B** `aba98ca2…904e6e` | 61,263,216 B |
| native setup / prove / verify | 2,388 / 1,930 / 2.4 ms | 9,342 / 7,332 / 4.0 ms |

Seeds: `DEV_SETUP_SEED_K2_V2 = 0x4C45_435F_5348_0202`, `DEV_SETUP_SEED_K8_V2 = 0x4C45_435F_5348_0208`
(single-party testnet setup — NOT mainnet MPC ceremony). v1 seeds/keys/fixtures/pins are untouched.
New v2 fixtures live beside the v1 ones as `*_v2_*` + `manifest_v2.json`;
`research/params/proving_key/pk2_v2_shielded_compressed.bin` + `proving_key_pins_v2.json`.
Tests: `tests/shielded_v2.rs` (32 tests) + the untouched v1 `tests/shielded.rs`.
