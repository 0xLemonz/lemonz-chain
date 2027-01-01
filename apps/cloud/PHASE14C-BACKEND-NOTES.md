# Phase 14C — Cloud Backend: Shielded-Only MASP v3 (`apps/cloud/`)

Status: **complete & tested** (Phase 14C). No deploy, no push, `apps/web/` untouched.

## 1. What shipped

| Area | Where | Notes |
|---|---|---|
| MASP v3 codec / hashes / policy | `src/shielded-v3.ts` (new) | `LECS3` 420 B, `LECM3` 388 B, `LECMA1` envelope (create/mint/renounce/transfer), golden hash helpers, `ShieldedV3Verifier` wasm bridge |
| Gate-v3 wasm registration | `src/entry.ts`, `wasm/lec_groth16_gate_v3.wasm` | zero-import wasm, ABI 2 (Phase 14F) SHA-256 `bc2ccad1e7b618e8b45042eaa445b994408ac986b4fc0b55bc180b5faf474149`, module-level `Map` cache keyed by stable string (never `WeakMap(env)`) |
| Error codes | `src/types.ts` | `E-1116` 410 `SHIELDED_ONLY_CHAIN`, `E-1117` 409 `BATCH_FULL`, `E-1118` 409 `BATCH_NOT_READY`, `E-1119` 409 `BATCH_EXPIRED`, `E-1120` 429 `ASSET_CAP_REACHED`, `E-1121` 400 `ASSET_ID_INVALID`, `E-1122` 403 `MINT_NOT_AUTHORIZED`, `E-1123` 410 `LEGACY_SOURCE_FORBIDDEN`, `E-1124` 400 `V3_NOT_ACTIVE`, `E-1125` 409 `TURNSTILE_UNDERFLOW` |
| Block wire | `src/light-pow.ts` | `LECBLK5` = `LECBLK4` 316 B header + `masp_count u8` (1..2) + `(u32 len ‖ item)*` + trailer; body domain `LEC_BODY_ROOT_V3`; > 2 items ⇒ `E-1115 BLOCK_CPU_BUDGET` |
| Chain state | `src/chain-do.ts` | `masp_value_pools`, `masp_pool_undo`, `masp_pool_flows`, `masp_assets` (**no `creator_pkh`/`tut…` columns**), `masp_voucher_nonces`, `masp_mints`, `masp_burns`, `masp_txs`, `masp_pending`, `masp_pending_cm`; `nct_leaves` 7-source CHECK migration; `SHIELDED_ONLY_HEIGHT` in `ChainMeta` (CBOR) |
| Worker routes | `src/worker.ts` | see §2 |

## 2. Routes (edge)

- `POST /v1/submit` — new media types, strict media ↔ magic (415 / 400 `MEDIA_MAGIC_MISMATCH`):
  - `application/lecs3` (≤ **512 B**, magic `LECS3`)
  - `application/lecm3` (+ alias `application/lecmint3`) (≤ **512 B**, magic `LECM3`)
  - `application/lecma1` (≤ **4096 B**, magic `LECMA1`)
  - Gate order: Content-Type → `Content-Length`/stream cap **before body read & magic** (`413 E-1106`) → parse (magic, exact length, canonical Fr, trailer) → cheap DO pre-check (`/internal/masp/precheck`: anchors, nullifiers, commitments, deadline, voucher nonce, asset registry, cap 128 → `429 E-1120`, `V3_NOT_ACTIVE`) → Ed25519 (`LECMA1` creator/authority, `LECM3` faucet voucher) → **gate-v3 wasm** (`verify_lecs3` / `verify_lecm3`, `aux_alloc(32)`) → DO `/internal/submit-masp` → `202`.
  - Standalone `FEE_BURN` (`LECS3` with `pool_out = 5 LEC`, `asset_id = 0`) is ALWAYS rejected (`400 FEE_BURN_REQUIRES_CREATE`); only accepted inside `LECMA1 CREATE_ASSET` when `ext == feeExt(create_digest, created_asset_id, icon_sha256)`.
- `GET /v1/shielded/v3/params` — pinned pins/params + live cutover view (`vk2_v3_sha256`, `vk_mint_v3_sha256`, `shielded_v3_domain_id = 5505027`, `shielded_v3_mint_domain_id = 5505028`, `v3_caps`, `shielded_only_height`, `masp_v3_active`, `masp_asset_count`).
- `GET /v1/shielded/status` — extended with `masp_v3_enabled`, `vk2_v3_sha256`, `vk_mint_v3_sha256`, `shielded_only_height`, `shielded_only_active`, `burned_public_supply_lem`, `active_public_supply_lem`, `masp_lec_pool_lem`, `masp_asset_count`, `masp_pending_count`, `masp_tx_count`, `masp_leaf_count`.
- `POST /v1/faucet/voucher` — client-blind `LECM3` voucher `{nonce, value_lem: 1000000000, expiry_height: tip+720, faucet_pk, voucher_sig, voucher_digest, voucher_sign_message}` (Ed25519 over `SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\0" ‖ voucher_digest)`).
- `POST /v1/block` — decodes `LECBLK5`, re-verifies **every** MASP v3 proof at the edge (≤ 2/block), passes `masp_items` with `proof_verified` to the DO.
- DO internals: `/internal/shielded/v3/params`, `/internal/cutover`, `/internal/masp/precheck`, `/internal/submit-masp`; `/internal/block` accepts `masp_items` and independently proves `proof_verified` from `masp_pending` / `masp_txs`.

## 3. `SHIELDED_ONLY_HEIGHT` cutover (Mahdi Q-8)

- Env/wrangler var `SHIELDED_ONLY_HEIGHT` (optional; unset / `''` / `'0'` ⇒ disabled, unit-test default). Persisted in `chain_meta`; immutable once set (`SHIELDED_ONLY_HEIGHT_IMMUTABLE`); `H <= finalized_height` fails at init (`E-1103 CUTOVER_HEIGHT_NOT_FINAL`).
- At/after `H` (`tip_height >= H` ⇒ `shielded_only_active`):
  - `GET /v1/public/account`, `POST /v1/faucet`, `GET /v1/faucet/balance`, `POST /v1/faucet/shielded`, and `/v1/submit` legacy media (`lect1`, `lecshield1`, `lecs1`, `lecs2`, `lecunshield2`, `lecunshield1` (501 before H → 410 after), `lectk1`, `lecamm1`, `lecb1`, `lec-action-bundle`, `octet-stream`) ⇒ **`410 GONE` `E-1116 SHIELDED_ONLY_CHAIN`** (edge gate via short-TTL cached `/internal/cutover`, 5 s per isolate).
  - Legacy sections inside a block at height ≥ `H` ⇒ `410 E-1123 LEGACY_SOURCE_FORBIDDEN`; blocks < `H` untouched/auditable.
  - MASP v3 items are rejected before `H` (`E-1124 V3_NOT_ACTIVE`) and are the only path from `H`.
- **Q-8 burn**: `burned_public_supply_lem` = frozen `public_utxo_supply_lem` at cutover (never swept into the shielded pool; zero sweep); `active_public_supply_lem = "0"`. `public_utxos` rows stay in place (audit) but are unspendable (no legacy path).
- Recommended live flip: read `finalized_height` from `/v1/status` (tip & finalized are equal under bootstrap QC; at the time of writing both were `17`), set `SHIELDED_ONLY_HEIGHT = finalized_height + 10` (e.g. `27`–`30` for a flip right after the 14C smoke test — must be **> finalized_height**), deploy the 14C worker (`entry.ts` now imports `gate_v3.wasm`), run the smoke test (`GET /v1/shielded/v3/params`, `POST /v1/faucet/voucher`, `LECS3` submit → mine → `LECBLK5`), then flip the variable.

## 4. Known limits (fail-closed, honest)

- **Phase 14F update — embedded `MintNoteCircuit` verification is live.** `lec_groth16_gate_v3.wasm` now has ABI 2 (`bc2ccad1…4149`, 409,550 B, zero imports) with the additive `verify_mint_note` export for the 264 B embedded `LECMA1` mint bundle (`pool_in u64le | proof 128 | cm_out_0 | cm_out_1 | asset_id | ext_data_hash`), pinned against the same `vk_mint_v3.bin` (`66cb9bee…b30f`). `LECMA1 MINT` (op 2) and `LECMA1 CREATE_ASSET has_mint = 1` are now accepted: edge gate re-verify on `/v1/submit` and `/v1/block`, DO consensus policy (`ext_mint(genesis, mint_body_digest | create_digest, asset_id, pool_in)` binding, asset registered, `mint_authority_pk` non-null + signature re-checked at admission against the current authority, `total_supply + amount ≤ max_supply ≤ 9e15`, fresh `cm_out` commitments), atomic apply (`masp_assets.total_supply_u64/minted_total_u64`, `masp_value_pools`, `masp_mints(kind='mint'|'create')`, `masp_pool_flows`, `nct_leaves source='mint_v3'`, `masp_pool_undo`), and rollback (`rollbackMaspState` restores asset supply counters from the surviving mint/burn journal). `GET /v1/shielded/v3/params` now reports `lecma1_mint_bundle_verifier: true` and `v3_wire.mint_bundle_bytes: 264`. The 501 `E-1114 MINT_BUNDLE_VERIFIER_UNAVAILABLE` stubs are removed. Tests: `tests/phase14f-masp-mint-verify.test.ts`. Wallet-pwa still has no `MINT` / `has_mint=1` sender UI (it only shows the old honesty note) — backend is ready for it.
- `LECMA1 RENOUNCE_MINT` / `TRANSFER_OWNER` are accepted (authority Ed25519 signature, no proof), applied atomically and rolled back on reorg.
- Peer-branch `POST /v1/sync` (`syncBranch`) fails closed on branch blocks that carry `masp_items` (`SYNC_BRANCH: … LECBLK5`), while local reorg unwind DOES roll back every MASP v3 table (`rollbackMaspState`: pool undo restore, created-asset delete, burns/mints/nonces/txs/pool flows) together with `nct_leaves`/nullifiers.
- `LECM3` faucet fixture from Phase 14B carries a placeholder voucher signature; real vouchers come from `POST /v1/faucet/voucher` (Ed25519) and are verified before the gate.

## 5. Tests & verification

- `tests/phase14c-masp-v3.test.ts` — **33 tests**: golden vectors, `LECS3`/`LECM3`/`LECMA1` codecs, real gate-v3 wasm, gate order (`413` before body/magic, no gate call), standalone `FEE_BURN` reject, deadline pre-gate, bitflip proof reject, `LECS3 TRANSFER` E2E (202 → `LECBLK5` → 2 `masp_tx` leaves + nullifier), `≤ 2` proofs budget, real `LECMA1 CREATE_ASSET` fixture (proved offline with Phase 14B prover-wasm; `tests/fixtures/masp-v3/`) E2E atomic 5 LEC fee burn + registry/pool/undo, 128-asset cap `429 E-1120`, fee-binding mismatch, reorg rollback + asset_id reuse, replay idempotency, `nct_leaves` atomic CHECK migration (rows/note_root/frontier bit-identical), `SHIELDED_ONLY_HEIGHT` immutability + `413/410 E-1116` matrix + 90 LEC burn accounting, voucher issuance, zero IP/UA/Origin logging + 32 KiB icon cap.
- `npx tsc --noEmit` — clean. `npx vitest run` — **686/686 pass (36 files)** = 653 baseline + 33 new, zero regressions.
- `npm run check:one-tap` — OK (bundle now ships `gate_v3.wasm`; `tools/build-one-tap-bundles.mjs` updated, 5 files, `bundle_digest=a4a6dcd2adfbfb2934fbb28805e7144dec099fd76796511dcd2c9dd63397d7d5`).
- Fixture tooling: `tools/gen-phase14c-fixture.ts` + `tools/prove-fee-burn.mjs` regenerate `tests/fixtures/masp-v3/` offline (~25 s once, not at test time).
