# Phase D — Cloud Miner Pool, Compliance (ZIP-311 / ZK-PoR / ASP-PPOI / PTLC-Intents) & Android App

Implemented crates/binaries: `crates/lec-pool`, `bin/lec-pool` (`lec-pool-cli`, binary `lec-pool`),
`crates/lec-compliance`, and the Android Kotlin project `apps/android-cloud-miner/`.

## 1. `lec-pool` — Cloud Mining Pool coordinator (`bin/lec-pool`)

| Module | Responsibility |
|---|---|
| `device.rs` | Device-bound Ed25519 (desktop) and ECDSA P-256 (Android Keystore) authentication. `registration_digest` / `request_digest` are BLAKE3 domain digests (`LEC-pool-v1-register`, `LEC-pool-v1-request`, `LEC-pool-v1-device`). P-256 verification is implemented over `p256` arithmetic with SHA-256; accepts 64-byte `r‖s` or DER. Per-device monotonic nonce + ±300 s timestamp window (`DeviceNonceState`) and per-device/global sliding-window rate limits (`RateLimiter`). |
| `share.rs` | Real Equihash(144, 5) share verification via `lec-pow::verify_solution` + `pow_hash` target check (< 1 ms; measured in test). `MiningJob::from_template` builds the 419-byte `BlockHeader` prefix from a node template, scales `share_target = scale_target_up(block_target, share_ratio)` (saturating), extracts the template `note_root`. Block candidates build the full 100-byte-solution header and call `submitblock`. |
| `lease.rs` | `LeaseManager` with real worker pools (`worker_pool_id`, `worker_count`, `worker_hps`); requests allocate the smallest covering worker set or return `CAPACITY_REJECTED` (E-0802). Heartbeats, 3× poll degradation → `DEGRADED`, expiry → `EXPIRED`. `effective_hps_5m` is computed from accepted-share work in a 300 s window (never from nominal HPS). Block reward credit: miner share of subsidy pro-rata by accepted-share work in the window, minus pool fee (≤ 500 bps). |
| `payout.rs` | **Shielded payout only**: `validate_zu_address` rejects `tu/tut/tud/tur` with `E-0401` and wrong-network/malformed with `E-0804`. `build_payout_batch` builds a transparent→shielded batch of 1–8 real Orchard actions (`NotePlaintext`/`compute_cm`, `encrypt_note` to the recipient `zu` PQ-hybrid receiver, Pedersen `cv`, random μα RedPallas `rk` + `spend_auth_sig`, binding signature under the pool spend key, dummy padding notes), padded to 2 or 8 (`ActionBundleCircuit<8>`, k=15, 32,768 B bucket), exact ZIP-317 fee (`logical_actions(padded, 1, 0)`), `TxEnvelope` + `StateTx` summary (`note_commitments` = real cmx, `value_balance = -(total+fee)`), and an Ed25519 per-device `PayoutReceipt`. |
| `pins.rs` | Signed dual-pin manifest (`/v1/pool/pins`): Ed25519 root signature, `config_sequence` rollback rejection, `valid_until` expiry, ≥2 TLS SPKI pins + ≥2 OHTTP HPKE configs, current+next overlap ≥ 14 days. `PinRotationManager` enforces a **24 h rotation cooldown** before a next-epoch pin becomes promotable. |
| `coordinator.rs` | `PoolCoordinator`: device registry (status `ACTIVE` / `SUSPENDED`), signed-request authentication (bad signature or replay suspends **only that device public key**, never a shared IP — peer addresses are never read), share submission with `(job_id, nonce, device_id)` dedup (checked before stale), invalid-share threshold (3) → `SUSPENDED`, lease lifecycle, 24 h payout-address change cooldown, payout queue + batch flush (merging same-address tickets, ≤ 8 recipients per batch), payout state sync (`QUEUED` → `BROADCAST` → `POW_UNFINALIZED` → `FINALIZED_QC`, or `PAYOUT_UNKNOWN`), `pool_status` (`accrued_lem`, `paid_lem`, `pending_payout_lem`, **`finalized_lem` vs `unfinalized_lem`**). Recursive **secret-field rejection** on every JSON body (`spending_key`, `view_key`, `seed`, `ivk`, `ovk`, `qsk`, `nsk`, `ask`, `ak`, `nk`, `private_key`, `secret`, …) → `E-0903`. |
| `log.rs` | Log scrubber: bech32 addresses, ≥ 32 char hex and long tokens are always redacted; WARN logs never contain payout addresses or device ids. |
| `api.rs` / `server.rs` | Stateless HTTP API, zero cookies, `Cache-Control: no-store`, `X-Forwarded-For` never echoed. Routes: `GET /v1/pool/pins`, `GET /v1/pool/health`, `GET /v1/pool/status`, `POST /v1/pool/register`, `POST /v1/pool/lease` (`request`/`heartbeat`/`stop`/`change_payout_address`/`cancel_payout_address_change`), `POST /v1/pool/status`, `POST /v1/pool/payout` (`request`/`flush`), plus `GET /ohttp-config` and `POST /ohttp` (RFC 9458 gateway from `lec-net`, single 16,384/32,768 B buckets). Signed endpoints use the envelope `{ "auth": {device_id, nonce, timestamp, signature}, "payload": {…} }`; the signature covers the **canonical payload bytes** (`lec-json` sorted-key encoding). |
| `node_client.rs` | Loopback JSON-RPC client for `lemonzd`: `getinfo`, `getblocktemplate`, `submitblock`, `getblock`, `sendrawtransaction`; cookie file mode `0600`, cookie never logged. |

`bin/lec-pool`: `serve` (loop: refresh template, tick leases, promote address changes, sync payouts, flush), `pins` (print current signed manifest), `version`. Secret-looking CLI flags (`--spending-key`, `--view-key`, `--seed`, …) are rejected.

### Payout construction honest note
Payout transactions are submitted as `StateTx` summaries (`proof_version = 1` envelope with empty
proof bytes), matching the Phase B node STF which consumes `StateTx` and defers Halo2 proof
verification to the wallet/verifier layer. The 8-action batch is laid out to the
`ActionBundleCircuit<8>` (k=15) public-instance order (`HEADER_INSTANCE_FIELDS = 7` +
`8 × NUM_ACTION_INSTANCE_FIELDS = 8` = 71 instances) and fits the 32,768 B frame bucket; proof
generation for payouts at the coordinator is intentionally out of scope for Phase D.

## 2. `lec-compliance`

| Module | Feature |
|---|---|
| `disclosure.rs` | **ZIP-311 Signed Payment Disclosure** + **TransactionPerspective** (`LECPTV1\0` canonical encoding). Disclosures are signed by authorized disclosure keys (RedPallas `ak` or Ed25519); an OVK alone or an all-zero/fake OVK is rejected (`ZeroOrFakeOvk`), and OVK is informational only. Verification binds network, txid, action cmx, anchor root+window, Merkle path leaf index, note opening `cm`, value, recipient `zu`, memo length, and replay (`disclosure_id` + `(pubkey, nonce)`). |
| `por.rs` | **ZK Proof of Reserve**: `MProve-Nova`-style sum proof over note commitments (Σ Pedersen `C_i` from `value_commit`), NCT membership + IMT nullifier **non-membership** (`SpentNote` on failure), public statement digest (`LECPORS1`), auditor nonce + expiry, 64-bit Borromean bit weighted range proof on `C_res − C_liab` (`LECRNG01`), and explicit liability opening (previously held `liability_opening` check; insolvency checked before opening match). Public transcript contains **zero** `nullifier` / `key_image` / `txid` bytes (tested). |
| `asp.rs` | **Optional ASP/PPOI plugin** decoupled from consensus: `Poseidon(label)` leaves (`DomainTag::Nct` over `0x00415350` and the label), `AspPolicy` (≤ 86,400 s root expiry, relayer fee cap **500 bps** — 501 rejected), 16-root ring (`N_ASP_ROOTS = 16`) with **1 update/hour** rate limit (`AW-L-01`), root expiry 24 h (`AW-M-02`), attestations (Ed25519, min deposit age, window), PPOI score. **Ragequit** has its own independent `RagequitVerifier` (fee cap `AW-L-03`, commitment/label/owner nullifier checks, double-ragequit rejected) and works unchanged after `AspPlugin::disable()` removes all ASP state. |
| `swap.rs` | **PTLC atomic swap**: Schnorr-style adaptor pre-signatures over RedPallas, `AdaptorSignature` completion, secret extraction, DLEQ proof (160 B, same secret across generators `G` and `v`), `SwapEscrowNote::validate` enforcing `refund < punish` and ≥ 12-block margins (`MIN_TIMELOCK_MARGIN_BLOCKS = 12`), anti-spam bond ≥ 1 LEC forfeited on premature cancel, and the `SwapMachine` state machine (agree → lock → counter-lock → reveal / claim / refund / dispute timeout). Fixed during testing: pre-signature verification is `s'·G == R + e·P` (adaptor `T` only enters on completion). |
| `intents.rs` | **Shielded Intents** state machine: committed envelope (`LECINT01`, nullifier not in the public encoding, fee cap 500 bps), two distinct relayers per intent (same relayer on both sides rejected), `Created → EscrowSource → EscrowDest → RevealSecret → SettleSource → SettleDest → Completed`, cancel/expire paths, and honest `leakage_warnings()` (including "no privacy-in-flight"). |

## 3. `apps/android-cloud-miner` (Kotlin + Gradle + Jetpack Compose)

- 34 Kotlin files (4,944 lines): `KeystoreManager.kt` (StrongBox→TEE ECDSA P-256 key, DER→raw64,
  hardware-backed detection), `DualPinningClient.kt` (fail-closed signed pin manifest, rollback
  rejection, dual SPKI pins + dual HPKE configs with ≥14 d overlap, 24 h rotation cooldown,
  `SpkiPinningTrustManager` TLS transport, OHTTP via `lec-mobile-ffi` JNI), `ShieldedAddressValidator.kt`
  (strict bech32m `zu…` TLV decoder; `tu…` → `E-0401`), `PoolApiClient.kt` (signed `{auth, payload}`
  envelopes), `Blake3.kt`/`LecHash.kt`/`Json.kt` (pure-Kotlin BLAKE3 incl. keyed + canonical JSON
  matching `lec-json`), `LeaseStateMachine.kt` (15 states incl. `BLOCKED_TRANSPORT`, `PAYOUT_UNKNOWN`,
  `ADDRESS_CHANGE_PENDING`), `MinerViewModel.kt` (polling only while resumed), Compose UI
  (`#171516` canvas, live hashrate, lease status, `FINALIZED_QC` vs `POW_UNFINALIZED` split,
  shielded payout trigger, zero local PoW), 37 JUnit `@Test`s and `tools/verify_static.mjs`.
- Cross-language vectors (`tools/vectors.json`) were generated from the Rust crates and verified by
  `node tools/verify_static.mjs` → **259/259 checks pass** (JS mirror of the Kotlin BLAKE3/digest/
  bech32m code reproduces every Rust vector; structural/no-PoW/manifest/gradle checks pass).
- No JDK/Gradle/kotlinc exists on this host, so the APK was not compiled here; Kotlin sources were
  reviewed and statically verified only. OHTTP HPKE sealing/opening is delegated to the Rust
  `lec-mobile-ffi` library (Blueprint §8.6.1); when absent the app is fail-closed pinned-TLS.

## 4. Verification results (this host)

- `cargo test --workspace --offline` → **133 passed, 0 failed** (Phase A–C baseline 97 + Phase D 36:
  `lec-pool` 14 unit + 9 integration, `lec-compliance` 13 integration).
- `cargo clippy --workspace --all-targets --offline` → zero warnings.
- `cargo fmt --all -- --check` → clean.
- `cargo build --target x86_64-pc-windows-gnu -p lec-pool -p lec-pool-cli -p lec-compliance --offline`
  → `target/x86_64-pc-windows-gnu/debug/lec-pool.exe` (PE32+ x86-64 console).
- `node apps/android-cloud-miner/tools/verify_static.mjs` → PASS (259 checks).
