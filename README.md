# lemonz-chain (LEC) — Cloud-LEC · ZK Eclipse

Reference implementation of **Lemonz Chain (LEC)**: the Rust consensus/crypto core and Halo2 IPA
circuits (Phases A–F), the **Cloud-LEC** edge Worker + `ChainDO` Durable Object + archive + BYOC
miner stack, the **ZK Eclipse** web UI (Explorer / Portal / Wallet PWA, under `apps/web/`), and the
Android **Cloud Miner** app under `apps/android-cloud-miner/`.

Built against `research/LEMONZ-CHAIN-ENGINEERING-BLUEPRINT.md` (v1.0) with the
**Round 3 Audit LOCKED UPDATES** (Bob #291 / Agent #293).

> **Honest status (`v1.0.0-rc1`, 2026-12-30):** **Conditional-Go for TESTNET / DEV-RC**, **No-Go
> for mainnet** — the Groth16 `PINNED_VK_*` keys in `apps/cloud` are **DEV fixtures** (no Trusted
> Setup ceremony yet) and the Android release APK's domain/SPKI pins are fail-closed placeholders.
> See [`SECURITY.md`](SECURITY.md), [`CHANGELOG.md`](CHANGELOG.md) and
> [`research/CLOUD-LEC-PHASE6-FULL-AUDIT-REPORT.md`](research/CLOUD-LEC-PHASE6-FULL-AUDIT-REPORT.md).

## Crates

| Crate | Responsibility |
|---|---|
| `crates/lec-primitives` | Locked consensus/tokenomics constants, `Turnstile`, ZIP-317 fee math, ZIP-231/302/321 Memo Bundles, strict `lec-uri`, `zu`/`tu` bech32m address codec, ZIP-244-style `txid`/`wtxid` (64 B), single-frame bucket accounting (`16,384 B` / `32,768 B`). |
| `crates/lec-crypto` | Pasta (`Pallas`/`Vesta`), unified Poseidon on Pallas `Fp` (Grain LFSR, exactly four domain tags), BLAKE3 `LEC-v1-*` domains, Pedersen `cv`, RedPallas, Note & Nullifier (`rho_new = nf_old`), ZIP-2005 `qsk/qk`, hybrid `X25519 + ML-KEM-1024 + Kemeleon` note encryption (`1,920 B` uniform ct + 1-byte view tag). |
| `crates/lec-state` | Note Commitment Tree (depth 32 + depth-16 `SubtreeRoots`), Nullifier Indexed Merkle Tree (depth 32, sentinels `0`/`p-1`, non-membership proofs), Anchor Window (`1,440` + `AW-M-02` `block_time`), deterministic STF with Turnstile invariant checks and slashing. |
| `crates/lec-circuits` | Real Halo2 IPA (`halo2_proofs` on Pallas/Vesta, no trusted setup): `ActionCircuit` (`ActionBundleCircuit<2>`, k=13) and `BatchActionCircuit` (`ActionBundleCircuit<8>`, k=15) with real keygen, proof generation and verification. |

## Build & test

```sh
. /workspace/.toolchains/env.sh
cargo test --workspace
```

## Round 3 locked updates applied

1. **Tail emission** starts naturally at Halving 5 (`height = 10,500,000`) with cumulative
   issuance **20,343,750 LEC** — **no** `TAIL_TRANSITION_LOCKBOX_CREDIT` jump
   (`TAIL_TRANSITION_LOCKBOX_CREDIT_LEM == 0`).
2. **Wire buckets**: 2-Action frame **16,384 B**, 8-Action frame **32,768 B**
   (`ENC_TX_MAX_BUCKETS`, `MAX_TX_BYTES` follow).

## Measured Halo2 IPA proof sizes (Phase F — with in-circuit Pedersen `cv`)

`ActionBundleCircuit` now proves `cv = [v]·V + [rcv]·R` **inside** the Halo2 Pallas circuit
(complete affine ECC gadget with fixed-base `[2^j]·V` / `[2^j]·R` tables, 64-bit value scalar
mul, 255-bit canonical blinding scalar `1 ≤ rcv < q`, non-identity `cv`), `CIRCUIT_VERSION = 2`.

| Circuit | k | Proof bytes | Max proof budget | Frame used (worst case incl. memo + envelope) | Bucket | Headroom |
|---|---:|---:|---:|---:|---:|---:|
| `action_bundle_2_v1` (2-Action) | 13 | **4,512 B** | 10,178 B | 10,718 B | 16,384 B | 5,666 B |
| `action_bundle_8_v1` (8-Action) | 15 | **4,640 B** | 9,132 B | 28,276 B | 32,768 B | 4,492 B |

(Phase A baseline without in-circuit `cv`: 2,528 B / 8,734 B and 2,656 B / 26,292 B.) Both
circuits still fit comfortably inside the single-frame buckets. See `spec/parameters.md` and
`spec/phase-f-audit.md`.

## Phase B — Consensus, Node, Storage & Miner (implemented)

| Crate / Binary | Responsibility |
|---|---|
| `crates/lec-pow` | 100% pure-Rust **Equihash(144,5)** (`LemonzPoW_144_5`, 25-bit indices / 24-bit Wagner prefix, 100 B solution, <1 ms verifier), BLAKE2b-256 PoW target check, **LWMA-1** (`N=60,T=60s`), MTP(11) + `local+90s` future check, canonical `BlockHeader` (nonce offset 385, prefix 419 B). |
| `crates/lec-finality` | Trailing BFT: 64 validators, 43/64 QC, RedPallas votes, `signer_bitmap`, trailing depth 2, **sticky fork choice**, genesis bootstrap 5/7 auto-sunset (20% BFT reward → Lockbox; handoff needs ≥4 bonded else +120 epochs; bootstrap keys permanently rejected post-handoff), double-vote/surround `SlashTx` 50/50. |
| `crates/lec-storage` | Pure-Rust crash-safe WAL (`LECWAL1`, CRC32, torn-tail recovery) + atomic state snapshots; NCT/IMT/SubtreeRoots/Turnstile/ValidatorRegistry/AnchorRing/finality book; tx confirmation index by **txid only**; atomic non-finalized reorg rollback. |
| `crates/lec-node` + `crates/lec-json` | Full node engine (lec-state + lec-pow + lec-finality + lec-storage + lec-circuits), block templates, PoW/state validation, loopback-only auth-cookie JSON-RPC (`getinfo`, `getblocktemplate`, `submitblock`, `getblock`, `sendrawtransaction`, `getfinality`, `getturnstile`), real Halo2 verifier wiring. |
| `bin/lemonzd` | CLI `init`, `run`, `status`, `gen-genesis`; RPC binds `127.0.0.1` by default, auth cookie mode `0600` (removed on clean shutdown), graceful SIGINT/SIGTERM/shutdown-file. |
| `bin/lemonz-miner` | Cross-platform CPU miner (Linux/Windows): polls `getblocktemplate`, solves Equihash(144,5), submits blocks; accepts only payout **address** (rejects spend/view/seed keys), `--benchmark`, `--threads`, `--cookie-file`, `--once`. |

Full Phase B details and the Pedersen `cv` circuit-hardening decision are in
[`spec/phase-b-notes.md`](spec/phase-b-notes.md).

## Phase C — P2P, Dandelion++, OHTTP/Tor, Indexer & Encrypted Mempool (implemented)

| Crate / Binary | Responsibility |
|---|---|
| `crates/lec-net` | Real `libp2p` (TCP + Noise_XX + Yamux, no plaintext fallback), strict per-protocol channels (`/lec/peer`, `/lec/tx`, `/lec/block`, `/lec/finality`, `/lec/encmempool`, `/lec/dandelion`), strict single-frame buckets (`16,384 B` / `32,768 B`, `E-0201`), 64 B `wtxid` dedup + inv/getdata, Dandelion++ state machine (private stempool, 600 s epoch, k=2 non-parallel stem peers, p=0.1 fluff, 30–45 s embargo, desync >=20), `addrman` nKey `/16` IPv4 / `/32` IPv6 buckets with separate Clearnet `8 out/24 in` + Onion `4 out` slots and private bans, RFC 9458 OHTTP (`ohttp` + `bhttp`, HPKE X25519/HKDF-SHA256/ChaCha20Poly1305) and fail-closed OHTTP/Tor (`E-0202`, zero clearnet fallback). |
| `crates/lec-indexer` | Pure-Rust indexer with `StateBackend` (direct storage) and `FetchBackend` (node RPC) + mandatory `Fetch == State` parity (`E-0801`), `CompactBlock` with indexed actions, directly indexed depth-16 `SubtreeRoots` (no N+1; 10k roots <200 ms), nullifiers, fee schedule, explicit `finality_state` (`FINALIZED_QC` / `POW_UNFINALIZED`), stateless HTTP REST + OHTTP gateway (no cookies, no IP logging/forwarded echo). |
| `bin/lec-indexer` | `lec-indexer` CLI: `sync`, `serve`, `parity`, `--version`. |
| `crates/lec-node` | Stempool + `EncryptedMempool` (threshold 43-of-64 envelope queue, ≤16,238/32,622 B ciphertext inside one bucket), stempool preservation across non-finalized reorgs, `NodeNetwork` libp2p adapter, `StateAction` CompactBlock metadata, RPC `getrawmempool`/`getmempoolinfo`/`getindexdata`. |

Phase C details and test/build results are in [`spec/phase-c-notes.md`](spec/phase-c-notes.md).

## Phase D — Cloud Miner Pool, Compliance & Android App (implemented)

| Crate / Binary | Responsibility |
|---|---|
| `crates/lec-pool` + `bin/lec-pool` | Cloud Mining Pool coordinator: real Equihash(144,5) share verification (< 1 ms), device-bound Ed25519 / ECDSA P-256 auth with nonce replay + rate limits (suspension is per device pubkey, never per IP), worker leases (`RegisterDevice`, `RequestLease`, `LeaseHeartbeat`, `PoolStatus`, `RequestPayout`) with real worker capacity and share-derived `effective_hps_5m`, **shielded-only (`zu…`) batched payouts (≤ 8 Orchard actions, `ActionBundleCircuit<8>` k=15 / 32,768 B bucket, exact ZIP-317 fee, `tu…` → `E-0401`)**, 24 h payout-address cooldown, `min_payout = 0.05 LEC`, signed dual-pin manifest (`/v1/pool/pins`) with 24 h rotation cooldown, stateless JSON API + OHTTP gateway (no cookies, no IP logging, no `X-Forwarded-For` echo), secret-field rejection (`E-0903`), log scrubber. |
| `crates/lec-compliance` | Opt-in **ZIP-311 signed payment disclosures** + `TransactionPerspective` (OVK-only/fake OVK rejected), **ZK-PoR** (sum proof + NCT membership + IMT nullifier non-membership + 64-bit range proof, zero nullifier/key_image/txid leakage), **optional ASP/PPOI** (Poseidon labels, 16-root ring + 1/h rate limit, 24 h root expiry, 500 bps fee cap, independent **ragequit** verifier that survives ASP removal), **PTLC atomic swaps** (adaptor signatures, DLEQ, `refund < punish` timelock margins, anti-spam bond) and **Shielded Intents** dual-relayer escrow state machine. |
| `apps/android-cloud-miner` | Kotlin + Jetpack Compose Material 3 dark-first (`#171516`/`#F69C0A`) control-plane app: Android Keystore ECDSA P-256 identity, `DualPinningClient` (dual SPKI pins, 24 h cooldown, fail-closed TLS + OHTTP via `lec-mobile-ffi`), strict `zu…` bech32m validator, pure-Kotlin BLAKE3 + canonical JSON, signed API client, 15-state lease/payout machine, dashboard (live hashrate, `FINALIZED_QC` vs `POW_UNFINALIZED` balance split, shielded payout trigger, **zero local PoW**), 37 JUnit tests, `tools/verify_static.mjs`. |

Full Phase D details, E-codes and verification results are in [`spec/phase-d-notes.md`](spec/phase-d-notes.md).

## Phase F — Final Hardening, Fuzzing, Full-Stack E2E & Audit (implemented)

* **In-circuit Pedersen `cv = [v]·V + [rcv]·R` ECC constraint** in `ActionBundleCircuit` for both
  `k = 13` (2-Action, 4,512 B proof / 10,718 B frame) and `k = 15` (8-Action, 4,640 B proof /
  28,276 B frame); `CIRCUIT_VERSION = 2`; rejects `rcv = 0`, identity `cv`, `2^64` overflow,
  tampered `V`/`R` base, tampered `rcv`/`value` and `cv ↔ binding_sig` mismatch.
* **Adversarial / property / fuzz suites** added to `lec-crypto`, `lec-pow`, `lec-finality`,
  `lec-net`, `lec-pool`, `lec-compliance`, `lec-wallet-core` and `lec-circuits` (+20 Rust tests,
  +3 Vitest tests).
* **Full-stack live E2E** (`crates/lec-indexer/tests/full_stack_e2e.rs`): `lemonzd` RPC ↔
  `lec-pool` share/lease/payout ↔ Equihash-mined blocks ↔ `lec-indexer` HTTP `/v1/compact` &
  `/v1/subtrees` ↔ `WalletScanner` ↔ real `k = 13` shielded transfer with the new proof.
* **Verified**: **177 Rust tests**, **71 Vitest tests**, **259/259 Android static checks**,
  **0 clippy warnings**, clean `cargo fmt --check`, clean `tsc --noEmit`, 3 web production builds,
  `vite preview` serves COOP/COEP, `lec-wasm` rebuilt (`lec_wasm_bg.wasm` 4,220,755 B, SHA-256
  `403e7582…e817d70`) and synced into `packages/core/src/wasm/pkg/`, SRS/VK cache tag bumped to
  v2 + wallet service-worker shell cache `lec-wallet-shell-v2`.
* **Windows GNU cross-build**: `lemonzd.exe`, `lemonz-miner.exe`, `lec-indexer.exe`,
  `lec-pool.exe` under `target/x86_64-pc-windows-gnu/debug/`.

Full audit, exact numbers and residual limitations: [`spec/phase-f-audit.md`](spec/phase-f-audit.md).

### Windows cross-build

```sh
. /workspace/.toolchains/env.sh
cargo build --target x86_64-pc-windows-gnu --offline --bin lemonzd --bin lemonz-miner --bin lec-indexer --bin lec-pool
```
Produces `lemonzd.exe`, `lemonz-miner.exe`, `lec-indexer.exe` and `lec-pool.exe` (PE32+ x86-64 console)
in `target/x86_64-pc-windows-gnu/debug/`.

---

## Cloud-LEC — Edge Worker, Durable Object, Web UI (ZK Eclipse) & Android Cloud Miner

| Component | Path | Responsibility |
|---|---|---|
| Cloud edge + `ChainDO` + archive | `apps/cloud/` | Cloudflare Worker router (`/health`, `/v1/tip`, `/v1/status`, `/v1/compact`, `/v1/subtrees`, `/v1/submit`, `/v1/block`, `/v1/peers`, `/v1/sync/branch`, `/v1/epoch/:n/bundle`), SQLite `ChainDO` (chain state, mempool, `QuotaLease` P0-01, archive outbox P0-03, peer cards, Light-PoW/LWMA), Groth16 WASM gate, `NeonAdapter` / `SupabaseAdapter` archive with mandatory read-back + `archive-receipt.ts`, `peer-card.ts` SSRF guards, BYOC miner CLI (`tools/byoc-miner.ts`). |
| Web (ZK Eclipse) | `apps/web/` | Three Vite/React apps — **Explorer** (`apps/explorer`), **Portal** (`apps/portal`), **Wallet PWA** (`apps/wallet-pwa`) — over shared `packages/core` (transport with fail-closed OHTTP / Tor / live / local modes, `ohttpClient.ts` RFC 9458, encrypted vault, `lec-wasm` prover) and `packages/ui`. Discord-style dark obsidian/citrine shell, locked **ZK Eclipse** mark, zero-CDN fonts, strict CSP (`style-src 'self'`, no `'unsafe-inline'`). |
| Android Cloud Miner | `apps/android-cloud-miner/` | Kotlin + Jetpack Compose control-plane app (no local PoW): Android Keystore ECDSA P-256 identity, dual SPKI pinning + signed pin manifest, OHTTP via `lec-mobile-ffi` (relay ≠ gateway), `EdgeHeaders` (`X-LEC-*` backoff/failover), `NodeUrlPolicy` (BYOC), `BidiSanitizer`, `PaymentUriGuard` (ZIP-321), 15-state lease/payout machine, JVM JUnit harness (`tools/run_unit_tests_jvm.sh`) and `tools/verify_static.mjs` / `tools/verify_release_gate.mjs`. |

**BYOC deployment guide (no credit card, no R2):** [`apps/cloud/BYOC-DEPLOY.md`](apps/cloud/BYOC-DEPLOY.md)
**Architecture / design:** [`research/CLOUD-LEC-UI-DESIGN-SPEC.md`](research/CLOUD-LEC-UI-DESIGN-SPEC.md),
[`research/CLOUD-LEC-PHASE4-WAVE1-REPORT.md`](research/CLOUD-LEC-PHASE4-WAVE1-REPORT.md),
[`research/CLOUD-LEC-PHASE5-REPORT.md`](research/CLOUD-LEC-PHASE5-REPORT.md),
[`research/CLOUD-LEC-PHASE6-FULL-AUDIT-REPORT.md`](research/CLOUD-LEC-PHASE6-FULL-AUDIT-REPORT.md).

### Verified test counts (`v1.0.0-rc1`, 2026-12-30)

| Stack | Command | Result |
|---|---|---|
| Rust workspace (17 crates + 4 bins) | `cargo test --workspace --offline -- --test-threads=1` | **255 passed, 0 failed** (run in crate groups; `lec-crypto` clippy + `cargo fmt --check` clean) |
| Cloud | `cd apps/cloud && npx tsc --noEmit && npm test` | **192 passed** (14 Vitest files), `tsc` clean |
| Web | `cd apps/web && npx tsc --noEmit && npm test && npm run build` | **150 passed** (12 files), `tsc` clean, 3 production builds |
| Android | `tools/run_unit_tests_jvm.sh` + `node tools/verify_static.mjs` | **70 JUnit tests** (13 classes) + **353/353** static checks |

These supersede the Phase F numbers (177 Rust / 71 Vitest). CI workflow:
`.github/workflows/release.yml` (`rust-linux`, `rust-windows`, `web-tests`, `android-apk` with
static verification, JUnit, `assembleDebug` + `aapt2` APK gate; tag builds additionally run
`tools/verify_release_gate.mjs`).

### Dev/testnet keys vs mainnet Trusted Setup ceremony (honest note)

- `apps/cloud/keys/vk2.bin` / `vk8.bin`, the four `PINNED_VK_*` vars in `apps/cloud/wrangler.toml`
  and the Groth16 fixtures in `crates/lec-groth16-gate/tests/fixtures/` are **deterministic DEV
  fixture keys** (`examples/gen_cloud_fixtures.rs`). They let the verifier pipeline run end-to-end
  on testnet but **offer no soundness against anyone who knows the fixture toxic waste**. Mainnet
  requires generating real keys in a public multi-party Trusted Setup ceremony, then replacing
  the files and re-running `node scripts/embed-pinned-keys.mjs` (the WASM gate fails closed
  `503 E-1114 VERIFIER_UNAVAILABLE` when keys/pins are absent).
- `PQ_CAPABILITY_REQUIRED = "1"` in `wrangler.toml` makes the Worker fail closed
  (`503 E-1111 PQ_CAPABILITY_MISSING`) on runtimes without WebCrypto ML-KEM-768.
- The Android release APK still ships fail-closed placeholders (`gw1.pool.lemonz.example`,
  `BOOTSTRAP_SPKI_PINS = ""`, `AAAA…`/`BBBB…` pins); `tools/verify_release_gate.mjs` fails
  tag builds until real values are provisioned.

### License

Dual-licensed under **MIT OR Apache-2.0** (matches `[workspace.package] license` in `Cargo.toml`) —
see [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE). Security policy and
known non-goals: [`SECURITY.md`](SECURITY.md).
