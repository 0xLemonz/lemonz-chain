# Changelog

All notable changes to **Lemonz Chain (LEC) / Cloud-LEC / ZK Eclipse** are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0-rc1] — 2026-12-30 (Testnet / DEV-RC — **not mainnet**)

Phase 6 Wave 1: full-repo adversarial security & quality audit across 17 Rust crates + 4
binaries, `apps/cloud`, `apps/web` (3 apps + 2 packages) and `apps/android-cloud-miner`,
plus release hygiene. Full details: `research/CLOUD-LEC-PHASE6-FULL-AUDIT-REPORT.md`.

### Fixed (security / correctness)

- **Cloud (`quota-lease.ts`)** — P1: `ensureDay()` pruned with `DELETE ... WHERE day_utc <> ?1`
  and re-created yesterday's row whenever a lagging timestamp crossed 00:00 UTC, resetting the
  entire daily `QuotaLease` ledger. Now monotonic (`latest day >= today` wins; prune `< ?1` only)
  and `grant`/`recordAlarmWrite` account against the monotonic ledger day.
- **Cloud (`storage-adapter.ts`, `NeonAdapter.putEpochBundle`)** — P1: silently rewrote
  `sync_state.pvk_sha256`; P1: `>=` allowed same-height replay to rewrite `last_block_hash`;
  P2: read-back ignored `height_from/height_to`; P2: missing `sync_state` row returned OK.
  Now write-once PVK pin, strict `>` hash advance, same-height different-hash ⇒ `ARCHIVE_CONFLICT`,
  range read-back check, `RETURNING` guard + `SYNC_STATE_MISSING` / `PVK_PIN_MISMATCH`.
- **Cloud (`archive-receipt.ts`)** — P2: `Number("") === 0` let empty/whitespace/boolean
  `byte_len` validate an expected length of 0; added `parseStrictByteLen` (fail-closed).
  `verifyEpochRpcResult` now passes an optional `inserted` flag.
- **Cloud (`peer-card.ts`)** — SSRF hardening: reject IPv4-translated `::ffff:0:0/96`, 6to4
  `2002::/16`, Teredo `2001::/32`, documentation `2001:db8::/32`, deprecated site-local
  `fec0::/10`, discard `100::/64`, deprecated 6to4 anycast `192.88.99.0/24`; extended tests
  for `::ffff:127.0.0.1` / `::ffff:7f00:1` paths.
- **Cloud (`worker.ts`)** — `/v1/submit` and `/v1/block` now read bodies through a streaming
  byte cap (`readBodyCapped`): chunked requests without `Content-Length` are cancelled at the
  cap (32 KiB / 64 KiB) instead of being buffered unbounded.
- **Cloud (`chain-do.ts`)** — `syncBranch` DoS caps tightened: `MAX_SYNC_BRANCH_BLOCKS = 10_000`
  (was 1,000,000) and a 16 MiB total-bundle-byte budget per call, enforced before PoW/bundle work;
  bundle-count check (`MAX_BUNDLES_PER_BLOCK`) moved before header parsing.
- **Cloud (`wrangler.toml`)** — `PQ_CAPABILITY_REQUIRED = "1"` (fail-closed 503 E-1111 when
  WebCrypto ML-KEM-768 is unavailable).
- **Web (`packages/core/src/ohttpClient.ts`)** — P2 TOCTOU: concurrent cold-start `seal()`
  calls could all pass the `maxPending` gate while awaiting `resolvePort()` and overflow the
  16-slot WASM map; added synchronous `inflightSeals` reservation. Duplicate `request_id` now
  frees the colliding slot on both sides (`abort()`) and fails closed (`E-0202`). `keyId` is
  validated as RFC 9458 uint8 (0..255). `abort()` no longer lazily instantiates the WASM loader.
- **Web (`packages/core/src/trust.ts`)** — P1 UX/availability: a caller `AbortError`
  (unmount / cancel) no longer calls `markBlocked()` and locks the whole route; P2: relay URL
  is built with `new URL('/ohttp', relay.origin)` and relay URLs with path/query/hash are
  rejected at trust resolution (`blocked`).
- **Web CSP** — removed `'unsafe-inline'` from `style-src` in all three apps' production
  `_headers` (and preview headers); the inline `<style>` base rule moved to `src/index.css`.
  Dev-server headers keep `'unsafe-inline'` for Vite HMR only.
- **Android (`PaymentUriGuard.kt`)** — integer overflow: `whole * 1e8 + frac` used to wrap past
  `Long.MAX_VALUE`; now `Math.multiplyExact/addExact` with non-positive rejection (parity with
  web `parseAmountLem`). Boundary `92233720368.54775807` accepted, larger → `E-0404`.
- **Android (`BidiSanitizer.kt`)** — added missing top-level `sanitizeAddressInput` alias that
  broke CI `android-apk` (`Unresolved reference` in `MinerViewModel.kt`, run 52851880710);
  `tools/verify_static.mjs` now verifies every `com.lemonz.cloudminer.core.*` import resolves.
- **Rust (`Cargo.toml`, `lec-crypto`)** — explicit `zeroize` features on `ml-kem` and
  `x25519-dalek` (previously only transitively enabled via `x-wing/zeroize` and defaults);
  compile-time `ZeroizeOnDrop` gate test; temporary decrypted note buffers zeroized in
  `decrypt_note` / `decrypt_note_xwing`; uniform-error X-Wing test; Poseidon MDS invertibility test.
  (`chacha20poly1305 0.10.1` exposes no `zeroize` feature — checked.)

### Added

- `LICENSE-MIT` + `LICENSE-APACHE` (dual MIT OR Apache-2.0, matching `Cargo.toml`).
- `SECURITY.md` (reporting, security properties, known limitations/mainnet blockers).
- `CHANGELOG.md` (this file).
- `apps/android-cloud-miner/tools/verify_release_gate.mjs` — tag-only CI gate that fails while
  Android release placeholders (`.example` domain, `AAAA…`/`BBBB…` pins, empty
  `BOOTSTRAP_SPKI_PINS`) remain.
- Regression tests: cloud **192** (was 178), web **150** (was 145), Android **70** JUnit
  (was 69) + **353/353** static checks (was 352), Rust **255** total across the workspace.

### Known mainnet blockers (unchanged, honest)

- `PINNED_VK_2_B64` / `PINNED_VK_8_B64` in `apps/cloud/wrangler.toml` and `apps/cloud/keys/`
  are **DEV fixture keys** pending a mainnet Trusted Setup ceremony.
- Android release APK domain/SPKI pins in `network_security_config.xml` and
  `BOOTSTRAP_SPKI_PINS` are fail-closed placeholders.

## Earlier phases (pre-1.0.0, already on `main`)

- **Phase 5** (`29e053d`) — Android app aligned with Cloud-LEC: `EdgeHeaders`, `NodeUrlPolicy`,
  `BidiSanitizer`, `PaymentUriGuard`, OHTTP relay ≠ gateway, redirect guard, genesis/PVK pinning,
  ZK Eclipse vector mark, palette parity, 69 JUnit tests, `lec-mobile-ffi` OHTTP abort.
- **Phase 4** (`6742b39`) — multi-node/multi-miner/reorg/double-spend E2E, `syncBranch`,
  `orphan_blocks`, sticky finality, live explorer routes (178 cloud / 145 web tests).
- **Phase 3** (`215d2b2`) — Discord-style UI shell, locked ZK Eclipse logo, `ohttpClient`,
  `X-LEC-*` headers, zero-CDN fonts.
- **Phase 2** (`6b09b80`) — Cloud-LEC Workers/DO/`QuotaLease`, PGlite migrations,
  `lec-groth16-gate` WASM, Light-PoW/LWMA, BYOC Miner CLI.
- **Phase 1** (`3e5bddf`) — core Rust crate hardening, circuits v3, X-Wing wire, BatchFrontier,
  OHTTP, vault, `lec-groth16-gate`.
- **Phases A–F** — reference implementation: consensus/tokenomics primitives, Halo2 IPA
  circuits, full node/miner, P2P + Dandelion++, OHTTP/Tor, indexer, encrypted mempool,
  cloud mining pool, compliance (ZIP-311 disclosures, ZK-PoR, ASP/PPOI, PTLC, intents).
  Details in `spec/` and `research/`.
