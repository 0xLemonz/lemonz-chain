# Lemonz Cloud Miner — Android control-plane app

Jetpack Compose + Material 3, dark-obsidian / citrine palette matching `apps/web/`
(`#0D0E10` rail · `#17191D` canvas · `#1E2126` surface1 · `#262A30` surface2 · accent `#D8FF3E` ·
onAccent `#101204`), package `com.lemonz.cloudminer`, minSdk 29 / targetSdk 36 / compileSdk 36.
Brand mark: locked **`02 · ZK Eclipse`** vector drawable (`res/drawable/ic_zk_eclipse.xml`,
launcher foreground/background) with the exact Bezier paths from `research/logos/zk-eclipse/`.

> **This app performs ZERO local proof-of-work.** There is no dependency on `lec-equihash`,
> `lec-miner`, RandomX or any hashing library. The phone is a control plane: it requests
> **cloud worker leases** on the pool, shows share-derived hashrate, and triggers
> **shielded (`zu…`) payouts**.

## Module map

| File | Responsibility |
|---|---|
| `core/EdgeHeaders.kt` | Cloud-LEC v2.0 edge parser + policy: `X-LEC-Load / X-LEC-Quota / X-LEC-Failover / X-LEC-Node / X-LEC-Genesis / X-LEC-Cache` + `Retry-After`. Locked thresholds: `ok < 65%`, `warn >= 65%` → 2× backoff ±20% jitter, `limit/shed >= 85%` → stop polling / failover (unknown load value = fail-closed failover). Strict `isHttpsOrigin` (no creds/path/query/hash), `assertSafeApiPath` (`E-0404`). |
| `core/NodeUrlPolicy.kt` | `validateByocNodeUrl`: `https://host…` or loopback (`127.0.0.1` / `localhost` / `[::1]`) only; remote `http://` → `insecure`; credentials → `invalid`. |
| `core/BidiSanitizer.kt` | `stripDangerousBidi` / `sanitizeLabel` / `sanitizeMemoText` / `sanitizeAddressInput` — strips RLO/LRO/isolates/ZWSP/ZWJ/BOM while **preserving Persian ZWNJ (U+200C)**. |
| `core/PaymentUriGuard.kt` | Incoming `lemonz:` / ZIP-321 URI guard: bidi-stripped before display, control chars rejected, **>1 recipient rejected** (`E-0404`), transparent `tu…` rejected (`E-0401`). |
| `core/KeystoreManager.kt` | Android Keystore hardware-backed (StrongBox → TEE, honest status label) ECDSA P-256 identity; signs `SHA-256(digest)` → 64-byte `r‖s` (DER→raw, DER buffer zeroized). `DerEcdsa` is pure Kotlin and unit-tested. |
| `core/DualPinningClient.kt` | Fail-closed client: signed pin manifest (`/v1/pool/pins`), bootstrap fetch with compiled bootstrap pins (`E-0510` when unconfigured), `config_sequence` rollback rejection, `valid_until` expiry, dual SPKI pins + dual OHTTP HPKE configs (current + next, ≥14-day overlap), **24 h rotation cooldown**, `PinRotationGate`. OHTTP goes through a **distinct https relay** (`relay origin !== gateway origin`, `E-0501`) with RFC 9458 key-config list + pinned `key_id`, `422 → E-0205`, inner header allowlist, redirect guard. BYOC node URL must be https. |
| `core/Transport.kt` | `PinnedTlsTransport` over `HttpsURLConnection` with `SpkiPinningTrustManager` (platform chain validation **and** SPKI SHA-256 pin match), no redirects (3xx → `E-0202` via `RedirectGuard`), no cookies, 64 KiB body cap. `MobileFfi` JNI bridge (fail-closed `E-0202` when the native library is absent; `abortOhttpRequest` clears a pending exchange). |
| `core/PoolApiClient.kt` | `{auth, payload}` envelope builder: canonical payload → BLAKE3 request digest → Keystore ECDSA signature → POST. Wraps `register`, `status`, `lease`, `payout`. Tracks `X-LEC-*` telemetry, signed-gateway failover (only origins listed in the signed manifest), and pins `genesis_hash` + `pvk_sha256` (`E-1109` on change). |
| `core/ShieldedAddressValidator.kt` | Strict bech32m decoder for **both** shielded codecs: live MASP v2/v3 wallet addresses (`zu21…` static = `0x02‖net‖0x01‖owner_pk[32]`, `zuot1…` one-time = `0x02‖net‖0x02‖d[11]‖pk_d[32]`, canonical non-zero BN254 Fr keys) **and** the legacy unified v1 TLV (`zu/zut/zud/zur`, version 1, receivers 1/2/3 + optional 4). Any `tu/tut/tud/tur` ⇒ **`E-0401`** (Shielded Payout Only). |
| `core/Blake3.kt`, `core/LecHash.kt`, `core/Json.kt` | Pure-Kotlin BLAKE3 (plain + keyed), LEC domain digests matching `lec-pool` byte for byte, strict canonical JSON writer. |
| `core/LeaseStateMachine.kt` | Blueprint §8.6.5 states; fail-closed transitions; `PAYOUT_UNKNOWN` never auto-retries; address change gated by `effective_at` (24 h). |
| `core/PoolModels.kt`, `core/LogScrubber.kt`, `core/EncryptedConfigStore.kt` | Typed `/v1/pool/*` parsers (incl. `FINALIZED_QC` vs `POW_UNFINALIZED`, optional `genesis_hash`/`pvk_sha256`), log scrubber, AES-256-GCM encrypted pin store. |
| `feature/dashboard/MinerViewModel.kt` | State holder: bootstrap pin refresh, register / re-auth, lease + payout actions, adaptive polling only while resumed (base 10 s; `warn` → 2× ±20% jitter; `limit/shed` → stop + failover banner; no foreground service, no FCM; OHTTP abort on pause). |
| `feature/.../*Screen.kt`, `ui/...` | Dashboard (ZK Eclipse header, live hashrate, edge load/quota card, balance split, shielded payout), Leases, Payouts (address change cooldown), Security (device key, pin state, edge telemetry). |
| `MainActivity.kt` | Edge-to-edge with dark system bars (`SystemBarStyle.dark`, light icons), `filterTouchesWhenObscured = true` (anti-tapjacking), launch-URI `PaymentUriGuard`. **Screenshots are allowed everywhere** (no `FLAG_SECURE`, no recents mask — Mahdi #13076); the token field stays masked by default until Show is tapped. **No WebView anywhere.** |

## Security rules honoured (Phase 5 checklists #577/#578)

- `android:allowBackup="false"` + `backup_rules.xml` / `data_extraction_rules.xml` exclude **all domains**
  (`root`, `file`, `database`, `sharedpref`, `external`) from cloud backup and device transfer.
- `usesCleartextTraffic="false"`, `network_security_config.xml`: https only, only the bootstrap gateway with
  two SPKI pins, **no user CAs, no debug overrides**; loopback is never permitted in release.
- Single exported component: the launcher `MainActivity`; no services, no receivers, no widgets.
- **No WebView** (native Compose): WebView hardening items (asset loader, permission requests, file access,
  URL overrides) are not applicable and statically asserted absent.
- Shielded payout only (`zu…`), `tu…` rejected `E-0401`; payout address change has a 24 h cooldown.
- No background session lock and no screenshot mask (#13076); app-switcher content stays visible, token field is password-masked by default.
- StrongBox requested when advertised → transparent TEE fallback → explicit `software (warning)` label;
  temporary DER signature buffers zeroized after conversion.
- No exportable keys, no cookies, no client-IP logging, no analytics/Ad ID, zero external CDN references,
  no hardcoded `DATABASE_URL` / `service_role`, no keystore/signing files in the repository.

## Build

```bash
# Requires JDK 17 + Android SDK 36 (not installed on this build host)
./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest
```

The Gradle wrapper JAR is fetched by the Android build environment (`gradle/wrapper/gradle-wrapper.properties`
pins Gradle 8.14.2; AGP 8.10.1, Kotlin 2.1.21, Compose BOM 2025.05.01 in `gradle/libs.versions.toml`).
CI (`.github/workflows/release.yml` → `android-apk`) runs `verify_static.mjs`, `:app:testDebugUnitTest`,
`assembleDebug`, then the APK gate (`aapt2 dump badging/xmltree/permissions`, SHA-256, size,
secret/CDN scan; the APK is explicitly **debug-signed** — no release keystore is committed).

### Bootstrap SPKI pins (build-time only — never committed)

`BOOTSTRAP_SPKI_PINS` is empty in the repository (fail-closed `E-0510`). Inject the real pins at
build time from `research/releases/LIVE-SPKI-PINS.txt` (at least 2: current leaf + backup
intermediate):

```bash
./gradlew :app:assembleRelease -Plec.bootstrapSpkiPins=9999ea94…,6ebcefb4…
# or
LEC_BOOTSTRAP_SPKI_PINS=9999ea94…,6ebcefb4… ./gradlew :app:assembleRelease
# release gate (tag builds): reads the same env var or --bootstrapSpkiPins=…
LEC_BOOTSTRAP_SPKI_PINS=9999ea94…,6ebcefb4… node tools/verify_release_gate.mjs
```

Malformed values fail the Gradle build; `docs/RELEASE-SIGNING.md` is the canonical checklist.
In CI the `LEC_BOOTSTRAP_SPKI_PINS` env is wired from repo variable/secret of the same name.

## Verification on this host (no Android SDK / Gradle)

### 1) Real Kotlin compiler + JUnit suite (JVM harness)

```bash
tools/run_unit_tests_jvm.sh
```

Compiles all pure-JVM core sources (including the Phase 7 `core/cloud/` package: state machine,
Cloudflare/Supabase REST clients, strict transport, multipart writer, Keystore secret box, token
store, one-tap bundle verifier, deploy service, token-free monitor, `PayoutAddressRules` and
`ReconnectRules`) and **all 26 test files** with the pinned **Kotlin 2.1.21** compiler and runs
**259 JUnit 4.13.2 tests in 24 classes**. Compose UI
files are not part of this harness (they need AGP/Compose); they are checked structurally by
`verify_static.mjs` and compiled by CI.

### 2) Static verification

```bash
node tools/verify_static.mjs
```

Checks required files, balanced Kotlin delimiters, no PoW symbols, no `TODO`/stubs, manifest permissions
(INTERNET + ACCESS_NETWORK_STATE only), cleartext blocked / no user CAs, SDK levels, all required
`X-LEC-*` / `relay !== gateway` / BYOC / bidi / identity-pin / hardening symbols, the ZK Eclipse locked
Bezier paths in the drawables, obsidian/citrine palette tokens, no WebView, no hardcoded secrets/CDN,
no keystore files, backup rules covering every domain, and JS mirrors of the BLAKE3/digest/bech32m
vectors, X-LEC thresholds and the bidi sanitizer. Also covers the live MASP v2 wallet vectors
(`zu21…` / `zuot1…`), the payout address field, reconnect-existing-deployment rules, the
role-scoped monitor dashboard fields, screenshots-allowed / no-lock policy and edge-to-edge
insets. Current: **624/624 checks PASS**.

## Cloud-LEC Phase 7 — One-Tap Deploy (Wave 2B)

`Cloud-LEC One-Tap Deploy` deploys the bundled Cloud-LEC Worker(s) to the user's own dedicated
Cloudflare account (and optionally Supabase archive) directly from the phone:

* **Flow (`core/cloud/OnboardingStateMachine.kt`)**: RoleSelect → RiskWarning (mandatory FA+EN
  warning incl. “از اکانت اصلی خود استفاده نکنید / Do NOT use your primary account” and the ToS
  sentence; entering TokenEntry without pressing `Agree` is hard-blocked) → TokenEntry (Scoped★
  default, Full-Access double confirm) → [ArchiveStage] → [Supabase token] → LiveDeployWizard
  (7 idempotent steps, Resume/Retry) → LiveMonitorDashboard (token-free).
* **Credentials**: tokens are verified first, encrypted with AES-256-GCM in Android Keystore
  (`lemonz_cloud_secrets_v1`, StrongBox→TEE) with AAD `cloud-cred-v1|provider|accountId`, stored
  as ciphertext under `noBackupFilesDir/cloud-creds/`, and every temporary `CharArray`/`ByteArray`
  is zeroized in `finally`. `Wipe deploy token` deletes ciphertext instantly (monitor keeps
  working); `Revoke & Wipe` also deletes the Keystore alias.
* **Transport**: strict HTTPS only, host allowlist `api.cloudflare.com`, `api.supabase.com`,
  `*.workers.dev`, **no redirects** (3xx → `E-0706`), `Authorization`/`Cookie` headers stripped,
  error messages redacted (`Bearer`, `sbp_*`, `cf_*`, secret pairs).
* **Secrets**: `NODE_KEY`, `MINER_SECRET_SEED` and `SUPABASE_SERVICE_ROLE_KEY` travel only through
  `PATCH …/secrets-bulk` as `secret_text`; metadata is guarded against secret bindings and raw
  `zu…` payout addresses (only `PAYOUT_ADDR_HASH`/`MINER_PK` hashes are uploaded).
* **Gates**: `lec_storage_contract_check()` must return `ok=true` for every row (`E-0702`) before
  the monitor; health/status pins (`genesis_hash`, `pvk_sha256`, `circuit_version`) must match
  (`E-0703`, fail-closed); bundle files are SHA-256 verified (`E-0705`, non-retryable).
* **Assets**: `app/src/main/assets/one-tap/{manifest.json,node/worker.mjs,node/gate.wasm,node/gate_v2.wasm,node/gate_v3.wasm,miner/worker.mjs}`
  are built deterministically from `apps/cloud/` by `node tools/build_one_tap_assets.mjs`, which also
  keeps `BuildConfig.ONE_TAP_BUNDLE_SHA256` in sync with the manifest SHA-256. The node manifest
  binds `SHIELDED_ONLY_HEIGHT=30` (Shielded-Only cutover, same as the live edge); a miner-only
  deploy defaults `PEERS_REGISTRY_URL` to `https://lec-edge.lemonz-chain.workers.dev/v1/peers`
  so the miner has signed PeerCards; an idempotent rerun that hits Cloudflare 412/10079 retries the
  upload once without `migrations`.

### Notes (Phase 17A audit)

* The app lands on the **Cloud (One-Tap)** tab. The legacy Dashboard/Leases/Payouts tabs speak the
  Rust `lec-pool` coordinator API (`/v1/pool/*`); the default `lec-edge` Worker does not host
  those routes (live probe → 404 `E-0404`), so those tabs fail closed with a clear notice until a
  `lec-pool` gateway is configured. Nothing token-shaped is ever sent to a non-allowlisted host.
* `CloudViewModel` stops polling in `onScreenPaused()` and resumes explicitly when the Cloud tab
  is re-composed while the Activity is already RESUMED; while offline it keeps the last snapshot
  and retries every 15 s with a single banner instead of error spam.
* `NEON_MANUAL` archive selection is rejected fail-closed (`archive_neon_manual_unavailable`) — the
  wizard has no DATABASE_URL input, so the option is shown as "coming soon" rather than faking it.

### Phase 19 — payout address field, reconnect, role-scoped dashboard, no lock

* **E-0401 payout dead-end fixed**: the One-Tap wizard now has a `Miner payout address`
  field (RoleSelect, ArchiveStage and DeployWizard) with `PayoutAddressRules.sanitize`,
  encrypted persistence (`payoutStore.savePayoutAddress`) and live validation against the
  live **MASP v2/v3 wallet codec** (`zu21…` / `zuot1…`, testnet network byte `0x54`).
  `ShieldedAddressValidator` accepts both the live v2 codec and the legacy v1 TLV; any
  `tu…` still returns `E-0401`.
* **Reconnect existing deployment** (`ReconnectRules`): from the first screen a user can
  paste `https://<name>.workers.dev` node and/or miner origins (https-only allowlist), the
  role is derived (`NODE` / `MINER` / `BOTH`), URLs are stored in `pins.nodeUrl` /
  `pins.minerUrl`, and the token-free `LiveMonitorDashboard` opens immediately — no API
  token, no redeploy. The dashboard has `تغییر/تنظیم مجدد / Switch deployment`.
* **Role-scoped real dashboard**: `MINER` shows only real miner `/status` fields (masked
  payout, mode/cron/alarm boost, hashes/CPU budget, seeds/payout flags, registry
  `registry_ok` / `card_source` / valid/expired/invalid peer cards, probe, timestamps) and
  polling; `NODE` shows only real `/v1/status` + `/v1/shielded/status` fields (height,
  finality, peers, storage, sync, watchdog, solo/load quota, `shielded_only_active`,
  `masp_v3_enabled`, `masp_asset_count`, `masp_pending_count`, `shielded_note_tree_size`,
  `total_shielded_lec_lem`, transaction counters); `BOTH` shows both. Missing fields render
  `—` — never invented values.
* **No background lock / no screenshot mask (#13076)**; edge-to-edge with dark system bars
  and status/nav/IME insets (`SystemBarStyle.dark`, `statusBarsPadding`,
  `navigationBarsPadding`, `imePadding`, `safeDrawing`).
