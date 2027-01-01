# Release Signing & Publishing Checklist

How to turn a green CI build into a signed, publishable Lemonz Chain release.
**No keystore, password, private key, certificate or SPKI pin is committed to the repository.**
Until the owner provisions the real values below, the release gates stay **fail-closed**:

| Gate / value | Current state | Effect while unprovisioned |
|---|---|---|
| `BOOTSTRAP_SPKI_PINS` (build-time: `-Plec.bootstrapSpkiPins` / `LEC_BOOTSTRAP_SPKI_PINS`) | unset (empty) | Android app fails closed (`E-0510`); `verify_release_gate.mjs` FAILS tag builds |
| `network_security_config.xml` | system trust only, no pins (Wave 5) | `verify_release_gate.mjs` requires no user CA / no cleartext / no fake pins |
| Android upload keystore | not in repo | Only a debug-signed APK is produced |
| Windows Authenticode certificate | none | Windows `.exe` files are unsigned |
| Linux GPG / minisign key | none | Linux tarball + `SHA256SUMS.txt` are unsigned |
| `MINER_PAYOUT_ADDRESS` (`apps/cloud/wrangler.miner*.toml`) | `"cloud-miner"` placeholder | Cloud-mined blocks credit an unclaimable placeholder hash |

> `.github/workflows/release.yml` on disk contains the tag-only APK hardening, the
> real-secret scanner and the `github-release` job. Pushing edits to workflow files
> requires a token with the `workflow` scope (the current GitHub App lacks it) — apply
> the file through GitHub UI or a token that has it before relying on the tag flow.

---

## 1. Android

### 1.1 Real SPKI pins (required — release gate is fail-closed)

1. Compute the pin of the live edge host (read-only; prints base64 + hex):

   ```bash
   scripts/release/fetch_spki_pin.sh lec-edge.lemonz-chain.workers.dev
   ```

   Repeat for any additional host you pin (e.g. a pool/relay host). A rotation/backup
   pin is recommended; `verify_release_gate.mjs` requires **at least 2** real pins.

2. `network_security_config.xml` needs **no** `<pin>` edits: Wave 5 removed the fake
   `gw1.pool.lemonz.example` domain-config. The file must stay system-trust-only with
   `cleartextTrafficPermitted="false"`, no `<certificates src="user"/>` and no
   `debug-overrides` (the runtime SPKI pinning happens inside `PinnedTlsTransport` from
   the signed `/v1/pool/pins` manifest + the bootstrap pins below).

3. Supply the **lowercase hex** value(s), comma-separated, **at build time only** — no
   gradle edit is needed (pins are never committed):

   ```bash
   # Gradle property (or put `lec.bootstrapSpkiPins=...` in ~/.gradle/gradle.properties)
   ./gradlew :app:assembleRelease -Plec.bootstrapSpkiPins=<hex1>,<hex2>
   # or environment variable (also what CI reads from vars/secrets.LEC_BOOTSTRAP_SPKI_PINS)
   LEC_BOOTSTRAP_SPKI_PINS=<hex1>,<hex2> ./gradlew :app:assembleRelease
   ```

   `build.gradle.kts` validates every value strictly (`^[0-9a-f]{64}$`, duplicates
   collapsed) and fails the build on a malformed pin; empty leaves the safe fail-closed
   `E-0510` debug default. At least 2 pins (current leaf + backup intermediate) are
   required by the release gate.

4. Verify the gate passes locally (run from `apps/android-cloud-miner`):

   ```bash
   LEC_BOOTSTRAP_SPKI_PINS=<hex1>,<hex2> node tools/verify_release_gate.mjs   # must print: PASS
   node tools/verify_static.mjs         # must print: PASS
   ```

   On `refs/tags/v*` pushes the `android-apk` job runs `verify_release_gate.mjs`
   before building and blocks the release if the pins are missing or malformed.

> **Rotation warning.** `lec-edge.lemonz-chain.workers.dev` currently terminates TLS on
> Cloudflare with a Let's Encrypt leaf certificate that rotates roughly every 90 days.
> Pinning only the leaf SPKI will break connections at the next renewal — pin a backup /
> intermediate-CA SPKI alongside it and re-run `fetch_spki_pin.sh` before every tag.
> Snapshot observed on 2026-12-31 (not provisioned — re-fetch before use):
> - leaf `CN=lemonz-chain.workers.dev` (expires 2027-03-31):
>   base64 `mZnqlJLOwnP7yIaogmBn+HWdkoLHBQ5cct3BVpdfNpA=` /
>   hex `9999ea9492cec273fbc886a8826067f8759d9282c7050e5c72ddc156975f3690`
> - issuer `C=US, O=Let's Encrypt, CN=YE1` (expires 2028-09-02):
>   base64 `brzvtCELCIZUo4sD/qPX0ccRtPsd3DY6RfmxpOU9oB4=` /
>   hex `6ebcefb4210b088654a38b03fea3d7d1c711b4fb1ddc363a45f9b1a4e53da01e`

### 1.2 Android upload keystore (owner-generated; never committed)

```bash
keytool -genkeypair -v -keystore lec-upload.jks -alias lec -keyalg RSA -keysize 4096 -validity 10000
base64 -w0 lec-upload.jks > lec-upload.jks.b64     # macOS: base64 -i lec-upload.jks -o lec-upload.jks.b64
```

Add these GitHub repository secrets (Settings → Secrets and variables → Actions):

| Secret | Meaning |
|---|---|
| `LEC_ANDROID_KEYSTORE_BASE64` | base64 of `lec-upload.jks` |
| `LEC_ANDROID_KEYSTORE_PASSWORD` | keystore password |
| `LEC_ANDROID_KEY_ALIAS` | key alias (e.g. `lec`) |
| `LEC_ANDROID_KEY_PASSWORD` | key password |

`app/build.gradle.kts` enables `signingConfigs.release` **only when all four**
`LEC_ANDROID_KEYSTORE_PATH`, `LEC_ANDROID_KEYSTORE_PASSWORD`, `LEC_ANDROID_KEY_ALIAS`,
`LEC_ANDROID_KEY_PASSWORD` environment variables are non-empty. The CI workflow decodes
`LEC_ANDROID_KEYSTORE_BASE64` to `$RUNNER_TEMP/lec-release.keystore` and sets
`LEC_ANDROID_KEYSTORE_PATH` for that step. Without the secrets, CI falls back to the
debug-signed APK and `apk-signing.txt` records `signed=debug-signed`; the release build
stays unsigned — there are zero hardcoded secrets or fallback passwords.

For a local signed build:

```bash
export LEC_ANDROID_KEYSTORE_PATH=/secure/path/lec-upload.jks
export LEC_ANDROID_KEYSTORE_PASSWORD=... LEC_ANDROID_KEY_ALIAS=lec LEC_ANDROID_KEY_PASSWORD=...
cd apps/android-cloud-miner && gradle :app:assembleRelease
```

Record the certificate fingerprint (`keytool -list -v -keystore lec-upload.jks`) and
back up the keystore + passwords offline. If the app is published on Play, enroll Play
App Signing and keep this upload keystore for every future upload. Losing it means you
cannot update the listing under the same signing identity.

---

## 2. Windows Authenticode

Owner steps (not wired into `release.yml` yet — the workflow carries a comment):

1. Obtain a code-signing certificate (`.pfx`) from a CA; store as secrets
   `WINDOWS_CERT_PFX_BASE64` and `WINDOWS_CERT_PASSWORD`.
2. On the Windows runner, sign all four binaries (`lemonzd.exe`, `lemonz-miner.exe`,
   `lec-indexer.exe`, `lec-pool.exe`) before zipping:

   ```powershell
   signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
     /f cert.pfx /p "$env:WINDOWS_CERT_PASSWORD" lemonzd.exe lemonz-miner.exe lec-indexer.exe lec-pool.exe
   signtool verify /pa /all lemonzd.exe lemonz-miner.exe lec-indexer.exe lec-pool.exe
   ```

   (Cross-signing alternatives: `osslsigncode sign ...`.)

---

## 3. Linux GPG / minisign

Owner steps (not wired into `release.yml` yet — the workflow carries a comment):

```bash
gpg --full-generate-key                       # offline master key; publish public key
gpg --armor --export <KEY_ID> > lemonz-release-signing.asc   # commit to docs/keys/ or publish
gpg --armor --detach-sign --output SHA256SUMS.txt.asc SHA256SUMS.txt
```

Store `GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, `GPG_KEY_ID` as repository secrets. Users
verify a downloaded release with:

```bash
sha256sum -c SHA256SUMS.txt
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

`minisign -Sm SHA256SUMS.txt` is an acceptable lighter alternative; publish its public key.

---

## 4. `MINER_PAYOUT_ADDRESS`

- `apps/cloud/wrangler.miner.toml` and `apps/cloud/wrangler.miner-boost.toml` currently
  ship `MINER_PAYOUT_ADDRESS = "cloud-miner"`, a placeholder. Change it to a real owner
  `zu…` unified address (and redeploy the worker) before treating cloud-mined blocks as
  payable; blocks mined with the placeholder credit a hash nobody can spend.
- Never bake a payout address, seed or key into desktop/Android binaries, keystores or
  the repository. End users supply their own `zu…` payout address at runtime; the Android
  app validates it (`ShieldedAddressValidator`, `E-0401` fail-closed).

---

## 5. GitHub Release tag flow

1. Confirm `main` is green: `rust-linux`, `rust-windows`, `web-tests`, `android-apk`
   (the `rust-linux` Equihash nonce-budget flakes and the APK secret-scan false positives
   are fixed in this phase).
2. Apply `.github/workflows/release.yml` with a token that has the `workflow` scope
   (or paste it in GitHub UI) and confirm the `android-apk` job passes on `main`.
3. Provision the owner secrets you have (at minimum the four `LEC_ANDROID_KEYSTORE_*`
   and the real SPKI pins) and commit the pin change.
4. Tag with a signed tag (or create the release/tag in GitHub UI):

   ```bash
   git tag -s v0.1.0-testnet -m "Lemonz Chain testnet v0.1.0"
   git push origin v0.1.0-testnet
   ```

5. The tag push runs every build job; the `android-apk` job additionally runs
   `verify_release_gate.mjs` (blocks the release while placeholders remain). Only after
   `rust-linux`, `rust-windows`, `web-tests` and `android-apk` all succeed does the
   `github-release` job run: it downloads all artifacts, writes `SHA256SUMS.txt`, and
   publishes them via `softprops/action-gh-release`.
6. Download the release assets and verify:

   ```bash
   sha256sum -c SHA256SUMS.txt
   gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt        # once GPG signing is wired
   cat apk-signing.txt                                   # must say release keystore
   apksigner verify --print-certs lemonz-cloud-miner-android.apk
   ```

7. Never move or re-tag a published version — cut a new version tag instead.
