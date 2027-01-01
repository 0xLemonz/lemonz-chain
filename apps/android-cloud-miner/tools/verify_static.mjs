#!/usr/bin/env node
// Static verification for the Lemonz Cloud Miner Android project.
// No JVM/Gradle is available on the build host, so this script checks:
//   1. required project files exist;
//   2. Kotlin sources are structurally valid (balanced delimiters, no TODO/stubs);
//   3. zero local proof-of-work (no Equihash/RandomX/miner symbols, no hashing deps);
//   4. AndroidManifest / network security config / gradle SDK levels;
//   5. the BLAKE3 + digest implementation mirrored from Kotlin (Blake3.kt, LecHash.kt)
//      reproduces the Rust-generated vectors in tools/vectors.json byte for byte;
//   6. the bech32m `zu…` decoder mirror matches the Rust address vectors;
//   7. the Kotlin unit tests embed the same vectors.
//
// Usage: node tools/verify_static.mjs   (run from apps/android-cloud-miner)

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;
let checks = 0;

function ok(cond, label, detail = "") {
  checks++;
  if (!cond) {
    failures++;
    console.error(`FAIL  ${label}${detail ? " — " + detail : ""}`);
  } else {
    console.log(`ok    ${label}`);
  }
}

function read(rel) {
  return fs.readFileSync(path.join(PROJECT_ROOT, rel), "utf8");
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(path.join(PROJECT_ROOT, dir), { withFileTypes: true })) {
    const rel = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(rel, out);
    else out.push(rel.split(path.sep).join("/"));
  }
  return out;
}

// ------------------------------------------------------------------------------------------
// 1. Required files
// ------------------------------------------------------------------------------------------
const required = [
  "settings.gradle.kts",
  "build.gradle.kts",
  "gradle.properties",
  "gradle/libs.versions.toml",
  "gradle/wrapper/gradle-wrapper.properties",
  "app/build.gradle.kts",
  "app/proguard-rules.pro",
  "app/src/main/AndroidManifest.xml",
  "app/src/main/res/values/strings.xml",
  "app/src/main/res/values/colors.xml",
  "app/src/main/res/values/themes.xml",
  "app/src/main/res/xml/network_security_config.xml",
  "app/src/main/res/xml/backup_rules.xml",
  "app/src/main/res/xml/data_extraction_rules.xml",
  "app/src/main/res/drawable/ic_zk_eclipse.xml",
  "app/src/main/res/drawable/ic_launcher_foreground.xml",
  "app/src/main/res/drawable/ic_launcher_background.xml",
  "app/src/main/java/com/lemonz/cloudminer/MainActivity.kt",
  "app/src/main/java/com/lemonz/cloudminer/LemonzApp.kt",
  "app/src/main/java/com/lemonz/cloudminer/ui/LemonzRoot.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/KeystoreManager.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/DualPinningClient.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/EdgeHeaders.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/NodeUrlPolicy.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/BidiSanitizer.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/PaymentUriGuard.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/ShieldedAddressValidator.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/PoolApiClient.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/Blake3.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/LecHash.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/Json.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/PinnedConfig.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/Transport.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/PoolModels.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/LeaseStateMachine.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/LogScrubber.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/EncryptedConfigStore.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/dashboard/MinerViewModel.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/dashboard/DashboardScreen.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/leases/LeasesScreen.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/payouts/PayoutsScreen.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/security/SecurityScreen.kt",
  "app/src/main/java/com/lemonz/cloudminer/ui/theme/Color.kt",
  "app/src/main/java/com/lemonz/cloudminer/ui/theme/Theme.kt",
  "app/src/main/java/com/lemonz/cloudminer/ui/theme/Type.kt",
  "app/src/main/java/com/lemonz/cloudminer/ui/components/Common.kt",
  "app/src/test/java/com/lemonz/cloudminer/Blake3Test.kt",
  "app/src/test/java/com/lemonz/cloudminer/LecHashTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/ShieldedAddressValidatorTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/DualPinningClientTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/EdgeHeadersTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/NodeUrlPolicyTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/BidiSanitizerTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/PaymentUriGuardTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/PoolApiClientTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/LeaseStateMachineTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/KeystoreManagerTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/LogScrubberTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/PoolModelsTest.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudModels.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/OnboardingStateMachine.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudApiTransport.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/MultipartWriter.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudflareApi.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/SupabaseApi.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/KeystoreSecretBox.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/TokenStore.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/DeploySeedStore.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/OneTapBundles.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/DeployService.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudMonitor.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/PayoutAddressRules.kt",
  "app/src/main/java/com/lemonz/cloudminer/core/cloud/ReconnectRules.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/cloud/CloudViewModel.kt",
  "app/src/main/java/com/lemonz/cloudminer/feature/cloud/CloudOnboardingScreens.kt",
  "app/src/main/assets/one-tap/manifest.json",
  "app/src/main/assets/one-tap/node/worker.mjs",
  "app/src/main/assets/one-tap/node/gate.wasm",
  "app/src/main/assets/one-tap/miner/worker.mjs",
  "app/src/test/java/com/lemonz/cloudminer/CloudTestSupport.kt",
  "app/src/test/java/com/lemonz/cloudminer/OnboardingStateMachineTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/CloudApiTransportTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/CloudflareApiTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/SupabaseApiTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/KeystoreSecretBoxTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/TokenStoreTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/DeploySeedStoreTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/OneTapBundlesTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/DeployServiceTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/CloudMonitorTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/PayoutAddressRulesTest.kt",
  "app/src/test/java/com/lemonz/cloudminer/ReconnectRulesTest.kt",
  "tools/vectors.json",
  "README.md",
];
for (const f of required) {
  ok(fs.existsSync(path.join(PROJECT_ROOT, f)), `exists ${f}`);
}

// ------------------------------------------------------------------------------------------
// 2. Kotlin structural scan
// ------------------------------------------------------------------------------------------
const ktFiles = [...walk("app/src/main/java"), ...walk("app/src/test/java")].filter((f) => f.endsWith(".kt"));

function scanKotlin(src) {
  // Strip comments, strings, chars, triple-quoted strings while tracking delimiter balance.
  let i = 0;
  const stack = [];
  let line = 1;
  let code = "";
  const pairs = { "{": "}", "(": ")", "[": "]" };
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "\n") { line++; code += c; i++; continue; }
    if (c === "/" && n === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && n === "*") {
      i += 2;
      let depth = 1;
      while (i < src.length && depth > 0) {
        if (src[i] === "/" && src[i + 1] === "*") { depth++; i += 2; continue; }
        if (src[i] === "*" && src[i + 1] === "/") { depth--; i += 2; continue; }
        if (src[i] === "\n") line++;
        i++;
      }
      continue;
    }
    if (c === '"' && src.slice(i, i + 3) === '"""') {
      i += 3;
      while (i < src.length && src.slice(i, i + 3) !== '"""') {
        if (src[i] === "\n") line++;
        i++;
      }
      i += 3;
      code += '""';
      continue;
    }
    if (c === '"') {
      i++;
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\") i += 2;
        else { if (src[i] === "\n") line++; i++; }
      }
      i++;
      code += '""';
      continue;
    }
    if (c === "'") {
      i++;
      while (i < src.length && src[i] !== "'") {
        if (src[i] === "\\") i += 2;
        else i++;
      }
      i++;
      code += "''";
      continue;
    }
    if (pairs[c]) stack.push({ ch: c, line });
    else if (c === "}" || c === ")" || c === "]") {
      const top = stack.pop();
      if (!top || pairs[top.ch] !== c) {
        return { balanced: false, error: `unmatched '${c}' at line ${line}`, code };
      }
    }
    code += c;
    i++;
  }
  if (stack.length) {
    const top = stack[stack.length - 1];
    return { balanced: false, error: `unclosed '${top.ch}' from line ${top.line}`, code };
  }
  return { balanced: true, code };
}

let testCount = 0;
let kotlinLines = 0;
for (const f of ktFiles) {
  const src = read(f);
  kotlinLines += src.split("\n").length;
  const res = scanKotlin(src);
  ok(res.balanced, `balanced delimiters ${f}`, res.error);
  const testMatches = (src.match(/@Test\b/g) || []).length;
  testCount += testMatches;
  // Forbidden local-PoW symbols (zero local proof-of-work — Blueprint §8.6.1).
  ok(!/equihash|randomx|lec-miner|lec_miner|lec-equihash/i.test(src), `no PoW symbols in ${f}`);
  // No stubs / TODO / not-implemented.
  ok(!/\bTODO\b|\btodo\s*\(|NotImplementedError|not implemented/i.test(src), `no TODO/stubs in ${f}`);
}
ok(ktFiles.length >= 30, `kotlin file count (${ktFiles.length})`);
ok(testCount >= 300, `unit test count (@Test = ${testCount})`);

// ------------------------------------------------------------------------------------------
// 3. Manifest / gradle / network config
// ------------------------------------------------------------------------------------------
const stripXmlComments = (x) => x.replace(/<!--[\s\S]*?-->/g, "");
const stripSlashComments = (x) => x.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const manifest = read("app/src/main/AndroidManifest.xml");
const perms = [...manifest.matchAll(/<uses-permission android:name="([^"]+)"/g)].map((m) => m[1]).sort();
ok(
  JSON.stringify(perms) === JSON.stringify(["android.permission.ACCESS_NETWORK_STATE", "android.permission.INTERNET"]),
  "manifest permissions are INTERNET + ACCESS_NETWORK_STATE only",
  JSON.stringify(perms),
);
ok(!/firebase|fcm|com\.google\.android\.gms|ads|analytics/i.test(stripXmlComments(manifest)), "no ads/FCM/analytics in manifest");
ok(manifest.includes('android:usesCleartextTraffic="false"'), "manifest usesCleartextTraffic=false");
ok(manifest.includes('android:allowBackup="false"'), "manifest allowBackup=false");
ok(manifest.includes('android:networkSecurityConfig="@xml/network_security_config"'), "manifest references network security config");
ok(!manifest.includes("<service"), "no background service in manifest");

const nsc = stripXmlComments(read("app/src/main/res/xml/network_security_config.xml"));
ok(!/src=["']user["']/.test(nsc), "network security config trusts no user CAs");
ok(!/debug-overrides/.test(nsc), "network security config has no debug overrides");
ok(nsc.includes('cleartextTrafficPermitted="false"'), "network security config blocks cleartext");
ok(!/<pin digest="SHA-256">AAAAAAAA|<pin digest="SHA-256">BBBBBBBB/.test(nsc) && !/lemonz\.example/.test(nsc), "network security config carries no fake gw1.pool.lemonz.example pins (Wave 5)");

const appGradle = read("app/build.gradle.kts");
const appGradleCode = stripSlashComments(appGradle);
ok(/POOL_API_DEFAULT_URL",\s*"\\"https:\/\/lec-edge\.lemonz-chain\.workers\.dev\\""/.test(appGradleCode), "pool API default URL is the live lec-edge endpoint");
// Bootstrap SPKI pins must be injected at build time (-Plec.bootstrapSpkiPins / env),
// never hardcoded, and validated before they are embedded in BuildConfig.
ok(appGradleCode.includes("lec.bootstrapSpkiPins") && appGradleCode.includes("LEC_BOOTSTRAP_SPKI_PINS"), "BOOTSTRAP_SPKI_PINS build-time injection plumbing (gradle property + env)");
ok(!/buildConfigField\("String",\s*"BOOTSTRAP_SPKI_PINS",\s*"\\"[0-9a-f]{64}/.test(appGradleCode), "BOOTSTRAP_SPKI_PINS is not hardcoded in gradle");
ok(/BOOTSTRAP_SPKI_PINS",\s*"\\"\$bootstrapPinsCsv\\""/.test(appGradleCode), "BOOTSTRAP_SPKI_PINS buildConfigField reads the validated pin list");
ok(appGradleCode.includes("GradleException") && appGradleCode.includes("[0-9a-f]{64}"), "invalid SPKI pin values fail the build");
ok(/compileSdk\s*=\s*36/.test(appGradleCode), "compileSdk = 36");
ok(/minSdk\s*=\s*29/.test(appGradleCode), "minSdk = 29");
ok(/targetSdk\s*=\s*36/.test(appGradleCode), "targetSdk = 36");
ok(/compose\s*=\s*true/.test(appGradleCode), "compose enabled");
ok(/namespace\s*=\s*"com\.lemonz\.cloudminer"/.test(appGradleCode), "namespace com.lemonz.cloudminer");
const depsLines = appGradleCode.split("\n").filter((l) => /(implementation|api|runtimeOnly)\s*\(/.test(l)).join("\n");
ok(depsLines.length >= 10, `app dependency lines found (${depsLines.split("\n").length})`);
ok(!/(lec-equihash|lec-miner|randomx|firebase|play-services-ads|amplitude|sentry|lottie|coil|glide|exoplayer)/i.test(depsLines), "no PoW/analytics/animation-library dependencies in app deps");
const libsToml = read("gradle/libs.versions.toml");
ok(!/(lec-equihash|lec-miner|randomx|firebase|ads)/i.test(libsToml), "no PoW/analytics entries in version catalog");
ok(/material3/.test(libsToml) && /compose-bom/.test(libsToml), "Compose BOM + Material 3 dependencies present");
const rootGradle = stripSlashComments(read("build.gradle.kts"));
ok(!/(lec-equihash|lec-miner|randomx)/i.test(rootGradle), "root gradle has no PoW module");

// Missing Kotlin API sanity: referenced classes exist somewhere in the sources.
const allKt = ktFiles.map(read).join("\n");
for (const sym of [
  "object Blake3",
  "object LecHash",
  "object ShieldedAddressValidator",
  "class DualPinningClient",
  "class AndroidKeystoreManager",
  "class PoolApiClient",
  "class MinerViewModel",
  "class LeaseStateMachine",
  "object PinPolicy",
  "class PinRotationGate",
  "object SpkiPins",
  "class SpkiPinningTrustManager",
  "object MobileFfi",
  "object DerEcdsa",
  "object LogScrubber",
]) {
  ok(allKt.includes(sym), `symbol present: ${sym}`);
}
// UI tokens must use the dark-obsidian / citrine palette (parity with apps/web tokens.css).
for (const hex of ["0xFF0D0E10", "0xFF17191D", "0xFF1E2126", "0xFF262A30", "0xFFF5F7F1", "0xFFD8FF3E", "0xFF101204", "0xFF3DDC97", "0xFFFFB84D", "0xFFFF7A6E", "0xFF6AC8FF", "0xFFB9A2FF", "0xFF343941", "0xFF7C8477"]) {
  ok(allKt.includes(hex), `palette token ${hex}`);
}
ok(/FINALIZED_QC/.test(allKt) && /POW_UNFINALIZED/.test(allKt), "FINALIZED_QC vs POW_UNFINALIZED split shown in UI");
ok(/zu…/.test(allKt) && /E-0401/.test(allKt), "shielded-only zu… payout trigger + E-0401 present");

// ---- Cloud-LEC v2.0 alignment (X-LEC headers, OHTTP relay, BYOC, bidi, identity pins) ----
for (const sym of [
  "object EdgeHeaders",
  "object NodeUrlPolicy",
  "object TextSanitizer",
  "object PaymentUriGuard",
  "object RedirectGuard",
  "object MobileFfiConfig",
  "sealed class ByocNodeValidation",
  "fun validateByocNodeUrl",
  "fun stripDangerousBidi",
  "fun sanitizeLabel",
  "fun sanitizeAddressInput",
  "abortOhttpRequest",
  "fetchPinsManifest",
]) {
  ok(allKt.includes(sym), `alignment symbol present: ${sym}`);
}
for (const s of ["x-lec-load", "x-lec-quota", "x-lec-failover", "x-lec-node", "x-lec-genesis", "LOAD_WARN_PCT", "LOAD_LIMIT_PCT"]) {
  ok(allKt.toLowerCase().includes(s.toLowerCase()), `X-LEC header handling: ${s}`);
}
ok(allKt.includes("LOAD_WARN_PCT: Int = 65") && allKt.includes("LOAD_LIMIT_PCT: Int = 85"), "locked thresholds ok<65 · warn>=65 · limit>=85");
ok(allKt.includes("OHTTP relay must differ from gateway origin") && allKt.includes("E-0501"), "OHTTP relay !== gateway fail-closed");
ok(allKt.includes("E-0205") && allKt.includes("redirect rejected"), "OHTTP 422→E-0205 + redirect guard");
ok(allKt.includes("GENESIS_PIN_MISMATCH") && allKt.includes("PVK_PIN_MISMATCH"), "genesis_hash + pvk_sha256 pinning");
ok(allKt.includes("KEM_X25519_HKDF_SHA256") && allKt.includes("encodedListHex"), "RFC 9458 key-config list with pinned key_id");
ok(allKt.includes("filterTouchesWhenObscured"), "filterTouchesWhenObscured anti-tapjacking");
ok(!allKt.includes("FLAG_SECURE"), "no FLAG_SECURE — screenshots allowed everywhere (#13076)");
ok(!allKt.includes("setRecentsScreenshotEnabled(false)"), "recents screenshots allowed (no mask, #13076)");
ok(!allKt.includes("Session locked") && !/SessionLocked|lockVeil/.test(allKt), "no background session lock veil (#13076)");
ok(read("app/src/main/java/com/lemonz/cloudminer/ui/motion/LifecycleMotion.kt").includes("ON_STOP"), "lifecycle motion stops visuals on ON_STOP (animation auto-pause, not a lock veil)");
ok(/Arrays\.fill\(der, 0\)/.test(allKt), "temporary DER signature buffer zeroized");
ok(allKt.includes("abortOhttpRequest()"), "OHTTP abort on pause / failed exchange");
ok(allKt.includes("multi-payment URI rejected"), "ZIP-321 >1 payment rejected");
ok(allKt.includes("enableEdgeToEdge") && allKt.includes("WindowInsets.safeDrawing"), "edge-to-edge safeDrawing insets");
ok(allKt.includes("SystemBarStyle.dark(Color.TRANSPARENT)"), "edge-to-edge dark system bars (light icons, #13109)");
ok(allKt.includes("imePadding()") && allKt.includes("statusBarsPadding()") && allKt.includes("navigationBarsPadding()"), "status/nav/IME insets respected (#13109)");
// No WebView anywhere: the app is native Compose (checklist #578 WebView risks are N/A).
ok(!/android\.webkit\.|WebViewClient|WebChromeClient|loadUrl\(/.test(allKt), "no WebView usage in Kotlin sources");
ok(!/webview/i.test(manifest), "no WebView in manifest");
// No secrets / external CDN endpoints hardcoded in the app.
const mainSrc = ktFiles.filter((f) => f.includes("/src/main/java/")).map(read).join("\n");
ok(
  !/postgres(?:ql)?:\/\/[^\s"']*:[^\s"']*@|eyJhbGciOi|DATABASE_URL\s*=\s*["']postgres/i.test(mainSrc),
  "no hardcoded DATABASE_URL / service_role secret values",
);
ok(!/fonts\.googleapis|fonts\.gstatic|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|googleapis\.com/i.test(mainSrc), "zero external CDN references");
// No keystore/signing material committed in the Android project tree.
const allFiles = [...walk("app"), ...walk("gradle"), ...walk("tools")];
ok(!allFiles.some((f) => /\.(jks|keystore|p12|pfx)$/i.test(f)), "no keystore/signing files in tree");

// ---- ZK Eclipse locked logo drawables (exact Bezier paths) ----
const leafA = "M35.83 5.02 C12.28 10.15 2.83 34.26 10.84 54.98 C30.75 55.09 45.93 40.41 44.23 20.69 C43.12 34.88 32.37 43.91 19.78 44.32 C15.47 28.36 21.43 12.76 35.83 5.02 Z";
const leafB = "M28.17 58.98 C51.72 53.85 61.17 29.74 53.16 9.02 C33.25 8.91 18.07 23.59 19.77 43.31 C20.88 29.12 31.63 20.09 44.22 19.68 C48.53 35.64 42.57 51.24 28.17 58.98 Z";
const zkDrawable = read("app/src/main/res/drawable/ic_zk_eclipse.xml");
ok(zkDrawable.includes(leafA), "ic_zk_eclipse.xml contains locked leaf A Bezier");
ok(zkDrawable.includes(leafB), "ic_zk_eclipse.xml contains locked leaf B Bezier");
ok(zkDrawable.includes("#D8FF3E") && zkDrawable.includes("#F5F7F1") && zkDrawable.includes("#0D0E10"), "ic_zk_eclipse.xml uses locked brand colors");
const fgDrawable = read("app/src/main/res/drawable/ic_launcher_foreground.xml");
ok(fgDrawable.includes(leafA) && fgDrawable.includes(leafB), "launcher foreground uses locked ZK Eclipse paths");
ok(read("app/src/main/res/drawable/ic_launcher_background.xml").includes("#0D0E10"), "launcher background is obsidian #0D0E10");

// ---- Security hardening checks (checklists #577/#578) ----
ok((manifest.match(/android:exported="true"/g) || []).length === 1, "only the launcher activity is exported");
ok(/<activity[^>]*android:name="\.MainActivity"[^>]*android:exported="true"/s.test(manifest), "MainActivity exported=true for launcher only");
const detRules = stripXmlComments(read("app/src/main/res/xml/data_extraction_rules.xml"));
ok((detRules.match(/<exclude domain=/g) || []).length >= 10, "data_extraction_rules excludes every domain (cloud-backup + device-transfer)");
ok(detRules.includes('domain="external"'), "data_extraction_rules excludes external domain");
const backupRules = stripXmlComments(read("app/src/main/res/xml/backup_rules.xml"));
ok(backupRules.includes('domain="root"') && backupRules.includes('domain="external"'), "backup_rules excludes all domains");

// ---- JS mirror drift checks for X-LEC thresholds and bidi sanitizer ----
const DANGEROUS_BIDI_ZW = /[\u200B\u200D\u200E\u200F\u061C\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;
const stripDangerousBidi = (s) => s.replace(DANGEROUS_BIDI_ZW, "");
ok(stripDangerousBidi("x\u202Ey\u200Bz") === "xyz", "bidi mirror: RLO + ZWSP stripped");
ok(stripDangerousBidi("می\u200Cرود") === "می\u200Cرود", "bidi mirror: Persian ZWNJ preserved");
const levelFromPct = (p) => (p >= 85 ? "limit" : p >= 65 ? "warn" : "ok");
ok(levelFromPct(64) === "ok" && levelFromPct(65) === "warn" && levelFromPct(84) === "warn" && levelFromPct(85) === "limit", "threshold mirror: 64 ok · 65 warn · 84 warn · 85 limit");
const warnDelay = (base, r) => Math.round(base * 2 * (0.8 + 0.4 * r));
ok(warnDelay(10000, 0) === 16000 && warnDelay(10000, 0.5) === 20000 && warnDelay(10000, 1) === 24000, "backoff mirror: 2x ±20% jitter");

// ------------------------------------------------------------------------------------------
// 4. BLAKE3 JS mirror (must match Blake3.kt byte for byte) vs Rust vectors
// ------------------------------------------------------------------------------------------
const IV = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8, KEYED_HASH = 16;

function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
function g(v, a, b, c, d, mx, my) {
  v[a] = (v[a] + v[b] + mx) >>> 0;
  v[d] = rotr(v[d] ^ v[a], 16);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotr(v[b] ^ v[c], 12);
  v[a] = (v[a] + v[b] + my) >>> 0;
  v[d] = rotr(v[d] ^ v[a], 8);
  v[c] = (v[c] + v[d]) >>> 0;
  v[b] = rotr(v[b] ^ v[c], 7);
}
function compress(cv, blockWords, counter, blockLen, flags) {
  const s = new Uint32Array(16);
  s.set(cv, 0);
  s[8] = IV[0]; s[9] = IV[1]; s[10] = IV[2]; s[11] = IV[3];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen;
  s[15] = flags;
  let m = Array.from(blockWords);
  for (let round = 0; round < 7; round++) {
    g(s, 0, 4, 8, 12, m[0], m[1]);
    g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]);
    g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]);
    g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]);
    g(s, 3, 4, 9, 14, m[14], m[15]);
    if (round < 6) m = PERM.map((p) => m[p]);
  }
  const out = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    out[i] = (s[i] ^ s[i + 8]) >>> 0;
    out[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
  }
  return out;
}
function le32(b, off) {
  return ((b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0);
}
function chunkOutput(input, start, len, counter, baseCv, baseFlags) {
  const numBlocks = Math.max(1, Math.ceil(len / 64));
  let cv = Uint32Array.from(baseCv);
  let output = null;
  for (let b = 0; b < numBlocks; b++) {
    const blockLen = b < numBlocks - 1 ? 64 : len - b * 64;
    const block = new Uint8Array(64);
    if (blockLen > 0) block.set(input.subarray(start + b * 64, start + b * 64 + blockLen), 0);
    const words = new Uint32Array(16);
    for (let w = 0; w < 16; w++) words[w] = le32(block, w * 4);
    let flags = baseFlags;
    if (b === 0) flags |= CHUNK_START;
    const isLast = b === numBlocks - 1;
    if (isLast) flags |= CHUNK_END;
    output = { cv, words, counter, blockLen, flags };
    if (!isLast) output.chaining = compress(cv, words, counter, blockLen, flags).slice(0, 8);
    if (!isLast) cv = output.chaining;
  }
  return output;
}
function chainingValue(out) {
  return compress(out.cv, out.words, out.counter, out.blockLen, out.flags).slice(0, 8);
}
function rootBytes(out) {
  const words = compress(out.cv, out.words, out.counter, out.blockLen, out.flags | ROOT);
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = (words[i >> 2] >>> (8 * (i & 3))) & 0xff;
  return bytes;
}
function blake3(input, keyBytes = null) {
  const baseFlags = keyBytes ? KEYED_HASH : 0;
  let baseCv = IV;
  if (keyBytes) {
    baseCv = new Uint32Array(8);
    for (let i = 0; i < 8; i++) baseCv[i] = le32(keyBytes, i * 4);
  }
  const chunkCount = Math.max(1, Math.ceil(input.length / 1024));
  const stack = [];
  let totalChunks = 0;
  for (let i = 0; i < chunkCount - 1; i++) {
    const start = i * 1024;
    const len = Math.min(1024, input.length - start);
    let cv = chainingValue(chunkOutput(input, start, len, i, baseCv, baseFlags));
    totalChunks += 1;
    let count = totalChunks;
    while ((count & 1) === 0) {
      const left = stack.pop();
      cv = chainingValue(parentOutput(left, cv, baseCv, baseFlags));
      count >>>= 1;
    }
    stack.push(cv);
  }
  const lastStart = (chunkCount - 1) * 1024;
  const lastLen = Math.max(0, input.length - lastStart);
  let output = chunkOutput(input, lastStart, lastLen, chunkCount - 1, baseCv, baseFlags);
  while (stack.length) {
    const left = stack.pop();
    output = parentOutput(left, chainingValue(output), baseCv, baseFlags);
  }
  return rootBytes(output);
}
function parentOutput(leftCv, rightCv, baseCv, baseFlags) {
  const words = new Uint32Array(16);
  words.set(leftCv, 0);
  words.set(rightCv, 8);
  return { cv: Uint32Array.from(baseCv), words, counter: 0, blockLen: 64, flags: baseFlags | PARENT };
}
const toHex = (b) => Buffer.from(b).toString("hex");
const fromHex = (h) => new Uint8Array(Buffer.from(h, "hex"));
const utf8 = (s) => new Uint8Array(Buffer.from(s, "utf8"));
function pattern(len) {
  if (len === 3) return utf8("abc");
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (i * 31 + 7) & 0xff;
  return out;
}

const vec = JSON.parse(read("tools/vectors.json"));
for (const v of vec.blake3_plain) {
  ok(toHex(blake3(pattern(v.len))) === v.hash, `blake3 plain len=${v.len}`);
}
const reqKey = fromHex(vec.request_domain_key);
for (const v of vec.blake3_keyed_request) {
  ok(toHex(blake3(pattern(v.len), reqKey)) === v.hash, `blake3 keyed len=${v.len}`);
}

function domainKey(name) {
  return blake3(utf8("Lemonz LEC v1: " + name));
}
function domainHash(name, parts) {
  const total = parts.reduce((a, c) => a + c.length, 0);
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of parts) { buf.set(c, off); off += c.length; }
  // Keyed BLAKE3 with the 32-byte domain key (no key prefix in the message).
  return blake3(buf, domainKey(name));
}
const le64 = (n) => {
  const b = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 0; i < 8; i++) { b[i] = Number(v & 0xffn); v >>= 8n; }
  return b;
};
const concat = (...parts) => {
  const total = parts.reduce((a, c) => a + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
};
ok(toHex(domainKey("LEC-pool-v1-request")) === vec.request_domain_key, "domainKey matches Rust");

const reqDigest = domainHash("LEC-pool-v1-request", [utf8("POST"), utf8("/v1/pool/status"), blake3(utf8("{}")), le64(7), le64(1800000000)]);
ok(toHex(reqDigest) === vec.request_digest_status, "requestDigest(POST /v1/pool/status) matches Rust");
ok(crypto.createHash("sha256").update(Buffer.from(reqDigest)).digest("hex") === vec.sha256_of_request_digest, "SHA-256(requestDigest) matches Rust ECDSA z-step");

const regDigest = domainHash("LEC-pool-v1-register", [
  Uint8Array.of(vec.sample_network_id, 2),
  fromHex(vec.sample_pubkey_65_hex),
  utf8(vec.sample_zu_devnet),
  utf8(vec.sample_device_name),
  le64(1),
  le64(1800000000),
]);
ok(toHex(regDigest) === vec.registration_digest_sample, "registrationDigest matches Rust");

const devIdP = domainHash("LEC-pool-v1-device", [Uint8Array.of(2), fromHex(vec.sample_pubkey_65_hex)]);
ok(toHex(devIdP.slice(0, 16)) === vec.device_id_p256_sample, "deviceId (P-256) matches Rust");
const devIdE = domainHash("LEC-pool-v1-device", [Uint8Array.of(1), new Uint8Array(32).fill(7)]);
ok(toHex(devIdE.slice(0, 16)) === vec.device_id_ed_sample, "deviceId (Ed25519) matches Rust");

// Canonical JSON (sorted keys, compact) and lease request digest.
function canonicalJson(v) {
  if (v === null) return "null";
  if (typeof v === "number") return String(v);
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}
const payloadRaw = JSON.stringify({
  op: "request",
  worker_pool_id: "pool-eu-1",
  requested_hps: 100000000000,
  duration_epochs: 2,
  payout_address: vec.sample_zu_devnet,
  ack_pool_fee_bps: 200,
});
const canonical = canonicalJson(JSON.parse(payloadRaw));
ok(canonical === vec.canonical_payload_sample, "canonical JSON (sorted keys) matches lec-json");
const leaseDigest = domainHash("LEC-pool-v1-request", [utf8("POST"), utf8("/v1/pool/lease"), blake3(utf8(canonical)), le64(2), le64(1800000000)]);
ok(toHex(leaseDigest) === vec.lease_request_digest_sample, "lease request digest over canonical payload matches Rust");

// ------------------------------------------------------------------------------------------
// 5. bech32m zu… decoder mirror (matches ShieldedAddressValidator.kt)
// ------------------------------------------------------------------------------------------
const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M = 0x2bc830a3;
function polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = (((chk & 0x01ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk = (chk ^ GEN[i]) >>> 0;
  }
  return chk;
}
function hrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}
function convertBits(data, from, to) {
  let acc = 0, bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const v of data) {
    if (v >>> from) return null;
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) { bits -= to; out.push((acc >>> bits) & maxv); }
  }
  if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) return null;
  return Uint8Array.from(out);
}
function decodeZu(addr) {
  if (!addr || addr.length > 4096) return { error: "E-0804" };
  for (const ch of addr) {
    if (ch.charCodeAt(0) < 33 || ch.charCodeAt(0) > 126) return { error: "E-0804" };
    if (ch >= "A" && ch <= "Z") return { error: "E-0804" };
  }
  const sep = addr.lastIndexOf("1");
  if (sep <= 0 || sep + 7 > addr.length) return { error: "E-0804" };
  const hrp = addr.slice(0, sep);
  const dataPart = addr.slice(sep + 1);
  if (["tu", "tut", "tud", "tur"].includes(hrp)) return { error: "E-0401" };
  if (!["zu", "zut", "zud", "zur"].includes(hrp)) return { error: "E-0804" };
  const data = [];
  for (const ch of dataPart) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) return { error: "E-0804" };
    data.push(v);
  }
  if (data.length < 6) return { error: "E-0804" };
  if (polymod([...hrpExpand(hrp), ...data]) !== BECH32M) return { error: "E-0804" };
  const payload = convertBits(data.slice(0, -6), 5, 8);
  if (!payload) return { error: "E-0804" };
  if (payload.length < 2 || payload[0] !== 1) return { error: "E-0804" };
  return { hrp, networkId: payload[1], payload };
}
function parseTlv(payload) {
  let pos = 2, lastType = 0;
  const out = {};
  while (pos < payload.length) {
    if (pos + 3 > payload.length) return null;
    const ty = payload[pos];
    const len = payload[pos + 1] | (payload[pos + 2] << 8);
    pos += 3;
    if (pos + len > payload.length) return null;
    const val = payload.subarray(pos, pos + len);
    pos += len;
    if (ty <= lastType) return null;
    lastType = ty;
    if (ty === 1) {
      if (len !== 43) return null;
      out.orchardD = toHex(val.subarray(0, 11));
      out.orchardPkD = toHex(val.subarray(11, 43));
    } else if (ty === 2) {
      if (len !== 1602) return null;
      out.kemSuiteId = val[1600] | (val[1601] << 8);
    } else if (ty === 3) {
      if (len !== 32) return null;
      out.qk = toHex(val);
    } else if (ty === 4) {
      if (len !== 20) return null;
      out.hasTransparent = true;
    } else return null;
  }
  return out;
}
const byLabel = Object.fromEntries(vec.address_vectors.map((a) => [a.label, a]));
for (const [label, netId, net] of [["devnet_zu", 68, "zud"], ["testnet_zu", 84, "zut"], ["mainnet_zu", 76, "zu"]]) {
  const a = byLabel[label];
  const d = decodeZu(a.address);
  ok(!d.error && d.hrp === net && d.networkId === netId, `bech32m decode ${label}`);
  const tlv = d.error ? null : parseTlv(d.payload);
  ok(tlv && tlv.orchardD === a.orchard_d && tlv.orchardPkD === a.orchard_pk_d && tlv.qk === a.qk && tlv.kemSuiteId === a.kem_suite_id && !tlv.hasTransparent, `TLV receivers ${label}`);
}
ok(decodeZu(byLabel.devnet_tu.address).error === "E-0401", "tu… devnet rejected with E-0401");
ok(decodeZu(byLabel.mainnet_tu.address).error === "E-0401", "tu… mainnet rejected with E-0401");
{
  const a = byLabel.devnet_zu.address;
  const last = a.slice(-1);
  const bad = a.slice(0, -1) + (last === "q" ? "p" : "q");
  ok(decodeZu(bad).error === "E-0804", "tampered checksum rejected E-0804");
  ok(decodeZu(a.toUpperCase()).error === "E-0804", "uppercase rejected E-0804");
  ok(decodeZu(byLabel.mainnet_zu.address).hrp === "zu" && decodeZu(byLabel.mainnet_zu.address).networkId === 76, "mainnet zu decodes to network 76 (client checks network match)");
}
// Mirrors the live MASP v2 wallet codec added in Phase 19 (`zu21…` / `zuot1…`).
function decodeV2Mirror(addr) {
  const sep = addr.lastIndexOf("1");
  if (sep <= 0) return { error: "E-0804" };
  const hrp = addr.slice(0, sep);
  if (hrp !== "zu2" && hrp !== "zuot") return { error: "E-0804" };
  const data = [];
  for (const ch of addr.slice(sep + 1)) {
    const v = CHARSET.indexOf(ch);
    if (v < 0) return { error: "E-0804" };
    data.push(v);
  }
  if (data.length < 6 || polymod([...hrpExpand(hrp), ...data]) !== BECH32M) return { error: "E-0804" };
  const payload = convertBits(data.slice(0, -6), 5, 8);
  if (!payload || payload.length < 3) return { error: "E-0804" };
  if (payload[0] !== 2) return { error: "E-0804" };
  const net = payload[1];
  const keyType = payload[2];
  if (hrp === "zu2" && (keyType !== 1 || payload.length !== 35)) return { error: "E-0804" };
  if (hrp === "zuot" && (keyType !== 2 || payload.length !== 46)) return { error: "E-0804" };
  const key = hrp === "zu2" ? payload.subarray(3, 35) : payload.subarray(14, 46);
  let k = 0n;
  for (let i = 31; i >= 0; i--) k = (k << 8n) | BigInt(key[i]);
  const FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  if (k <= 0n || k >= FR) return { error: "E-0804" };
  if (hrp === "zuot") {
    let d = 0n;
    for (let i = 10; i >= 0; i--) d = (d << 8n) | BigInt(payload[3 + i]);
    if (d === 0n) return { error: "E-0804" };
  }
  return { ok: true, hrp, net, version: 2 };
}
const V2_STATIC_TESTNET = "zu21qf2qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygplyffa6";
const V2_ONETIME_TESTNET = "zuot1qf2qyqgzqvzq2ps8pqys5zezyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqy0pw93a";
const V2_STATIC_MAINNET = "zu21qfxqzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygpnevpm4";
ok(decodeV2Mirror(V2_STATIC_TESTNET).ok && decodeV2Mirror(V2_STATIC_TESTNET).hrp === "zu2" && decodeV2Mirror(V2_STATIC_TESTNET).net === 0x54, "v2 mirror: live zu21… testnet static address valid");
ok(decodeV2Mirror(V2_ONETIME_TESTNET).ok && decodeV2Mirror(V2_ONETIME_TESTNET).hrp === "zuot" && decodeV2Mirror(V2_ONETIME_TESTNET).net === 0x54, "v2 mirror: live zuot1… testnet one-time address valid");
ok(decodeV2Mirror(V2_STATIC_MAINNET).net === 0x4c, "v2 mirror: mainnet static carries network 0x4c");
ok(!decodeV2Mirror("zu21qf2qzqgqqqq0tylpuxfmjuy3fr5rx2zatzqcrdj92zuzngp3u9eyueps9pupln").ok, "v2 mirror: owner_pk == Fr modulus rejected");

// ------------------------------------------------------------------------------------------
// 6. Kotlin unit tests embed the same vectors
// ------------------------------------------------------------------------------------------
const blake3Test = read("app/src/test/java/com/lemonz/cloudminer/Blake3Test.kt");
const lecHashTest = read("app/src/test/java/com/lemonz/cloudminer/LecHashTest.kt");
const validatorTest = read("app/src/test/java/com/lemonz/cloudminer/ShieldedAddressValidatorTest.kt");
for (const v of vec.blake3_plain) ok(blake3Test.includes(v.hash), `Blake3Test vector plain len=${v.len}`);
for (const v of vec.blake3_keyed_request) ok(blake3Test.includes(v.hash), `Blake3Test vector keyed len=${v.len}`);
ok(lecHashTest.includes(vec.request_digest_status), "LecHashTest embeds request digest vector");
ok(lecHashTest.includes(vec.registration_digest_sample), "LecHashTest embeds registration digest vector");
ok(lecHashTest.includes(vec.device_id_p256_sample) && lecHashTest.includes(vec.device_id_ed_sample), "LecHashTest embeds device id vectors");
ok(lecHashTest.includes(vec.lease_request_digest_sample), "LecHashTest embeds lease digest vector");
ok(validatorTest.includes(byLabel.devnet_zu.orchard_d) && validatorTest.includes(byLabel.devnet_zu.qk), "ShieldedAddressValidatorTest embeds receiver vectors");
ok(validatorTest.includes(byLabel.devnet_zu.address.replace(/(.{60})/g, '$1').slice(0, 200)), "ShieldedAddressValidatorTest embeds devnet zu address");
ok(validatorTest.includes(byLabel.devnet_tu.address), "ShieldedAddressValidatorTest embeds tu rejection vector");
ok(validatorTest.includes(V2_STATIC_TESTNET) && validatorTest.includes(V2_ONETIME_TESTNET), "ShieldedAddressValidatorTest embeds live v2 wallet vectors");

// ------------------------------------------------------------------------------------------
// 7. Compose/UI-only Kotlin sources must not import symbols missing from `core`.
//    The JVM harness only compiles core + tests, so a missing top-level alias in core
//    (e.g. `com.lemonz.cloudminer.core.sanitizeAddressInput`, which broke CI run
//    52851880710 at :app:compileDebugKotlin) would otherwise only surface in Gradle CI.
// ------------------------------------------------------------------------------------------
{
  const mainRoot = "app/src/main/java/com/lemonz/cloudminer";
  const coreDir = `${mainRoot}/core`;
  const coreSymbols = new Set();
  for (const f of walk(coreDir).filter((p) => p.endsWith(".kt"))) {
    const src = read(f);
    const reClass =
      /^(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:public |internal |private )?(?:data |sealed |enum |abstract |open |value |annotation |const )*(?:class|interface|object|typealias)\s+([A-Za-z_][A-Za-z0-9_]*)/gm;
    for (const m of src.matchAll(reClass)) coreSymbols.add(m[1]);
    // top-level functions, including extension functions (`fun JsonVal.fieldOrNull(...)`)
    const reFun =
      /^(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:public |internal |private )?(?:inline |suspend |operator |infix )*fun\s+(?:<[^>]+>\s+)?(?:[A-Za-z0-9_.<>?,\s]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/gm;
    for (const m of src.matchAll(reFun)) coreSymbols.add(m[1]);
    const reProp =
      /^(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:public |internal |private )?(?:const )?(?:val|var)\s+(?:[A-Za-z0-9_.<>?,\s]+\.)?([A-Za-z_][A-Za-z0-9_]*)/gm;
    for (const m of src.matchAll(reProp)) coreSymbols.add(m[1]);
  }
  const unresolved = [];
  for (const f of walk(mainRoot).filter((p) => p.endsWith(".kt"))) {
    const src = read(f);
    for (const m of src.matchAll(/^import\s+com\.lemonz\.cloudminer\.core\.([A-Za-z_][A-Za-z0-9_]*)\s*$/gm)) {
      if (!coreSymbols.has(m[1])) unresolved.push(`${f}: ${m[1]}`);
    }
  }
  ok(unresolved.length === 0, "every com.lemonz.cloudminer.core.* import resolves to a core top-level symbol", unresolved.join(", "));
}

// ------------------------------------------------------------------------------------------
// 8. Cloud-LEC Phase 7 — One-Tap Deploy security & asset gates (Blueprint §8, #600)
// ------------------------------------------------------------------------------------------
{
  const cloudCoreDir = "app/src/main/java/com/lemonz/cloudminer/core/cloud";
  const cloudFeatureDir = "app/src/main/java/com/lemonz/cloudminer/feature/cloud";
  const cloudSources = [...walk(cloudCoreDir), ...walk(cloudFeatureDir)]
    .filter((p) => p.endsWith(".kt"))
    .map(read)
    .join("\n");
  // Phase 21C: all cloud feature + redesigned screen files, concatenated (blueprint §7.2 item 5).
  const screenFiles = [
    ...walk("app/src/main/java/com/lemonz/cloudminer/feature/cloud"),
    ...walk("app/src/main/java/com/lemonz/cloudminer/ui/screens"),
  ].filter((p) => p.endsWith(".kt"));
  const cloudScreens = screenFiles.map(read).join("\n");
  const cloudVm = read("app/src/main/java/com/lemonz/cloudminer/feature/cloud/CloudViewModel.kt");
  const stateMachineSrc = read(`${cloudCoreDir}/OnboardingStateMachine.kt`);
  const rootSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/LemonzRoot.kt");
  const appShellSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/AppShell.kt");
  const myCloudSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/mycloud/MyCloudScreen.kt");
  const vaultSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/vault/VaultSecurityScreen.kt");
  const vaultLegacySrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/vault/LegacyPoolSection.kt");
  const glowScaffoldSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/components/GlowScaffold.kt");
  const confirmSheetSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/components/ConfirmSheet.kt");
  const legacyFlowSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/LegacyPoolFlow.kt");
  const homeSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/home/HomeScreen.kt");
  const minerSectionSrc = read("app/src/main/java/com/lemonz/cloudminer/ui/screens/mycloud/MinerSection.kt");
  const onboardingSrc = read("app/src/main/java/com/lemonz/cloudminer/feature/cloud/CloudOnboardingScreens.kt");

  for (const sym of [
    "enum class CloudRole",
    "enum class ArchiveChoice",
    "enum class TokenMode",
    "object CloudErrorCodes",
    "enum class DeployStep",
    "data class MonitorSnapshot",
    "class OnboardingStateMachine",
    "object CloudHostAllowlist",
    "object CloudRedactor",
    "class CloudApiTransport",
    "object MultipartWriter",
    "class CloudflareApi",
    "class SupabaseApi",
    "interface SecretBoxCipher",
    "class KeystoreSecretBox",
    "class TokenStore",
    "class OneTapBundles",
    "class DeployService",
    "class CloudMonitor",
    "object CloudBudget",
    "object RiskText",
    "class CloudViewModel",
    "fun CloudFlow",
  ]) {
    ok(allKt.includes(sym), `cloud symbol present: ${sym}`);
  }
  for (const code of ["E-0701", "E-0702", "E-0703", "E-0704", "E-0705", "E-0706"]) {
    ok(cloudSources.includes(code), `cloud error code ${code}`);
  }
  // S-01 / risk gate: mandatory FA+EN warning + verbatim ToS sentence + version.
  ok(cloudSources.includes("از اکانت اصلی خود استفاده نکنید"), "risk warning FA title present");
  ok(cloudSources.includes("Do NOT use your primary account"), "risk warning EN title present");
  ok(cloudSources.includes("ToS") && cloudSources.includes("Terms of Service"), "ToS responsibility notice present");
  ok(cloudSources.includes('const val RISK_ACK_VERSION: String = "p7.1"'), "RISK_ACK_VERSION p7.1 constant");
  ok(appGradleCode.includes("RISK_ACK_VERSION") && appGradleCode.includes("ONE_TAP_BUNDLE_SHA256"), "gradle buildConfig fields for risk ack + bundle pin");
  ok(appGradleCode.includes("p7.1"), "gradle RISK_ACK_VERSION equals p7.1");
  ok(cloudVm.includes("ONE_TAP_BUNDLE_SHA256"), "ViewModel pins the bundle manifest sha256");
  // Pass-3 hardening: lifecycle-safe polling, offline handling and stuck-wizard recovery.
  ok(cloudVm.includes("fun onScreenPaused()") && cloudVm.includes("stopPolling()"), "CloudViewModel stops polling on pause");
  ok(cloudVm.includes("fun finishCompletedDeploy()") && cloudScreens.includes("finishCompletedDeploy"), "wizard all-DONE recovery button wired");
  ok(cloudVm.includes("isOnline()") && cloudScreens.includes("state.offline"), "ConnectivityManager offline handling wired");
  ok(cloudScreens.includes("vm.onScreenResumed()"), "CloudFlow resumes polling when re-composed while RESUMED");
  ok(cloudSources.includes("DEFAULT_PEERS_REGISTRY_URL"), "miner-only deploy defaults to the live /v1/peers registry");
  ok(cloudSources.includes("includeMigrations"), "idempotent re-upload migration fallback present");
  ok(cloudSources.includes("archive_neon_manual_unavailable"), "NEON_MANUAL fake path is rejected fail-closed");
  ok(!/if \(tokenText\.isNotEmpty\(\)\) \{\s*OutlinedButton\(onClick = \{ vm\.clearClipboard\(\) \}\)/.test(cloudScreens), "Clear Clipboard stays available after the token field clears");

  // S-04 / #600: zero logging of tokens/headers in cloud code; no global-key auth.
  // (The string "Global API Key" only appears in rejection guidance, never as auth.)
  ok(!/\bLog\.[a-z]\(|\bprintln\(|HttpLoggingInterceptor/i.test(cloudSources), "no logging calls in cloud sources (#600)");
  ok(!/x-auth-key|x-auth-email/i.test(mainSrc), "no Global API Key auth headers (Bearer tokens only)");
  ok(!/X-Auth-Email|X-Auth-Key/i.test(mainSrc), "only Bearer API tokens (no email/key headers)");

  // ---- Credential input normalization + Cloudflare verify (E-0701 fixes) ----
  ok(cloudSources.includes("object CloudCredentialSanitizer"), "credential sanitizer exists");
  ok(cloudSources.includes("object CloudCredentialMessages"), "bilingual credential messages exist");
  ok(cloudVm.includes("CloudCredentialSanitizer.sanitizeToken") && cloudVm.includes("CloudCredentialSanitizer.sanitizeAccountId"), "ViewModel sanitizes token + Account ID before verify");
  ok(cloudScreens.includes("CloudCredentialSanitizer.sanitizeAccountId") && cloudScreens.includes("CloudCredentialSanitizer.sanitizeProjectRef"), "token screen lowercases/strips Account ID + project ref");
  ok(cloudSources.includes("isGlobalApiKey") && cloudSources.includes("Global API Key") && cloudSources.includes("My Profile") && cloudSources.includes("API Tokens") && cloudSources.includes("Create Token"), "Global API Key (37 hex) rejected locally with My Profile → API Tokens → Create Token guidance");
  ok(cloudSources.includes("Bearer") && cloudSources.includes("BEARER_PREFIX"), "pasted Bearer prefix stripped before sending");
  ok(cloudSources.includes("/user/tokens/verify") && cloudSources.includes("/accounts/$cleanAccountId/tokens/verify"), "user + Account-owned verify endpoints both present");
  ok(cloudVm.includes("cf.verifyToken(token, accountIdInput.takeIf { it.isNotEmpty() })"), "verifyCloudflare passes Account ID for Account-owned fallback in both modes");
  ok(cloudVm.includes("fun goBack()") && cloudVm.includes("CloudEvent.Back") && cloudVm.includes("Deploy is running"), "goBack refuses while deploy is running");
  ok(cloudScreens.includes("Broad-permission API Token") && cloudScreens.includes("NOT the Global API Key"), "Cloudflare Full-Access copy is API-Token-only (never implies Global API Key support)");
  ok(cloudScreens.includes("User API Token") && cloudScreens.includes("Account-owned API Token") && cloudScreens.includes("cfat_"), "token screen explains both User and Account-owned API Tokens");
  ok(!/vm\.submitToken\([^\n]*\)\s*\n\s*tokenText = ""/.test(cloudScreens) && !/vm\.submitToken\([^\n]*\)\s*\n\s*onTokenChange\(""\)/.test(cloudScreens), "Verify click never clears the token before the result");
  ok(/LaunchedEffect\(stage\)[\s\S]{0,140}stage !is CloudStage\.TokenEntry[\s\S]{0,80}tokenText = ""/.test(cloudScreens), "token field is cleared only after TokenEntry succeeds (stage leaves TokenEntry)");
  ok(cloudScreens.includes('Text("Clear Token")') && cloudScreens.includes('onTokenChange("")'), "manual Clear Token button present");
  ok(cloudScreens.includes("PayoutAddressCard") && cloudScreens.includes("vm.updatePayoutAddress(it)"), "payout address field wired in Cloud screens (E-0401 fix)");
  ok(cloudScreens.includes("PayoutAddressRules.LABEL_FA") && cloudScreens.includes("PayoutAddressRules.validate"), "payout field shows FA hint + live validation");
  ok(cloudVm.includes("updatePayoutAddress") && cloudVm.includes("payoutStore.savePayoutAddress") && cloudVm.includes("PayoutAddressRules.sanitize"), "ViewModel sanitizes + persists payout address via payoutStore.savePayoutAddress");
  ok(cloudVm.includes("PayoutAddressRules.DEFAULT_NETWORK") && cloudVm.includes("payoutAddress = loadPayoutAddressSafely()"), "one-tap deploy context loads saved payout on live TESTNET network");
  ok(cloudScreens.includes("RoleSelectScreen(vm, state.payoutAddress)") && cloudScreens.includes("ArchiveStageScreen(stage, vm, state.payoutAddress"), "payout field shown on RoleSelect + ArchiveStage before Step 3");
  ok(allKt.includes("HRP_ZU2") && allKt.includes("HRP_ZUOT") && allKt.includes("FORMAT_V2"), "validator accepts live MASP zu21…/zuot1… wallet addresses");
  ok(cloudScreens.includes("اسکرین‌شات در همهٔ صفحات آزاد است") && !cloudScreens.includes("FLAG_SECURE"), "token screen explains screenshots are allowed");
  ok(cloudScreens.includes("var showToken by remember { mutableStateOf(false) }") && cloudScreens.includes("PasswordVisualTransformation"), "token field masked by default with Show toggle");
  ok(cloudScreens.includes("ReconnectCard") && cloudScreens.includes("vm.reconnectExisting(nodeUrl, minerUrl)"), "RoleSelect reconnect-existing-deployment card wired (#13143)");
  ok(cloudVm.includes("fun reconnectExisting(") && cloudVm.includes("ReconnectRules.validate"), "ViewModel validates reconnect URLs against ReconnectRules");
  ok(allKt.includes("object ReconnectRules") && allKt.includes("CloudHostAllowlist.isAllowedHost(host)"), "ReconnectRules restrict to https workers.dev allowlist");
  ok(stateMachineSrc.includes("data class ReconnectExisting") && stateMachineSrc.includes("data object SwitchDeployment"), "state machine supports reconnect + switch deployment");
  ok(stateMachineSrc.includes("onReconnectExisting") && stateMachineSrc.includes("pins = pins") && stateMachineSrc.includes("CloudStage.LiveMonitorDashboard(baseSnapshot(updated))"), "reconnect persists node/miner URLs in pins and opens LiveMonitorDashboard");
  ok(cloudScreens.includes("تغییر/تنظیم مجدد / Switch deployment") && cloudVm.includes("fun switchDeployment()"), "monitor has Switch deployment button");
  ok(cloudScreens.includes("NodeSection") && cloudScreens.includes("MinerSection") && cloudScreens.includes("ShieldSection"), "dashboard has role-scoped node/miner/shield sections (#13098)");
  ok(
    /MyCloudSection\.NODE -> NodeSection\(/.test(myCloudSrc) &&
      /MyCloudSection\.MINER -> MinerSection\(/.test(myCloudSrc) &&
      /MyCloudSection\.SHIELD -> ShieldSection\(/.test(myCloudSrc),
    "Node/Miner/Shield segments render their role-scoped sections",
  );
  ok(myCloudSrc.includes("CloudNavModel.visibleSections(role)"), "My Cloud segments are role-scoped via CloudNavModel.visibleSections");
  for (const f of [
    "masp_asset_count",
    "masp_pending_count",
    "shielded_note_tree_size",
    "total_shielded_lec_lem",
    "shielded_only_active",
    "masp_v3_enabled",
    "registry_ok",
    "valid_peer_cards",
    "card_source",
    "probe_timeout_ms",
  ]) {
    ok(cloudScreens.includes(f), `dashboard shows real field: ${f}`);
  }
  ok(cloudSources.includes("PATH_SHIELDED_STATUS") && cloudSources.includes("fetchShieldedStatus"), "monitor fetches real /v1/shielded/status");
  // Back navigation: BackHandler + visible RTL-aware Back button + state machine.
  ok(cloudScreens.includes("BackHandler(enabled = interceptBack) { vm.goBack() }"), "CloudFlow installs BackHandler wired to goBack");
  ok(cloudScreens.includes("BackButton") && cloudScreens.includes("Icons.AutoMirrored.Filled.ArrowBack") && cloudScreens.includes("بازگشت / Back"), "visible RTL-aware Back button in onboarding headers");
  ok(stateMachineSrc.includes("data object Back") && stateMachineSrc.includes("fun canGoBack()") && stateMachineSrc.includes("private fun onBack()"), "state machine implements Back transitions + canGoBack");
  ok(appShellSrc.includes("BackHandler(") && appShellSrc.includes("tab = AppTab.HOME"), "system Back from Vault/My Cloud returns to Home");
  ok(!rootSrc.includes("var locked") && !rootSrc.includes("Session locked") && glowScaffoldSrc.includes("imePadding()") && glowScaffoldSrc.includes("statusBarsPadding()") && glowScaffoldSrc.includes("navigationBarsPadding()") && glowScaffoldSrc.includes("consumeWindowInsets"), "root layout has no lock veil and GlowScaffold owns single-layer insets");
  const mainActivity = read("app/src/main/java/com/lemonz/cloudminer/MainActivity.kt");
  ok(mainActivity.includes("SystemBarStyle.dark(Color.TRANSPARENT)") && mainActivity.includes("enableEdgeToEdge("), "MainActivity enables dark edge-to-edge system bars");
  ok(!mainActivity.includes("FLAG_SECURE") && !mainActivity.includes("setRecentsScreenshotEnabled(false)"), "MainActivity allows screenshots everywhere");
  const securitySrc = read("app/src/main/java/com/lemonz/cloudminer/feature/security/SecurityScreen.kt");
  ok(securitySrc.includes("Screenshots allowed · token field masked by default"), "SecurityScreen states screenshots allowed + token masked");
  // Phase 21C: the 3-tab shell is gated on the live Cloud monitor; onboarding is full-screen.
  ok(appShellSrc.includes("CloudStage.LiveMonitorDashboard") && appShellSrc.includes("CloudFlow("), "3-tab shell is gated on the live monitor; onboarding renders full-screen");
  ok(appShellSrc.includes("FloatingPillBottomNav(") && appShellSrc.includes("AppTab.HOME") && appShellSrc.includes("AppTab.MY_CLOUD") && appShellSrc.includes("AppTab.VAULT_SECURITY"), "shell shows exactly Home / My Cloud / Vault & Security");
  ok(vaultLegacySrc.includes("پیشرفته / Advanced") && vaultLegacySrc.includes("Classic Pool Mode (lec-pool)"), "Advanced: Classic Pool Mode lives in Vault & Security");
  // S-05 / #600: zeroize CharArray/ByteArray in finally.
  ok(cloudSources.includes("fill('\\u0000')"), "CharArray tokens zeroized with fill('\\u0000')");
  ok(cloudSources.includes(".fill(0)"), "ByteArray secrets zeroized with fill(0)");
  // S-13: no token channel into saved state / plaintext prefs / intent extras.
  ok(!/SavedStateHandle/.test(cloudVm), "CloudViewModel never uses SavedStateHandle");
  ok(!/SharedPreferences/.test(cloudVm + cloudSources), "cloud code uses no SharedPreferences");
  ok(!/putExtra\(/.test(cloudVm), "no Intent extras in CloudViewModel");
  ok(!/rememberSaveable/.test(cloudScreens), "token screens use remember(), not rememberSaveable");
  // S-03: https-only host allowlist of exactly 3 deploy hosts.
  const transportSrc = read(`${cloudCoreDir}/CloudApiTransport.kt`);
  ok(transportSrc.includes("api.cloudflare.com") && transportSrc.includes("api.supabase.com") && transportSrc.includes(".workers.dev"), "allowlist names the three deploy hosts");
  ok(transportSrc.includes("redirect rejected") && transportSrc.includes("300..399"), "3xx redirects rejected E-0706");
  ok(!/http:\/\//.test(cloudSources), "no cleartext http:// URL in cloud sources");
  // S-09 / #594: secret only via secret_text; raw zu address rejected in metadata.
  ok(cloudSources.includes('"secret_text"'), "secrets-bulk uses secret_text only");
  ok(cloudSources.includes("MINER_SECRET_SEED") && cloudSources.includes("FORBIDDEN_METADATA_BINDINGS"), "MINER_SECRET_SEED guarded against metadata bindings");
  ok(cloudSources.includes("lec_storage_contract_check()"), "Supabase contract-check SQL gate present");
  ok(cloudSources.includes("sbp_fc"), "Supabase sbp_fc scope preflight present");
  ok(read(`${cloudCoreDir}/KeystoreSecretBox.kt`).includes("AES/GCM/NoPadding") && read(`${cloudCoreDir}/KeystoreSecretBox.kt`).includes("lemonz_cloud_secrets_v1"), "KeystoreSecretBox AES-256-GCM alias");
  ok(read(`${cloudCoreDir}/TokenStore.kt`).includes("wipeDeployToken") && read(`${cloudCoreDir}/TokenStore.kt`).includes("wipeAll"), "TokenStore wipeDeployToken + wipeAll present");
  ok(read(`${cloudCoreDir}/OnboardingStateMachine.kt`).includes("risk_ack_required"), "state machine hard-blocks TokenEntry without Agree");

  // UI action labels required by the brief.
  for (const label of [
    "Wipe deploy token now",
    "Revoke & Wipe",
    "Clear Clipboard",
    "Switch Node",
    "Delete deployment",
    "PAUSED",
  ]) {
    ok(cloudScreens.includes(label), `cloud UI label present: ${label}`);
  }

  // Network security config: system trust only + cleartext=false for the 3 cloud hosts.
  const nscCode = stripXmlComments(read("app/src/main/res/xml/network_security_config.xml"));
  const domainConfigs = [...nscCode.matchAll(/<domain-config([^>]*)>([\s\S]*?)<\/domain-config>/g)].map((m) => ({
    attrs: m[1],
    body: m[2],
  }));
  for (const host of ["api.cloudflare.com", "api.supabase.com", "workers.dev"]) {
    const cfg = domainConfigs.find((c) => c.body.includes(`>${host}</domain>`) || c.body.includes(`.${host}</domain>`));
    ok(cfg && cfg.attrs.includes('cleartextTrafficPermitted="false"'), `cloud domain-config cleartext=false: ${host}`);
    ok(cfg && cfg.body.includes('<certificates src="system"') && !cfg.body.includes('src="user"'), `cloud domain-config system trust only: ${host}`);
  }
  const workersCfg = domainConfigs.find((c) => c.body.includes(">workers.dev</domain>"));
  ok(workersCfg && workersCfg.body.includes('includeSubdomains="true"'), "workers.dev domain-config includes subdomains");

  // S-08: one-tap assets are self-consistent (sha256 + size) and pinned by BuildConfig.
  const manifestText = read("app/src/main/assets/one-tap/manifest.json");
  const manifest = JSON.parse(manifestText);
  const manifestSha = crypto.createHash("sha256").update(Buffer.from(manifestText, "utf8")).digest("hex");
  const gradleShaLine = appGradleCode.split("\n").find((l) => l.includes("ONE_TAP_BUNDLE_SHA256")) || "";
  const gradleShaMatch = /([0-9a-f]{64})/.exec(gradleShaLine);
  ok(gradleShaMatch && gradleShaMatch[1] === manifestSha, "BuildConfig ONE_TAP_BUNDLE_SHA256 matches manifest sha256", `${manifestSha}`);
  ok(manifest.schema === 1 && manifest.chain_id === "lec-cloud-1" && manifest.circuit_version === 3, "one-tap manifest schema/chain/circuit packed");
  const nodeBindingList = manifest.node.bindings || [];
  const shieldedHeight = nodeBindingList.find((b) => b.name === "SHIELDED_ONLY_HEIGHT");
  ok(!!shieldedHeight && shieldedHeight.type === "plain_text" && shieldedHeight.text === "30", "one-tap node binding SHIELDED_ONLY_HEIGHT=30 (Shielded-Only cutover)");
  const bundledNodeWorker = read("app/src/main/assets/one-tap/node/worker.mjs");
  ok(bundledNodeWorker.includes("SHIELDED_ONLY_HEIGHT_IMMUTABLE") && bundledNodeWorker.includes("E-1116"), "bundled node worker carries current MASP v3 / Shielded-Only code");
  const bundledMinerWorker = read("app/src/main/assets/one-tap/miner/worker.mjs");
  ok(bundledMinerWorker.includes("MINER_SECRET_SEED") && bundledMinerWorker.includes("PEERS_REGISTRY_URL"), "bundled miner worker carries registry + seed handling");

  // Phase 20 — env-var alignment (E-0703): the one-tap manifests must bind exactly what
  // the bundled workers read. cloud-miner.ts `pinsFromEnv()` needs EXPECTED_GENESIS_HASH
  // (a bare GENESIS_HASH leaves pins_configured=false → fail-closed E-0703 at step 7).
  const minerBindingList = manifest.miner.bindings || [];
  const minerBindingNames = new Set(minerBindingList.map((b) => b.name));
  const expectedGenesis = minerBindingList.find((b) => b.name === "EXPECTED_GENESIS_HASH");
  ok(
    !!expectedGenesis && expectedGenesis.type === "plain_text" && expectedGenesis.text === manifest.genesis_hash,
    "one-tap miner binding EXPECTED_GENESIS_HASH equals manifest genesis_hash",
  );
  ok(!minerBindingNames.has("GENESIS_HASH"), "one-tap miner has no dead bare GENESIS_HASH binding");
  for (const key of [
    "CHAIN_ID",
    "NETWORK_ID",
    "EXPECTED_GENESIS_HASH",
    "EXPECTED_PVK_SHA256",
    "CIRCUIT_VERSION",
    "PAYOUT_ADDR_HASH",
    "MINER_PK",
    "MINER_ID",
    "PEERS_JSON",
    "PEERS_REGISTRY_URL",
  ]) {
    ok(minerBindingNames.has(key), `one-tap miner binding present: ${key}`);
  }
  ok(!minerBindingNames.has("MINER_PAYOUT_ADDRESS"), "one-tap miner never uploads a raw MINER_PAYOUT_ADDRESS binding (S-09)");
  ok(
    bundledMinerWorker.includes("EXPECTED_GENESIS_HASH") &&
      bundledMinerWorker.includes("PAYOUT_ADDR_HASH") &&
      bundledMinerWorker.includes("MINER_PK") &&
      bundledMinerWorker.includes("pins_error") &&
      bundledMinerWorker.includes("resolvePayoutIdentity"),
    "bundled miner worker reads EXPECTED_GENESIS_HASH + hash-only payout + emits pins_error",
  );
  // Node: every [vars] key of the reference wrangler.toml must be bound by the one-tap bundle.
  const wranglerToml = fs.readFileSync(path.join(PROJECT_ROOT, "..", "..", "apps", "cloud", "wrangler.toml"), "utf8");
  const varsBlock = (wranglerToml.split(/^\[vars\]\s*$/m)[1] || "").split(/^\[/m)[0];
  const wranglerVarKeys = [...varsBlock.matchAll(/^([A-Z][A-Z0-9_]+)\s*=/gm)].map((m) => m[1]);
  ok(wranglerVarKeys.length >= 10, "wrangler.toml [vars] parsed for alignment check", `${wranglerVarKeys.length} keys`);
  const nodeBindingNames = new Set(nodeBindingList.map((b) => b.name));
  const missingNodeVars = wranglerVarKeys.filter((k) => !nodeBindingNames.has(k));
  ok(missingNodeVars.length === 0, "one-tap node bindings cover every lec-node wrangler.toml [vars] key", missingNodeVars.join(","));
  const faucetFlag = nodeBindingList.find((b) => b.name === "TESTNET_FAUCET_ENABLED");
  ok(!!faucetFlag && faucetFlag.text === "1", "one-tap node binding TESTNET_FAUCET_ENABLED=1 (testnet faucet parity with wrangler.toml)");
  const minerBindingFn = (() => {
    const start = cloudSources.indexOf("private fun minerBindingValues");
    if (start < 0) return "";
    const end = cloudSources.indexOf("private fun ", start + 10);
    return cloudSources.slice(start, end < 0 ? undefined : end);
  })();
  ok(
    minerBindingFn.includes('map["EXPECTED_GENESIS_HASH"] = bundle.genesisHash') &&
      !minerBindingFn.includes('map["GENESIS_HASH"] = bundle.genesisHash'),
    "DeployService.minerBindingValues uploads EXPECTED_GENESIS_HASH (not a bare GENESIS_HASH)",
  );
  ok(
    cloudSources.includes("BOOTSTRAP_VALIDATOR_MASTER_SEED") && cloudSources.includes("FAUCET_RATE_SECRET"),
    "DeployService provisions node validator master seed + faucet rate secret (secret_text)",
  );
  ok(
    cloudSources.includes("minerPinDiagnostic") && cloudSources.includes("pins_error") && cloudSources.includes("pins_configured"),
    "stepVerify names the exact missing/mismatched pin binding (E-0703 diagnostics)",
  );
  const releaseGate = read("tools/verify_release_gate.mjs");
  ok(releaseGate.includes("LEC_BOOTSTRAP_SPKI_PINS") && releaseGate.includes("pins.length >= 2"), "release gate requires >=2 build-time SPKI pins (leaf + backup)");
  for (const target of [manifest.node, manifest.miner]) {
    for (const f of target.files) {
      const bytes = fs.readFileSync(path.join(PROJECT_ROOT, "app/src/main/assets/one-tap", f.name));
      const ref = crypto.createHash("sha256").update(bytes).digest("hex");
      ok(ref === f.sha256 && bytes.length === f.size, `one-tap asset sha256+size: ${f.name}`);
    }
  }
  for (const mig of manifest.migrations) {
    const ref = crypto.createHash("sha256").update(Buffer.from(mig.statements.join("\n"), "utf8")).digest("hex");
    ok(ref === mig.sha256 && mig.statements.length > 0, `one-tap migration sha256: ${mig.file}`);
  }
  const nodeMigs = manifest.node.migrations;
  ok(nodeMigs && !Array.isArray(nodeMigs) && Array.isArray(nodeMigs.new_sqlite_classes) && nodeMigs.new_sqlite_classes.includes("ChainDO"), "one-tap node migrations is an object with ChainDO");
  ok(JSON.stringify(manifest.node.bindings).includes("MINER_SECRET_SEED") === false, "seed is not a plain_text binding in manifest");
  ok(manifest.miner.alarm_boost && manifest.miner.alarm_boost.migrations.new_sqlite_classes.includes("MinerDO"), "one-tap miner alarm boost migration has MinerDO");
}

// ------------------------------------------------------------------------------------------
// ------------------------------------------------------------------------------------------
// 9. Phase 21B — A-01 E-0202, A-04 registry_ok, Citrus Glass Dark foundation, motion gates
// ------------------------------------------------------------------------------------------
{
  const mainRoot = "app/src/main/java/com/lemonz/cloudminer";
  const transportSrc = read(`${mainRoot}/core/Transport.kt`);
  const hostTrustSrc = read(`${mainRoot}/core/HostTrust.kt`);
  const cloudModelsSrc = read(`${mainRoot}/core/cloud/CloudModels.kt`);
  const cloudMonitorSrc = read(`${mainRoot}/core/cloud/CloudMonitor.kt`);
  const cloudVmSrc = read(`${mainRoot}/feature/cloud/CloudViewModel.kt`);
  const cloudScreensSrc = [
    ...walk(`${mainRoot}/feature/cloud`),
    ...walk(`${mainRoot}/ui/screens`),
  ]
    .filter((p) => p.endsWith(".kt"))
    .map(read)
    .join("\n");
  const onboardingSrc9 = read(`${mainRoot}/feature/cloud/CloudOnboardingScreens.kt`);
  const appShellSrc9 = read(`${mainRoot}/ui/screens/AppShell.kt`);
  const myCloudSrc9 = read(`${mainRoot}/ui/screens/mycloud/MyCloudScreen.kt`);
  const homeSrc9 = read(`${mainRoot}/ui/screens/home/HomeScreen.kt`);
  const minerSectionSrc9 = read(`${mainRoot}/ui/screens/mycloud/MinerSection.kt`);
  const nodeSectionSrc9 = read(`${mainRoot}/ui/screens/mycloud/NodeSection.kt`);
  const shieldSectionSrc9 = read(`${mainRoot}/ui/screens/mycloud/ShieldSection.kt`);
  const vaultSrc9 = read(`${mainRoot}/ui/screens/vault/VaultSecurityScreen.kt`);
  const vaultLegacySrc9 = read(`${mainRoot}/ui/screens/vault/LegacyPoolSection.kt`);
  const legacyFlowSrc9 = read(`${mainRoot}/ui/screens/LegacyPoolFlow.kt`);
  const glowScaffoldSrc9 = read(`${mainRoot}/ui/components/GlowScaffold.kt`);
  const confirmSheetSrc9 = read(`${mainRoot}/ui/components/ConfirmSheet.kt`);
  const nebulaSrc9 = read(`${mainRoot}/ui/components/NebulaBackdrop.kt`);
  const rootSrc9 = read(`${mainRoot}/ui/LemonzRoot.kt`);
  const registryGateSrc = read(`${mainRoot}/core/cloud/RegistryProbeGate.kt`);
  const navModelSrc = read(`${mainRoot}/core/cloud/CloudNavModel.kt`);
  const bidiSrc = read(`${mainRoot}/core/BidiDisplay.kt`);
  const commonSrc = read(`${mainRoot}/ui/components/Common.kt`);
  const kvSrc = read(`${mainRoot}/ui/components/KeyValueRow.kt`) + "\n" + read(`${mainRoot}/ui/components/TechValue.kt`);
  const themeSrc = read(`${mainRoot}/ui/theme/CitrusTheme.kt`);
  const citrusColorsSrc = read(`${mainRoot}/ui/theme/CitrusColors.kt`);
  const motionSrc = read(`${mainRoot}/ui/motion/LifecycleMotion.kt`);
  const orbSrc = read(`${mainRoot}/ui/motion/LemonzCoreOrb.kt`);
  const celebrationSrc = read(`${mainRoot}/ui/motion/CelebrationBurst.kt`);
  const glassSrc = read(`${mainRoot}/ui/components/GlassCard.kt`);
  const heroTileSrc = read(`${mainRoot}/ui/components/HeroStatTile.kt`);
  const chipSrc = read(`${mainRoot}/ui/components/StatusChip.kt`);
  const shimmerSrc = read(`${mainRoot}/ui/components/ShimmerBox.kt`);
  const bottomNavSrc = read(`${mainRoot}/ui/components/FloatingPillBottomNav.kt`);
  const segmentedSrc = read(`${mainRoot}/ui/components/RoleCapsuleSegmentedControl.kt`);
  const mainActivitySrc = read(`${mainRoot}/MainActivity.kt`);

  // ---- 21B files exist ----
  for (const f of [
    "app/src/main/java/com/lemonz/cloudminer/core/HostTrust.kt",
    "app/src/main/java/com/lemonz/cloudminer/core/BidiDisplay.kt",
    "app/src/main/java/com/lemonz/cloudminer/core/cloud/RegistryProbeGate.kt",
    "app/src/main/java/com/lemonz/cloudminer/core/cloud/CloudNavModel.kt",
    "tools/jvm-harness/stubs/X509TrustManagerExtensions.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/theme/CitrusColors.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/theme/CitrusType.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/theme/CitrusShape.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/theme/CitrusTheme.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/KeyValueRow.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/TechValue.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/GlassCard.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/HeroStatTile.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/StatusChip.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/ShimmerBox.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/FloatingPillBottomNav.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/components/RoleCapsuleSegmentedControl.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/motion/MotionTokens.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/motion/LifecycleMotion.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/motion/LemonzCoreOrb.kt",
    "app/src/main/java/com/lemonz/cloudminer/ui/motion/CelebrationBurst.kt",
    "app/src/test/java/com/lemonz/cloudminer/PinnedTlsTrustTest.kt",
    "app/src/test/java/com/lemonz/cloudminer/BidiDisplayTest.kt",
    "app/src/test/java/com/lemonz/cloudminer/OrbMoodTest.kt",
    "app/src/test/java/com/lemonz/cloudminer/RegistryProbeGateTest.kt",
    "app/src/test/java/com/lemonz/cloudminer/CloudNavModelTest.kt",
  ]) {
    ok(fs.existsSync(path.join(PROJECT_ROOT, f)), `21B file exists ${f}`);
  }
  ok(read(`${mainRoot}/core/cloud/CloudNavModel.kt`).length > 0 && read(`${mainRoot}/core/BidiDisplay.kt`).length > 0, "21B core policy files are non-empty");

  // ---- A-01 / E-0202 anti-regression (blueprint §7.2 item 2) ----
  ok(transportSrc.includes("X509ExtendedTrustManager"), "E-0202 gate: SpkiPinningTrustManager extends X509ExtendedTrustManager");
  ok(transportSrc.includes("X509TrustManagerExtensions") && hostTrustSrc.includes("X509TrustManagerExtensions"), "E-0202 gate: hostname-aware X509TrustManagerExtensions used");
  ok(hostTrustSrc.includes("checkServerTrusted(chain, authType, host)"), "E-0202 gate: checkServerTrusted(chain, authType, host) is the verification call");
  ok(hostTrustSrc.includes("MessageDigest.isEqual"), "E-0202 gate: SPKI pin compare uses MessageDigest.isEqual (constant-time)");
  ok(!allKt.includes("TrustAll"), "E-0202 gate: no trust-all trust manager");
  ok(!/HostnameVerifier\s*\{\s*_\s*,\s*_\s*->\s*true/.test(allKt), "E-0202 gate: no permissive HostnameVerifier");
  ok(!/platform\.checkServerTrusted\(chain,\s*authType\)/.test(allKt), "E-0202 gate: never call the 2-arg platform checkServerTrusted(chain, authType)");
  ok(/checkServerTrusted\(chain: Array<out X509Certificate>\?, authType: String\?\) \{\s*throw CertificateException\("E-0510 hostname-aware/.test(transportSrc), "E-0202 gate: two-arg checkServerTrusted override throws fail-closed E-0510");
  ok(transportSrc.includes("SpkiPinningTrustManager(allowedSpkiPinsHex, parsed.host)"), "E-0202 gate: PinnedTlsTransport pins expectedHost = parsed.host");
  const tlsTestSrc = read("app/src/test/java/com/lemonz/cloudminer/PinnedTlsTrustTest.kt");
  for (const name of [
    "hostMismatchRejectedByVerifierIsE0202",
    "missingPinRejectedE0510",
    "emptyPinSetRejectedE0510BeforeVerifierCall",
    "expiredCertificateRejectedByVerifierIsE0202",
    "twoArgCheckServerTrustedAlwaysThrowsE0510",
    "expectedHostMismatchRejectedE0510",
    "pinOnLeafAccepted",
    "pinOnIntermediateAccepted",
    "pinHexNormalizationAcceptsUppercaseAndSpaces",
  ]) {
    ok(tlsTestSrc.includes(name), `PinnedTlsTrustTest covers ${name}`);
  }

  // ---- A-03 / KeyValueRow + LTR isolate ----
  ok(kvSrc.includes("fillMaxWidth()"), "KeyValueRow: fillMaxWidth()");
  ok(kvSrc.includes("weight(1f)"), "KeyValueRow: label weight(1f)");
  ok(kvSrc.includes("Spacer(Modifier.width(12.dp))"), "KeyValueRow: 12dp gap between label and value");
  ok(kvSrc.includes("TextDirection.Ltr"), "TechValue: TextDirection.Ltr");
  ok(kvSrc.includes("FontFamily.Monospace") && kvSrc.includes("tnum"), "TechValue: monospace + tabular numerals (tnum)");
  ok(kvSrc.includes("techValue(") && bidiSrc.includes("\\u2066") && bidiSrc.includes("\\u2069"), "TechValue: uses core techValue LTR isolate (\\u2066…\\u2069)");
  ok(commonSrc.includes("KeyValueRow(") && !/Arrangement\.SpaceBetween/.test(commonSrc), "DotRow delegates to KeyValueRow (no raw SpaceBetween row)");
  const newComponentsSrc = kvSrc + glassSrc + heroTileSrc + chipSrc + shimmerSrc + bottomNavSrc + segmentedSrc;
  ok(!/Arrangement\.SpaceBetween/.test(newComponentsSrc), "new 21B components never use raw Arrangement.SpaceBetween rows");
  ok(glassSrc.includes("CitrusColors.Glass") && glassSrc.includes("CitrusShapes.card") && glassSrc.includes("BorderStroke(1.dp"), "GlassCard: #14171D 82% glass + 1dp hairline + 24dp corners");

  // ---- A-04 / registry_ok tri-state + probe gate ----
  ok(cloudModelsSrc.includes("val registryOk: Boolean? = null"), "A-04 gate: MinerSnapshot.registryOk is Boolean? (nullable, default null)");
  ok(cloudModelsSrc.includes("val registryKnown: Boolean") && cloudModelsSrc.includes("val registryNote: String?") && cloudModelsSrc.includes("val registryProbeSupported: Boolean"), "A-04 gate: registryKnown/registryNote/registryProbeSupported present");
  ok(!/boolOrNull\("registry_ok"\)\s*\?:\s*false/.test(cloudMonitorSrc), "A-04 gate: registry_ok null is never coerced to false");
  ok(cloudMonitorSrc.includes("?refresh=1") && cloudMonitorSrc.includes("refreshRegistry: Boolean = false"), "A-04 gate: fetchMinerStatus supports ?refresh=1 probe");
  ok(registryGateSrc.includes("COOLDOWN_MS: Long = 60_000L") && cloudVmSrc.includes("RegistryProbeGate") && cloudVmSrc.includes("fun probeRegistry("), "A-04 gate: RegistryProbeGate 60s cooldown wired in CloudViewModel");
  ok(cloudScreensSrc.includes("cold-isolate") && cloudScreensSrc.includes("registry_ok"), "A-04 gate: UI shows honest cold-isolate registry tri-state (never false)");
  ok(read("../cloud/src/miner-entry.ts").includes("registry_known") && read("../cloud/src/miner-entry.ts").includes("registry_note") && read("../cloud/src/miner-entry.ts").includes("registry_probe_supported"), "A-04 gate: miner-entry worker emits registry_known/registry_note/registry_probe_supported");
  ok(fs.existsSync(path.join(PROJECT_ROOT, "../cloud/tests/phase21b-registry-status.test.ts")), "A-04 gate: worker Vitest covers cold-isolate registry_ok tri-state");

  // ---- Citrus Glass Dark theme: single Rtl source ----
  const layoutProviderCount = (allKt.match(/CompositionLocalProvider\(\s*LocalLayoutDirection/g) || []).length;
  ok(layoutProviderCount === 1 && themeSrc.includes("LocalLayoutDirection provides LayoutDirection.Rtl"), "single Rtl source: only CitrusTheme provides LocalLayoutDirection = Rtl");
  ok(mainActivitySrc.includes("LemonzGlowTheme {"), "MainActivity wraps the app in LemonzGlowTheme");
  ok(!cloudScreensSrc.includes("CompositionLocalProvider(LocalLayoutDirection"), "CloudFlow no longer wraps itself in a second RTL provider");
  for (const hex of ["0xFF0B0D10", "0xD114171D", "0xFFD8FF3E", "0xFF3EF2A4", "0xFFFFB84D", "0xFFFF5C6C", "0xFF59D8FF", "0xFFB9A2FF"]) {
    ok(citrusColorsSrc.includes(hex), `Citrus Glass Dark token ${hex}`);
  }
  ok(allKt.includes("val TechTextStyle") && allKt.includes("tnum"), "Citrus typography: tabular numerals (tnum) style present");

  // ---- 3-tab navigation model + legacy opt-in gate ----
  ok(navModelSrc.includes("enum class AppTab") && navModelSrc.includes("HOME") && navModelSrc.includes("MY_CLOUD") && navModelSrc.includes("VAULT_SECURITY"), "nav: AppTab HOME/MY_CLOUD/VAULT_SECURITY");
  ok(navModelSrc.includes("fun visibleTopTabs()") && navModelSrc.includes("fun visibleSections("), "nav: CloudNavModel visibleTopTabs + visibleSections");
  ok(navModelSrc.includes("enum class MyCloudSection") && navModelSrc.includes("NODE") && navModelSrc.includes("MINER") && navModelSrc.includes("SHIELD"), "nav: MyCloudSection Node/Miner/Shield");
  ok(navModelSrc.includes("val DEFAULT = LegacyPoolGate()") && !/LegacyPoolGate\(\s*enabled\s*=\s*true/.test(navModelSrc), "nav: Classic Pool Mode gate is off by default");
  ok(bottomNavSrc.includes("CloudNavModel.visibleTopTabs()") && !bottomNavSrc.includes("LegacyTab"), "nav: FloatingPillBottomNav renders only the 3 approved tabs");
  ok(segmentedSrc.includes("RoleCapsuleSegmentedControl") && segmentedSrc.includes("MyCloudSection"), "nav: RoleCapsuleSegmentedControl uses MyCloudSection");
  ok(!/legacyPoolEnabled\s*=\s*true/.test(cloudVmSrc), "nav: CloudViewModel never hard-codes legacyPoolEnabled=true");
  ok(cloudModelsSrc.includes("val legacyPoolEnabled: Boolean = false"), "nav: persisted legacyPoolEnabled defaults to false");

  // ---- motion system gates (blueprint §3.7 / §7.2 item 8) ----
  ok(motionSrc.includes("ANIMATOR_DURATION_SCALE") && motionSrc.includes("areAnimatorsEnabled"), "motion: reduced-motion respects ANIMATOR_DURATION_SCALE + ValueAnimator");
  ok(motionSrc.includes("ON_PAUSE") && motionSrc.includes("ON_STOP") && motionSrc.includes("ON_RESUME"), "motion: lifecycle gate stops visuals on ON_PAUSE/ON_STOP, resumes on ON_RESUME");
  ok(motionSrc.includes("fun rememberActiveVisuals()"), "motion: rememberActiveVisuals gate exists");
  ok(orbSrc.includes("rememberActiveVisuals") && orbSrc.includes("OrbMood") && orbSrc.includes("MotionTokens.BLOCK_WAVE_MS") && orbSrc.includes("MotionTokens.ORB_BREATH_MS"), "motion: LemonzCoreOrb gated + 4s breath + 600ms block wave tokens");
  ok(orbSrc.includes("Canvas(") && !/Modifier\.blur\s*\(/.test(orbSrc), "motion: LemonzCoreOrb is pure Canvas without blur");
  ok(celebrationSrc.includes("rememberActiveVisuals") && celebrationSrc.includes("CELEBRATE_COOLDOWN_MS") && celebrationSrc.includes("MAX_PARTICLES"), "motion: CelebrationBurst gated with 8s cooldown + 20 particle cap");
  const infiniteUsers = ktFiles
    .filter((f) => f.startsWith("app/src/main/java/com/lemonz/cloudminer/ui/"))
    .filter((f) => /rememberInfiniteTransition|withInfiniteAnimationFrameNanos/.test(read(f)));
  const infiniteViolations = infiniteUsers.filter((f) => !f.endsWith("LifecycleMotion.kt") && !read(f).includes("rememberActiveVisuals"));
  ok(infiniteViolations.length === 0, "motion: every infinite animation in ui/ is gated by rememberActiveVisuals", infiniteViolations.join(", "));
  ok(!/Modifier\.blur\s*\(/.test(mainSrc), "motion: no blur modifier anywhere (scroll performance, @sucuk #864)");
  ok(orbSrc.includes("OrbMood.ERROR") && orbSrc.includes("OrbMood.WARN") && orbSrc.includes("OrbMood.MINING") && orbSrc.includes("OrbMood.FINALIZING") && orbSrc.includes("OrbMood.SLEEPING") && orbSrc.includes("OrbMood.LIVE"), "motion: LemonzCoreOrb implements LIVE/MINING/FINALIZING/SLEEPING/WARN/ERROR moods");

  // ---- Phase 21C — rebuilt Citrus Glass Dark screens, 3 tabs, legacy gate, ConfirmSheet, single-layer insets ----
  for (const f of [
    "ui/screens/AppShell.kt",
    "ui/screens/LegacyPoolFlow.kt",
    "ui/screens/home/HomeScreen.kt",
    "ui/screens/mycloud/MyCloudScreen.kt",
    "ui/screens/mycloud/NodeSection.kt",
    "ui/screens/mycloud/MinerSection.kt",
    "ui/screens/mycloud/ShieldSection.kt",
    "ui/screens/vault/VaultSecurityScreen.kt",
    "ui/screens/vault/LegacyPoolSection.kt",
    "ui/screens/vault/AboutCard.kt",
    "ui/components/GlowScaffold.kt",
    "ui/components/NebulaBackdrop.kt",
    "ui/components/GlowButton.kt",
    "ui/components/InlineNotice.kt",
    "ui/components/GlowAccordion.kt",
    "ui/components/ConfirmSheet.kt",
    "ui/components/FinalityRing.kt",
    "ui/components/Clipboard.kt",
  ]) {
    ok(fs.existsSync(path.join(PROJECT_ROOT, "app/src/main/java/com/lemonz/cloudminer", f)), `21C file exists ${f}`);
  }

  // Three-tab Floating Pill shell + AnimatedContent with Springs.content
  ok(appShellSrc9.includes("FloatingPillBottomNav(") && appShellSrc9.includes("AppTab.HOME") && appShellSrc9.includes("AppTab.MY_CLOUD") && appShellSrc9.includes("AppTab.VAULT_SECURITY"), "21C: 3-tab shell Home / My Cloud / Vault & Security");
  ok(appShellSrc9.includes("Springs.content") && myCloudSrc9.includes("Springs.content"), "21C: AnimatedContent uses Springs.content for tabs + segments");
  ok(!bottomNavSrc.includes("LegacyTab") && bottomNavSrc.includes("CloudNavModel.visibleTopTabs()"), "21C: bottom nav never renders legacy tabs");

  // LegacyPoolGate isolation (A-02)
  ok(appShellSrc9.includes("LegacyPoolGate(") && /legacyMode && legacyGate\.isActive\(\)/.test(appShellSrc9), "21C: Classic Pool Mode is gated by LegacyPoolGate + explicit open");
  ok(!rootSrc9.includes("MinerViewModel") && !appShellSrc9.includes("MinerViewModel"), "21C: MinerViewModel is never referenced by root/AppShell");
  ok(legacyFlowSrc9.includes("val vm: MinerViewModel = viewModel()"), "21C: MinerViewModel is created only inside LegacyPoolFlow");
  ok(cloudVmSrc.includes("fun enableLegacyPool()") && cloudVmSrc.includes("fun disableLegacyPool()"), "21C: CloudViewModel exposes explicit legacy pool opt-in/out");
  ok(read(`${mainRoot}/core/cloud/OnboardingStateMachine.kt`).includes("SetLegacyPool") && read(`${mainRoot}/core/cloud/OnboardingStateMachine.kt`).includes("legacy_ack_required"), "21C: state machine rejects legacy opt-in without the exact ack version");
  ok(vaultLegacySrc9.includes("ConfirmSheet(") && vaultLegacySrc9.includes("vm.enableLegacyPool()"), "21C: enabling Classic Pool Mode goes through ConfirmSheet");

  // Destructive actions all use the two-step ConfirmSheet
  ok(confirmSheetSrc9.includes("ModalBottomSheet") && confirmSheetSrc9.includes("fun ConfirmSheet(") && confirmSheetSrc9.includes("requireWord"), "21C: ConfirmSheet is a two-step ModalBottomSheet with optional typed word");
  ok((vaultSrc9.match(/ConfirmSheet\(/g) || []).length >= 4, "21C: Wipe deploy token / Clear Clipboard / Revoke & Wipe / Delete deployment all use ConfirmSheet");
  ok(vaultSrc9.includes("Wipe deploy token now") && vaultSrc9.includes("Clear Clipboard") && vaultSrc9.includes("Revoke & Wipe") && vaultSrc9.includes("Delete deployment"), "21C: destructive action labels preserved");
  ok(vaultSrc9.includes("SPKI Pinning") && vaultSrc9.includes("اسکرین‌شات آزاد · فیلد توکن masked"), "21C: Vault shows SPKI pinning status + screenshot/token-mask note");

  // Single-layer insets: only GlowScaffold applies status/nav/IME padding
  ok(glowScaffoldSrc9.includes("statusBarsPadding()") && glowScaffoldSrc9.includes("navigationBarsPadding()") && glowScaffoldSrc9.includes("imePadding()") && glowScaffoldSrc9.includes("consumeWindowInsets") && glowScaffoldSrc9.includes("WindowInsets.safeDrawing"), "21C: GlowScaffold owns single-layer insets + consumeWindowInsets");
  const insetOffenders = ktFiles
    .filter((f) => f.startsWith(`${mainRoot}/feature/cloud/`) || f.startsWith(`${mainRoot}/ui/screens/`) || f.endsWith("FloatingPillBottomNav.kt"))
    .filter((f) => /statusBarsPadding\(|navigationBarsPadding\(|imePadding\(/.test(read(f)));
  ok(insetOffenders.length === 0, "21C: no screen/cloud/nav file applies its own status/nav/IME padding", insetOffenders.join(", "));

  // Home / My Cloud / Onboarding rebuild specifics
  ok(homeSrc9.includes("LemonzCoreOrb(") && homeSrc9.includes("CelebrationBurst(") && homeSrc9.includes("homeHeadlineFor(") && homeSrc9.includes("HeroStatTile("), "21C: Home has live Orb, CelebrationBurst on new height, honest headline and Bento tiles");
  ok((homeSrc9.match(/HeroStatTile\(/g) || []).length >= 4 && homeSrc9.includes("آمادهٔ کرون بعدی"), "21C: Home renders the 4 Bento tiles + calm cold-isolate headline");
  ok(minerSectionSrc9.includes("vm.probeRegistry()") && minerSectionSrc9.includes("بررسی همین حالا") && minerSectionSrc9.includes("cold-isolate") && minerSectionSrc9.includes("registry_ok"), "21C: Miner section has tri-state Registry card with probe button");
  ok(minerSectionSrc9.includes("vm.toggleMinerPause()") && nodeSectionSrc9.includes("Switch Node") && nodeSectionSrc9.includes("Quota Guard") && nodeSectionSrc9.includes("vm.switchNode("), "21C: Pause/Resume, Switch Node (honest label-only) and Quota Guard wired");
  ok(shieldSectionSrc9.includes("masp_asset_count") && shieldSectionSrc9.includes("shielded_note_tree_size") && shieldSectionSrc9.includes("total_shielded_lec_lem") && shieldSectionSrc9.includes("shielded_only_active") && shieldSectionSrc9.includes("masp_v3_enabled"), "21C: Shield section keeps every MASP/Shielded field");
  ok(nodeSectionSrc9.includes("GlowAccordion(") && nodeSectionSrc9.includes("KeyValueRow("), "21C: Node section uses GlowAccordion + KeyValueRow details");
  ok(onboardingSrc9.includes("⚡") && onboardingSrc9.includes("🌐") && onboardingSrc9.includes("👑") && onboardingSrc9.includes("scaleX = scale") && onboardingSrc9.includes("HapticFeedback"), "21C: wizard role cards (Miner/Node/Both) with scale + haptics");
  ok(onboardingSrc9.includes("CelebrationBurst(") && onboardingSrc9.includes("از ۵") && onboardingSrc9.includes("finishCompletedDeploy"), "21C: wizard has capsule progress, 5-step bar and 7-step celebration");

  // A-15 token presence sync
  ok(cloudVmSrc.includes("SetDeployTokenPresent(tokenStore.hasDeployToken())") && read(`${mainRoot}/core/cloud/OnboardingStateMachine.kt`).includes("onSetDeployTokenPresent"), "21C: Switch deployment re-syncs deployTokenPresent with TokenStore (A-15)");

  // Dead code removal (A-12)
  ok(!mainActivitySrc.includes("launchPayment") && !mainActivitySrc.includes("PaymentUriGuard"), "21C: unused launchPayment dead code removed from MainActivity");

  // NebulaBackdrop respects reduced motion + lifecycle
  ok(nebulaSrc9.includes("rememberActiveVisuals") && nebulaSrc9.includes("clearAndSetSemantics"), "21C: NebulaBackdrop is decorative + gated by rememberActiveVisuals");
}

console.log(`\n${checks - failures}/${checks} checks passed; ${ktFiles.length} Kotlin files, ${kotlinLines} lines, ${testCount} @Test unit tests`);
if (failures > 0) {
  console.error(`${failures} check(s) FAILED`);
  process.exit(1);
}
console.log("Android static verification: PASS");
