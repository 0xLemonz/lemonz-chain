#!/usr/bin/env node
// Phase 6 / Phase 17 release-readiness gate (Agent #589 / Suçuk #580/#584 / Phase 17A).
//
// The debug build intentionally ships with FAIL-CLOSED defaults:
//   - BOOTSTRAP_SPKI_PINS = ""  (E-0510 until real pins are injected at build time)
//   - release signing = unsigned unless the owner's LEC_ANDROID_KEYSTORE_* env is set
//
// A RELEASE APK built without bootstrap SPKI pins cannot fetch the signed pin manifest
// from `https://lec-edge.lemonz-chain.workers.dev/v1/pool/pins` (fail-closed E-0510), so
// this gate FAILS a tag/release build until at least TWO real pins (current leaf +
// backup intermediate, e.g. from research/releases/LIVE-SPKI-PINS.txt) are supplied at
// build time through the same channel build.gradle.kts reads:
//
//   LEC_BOOTSTRAP_SPKI_PINS=hex1,hex2  node tools/verify_release_gate.mjs
//   node tools/verify_release_gate.mjs --bootstrapSpkiPins=hex1,hex2
//
// It is wired into the `android-apk` job for `refs/tags/v*` only, so ordinary main-branch
// CI stays green. Wave 5 removed the fake `gw1.pool.lemonz.example` domain + NSC pins
// (Cloudflare rotates its short-lived certs); the network security config is therefore
// checked for system-trust-only, no user CAs, no cleartext, no fake pins — the runtime
// SPKI pinning lives in PinnedTlsTransport (PinnedConfig manifest + BOOTSTRAP_SPKI_PINS).
//
// Usage: node tools/verify_release_gate.mjs   (run from apps/android-cloud-miner)

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let failures = 0;

function check(cond, label, detail = "") {
  if (cond) {
    console.log(`ok    ${label}`);
  } else {
    failures++;
    console.error(`FAIL  ${label}${detail ? " — " + detail : ""}`);
  }
}

const gradle = fs.readFileSync(path.join(ROOT, "app/build.gradle.kts"), "utf8");
const nsc = fs.readFileSync(path.join(ROOT, "app/src/main/res/xml/network_security_config.xml"), "utf8");

/**
 * G-7 fix (Phase 23C) — read a single key from `gradle.properties` (java.util.Properties
 * style: `key=value` / `key: value`, comments `#`/`!`, backslash line continuations).
 * `app/build.gradle.kts` already honours `lec.bootstrapSpkiPins` from the project's
 * gradle.properties, so the release gate must read the exact same channel instead of
 * failing just because the value was not exported as an env var.
 */
function readGradleProperty(name) {
  const propsPath = path.join(ROOT, "gradle.properties");
  if (!fs.existsSync(propsPath)) return "";
  const lines = fs.readFileSync(propsPath, "utf8").split(/\r?\n/);
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`^\\s*${escaped}\\s*[=:]\\s*(.*)$`);
  let value = "";
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*[#!]/.test(line)) continue;
    const m = re.exec(line);
    if (!m) continue;
    let v = m[1];
    while (/\\\s*$/.test(v) && i + 1 < lines.length) {
      v = v.replace(/\\\s*$/, "");
      i++;
      v += lines[i];
    }
    value = v.trim();
  }
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    value = value.slice(1, -1).trim();
  }
  return value;
}

const urlMatch = /buildConfigField\("String",\s*"POOL_API_DEFAULT_URL",\s*"\\"([^"\\]*)\\""\)/.exec(gradle);
const url = urlMatch ? urlMatch[1] : "";
check(
  url.startsWith("https://") &&
    !/\.(example|invalid|test|localhost)(:|\/|$)/i.test(url) &&
    url !== "https://localhost",
  "POOL_API_DEFAULT_URL is a real https host (no .example/.invalid/.test placeholder)",
  `got "${url}"`,
);

// ---- build-time bootstrap SPKI pins (never hardcoded in gradle) --------------------
check(
  gradle.includes("lec.bootstrapSpkiPins") && gradle.includes("LEC_BOOTSTRAP_SPKI_PINS"),
  "build.gradle.kts reads -Plec.bootstrapSpkiPins / LEC_BOOTSTRAP_SPKI_PINS",
);
check(
  !/buildConfigField\("String",\s*"BOOTSTRAP_SPKI_PINS",\s*"\\"[0-9a-f]{64}/.test(gradle),
  "BOOTSTRAP_SPKI_PINS is not hardcoded in app/build.gradle.kts",
);

const argPins = (() => {
  const arg = process.argv.slice(2).find((a) => a.startsWith("--bootstrapSpkiPins="));
  return arg ? arg.slice("--bootstrapSpkiPins=".length) : "";
})();
const envPins = (process.env.LEC_BOOTSTRAP_SPKI_PINS ?? process.env.BOOTSTRAP_SPKI_PINS ?? "").trim();
const gradlePropsPins = readGradleProperty("lec.bootstrapSpkiPins").trim();
const pinsRaw = envPins || argPins.trim() || gradlePropsPins;
const pinsSource = envPins
  ? "env"
  : argPins.trim()
    ? "arg"
    : gradlePropsPins
      ? "gradle.properties"
      : "none";
console.log(`pins source: ${pinsSource}`);
const pins = pinsRaw
  .split(",")
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);
const uniquePins = [...new Set(pins)];
check(
  pins.length >= 2,
  "BOOTSTRAP_SPKI_PINS is provisioned with >= 2 pins (current leaf + backup intermediate)",
  `got ${pins.length} pin(s); supply LEC_BOOTSTRAP_SPKI_PINS or set lec.bootstrapSpkiPins in gradle.properties (see research/releases/LIVE-SPKI-PINS.txt)`,
);
check(
  pins.length > 0 && pins.every((p) => /^[0-9a-f]{64}$/.test(p)),
  "every BOOTSTRAP_SPKI_PINS value is a lowercase 64-hex SHA-256 SPKI pin",
);
check(
  uniquePins.length === pins.length,
  "BOOTSTRAP_SPKI_PINS contains no duplicate pins",
  `unique=${uniquePins.length}`,
);

// ---- network security config (Wave 5: runtime pinning, system trust only) ----------
const nscCode = nsc.replace(/<!--[\s\S]*?-->/g, "");
const domains = [...nscCode.matchAll(/<domain[^>]*>([^<]+)<\/domain>/g)].map((m) => m[1].trim());
check(
  domains.length > 0 && domains.every((d) => !/\.(example|invalid|test|localhost)$/i.test(d)),
  "network_security_config domains are real hosts (not .example)",
  `domains=${domains.join(",")}`,
);
check(!/<certificates\s+src="user"/.test(nscCode), "network_security_config trusts no user CAs");
check(!/debug-overrides/.test(nscCode), "network_security_config has no debug overrides");
check(/cleartextTrafficPermitted="false"/.test(nscCode), "network_security_config blocks cleartext");
const fakePin = (p) => /^([A-Za-z0-9])\1+=$/.test(p) || p.startsWith("AAAA") || p.startsWith("BBBB");
const pinTags = [...nscCode.matchAll(/<pin\s+digest="SHA-256">([^<]+)<\/pin>/g)].map((m) => m[1].trim());
check(
  pinTags.every((p) => !fakePin(p) && Buffer.from(p, "base64").length === 32),
  "network_security_config carries no placeholder SPKI pins",
  `pins=${pinTags.length}`,
);
const workersCfg = [...nscCode.matchAll(/<domain-config[^>]*>([\s\S]*?)<\/domain-config>/g)]
  .map((m) => m[1])
  .find((body) => body.includes(">workers.dev</domain>"));
check(
  !!workersCfg && workersCfg.includes('includeSubdomains="true"') && workersCfg.includes('<certificates src="system"') && !workersCfg.includes('src="user"'),
  "workers.dev domain-config: subdomains + system trust only",
);

if (failures > 0) {
  console.error(
    `\nRelease gate FAILED: ${failures} release-readiness check(s) failed. Build with` +
      ` real bootstrap SPKI pins, e.g.:\n` +
      `  LEC_BOOTSTRAP_SPKI_PINS=<leaf-hex>,<intermediate-hex> ./gradlew :app:assembleRelease\n` +
      `  (or -Plec.bootstrapSpkiPins=<leaf-hex>,<intermediate-hex>; live values: research/releases/LIVE-SPKI-PINS.txt)`,
  );
  process.exit(1);
}
console.log("\nAndroid release-readiness gate: PASS");
