#!/usr/bin/env node
// Phase 6 release-readiness gate (Agent #589 / Suçuk #580/#584).
//
// The debug build intentionally ships with fail-closed PLACEHOLDER values:
//   - POOL_API_DEFAULT_URL = "https://gw1.pool.lemonz.example"
//   - BOOTSTRAP_SPKI_PINS  = ""                (fail-closed E-0510 until provisioned)
//   - network_security_config.xml pins = "AAAA…=" / "BBBB…="
//
// That is safe for a debug/CI artifact, but a RELEASE APK built with those placeholders
// would either be unable to connect (fail-closed) or pin fake SPKI hashes. This gate
// FAILS a tag/release build until real values are provisioned. It is wired into the
// `android-apk` job for `refs/tags/v*` only, so ordinary main-branch CI stays green.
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

const urlMatch = /buildConfigField\("String",\s*"POOL_API_DEFAULT_URL",\s*"\\"([^"\\]*)\\""\)/.exec(gradle);
const url = urlMatch ? urlMatch[1] : "";
check(
  url.startsWith("https://") &&
    !/\.(example|invalid|test|localhost)(:|\/|$)/i.test(url) &&
    url !== "https://localhost",
  "POOL_API_DEFAULT_URL is a real https host (no .example/.invalid/.test placeholder)",
  `got "${url}"`,
);

const pinsMatch = /buildConfigField\("String",\s*"BOOTSTRAP_SPKI_PINS",\s*"\\"([^"\\]*)\\""\)/.exec(gradle);
const pinsRaw = pinsMatch ? pinsMatch[1] : "";
const pins = pinsRaw.split(",").map((s) => s.trim()).filter(Boolean);
check(
  pins.length >= 1 && pins.every((p) => /^[0-9a-f]{64}$/.test(p)),
  "BOOTSTRAP_SPKI_PINS is provisioned (lowercase hex SHA-256 SPKI pins, non-empty)",
  `got ${pins.length} pin(s)`,
);

const domains = [...nsc.matchAll(/<domain[^>]*>([^<]+)<\/domain>/g)].map((m) => m[1].trim());
check(
  domains.length > 0 && domains.every((d) => !/\.(example|invalid|test|localhost)$/i.test(d)),
  "network_security_config domain is a real host (not .example)",
  `domains=${domains.join(",")}`,
);

const pinTags = [...nsc.matchAll(/<pin\s+digest="SHA-256">([^<]+)<\/pin>/g)].map((m) => m[1].trim());
const fakePin = (p) => /^([A-Za-z0-9])\1+=$/.test(p) || p.startsWith("AAAA") || p.startsWith("BBBB");
const validB64Pin = (p) => {
  try {
    return Buffer.from(p, "base64").length === 32;
  } catch {
    return false;
  }
};
check(
  pinTags.length >= 2 && pinTags.every((p) => !fakePin(p) && validB64Pin(p)),
  "network_security_config SPKI pins are real 32-byte base64 hashes (not AAAA…/BBBB…)",
  `pins=${pinTags.length}`,
);

if (failures > 0) {
  console.error(
    `\nRelease gate FAILED: ${failures} placeholder value(s) remain. Provision the real domain,` +
      ` SPKI pins (network_security_config.xml + BOOTSTRAP_SPKI_PINS) before tagging a release.`,
  );
  process.exit(1);
}
console.log("\nAndroid release-readiness gate: PASS");
