#!/usr/bin/env node
// Deterministic builder for the Android one-tap bundle assets.
//
//   apps/android-cloud-miner/app/src/main/assets/one-tap/manifest.json
//   apps/android-cloud-miner/app/src/main/assets/one-tap/node/worker.mjs
//   apps/android-cloud-miner/app/src/main/assets/one-tap/node/gate.wasm
//   apps/android-cloud-miner/app/src/main/assets/one-tap/miner/worker.mjs
//
// The bundles are snapshots of the Cloud-LEC worker sources in `apps/cloud/`
// (bundled with esbuild, the gate wasm copied verbatim, migration SQL split into
// statements). The manifest pins SHA-256 + size of every file; `OneTapBundles.kt`
// re-verifies all of them (E-0705 on any mismatch) before upload.
//
// Output contains no timestamps and is byte-for-byte reproducible.
//
// Usage: node tools/build_one_tap_assets.mjs   (from apps/android-cloud-miner)

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(PROJECT_ROOT, "..", "..");
const CLOUD = path.join(REPO_ROOT, "apps", "cloud");
const ASSETS = path.join(PROJECT_ROOT, "app", "src", "main", "assets", "one-tap");

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");

// Phase 22A / 23A / 23C — public one-tap node defaults. Baked into the generated
// manifest so every fresh node AND every older node re-uploaded through
// "Rerun deploy (idempotent)" automatically joins the live edge's peer sync
// (BOOTSTRAP_PEERS + /v1/peers registry) and fail-closed verifies synced historical
// LECBLK5 / LECM3 blocks with the faucet operator PUBLIC key (never a seed).
const BOOTSTRAP_PEERS_DEFAULT = "https://lec-edge.lemonz-chain.workers.dev";
const PEERS_REGISTRY_URL_DEFAULT = "https://lec-edge.lemonz-chain.workers.dev/v1/peers";
const FAUCET_OPERATOR_PUBKEY_DEFAULT = "16b75d8c7bac49a17bac3bdf5694545343565cf6e2631f128d3a78d6cb18726b";

function esbuildBundle(entry, outfile, extraArgs = []) {
  const bin = path.join(CLOUD, "node_modules", ".bin", "esbuild");
  const args = [
    entry,
    "--bundle",
    "--format=esm",
    "--target=es2022",
    `--outfile=${outfile}`,
    ...extraArgs,
  ];
  const res = spawnSync(bin, args, { cwd: CLOUD, encoding: "utf8" });
  if (res.status !== 0) {
    throw new Error(`esbuild failed for ${entry}:\n${res.stderr}`);
  }
}

// Split SQL into statements, respecting `$$` blocks, single-quoted strings and comments.
function splitSql(sql) {
  const statements = [];
  let cur = "";
  let i = 0;
  let inSingle = false;
  let dollarTag = null;
  while (i < sql.length) {
    const c = sql[i];
    const n = sql[i + 1];
    if (dollarTag) {
      if (sql.startsWith(dollarTag, i)) {
        cur += dollarTag;
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      cur += c;
      i++;
      continue;
    }
    if (inSingle) {
      cur += c;
      if (c === "'") {
        if (n === "'") {
          cur += n;
          i += 2;
          continue;
        }
        inSingle = false;
      }
      i++;
      continue;
    }
    if (c === "-" && n === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && n === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end < 0 ? sql.length : end + 2;
      continue;
    }
    if (c === "'") {
      inSingle = true;
      cur += c;
      i++;
      continue;
    }
    if (c === "$") {
      const m = /^\$[A-Za-z0-9_]*\$/.exec(sql.slice(i));
      if (m) {
        dollarTag = m[0];
        cur += dollarTag;
        i += dollarTag.length;
        continue;
      }
    }
    if (c === ";") {
      const stmt = cur.trim();
      if (stmt.length > 0) statements.push(stmt);
      cur = "";
      i++;
      continue;
    }
    cur += c;
    i++;
  }
  const tail = cur.trim();
  if (tail.length > 0) statements.push(tail);
  return statements;
}

function readWranglerVars() {
  const text = fs.readFileSync(path.join(CLOUD, "wrangler.toml"), "utf8");
  const vars = {};
  for (const key of [
    "CHAIN_ID",
    "NETWORK_ID",
    "GENESIS_HASH",
    "CIRCUIT_VERSION",
    "SHIELDED_ONLY_HEIGHT",
    "TESTNET_FAUCET_ENABLED",
    "PINNED_VK_2_B64",
    "PINNED_VK_2_SHA256",
    "PINNED_VK_8_B64",
    "PINNED_VK_8_SHA256",
  ]) {
    const m = new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m").exec(text);
    if (!m) throw new Error(`wrangler.toml missing ${key}`);
    vars[key] = m[1];
  }
  return vars;
}

function main() {
  const vars = readWranglerVars();
  const pvkSha256 = sha256(Buffer.from("LEC_CLOUD_PVK_PIN_PENDING_CEREMONY_V1", "utf8"));
  const tmpDir = fs.mkdtempSync(path.join(process.env.TMPDIR || "/tmp", "lec-onetap-"));
  fs.rmSync(ASSETS, { recursive: true, force: true });
  fs.mkdirSync(path.join(ASSETS, "node"), { recursive: true });
  fs.mkdirSync(path.join(ASSETS, "miner"), { recursive: true });

  // ---- node bundle: entry.ts with the wasm import renamed to ./gate.wasm --------
  const tmpNode = path.join(tmpDir, "node.mjs");
  esbuildBundle(
    path.join(CLOUD, "src", "entry.ts"),
    tmpNode,
    [
      "--external:../wasm/lec_groth16_gate.wasm",
      "--external:../wasm/lec_groth16_gate_v2.wasm",
      "--external:../wasm/lec_groth16_gate_v3.wasm",
    ],
  );
  let nodeJs = fs.readFileSync(tmpNode, "utf8");
  nodeJs = nodeJs.replaceAll("../wasm/lec_groth16_gate.wasm", "./gate.wasm");
  nodeJs = nodeJs.replaceAll("../wasm/lec_groth16_gate_v2.wasm", "./gate_v2.wasm");
  nodeJs = nodeJs.replaceAll("../wasm/lec_groth16_gate_v3.wasm", "./gate_v3.wasm");
  const nodeJsPath = path.join(ASSETS, "node", "worker.mjs");
  fs.writeFileSync(nodeJsPath, nodeJs);
  const gateSrc = path.join(CLOUD, "wasm", "lec_groth16_gate.wasm");
  const gateDst = path.join(ASSETS, "node", "gate.wasm");
  fs.copyFileSync(gateSrc, gateDst);
  const gateV2Src = path.join(CLOUD, "wasm", "lec_groth16_gate_v2.wasm");
  const gateV2Dst = path.join(ASSETS, "node", "gate_v2.wasm");
  fs.copyFileSync(gateV2Src, gateV2Dst);
  const gateV3Src = path.join(CLOUD, "wasm", "lec_groth16_gate_v3.wasm");
  const gateV3Dst = path.join(ASSETS, "node", "gate_v3.wasm");
  fs.copyFileSync(gateV3Src, gateV3Dst);

  // ---- miner bundle: miner-entry.ts when present (Wave 2A), else worker.ts ------
  const minerEntry = path.join(CLOUD, "src", "miner-entry.ts");
  const minerSource = fs.existsSync(minerEntry)
    ? minerEntry
    : path.join(CLOUD, "src", "worker.ts");
  const tmpMiner = path.join(tmpDir, "miner.mjs");
  esbuildBundle(minerSource, tmpMiner);
  const minerJs = fs.readFileSync(tmpMiner, "utf8");
  fs.writeFileSync(path.join(ASSETS, "miner", "worker.mjs"), minerJs);
  fs.rmSync(tmpDir, { recursive: true, force: true });

  // ---- migrations ----------------------------------------------------------------
  const migrationsDir = path.join(CLOUD, "migrations");
  const migrations = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith(".sql"))
    .sort()
    .map((file) => {
      const statements = splitSql(fs.readFileSync(path.join(migrationsDir, file), "utf8"));
      return {
        file,
        sha256: sha256(Buffer.from(statements.join("\n"), "utf8")),
        statements,
      };
    });

  const fileEntry = (relPath, partName, contentType) => {
    const bytes = fs.readFileSync(path.join(ASSETS, relPath));
    return {
      name: relPath,
      part: partName,
      content_type: contentType,
      sha256: sha256(bytes),
      size: bytes.length,
    };
  };

  const nodeBindings = [
    { type: "durable_object_namespace", name: "CHAIN_DO", class_name: "ChainDO" },
    { type: "plain_text", name: "CHAIN_ID", text: vars.CHAIN_ID },
    { type: "plain_text", name: "NETWORK_ID", text: vars.NETWORK_ID },
    { type: "plain_text", name: "GENESIS_HASH", text: vars.GENESIS_HASH },
    { type: "plain_text", name: "CHAIN_DO_NAME", text: "${CHAIN_DO_NAME}" },
    { type: "plain_text", name: "CIRCUIT_VERSION", text: vars.CIRCUIT_VERSION },
    // Phase 14C/16: Shielded-Only cutover height (must equal the live network's
    // SHIELDED_ONLY_HEIGHT=30). Without this binding a fresh one-tap node would keep the
    // legacy public routes open forever instead of answering 410 E-1116 at height 30.
    { type: "plain_text", name: "SHIELDED_ONLY_HEIGHT", text: vars.SHIELDED_ONLY_HEIGHT },
    // Phase 20: align the one-tap node with `wrangler.toml` — the testnet faucet is
    // triple-locked in code (`TESTNET_FAUCET_ENABLED=1` + CHAIN_ID=lec-cloud-1 +
    // NETWORK_ID=1) and stays disabled on any other chain/network.
    { type: "plain_text", name: "TESTNET_FAUCET_ENABLED", text: vars.TESTNET_FAUCET_ENABLED },
    { type: "plain_text", name: "PQ_CAPABILITY_REQUIRED", text: "1" },
    { type: "plain_text", name: "LEC_STORAGE", text: "${LEC_STORAGE}" },
    { type: "plain_text", name: "PVK_SHA256", text: pvkSha256 },
    { type: "plain_text", name: "EXPECTED_PVK_SHA256", text: pvkSha256 },
    { type: "plain_text", name: "NODE_PUBLIC_URL", text: "${NODE_PUBLIC_URL}" },
    { type: "plain_text", name: "SOLO_BUDGET_ENABLED", text: "1" },
    { type: "plain_text", name: "LEASE_CEILING_RATIO", text: "${LEASE_CEILING_RATIO}" },
    { type: "plain_text", name: "PINNED_VK_2_B64", text: vars.PINNED_VK_2_B64 },
    { type: "plain_text", name: "PINNED_VK_2_SHA256", text: vars.PINNED_VK_2_SHA256 },
    { type: "plain_text", name: "PINNED_VK_8_B64", text: vars.PINNED_VK_8_B64 },
    { type: "plain_text", name: "PINNED_VK_8_SHA256", text: vars.PINNED_VK_8_SHA256 },
    { type: "plain_text", name: "PEERS_JSON", text: "${PEERS_JSON}" },
    // Phase 22A/23C — node-to-node automatic peer sync: baked public defaults.
    { type: "plain_text", name: "BOOTSTRAP_PEERS", text: BOOTSTRAP_PEERS_DEFAULT },
    { type: "plain_text", name: "PEERS_REGISTRY_URL", text: PEERS_REGISTRY_URL_DEFAULT },
    // Phase 23A/23C — Ed25519 PUBLIC key of the lec-edge faucet operator (never the seed).
    { type: "plain_text", name: "FAUCET_OPERATOR_PUBKEY", text: FAUCET_OPERATOR_PUBKEY_DEFAULT },
  ];

  const minerBindings = [
    { type: "plain_text", name: "CHAIN_ID", text: vars.CHAIN_ID },
    { type: "plain_text", name: "NETWORK_ID", text: vars.NETWORK_ID },
    // Phase 20 (E-0703 fix): `cloud-miner.ts` `pinsFromEnv()` reads EXPECTED_GENESIS_HASH
    // (NOT GENESIS_HASH) and fails closed with MISSING_PINS when it is absent. The old
    // GENESIS_HASH-only binding left `pins: null` / `pins_configured: false` on /status.
    { type: "plain_text", name: "EXPECTED_GENESIS_HASH", text: vars.GENESIS_HASH },
    { type: "plain_text", name: "EXPECTED_PVK_SHA256", text: pvkSha256 },
    { type: "plain_text", name: "CIRCUIT_VERSION", text: vars.CIRCUIT_VERSION },
    // S-09: the raw `zu…` address never goes into Worker metadata — only its two
    // SHA-256 identities, which `resolvePayoutIdentity()` hashes into the block header.
    { type: "plain_text", name: "PAYOUT_ADDR_HASH", text: "${PAYOUT_ADDR_HASH}" },
    { type: "plain_text", name: "MINER_PK", text: "${MINER_PK}" },
    { type: "plain_text", name: "MINER_ID", text: "${MINER_ID}" },
    { type: "plain_text", name: "HASHES_PER_INVOCATION", text: "96" },
    { type: "plain_text", name: "CPU_GUARD_MS", text: "6" },
    { type: "plain_text", name: "ALARM_BOOST", text: "${ALARM_BOOST}" },
    { type: "plain_text", name: "PEERS_JSON", text: "${PEERS_JSON}" },
    { type: "plain_text", name: "PEERS_REGISTRY_URL", text: "${PEERS_REGISTRY_URL}" },
  ];

  const manifest = {
    schema: 1,
    version: "1.0.0",
    chain_id: vars.CHAIN_ID,
    network_id: vars.NETWORK_ID,
    genesis_hash: vars.GENESIS_HASH,
    pvk_sha256: pvkSha256,
    circuit_version: Number(vars.CIRCUIT_VERSION),
    compatibility_date: "2026-12-01",
    compatibility_flags: [
      "webcrypto_ed25519_spec_verify",
      "webcrypto_modern_algorithms",
      "wasm_source_url_support",
      "fetch_redirect_error",
      "global_fetch_strictly_public",
    ],
    node: {
      main_module: "worker.mjs",
      schedule: "*/15 * * * *",
      files: [
        fileEntry("node/worker.mjs", "worker.mjs", "application/javascript+module"),
        fileEntry("node/gate.wasm", "gate.wasm", "application/wasm"),
        fileEntry("node/gate_v2.wasm", "gate_v2.wasm", "application/wasm"),
        fileEntry("node/gate_v3.wasm", "gate_v3.wasm", "application/wasm"),
      ],
      bindings: nodeBindings,
      migrations: { new_tag: "v1", new_sqlite_classes: ["ChainDO"] },
    },
    miner: {
      main_module: "worker.mjs",
      schedule: "* * * * *",
      files: [fileEntry("miner/worker.mjs", "worker.mjs", "application/javascript+module")],
      bindings: minerBindings,
      migrations: null,
      alarm_boost: {
        schedule: "*/15 * * * *",
        migrations: { new_tag: "v1", new_sqlite_classes: ["MinerDO"] },
        extra_bindings: [{ type: "durable_object_namespace", name: "MINER_DO", class_name: "MinerDO" }],
      },
    },
    migrations,
  };

  const manifestText = JSON.stringify(manifest, null, 2) + "\n";
  fs.writeFileSync(path.join(ASSETS, "manifest.json"), manifestText);
  const manifestSha = sha256(Buffer.from(manifestText, "utf8"));
  // Keep BuildConfig.ONE_TAP_BUNDLE_SHA256 in sync with the manifest pin.
  const gradlePath = path.join(PROJECT_ROOT, "app", "build.gradle.kts");
  const gradle = fs.readFileSync(gradlePath, "utf8");
  const updated = gradle.replace(
    /(ONE_TAP_BUNDLE_SHA256",\s*"\\")([0-9a-f]{64})(\\"")/,
    `$1${manifestSha}$3`,
  );
  if (updated !== gradle) fs.writeFileSync(gradlePath, updated);
  console.log(`one-tap assets written: manifest sha256 = ${manifestSha}`);
  console.log(`node worker ${fs.statSync(nodeJsPath).size} B · gate wasm ${fs.statSync(gateDst).size} B · miner worker ${fs.statSync(path.join(ASSETS, "miner", "worker.mjs")).size} B`);
  console.log(`migrations: ${migrations.map((m) => `${m.file}(${m.statements.length})`).join(", ")}`);
  return manifestSha;
}

main();
