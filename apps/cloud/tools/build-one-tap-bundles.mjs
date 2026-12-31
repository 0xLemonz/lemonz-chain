#!/usr/bin/env node
/**
 * Phase 7 Wave 2A — `tools/build-one-tap-bundles.mjs`
 *
 * Builds deterministic, SHA-256 manifest-checked One-Tap bundle artifacts for the
 * three deployment profiles (`node`, `miner`, `both`):
 *
 *   dist-one-tap/
 *     manifest.json          (schema `lec-one-tap-v1`, no timestamps → byte-stable)
 *     node/worker.mjs        esbuild bundle of `src/entry.ts` (lec-node + ChainDO)
 *     node/gate.wasm         copy of `wasm/lec_groth16_gate.wasm`
 *     miner/worker.mjs       esbuild bundle of `src/miner-entry.ts` (cron-only miner + MinerDO class)
 *
 * Determinism: two consecutive runs produce byte-identical output (same SHA-256).
 * `--check` rebuilds into a temp directory and verifies the existing `dist-one-tap/`
 * is byte-identical (CI gate, no write to `dist-one-tap/`).
 *
 * Usage: `node tools/build-one-tap-bundles.mjs [--check] [--out <dir>]`
 */

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DEFAULT_OUT = path.join(ROOT, 'dist-one-tap');

const SCHEMA = 'lec-one-tap-v1';
const BUNDLE_VERSION = '0.1.0';
const CHAIN_ID = 'lec-cloud-1';
const NETWORK_ID = 1;
const CIRCUIT_VERSION = 3;
const COMPATIBILITY_DATE = '2026-12-01';
const COMPATIBILITY_FLAGS = [
  'webcrypto_ed25519_spec_verify',
  'webcrypto_modern_algorithms',
  'wasm_source_url_support',
  // Required for the miner's redirect:'error' fetch guard to be accepted by workerd.
  'fetch_redirect_error',
  'global_fetch_strictly_public',
];
const PEERS_REGISTRY_URL_PLACEHOLDER = 'https://lec-edge.lemonz-chain.workers.dev/v1/peers';

const MIGRATIONS = [
  'migrations/001_archive_schema.sql',
  'migrations/002_rpc_lec_append_epoch.sql',
  'migrations/003_storage_adapter_contract.sql',
];

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

/**
 * esbuild plugin: keep `import gateWasm from './gate.wasm'` external as `./gate.wasm`
 * and (Phase 9B Wave 2B) `import gateV2Wasm from '../wasm/lec_groth16_gate_v2.wasm'`
 * external as `./gate_v2.wasm`.
 */
function wasmExternalPlugin() {
  return {
    name: 'lec-wasm-external',
    setup(b) {
      b.onResolve({ filter: /\.wasm$/ }, (args) => ({
        path: args.path.endsWith('lec_groth16_gate_v3.wasm')
          ? './gate_v3.wasm'
          : args.path.endsWith('lec_groth16_gate_v2.wasm')
            ? './gate_v2.wasm'
            : './gate.wasm',
        external: true,
      }));
    },
  };
}

async function bundleJs(entry, outfile, extra = {}) {
  const result = await build({
    entryPoints: [path.join(ROOT, entry)],
    absWorkingDir: ROOT,
    bundle: true,
    write: false,
    format: 'esm',
    platform: 'browser',
    target: 'es2022',
    minify: false,
    sourcemap: false,
    legalComments: 'none',
    charset: 'utf8',
    treeShaking: true,
    logLevel: 'silent',
    plugins: [wasmExternalPlugin()],
    ...extra,
  });
  if (!result.outputFiles || result.outputFiles.length !== 1) {
    throw new Error(`esbuild produced ${result.outputFiles?.length ?? 0} outputs for ${entry}`);
  }
  const bytes = Buffer.from(result.outputFiles[0].contents);
  // Normalize to LF and a single trailing newline for cross-platform determinism.
  const text = bytes.toString('utf8').replace(/\r\n/g, '\n').replace(/\n*$/, '\n');
  mkdirSync(path.dirname(outfile), { recursive: true });
  writeFileSync(outfile, text, 'utf8');
  return Buffer.from(text, 'utf8');
}

function listFilesRel(dir, base = dir) {
  const out = [];
  for (const name of readdirSync(dir).sort()) {
    const p = path.join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...listFilesRel(p, base));
    else out.push(path.relative(base, p).split(path.sep).join('/'));
  }
  return out.sort();
}

function workerDescriptor(kind, files) {
  const base = {
    chain_id: CHAIN_ID,
    network_id: NETWORK_ID,
    circuit_version: CIRCUIT_VERSION,
    compatibility_date: COMPATIBILITY_DATE,
    compatibility_flags: COMPATIBILITY_FLAGS,
  };
  if (kind === 'node') {
    return {
      ...base,
      name: 'lec-node',
      main: 'node/worker.mjs',
      modules: ['node/worker.mjs', 'node/gate.wasm', 'node/gate_v2.wasm', 'node/gate_v3.wasm'],
      durable_objects: [{ binding: 'CHAIN_DO', class_name: 'ChainDO', sqlite: true }],
      crons: ['*/15 * * * *'],
      vars_required: [
        'GENESIS_HASH',
        'CHAIN_ID',
        'NETWORK_ID',
        'CIRCUIT_VERSION',
        'CHAIN_DO_NAME',
        'LEC_STORAGE',
        'NODE_ID',
      ],
      vars_optional: ['LEASE_CEILING_RATIO', 'CF_ACCOUNT_ID', 'FAILOVER_URL', 'PVK_SHA256', 'EXPECTED_PVK_SHA256', 'NODE_PUBLIC_URL', 'NODE_OPERATOR_ID', 'NODE_CAPABILITIES', 'NODE_SOLO_ENABLED', 'PEERS_CACHE_TTL_SECONDS', 'SHIELDED_ONLY_HEIGHT', 'TESTNET_FAUCET_ENABLED'],
      secrets_required: [],
      secrets_optional: ['NODE_KEY', 'NODE_SIGNING_KEY', 'CF_ANALYTICS_TOKEN', 'DATABASE_URL', 'SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY'],
    };
  }
  return {
    ...base,
    name: 'lec-cloud-miner',
    main: 'miner/worker.mjs',
    modules: ['miner/worker.mjs'],
    durable_objects: [],
    crons: ['* * * * *'],
    vars_required: ['EXPECTED_GENESIS_HASH', 'EXPECTED_PVK_SHA256', 'CHAIN_ID', 'NETWORK_ID', 'CIRCUIT_VERSION', 'MINER_PAYOUT_ADDRESS'],
    vars_optional: ['PEERS_JSON', 'PEERS_REGISTRY_URL', 'PINNED_PUBKEYS', 'ECO', 'ALARM_BOOST'],
    secrets_optional: ['MINER_SECRET_SEED'],
    files,
  };
}

async function buildInto(outDir) {
  // Clean output directory first so stale artifacts can never survive.
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  await bundleJs('src/entry.ts', path.join(outDir, 'node', 'worker.mjs'));
  copyFileSync(path.join(ROOT, 'wasm', 'lec_groth16_gate.wasm'), path.join(outDir, 'node', 'gate.wasm'));
  copyFileSync(path.join(ROOT, 'wasm', 'lec_groth16_gate_v2.wasm'), path.join(outDir, 'node', 'gate_v2.wasm'));
  copyFileSync(path.join(ROOT, 'wasm', 'lec_groth16_gate_v3.wasm'), path.join(outDir, 'node', 'gate_v3.wasm'));
  await bundleJs('src/miner-entry.ts', path.join(outDir, 'miner', 'worker.mjs'));

  const relFiles = listFilesRel(outDir);
  const files = relFiles.map((rel) => {
    const bytes = readFileSync(path.join(outDir, rel));
    return {
      path: rel,
      sha256: sha256Hex(bytes),
      bytes: bytes.length,
      role: rel.startsWith('node/') ? 'node' : rel.startsWith('miner/') ? 'miner' : 'other',
    };
  });
  const migrations = MIGRATIONS.map((m) => {
    const bytes = readFileSync(path.join(ROOT, m));
    const text = bytes.toString('utf8');
    const statementCount = text
      .split(';')
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && !s.startsWith('--')).length;
    return { path: m, sha256: sha256Hex(bytes), bytes: bytes.length, statements: statementCount };
  });
  const nodeWorker = workerDescriptor('node', []);
  const minerWorker = workerDescriptor('miner', []);
  // bundle_digest covers the sorted `path:sha256` lines of every emitted file
  // (deterministic; manifest.json itself is excluded to avoid self-reference).
  const bundleDigest = sha256Hex(Buffer.from(files.map((f) => `${f.path}:${f.sha256}`).join('\n') + '\n', 'utf8'));

  const manifest = {
    schema: SCHEMA,
    version: BUNDLE_VERSION,
    generated_by: 'apps/cloud/tools/build-one-tap-bundles.mjs',
    chain_id: CHAIN_ID,
    network_id: NETWORK_ID,
    circuit_version: CIRCUIT_VERSION,
    compatibility_date: COMPATIBILITY_DATE,
    compatibility_flags: COMPATIBILITY_FLAGS,
    genesis_hash_env: 'GENESIS_HASH',
    pvk_sha256_env: 'EXPECTED_PVK_SHA256',
    peers_registry_url_placeholder: PEERS_REGISTRY_URL_PLACEHOLDER,
    files,
    bundle_digest: bundleDigest,
    profiles: {
      node: { workers: [nodeWorker] },
      miner: { workers: [minerWorker] },
      both: { workers: [nodeWorker, minerWorker] },
    },
    schedules: {
      node: ['*/15 * * * *'],
      miner: ['* * * * *'],
      'miner-boost': ['*/15 * * * *'],
      both: ['*/15 * * * *', '* * * * *'],
    },
    migrations,
    vars_template: {
      node: {
        GENESIS_HASH: '<64-hex pinned genesis hash>',
        CHAIN_ID,
        NETWORK_ID: String(NETWORK_ID),
        CIRCUIT_VERSION: String(CIRCUIT_VERSION),
        CHAIN_DO_NAME: 'lec-cloud-2',
        LEC_STORAGE: 'do',
        NODE_ID: '<8-char node id>',
        EXPECTED_PVK_SHA256: '<64-hex pinned verifier-key sha256>',
      },
      miner: {
        EXPECTED_GENESIS_HASH: '<64-hex pinned genesis hash>',
        EXPECTED_PVK_SHA256: '<64-hex pinned verifier-key sha256>',
        CHAIN_ID,
        NETWORK_ID: String(NETWORK_ID),
        CIRCUIT_VERSION: String(CIRCUIT_VERSION),
        MINER_PAYOUT_ADDRESS: '<payout address hash input>',
        PEERS_JSON: '',
        PEERS_REGISTRY_URL: PEERS_REGISTRY_URL_PLACEHOLDER,
      },
    },
    security: {
      no_global_api_key: true,
      miner_secret_seed_is_secret_text_only: true,
      node_never_sends_cors: true,
      one_tap_bundles_contain_no_secrets: true,
    },
  };
  const manifestText = JSON.stringify(manifest, null, 2) + '\n';
  writeFileSync(path.join(outDir, 'manifest.json'), manifestText, 'utf8');

  // Self-verify: re-read every file and compare against the manifest hashes.
  verifyDir(outDir);
  return manifest;
}

function verifyDir(dir) {
  const manifestPath = path.join(dir, 'manifest.json');
  if (!existsSync(manifestPath)) throw new Error(`manifest missing at ${manifestPath}`);
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (manifest.schema !== SCHEMA) throw new Error(`unexpected manifest schema ${manifest.schema}`);
  const expectedPaths = manifest.files.map((f) => f.path).sort();
  const actualPaths = listFilesRel(dir).filter((p) => p !== 'manifest.json').sort();
  if (JSON.stringify(expectedPaths) !== JSON.stringify(actualPaths)) {
    throw new Error(`manifest file set mismatch: expected ${expectedPaths.join(',')} got ${actualPaths.join(',')}`);
  }
  for (const f of manifest.files) {
    const bytes = readFileSync(path.join(dir, f.path));
    const sha = sha256Hex(bytes);
    if (sha !== f.sha256) throw new Error(`sha256 mismatch for ${f.path}: manifest ${f.sha256} actual ${sha}`);
    if (bytes.length !== f.bytes) throw new Error(`size mismatch for ${f.path}: manifest ${f.bytes} actual ${bytes.length}`);
  }
  const digest = sha256Hex(Buffer.from(manifest.files.map((f) => `${f.path}:${f.sha256}`).join('\n') + '\n', 'utf8'));
  if (digest !== manifest.bundle_digest) throw new Error('bundle_digest mismatch');
  return manifest;
}

function compareDirs(a, b) {
  const fa = listFilesRel(a).filter((p) => p !== 'manifest.json');
  const fb = listFilesRel(b).filter((p) => p !== 'manifest.json');
  if (JSON.stringify(fa) !== JSON.stringify(fb)) return `file sets differ: ${fa.join(',')} vs ${fb.join(',')}`;
  for (const rel of fa) {
    if (!readFileSync(path.join(a, rel)).equals(readFileSync(path.join(b, rel)))) return `content differs: ${rel}`;
  }
  if (!readFileSync(path.join(a, 'manifest.json')).equals(readFileSync(path.join(b, 'manifest.json')))) {
    return 'manifest.json differs';
  }
  return null;
}

async function main() {
  const args = process.argv.slice(2);
  const check = args.includes('--check');
  const outIdx = args.indexOf('--out');
  const outDir = outIdx >= 0 && args[outIdx + 1] ? path.resolve(args[outIdx + 1]) : DEFAULT_OUT;

  if (check) {
    if (!existsSync(path.join(outDir, 'manifest.json'))) {
      console.error(`check: ${outDir} has no manifest.json — run without --check first`);
      process.exit(1);
    }
    const tmp = mkdtempSync(path.join(tmpdir(), 'lec-one-tap-check-'));
    try {
      await buildInto(tmp);
      const diff = compareDirs(outDir, tmp);
      if (diff) {
        console.error(`check: FAILED — ${diff}`);
        process.exit(1);
      }
      const manifest = verifyDir(outDir);
      console.log(`check: OK — ${manifest.files.length} files, bundle_digest=${manifest.bundle_digest}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
    return;
  }

  const manifest = await buildInto(outDir);
  console.log(`built ${outDir}: ${manifest.files.length} files, bundle_digest=${manifest.bundle_digest}`);
  for (const f of manifest.files) console.log(`  ${f.path}  ${f.sha256}  ${f.bytes} B`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
