import { describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const SCRIPT = path.join(ROOT, 'tools', 'build-one-tap-bundles.mjs');

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

function listFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = path.join(dir, name);
    if (statSync(p).isDirectory()) out.push(...listFiles(p));
    else out.push(p);
  }
  return out;
}

describe('One-Tap bundles — deterministic, SHA-256 manifest-checked artifacts', () => {
  it('builds node/miner/both artifacts twice byte-identically with a valid manifest (schema, hashes, profiles, migrations)', () => {
    const dirA = mkdtempSync(path.join(tmpdir(), 'lec-ot-a-'));
    const dirB = mkdtempSync(path.join(tmpdir(), 'lec-ot-b-'));
    try {
      execFileSync(process.execPath, [SCRIPT, '--out', dirA], { cwd: ROOT, stdio: 'pipe' });
      execFileSync(process.execPath, [SCRIPT, '--out', dirB], { cwd: ROOT, stdio: 'pipe' });

      // Determinism: every emitted file (including manifest.json) is byte-identical across runs.
      const filesA = listFiles(dirA).map((p) => path.relative(dirA, p)).sort();
      const filesB = listFiles(dirB).map((p) => path.relative(dirB, p)).sort();
      expect(filesA).toEqual(filesB);
      expect(filesA).toEqual(['manifest.json', 'miner/worker.mjs', 'node/gate.wasm', 'node/gate_v2.wasm', 'node/gate_v3.wasm', 'node/worker.mjs']);
      for (const rel of filesA) {
        expect(readFileSync(path.join(dirA, rel)).equals(readFileSync(path.join(dirB, rel))), rel).toBe(true);
      }

      const manifest = JSON.parse(readFileSync(path.join(dirA, 'manifest.json'), 'utf8')) as {
        schema: string;
        version: string;
        chain_id: string;
        network_id: number;
        circuit_version: number;
        compatibility_date: string;
        compatibility_flags: string[];
        peers_registry_url_placeholder: string;
        files: Array<{ path: string; sha256: string; bytes: number; role: string }>;
        bundle_digest: string;
        profiles: Record<string, { workers: Array<{ name: string; main: string; modules: string[]; crons: string[] }> }>;
        schedules: Record<string, string[]>;
        migrations: Array<{ path: string; sha256: string; statements: number }>;
        vars_template: Record<string, Record<string, string>>;
        security: Record<string, boolean>;
      };
      expect(manifest.schema).toBe('lec-one-tap-v1');
      expect(manifest.chain_id).toBe('lec-cloud-1');
      expect(manifest.network_id).toBe(1);
      expect(manifest.circuit_version).toBe(3);
      expect(manifest.compatibility_date).toBe('2026-12-01');
      expect(manifest.compatibility_flags).toContain('webcrypto_ed25519_spec_verify');
      expect(manifest.peers_registry_url_placeholder).toMatch(/^https:\/\//);
      expect(manifest.security.no_global_api_key).toBe(true);
      expect(manifest.security.one_tap_bundles_contain_no_secrets).toBe(true);

      // Every manifest file entry matches the actual bytes on disk.
      expect(manifest.files.map((f) => f.path)).toEqual(['miner/worker.mjs', 'node/gate.wasm', 'node/gate_v2.wasm', 'node/gate_v3.wasm', 'node/worker.mjs']);
      for (const f of manifest.files) {
        const buf = readFileSync(path.join(dirA, f.path));
        expect(sha256(buf), f.path).toBe(f.sha256);
        expect(buf.length).toBe(f.bytes);
      }
      // bundle_digest covers the sorted path:sha256 lines.
      const digest = sha256(Buffer.from(manifest.files.map((f) => `${f.path}:${f.sha256}`).join('\n') + '\n', 'utf8'));
      expect(digest).toBe(manifest.bundle_digest);

      // Profiles: node (worker+wasm, ChainDO), miner, both (= node + miner workers).
      expect(manifest.profiles.node!.workers).toHaveLength(1);
      expect(manifest.profiles.node!.workers[0]!.name).toBe('lec-node');
      expect(manifest.profiles.node!.workers[0]!.modules).toEqual(['node/worker.mjs', 'node/gate.wasm', 'node/gate_v2.wasm', 'node/gate_v3.wasm']);
      expect(manifest.profiles.miner!.workers[0]!.name).toBe('lec-cloud-miner');
      expect(manifest.profiles.both!.workers.map((w) => w.name)).toEqual(['lec-node', 'lec-cloud-miner']);
      expect(manifest.schedules.miner).toEqual(['* * * * *']);
      expect(manifest.schedules.node).toEqual(['*/15 * * * *']);

      // Migrations: 3 SQL files with matching sha256.
      expect(manifest.migrations.map((m) => m.path)).toEqual([
        'migrations/001_archive_schema.sql',
        'migrations/002_rpc_lec_append_epoch.sql',
        'migrations/003_storage_adapter_contract.sql',
      ]);
      for (const m of manifest.migrations) {
        expect(sha256(readFileSync(path.join(ROOT, m.path)))).toBe(m.sha256);
        expect(m.statements).toBeGreaterThan(0);
      }

      // Bundle content sanity: ESM, gate.wasm import rewritten to './gate.wasm',
      // no secrets anywhere, miner bundle has no sha256 PoW fallback constant.
      const nodeBundle = readFileSync(path.join(dirA, 'node/worker.mjs'), 'utf8');
      const minerBundle = readFileSync(path.join(dirA, 'miner/worker.mjs'), 'utf8');
      expect(nodeBundle).toContain('./gate.wasm');
      expect(nodeBundle).toContain('./gate_v2.wasm');
      // Phase 14C: the MASP v3 gate wasm is bundled alongside v1/v2.
      expect(nodeBundle).toContain('./gate_v3.wasm');
      expect(minerBundle).toContain('LEC_LPOW_V1');
      expect(minerBundle).toContain('LEC_MINER_NONCE_V1');
      expect(minerBundle).toContain('X-LEC-Miner-Id');
      expect(minerBundle).toMatch(/redirect:\s*"error"/);
      for (const bundle of [nodeBundle, minerBundle]) {
        expect(bundle).not.toMatch(/cf_[A-Za-z0-9]{20,}/);
        expect(bundle).not.toMatch(/sbp_[A-Za-z0-9]{20,}/);
        // Wave 6 / P1-4: the node bundle grants ACAO: * ONLY to the public read-only
        // GET allowlist; it never grants credentialed CORS and the miner has no CORS.
        expect(bundle).not.toContain('Access-Control-Allow-Credentials');
      }
      expect(nodeBundle).toContain('PUBLIC_CORS_GET_PATHS');
      expect(nodeBundle).toContain('Access-Control-Allow-Origin');
      expect(minerBundle).not.toContain('Access-Control-Allow-Origin');
      // gate.wasm is a byte-identical copy of the pinned wasm artifact.
      expect(readFileSync(path.join(dirA, 'node/gate.wasm')).equals(readFileSync(path.join(ROOT, 'wasm/lec_groth16_gate.wasm')))).toBe(true);
      // Phase 9B Wave 2B: gate_v2.wasm is a byte-identical copy of the v2 gate artifact.
      expect(readFileSync(path.join(dirA, 'node/gate_v2.wasm')).equals(readFileSync(path.join(ROOT, 'wasm/lec_groth16_gate_v2.wasm')))).toBe(true);
      expect(readFileSync(path.join(dirA, 'node/gate_v3.wasm')).equals(readFileSync(path.join(ROOT, 'wasm/lec_groth16_gate_v3.wasm')))).toBe(true);

      // --check against a fresh dir succeeds; against a tampered copy it fails.
      execFileSync(process.execPath, [SCRIPT, '--check', '--out', dirA], { cwd: ROOT, stdio: 'pipe' });
      const tampered = readFileSync(path.join(dirB, 'miner/worker.mjs'));
      tampered[0] = tampered[0] === 0x2f ? 0x20 : 0x2f; // flip the first byte
      writeFileSync(path.join(dirB, 'miner/worker.mjs'), tampered);
      expect(() => execFileSync(process.execPath, [SCRIPT, '--check', '--out', dirB], { cwd: ROOT, stdio: 'pipe' })).toThrow();
    } finally {
      rmSync(dirA, { recursive: true, force: true });
      rmSync(dirB, { recursive: true, force: true });
    }
  }, 60_000);

  it('default dist-one-tap manifest (if built) is self-consistent and clean', () => {
    const dist = path.join(ROOT, 'dist-one-tap');
    if (!existsSync(path.join(dist, 'manifest.json'))) {
      // The test suite does not require the build to have run; the build is verified above in temp dirs.
      expect(true).toBe(true);
      return;
    }
    execFileSync(process.execPath, [SCRIPT, '--check'], { cwd: ROOT, stdio: 'pipe' });
    const manifest = JSON.parse(readFileSync(path.join(dist, 'manifest.json'), 'utf8')) as { files: Array<{ path: string }> };
    expect(manifest.files.length).toBe(5);
  });
});
