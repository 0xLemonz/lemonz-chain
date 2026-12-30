/**
 * Real CPU timing benchmark — Cloud-LEC edge Groth16 verifier bridge.
 *
 * Measures on Node v22 (same V8 engine family as workerd, honest caveat in report):
 *  - pre-WASM Fast-Fail (pure TS: wire-length / circuit_version / public-input count /
 *    constant-time SHA-256 pin check) for the block shapes `[2]`, `[2,2]`, `[8]`;
 *  - cold isolate verification (fresh wasm Instance per run + gate init + fast-fail +
 *    public-input derivation + real BN254 Groth16 pairing check) over 100+ runs;
 *  - warm verification (one initialized gate, full per-bundle pipeline) over 150+ runs;
 *  - WASM linear-memory footprint and Node RSS/heap deltas for `[2,2]` and `[8]`
 *    against the 128 MB Workers Free isolate limit.
 *
 * Build & run:
 *   npx esbuild tests/bench-cpu.ts --bundle --platform=node --format=esm --target=node22 --outfile=tests/bench-cpu.mjs
 *   node tests/bench-cpu.mjs
 * (or `npm run bench:cpu`). Results are written to `bench/cpu-results.json`.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { CloudProofVerifier, GateWasm, type PinnedCircuitKey } from '../src/verifier';
import { parseBundle, type ParsedBundle } from '../src/bundle';
import { sha256, toHex } from '../src/crypto';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_DIR = path.resolve(HERE, 'fixtures/groth16');
const WASM_PATH = path.resolve(HERE, '../wasm/lec_groth16_gate.wasm');
const OUT_JSON = path.resolve(HERE, '../bench/cpu-results.json');

const COLD_RUNS = 120;
const WARM_RUNS = 180;
const FASTFAIL_RUNS = 1000;
const CEILING_MS = 10;

function readFixture(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIXTURE_DIR, name)));
}

function pct(sorted: number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[idx]!;
}

function stats(samples: number[]): { n: number; min: number; p50: number; p95: number; p99: number; max: number; mean: number } {
  const s = [...samples].sort((a, b) => a - b);
  const sum = s.reduce((a, b) => a + b, 0);
  return {
    n: s.length,
    min: round(s[0] ?? 0),
    p50: round(pct(s, 0.5)),
    p95: round(pct(s, 0.95)),
    p99: round(pct(s, 0.99)),
    max: round(s[s.length - 1] ?? 0),
    mean: round(sum / Math.max(1, s.length)),
  };
}

function round(v: number): number {
  return Math.round(v * 1000) / 1000;
}

function pinnedKeys(overridePin?: string): PinnedCircuitKey[] {
  const vk2 = readFixture('vk23.bin');
  const vk8 = readFixture('vk71.bin');
  const pin = (b: Uint8Array): string => overridePin ?? toHex(sha256(b));
  return [
    { kind: 2, nPublicInputs: 23, artifactKind: 'vk', artifact: vk2, pinSha256: pin(vk2) },
    { kind: 8, nPublicInputs: 71, artifactKind: 'vk', artifact: vk8, pinSha256: pin(vk8) },
  ];
}

interface BlockShape {
  name: '[2]' | '[2,2]' | '[8]';
  bundleNames: string[];
}

const SHAPES: BlockShape[] = [
  { name: '[2]', bundleNames: ['bundle23.bin'] },
  { name: '[2,2]', bundleNames: ['bundle23.bin', 'bundle23.bin'] },
  { name: '[8]', bundleNames: ['bundle71.bin'] },
];

async function timeAsync<T>(fn: () => Promise<T>): Promise<{ ms: number; value: T }> {
  const t0 = performance.now();
  const value = await fn();
  return { ms: performance.now() - t0, value };
}

async function main(): Promise<void> {
  const wasmBytes = new Uint8Array(fs.readFileSync(WASM_PATH));
  const wasmModule = await WebAssembly.compile(wasmBytes as unknown as BufferSource);
  const keys = pinnedKeys();
  const bundles: Record<string, ParsedBundle> = {};
  for (const name of ['bundle23.bin', 'bundle71.bin']) bundles[name] = parseBundle(readFixture(name));
  // A copy of every bundle with its proof replaced by garbage (same wire shape) for
  // the pre-WASM fast-fail benchmark: the fast-fail checks still run fully and reject
  // only when the proof is inspected — wait: proof length 128 keeps it passing until
  // the pin/version checks; use a bad proof length instead so fast-fail rejects.
  const fastFailBundles: Record<string, ParsedBundle> = {
    'bundle23.bin': { ...bundles['bundle23.bin']!, proof: bundles['bundle23.bin']!.proof.subarray(0, 120) },
    'bundle71.bin': { ...bundles['bundle71.bin']!, proof: bundles['bundle71.bin']!.proof.subarray(0, 120) },
  };

  // Reference: what a warm verifier is.
  const verifier = await CloudProofVerifier.create(wasmModule, {
    circuitVersion: 3,
    networkId: 1,
    keys,
  });

  // Sanity: warm verifies succeed before timing.
  for (const shape of SHAPES) {
    for (const b of shape.bundleNames) {
      expectOk(await verifier.verifyBundle(bundles[b]!));
    }
  }

  const results: Record<string, unknown> = {
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    wasm: {
      rawBytes: wasmBytes.length,
      gzip9Bytes: zlib.gzipSync(wasmBytes, { level: 9 }).length,
    },
    fixtures: {
      'kind2(23 inputs)': {
        bundleBytes: bundles['bundle23.bin']!.totalBytes,
        proofBytes: bundles['bundle23.bin']!.proof.length,
      },
      'kind8(71 inputs)': {
        bundleBytes: bundles['bundle71.bin']!.totalBytes,
        proofBytes: bundles['bundle71.bin']!.proof.length,
      },
    },
    runs: { cold: COLD_RUNS, warm: WARM_RUNS, fastFail: FASTFAIL_RUNS },
    ceilingMs: CEILING_MS,
  };

  // ── 1) pre-WASM fast-fail (pure TS) per block shape ──
  const fastFail: Record<string, unknown> = {};
  for (const shape of SHAPES) {
    const list = shape.bundleNames.map((n) => fastFailBundles[n]!);
    // warm-up
    for (let i = 0; i < 50; i++) {
      for (const b of list) {
        try {
          verifier.preWasmFastFail(b);
        } catch {
          /* expected rejection */
        }
      }
    }
    const samples: number[] = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      for (const b of list) {
        try {
          verifier.preWasmFastFail(b);
        } catch {
          /* expected rejection (bad proof length) — zero WASM calls */
        }
      }
      samples.push(performance.now() - t0);
    }
    fastFail[shape.name] = stats(samples);
  }
  // fast-fail on wrong pin (constant-time SHA-256 of the pinned VK artifact)
  const pinVerifier = await CloudProofVerifier.create(wasmModule, {
    circuitVersion: 3,
    networkId: 1,
    keys: pinnedKeys('ff'.repeat(32)),
  });
  {
    const samples: number[] = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      try {
        pinVerifier.preWasmFastFail(bundles['bundle23.bin']!);
      } catch {
        /* expected E-1109 */
      }
      samples.push(performance.now() - t0);
    }
    fastFail['[2] wrong-pin (SHA-256 pin check)'] = stats(samples);
  }
  // fast-fail on a valid-shaped bundle with a valid pin (passes pre-checks, no WASM called)
  {
    const samples: number[] = [];
    for (let i = 0; i < FASTFAIL_RUNS; i++) {
      const t0 = performance.now();
      verifier.preWasmFastFail(bundles['bundle23.bin']!);
      samples.push(performance.now() - t0);
    }
    fastFail['[2] valid-shape pin pass'] = stats(samples);
  }
  results.fastFailMs = fastFail;
  console.log('pre-WASM fast-fail (ms):');
  for (const [k, v] of Object.entries(fastFail)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));

  // ── 2) cold isolate: fresh wasm Instance + gate init + full verify ──
  const cold: Record<string, unknown> = {};
  // 2a) wasm compile + instantiate only
  {
    const samples: number[] = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        const m = await WebAssembly.compile(wasmBytes as unknown as BufferSource);
        return WebAssembly.instantiate(m, {});
      });
      samples.push(ms);
    }
    cold['compile+instantiate (module bytes)'] = stats(samples);
  }
  // 2b) instantiate pre-compiled module (isolate cold start with module already compiled)
  {
    const samples: number[] = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        return WebAssembly.instantiate(wasmModule, {});
      });
      samples.push(ms);
    }
    cold['instantiate (precompiled module)'] = stats(samples);
  }
  // 2c) cold block verify per shape
  for (const shape of SHAPES) {
    const samples: number[] = [];
    for (let i = 0; i < COLD_RUNS; i++) {
      const { ms } = await timeAsync(async () => {
        const v = await CloudProofVerifier.create(wasmModule, { circuitVersion: 3, networkId: 1, keys });
        for (const name of shape.bundleNames) {
          expectOk(await v.verifyBundle(bundles[name]!));
        }
        return v;
      });
      samples.push(ms);
    }
    cold[`cold block verify ${shape.name}`] = stats(samples);
  }
  results.coldMs = cold;
  console.log('cold isolate (ms):');
  for (const [k, v] of Object.entries(cold)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));

  // ── 3) warm: one initialized verifier, full per-bundle pipeline ──
  const warm: Record<string, unknown> = {};
  for (const shape of SHAPES) {
    // warm-up
    for (let i = 0; i < 30; i++) for (const name of shape.bundleNames) expectOk(await verifier.verifyBundle(bundles[name]!));
    const samples: number[] = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      for (const name of shape.bundleNames) {
        // verifyBundle includes fast-fail + derivation (2 G1 decompressions) + pairing.
        const ok = await verifier.verifyBundle(bundles[name]!);
        if (!ok) throw new Error('warm verify failed');
      }
      samples.push(performance.now() - t0);
    }
    warm[`warm block verify ${shape.name}`] = stats(samples);
  }
  // warm raw proof verify only (no derivation), per proof arity
  {
    const proof23 = readFixture('proof23.bin');
    const inputs23 = readFixture('inputs23.bin');
    const proof71 = readFixture('proof71.bin');
    const inputs71 = readFixture('inputs71.bin');
    for (let i = 0; i < 30; i++) {
      await verifier.verifyProof(2, proof23, inputs23);
      await verifier.verifyProof(8, proof71, inputs71);
    }
    const s23: number[] = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      const r = await verifier.verifyProof(2, proof23, inputs23);
      s23.push(performance.now() - t0);
      if (!r.ok) throw new Error('verifyProof 23 failed');
    }
    warm['warm pairing only [2] (23 inputs)'] = stats(s23);
    const s71: number[] = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      const r = await verifier.verifyProof(8, proof71, inputs71);
      s71.push(performance.now() - t0);
      if (!r.ok) throw new Error('verifyProof 71 failed');
    }
    warm['warm pairing only [8] (71 inputs)'] = stats(s71);
  }
  // derivation only (fast-fail + 2×G1 decompress per action + packing)
  {
    const samples: number[] = [];
    for (let i = 0; i < WARM_RUNS; i++) {
      const t0 = performance.now();
      verifier.preWasmFastFail(bundles['bundle23.bin']!);
      verifier.derivePublicInputs(bundles['bundle23.bin']!);
      samples.push(performance.now() - t0);
    }
    warm['warm fast-fail + derive [2]'] = stats(samples);
  }
  results.warmMs = warm;
  console.log('warm (ms):');
  for (const [k, v] of Object.entries(warm)) console.log(`  ${k.padEnd(34)}`, JSON.stringify(v));

  // ── 4) memory footprint ──
  const gm = globalThis as unknown as { gc?: () => void };
  if (typeof gm.gc === 'function') gm.gc();
  const memBefore = process.memoryUsage();
  const wasmMem: Record<string, number> = {};
  const memVerifier = await CloudProofVerifier.create(wasmModule, { circuitVersion: 3, networkId: 1, keys });
  // warm both gates and capture wasm memory.buffer size via a fresh GateWasm-less hack:
  // the CloudProofVerifier keeps its GateWasm private; measure through a dedicated GateWasm.
  {
    const g = await GateWasm.instantiate(wasmModule);
    const k2 = keys.find((k) => k.kind === 2)!;
    const k8 = keys.find((k) => k.kind === 8)!;
    wasmMem['before_init'] = g.exports.memory.buffer.byteLength;
    g.initKey(0, 3, 23, 'vk', k2.artifact, sha256(k2.artifact));
    wasmMem['after_init_kind2'] = g.exports.memory.buffer.byteLength;
    g.verifyRaw(0, 23, readFixture('proof23.bin'), readFixture('inputs23.bin'));
    wasmMem['after_verify_kind2'] = g.exports.memory.buffer.byteLength;
    g.initKey(1, 3, 71, 'vk', k8.artifact, sha256(k8.artifact));
    g.verifyRaw(1, 71, readFixture('proof71.bin'), readFixture('inputs71.bin'));
    wasmMem['after_verify_kind8'] = g.exports.memory.buffer.byteLength;
  }
  // Repeated [2,2] and [8] block pipelines and RSS/heap deltas.
  const peak = { heapUsed: 0, rss: 0 };
  for (let i = 0; i < 60; i++) {
    for (const name of ['bundle23.bin', 'bundle23.bin', 'bundle71.bin']) {
      expectOk(await memVerifier.verifyBundle(bundles[name]!));
    }
    const m = process.memoryUsage();
    peak.heapUsed = Math.max(peak.heapUsed, m.heapUsed);
    peak.rss = Math.max(peak.rss, m.rss);
  }
  const memAfter = process.memoryUsage();
  results.memory = {
    workersFreeIsolateLimitBytes: 128 * 1024 * 1024,
    wasmLinearMemoryBytes: wasmMem,
    nodeBaselineRssBytes: memBefore.rss,
    nodeBaselineHeapUsedBytes: memBefore.heapUsed,
    nodePeakRssBytes: peak.rss,
    nodePeakHeapUsedBytes: peak.heapUsed,
    nodeRssDeltaBytes: memAfter.rss - memBefore.rss,
    nodeHeapDeltaBytes: memAfter.heapUsed - memBefore.heapUsed,
    under128MiB: peak.rss < 128 * 1024 * 1024 && (wasmMem['after_verify_kind8'] ?? 0) < 128 * 1024 * 1024,
    note:
      'Node RSS includes the V8 runtime (~50 MB baseline) and vitest-free bare process; WASM linear memory is the isolate-owned part and is far below 128 MB.',
  };
  console.log('memory:', JSON.stringify(results.memory, null, 2));

  // ── 5) verdict vs 10ms Workers Free ceiling ──
  const verdict: Record<string, unknown> = {};
  for (const shape of SHAPES) {
    const w = warm[`warm block verify ${shape.name}`] as { p50: number; p99: number };
    const c = cold[`cold block verify ${shape.name}`] as { p50: number; p99: number };
    verdict[shape.name] = {
      warmP50Ms: w.p50,
      warmP99Ms: w.p99,
      coldP50Ms: c.p50,
      coldP99Ms: c.p99,
      warmP99Under10ms: w.p99 <= CEILING_MS,
      coldP50Under10ms: c.p50 <= CEILING_MS,
      coldP99Under10ms: c.p99 <= CEILING_MS,
    };
  }
  results.verdictVs10ms = verdict;
  console.log('verdict vs 10 ms ceiling:', JSON.stringify(verdict, null, 2));

  fs.mkdirSync(path.dirname(OUT_JSON), { recursive: true });
  fs.writeFileSync(OUT_JSON, `${JSON.stringify(results, null, 2)}\n`);
  console.log(`wrote ${OUT_JSON}`);
}

function expectOk(ok: boolean): void {
  if (!ok) throw new Error('benchmark: expected verification to succeed');
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
