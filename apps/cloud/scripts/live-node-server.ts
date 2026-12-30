/**
 * Phase 4 live E2E node server — real `worker.ts` router + real `ChainDO` (node:sqlite)
 * exposed over HTTP on 127.0.0.1, plus the built `apps/web/apps/explorer/dist` static
 * bundle served with production headers (`_headers`). Used by
 * `scripts/live-explorer-e2e.mjs` (headless Chromium) and reproducible standalone:
 *
 *   npx vite-node scripts/live-node-server.ts [--info /tmp/node-info.json]
 *
 * Real chain setup (no fixtures): 3 mined Light-PoW blocks (block 2 carries the real
 * BN254 Groth16 fixture `bundle23.bin`, verified by `lec-groth16-gate.wasm`), a real
 * note bundle for `/v1/bundles/:height`, all served through the real worker routes.
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { handleRequest, type WorkerEnv } from '../src/worker';
import { ChainDO, type DurableObjectStateLike, type DurableObjectStorageLike } from '../src/chain-do';
import { splitSqlStatements, type SqlBinding, type SqlCursorLike, type SqlStorageLike } from '../src/sql';
import { encodeBlockWire, solveLightPow, type LightPowHeader, type PowDomain } from '../src/light-pow';
import { sha256, toHex, utf8Encode, fromHex } from '../src/crypto';
import type { PinnedCircuitKey } from '../src/verifier';
import type { ParsedBundle } from '../src/bundle';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// Paths are resolved from the apps/cloud working directory (esbuild-bundled or vite-node).
const CLOUD_ROOT = process.cwd();
const FIXTURE_DIR = path.join(CLOUD_ROOT, 'tests/fixtures/groth16');
const GATE_WASM_PATH = path.join(CLOUD_ROOT, 'wasm/lec_groth16_gate.wasm');
const DIST = path.resolve(CLOUD_ROOT, '../web/apps/explorer/dist');

function readFixture(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(FIXTURE_DIR, name)));
}

function pinnedKeys(): PinnedCircuitKey[] {
  const vk2 = readFixture('vk23.bin');
  const vk8 = readFixture('vk71.bin');
  return [
    { kind: 2, nPublicInputs: 23, artifactKind: 'vk', artifact: vk2, pinSha256: toHex(sha256(vk2)) },
    { kind: 8, nPublicInputs: 71, artifactKind: 'vk', artifact: vk8, pinSha256: toHex(sha256(vk8)) },
  ];
}

async function compileGate(): Promise<WebAssembly.Module> {
  const bytes = new Uint8Array(fs.readFileSync(GATE_WASM_PATH));
  return WebAssembly.compile(bytes as unknown as BufferSource);
}

function bytes32(label: string): Uint8Array {
  return sha256(utf8Encode(label));
}

interface TipLike {
  height: number;
  hash: string;
  timestamp: number;
  note_root: string;
  nullifier_root: string;
  value_pools_root: string;
  turnstile_root: string;
  validator_set_root: string;
  note_tree_size: number;
  nullifier_tree_size: number;
  fee_step: number;
}

function headerFromTip(
  tip: TipLike,
  p: { networkId: number; circuitVersion: number; target: bigint; timestamp: bigint; minerPk: Uint8Array; payoutAddrHash: Uint8Array },
): LightPowHeader {
  return {
    version: 1,
    networkId: p.networkId,
    height: BigInt(tip.height + 1),
    prevHash: fromHex(tip.hash),
    timestamp: p.timestamp,
    noteRoot: fromHex(tip.note_root),
    nullifierRoot: fromHex(tip.nullifier_root),
    valuePoolsRoot: fromHex(tip.value_pools_root),
    turnstileRoot: fromHex(tip.turnstile_root),
    validatorSetRoot: fromHex(tip.validator_set_root),
    noteTreeSize: BigInt(tip.note_tree_size),
    nullifierTreeSize: BigInt(tip.nullifier_tree_size),
    feeStep: BigInt(tip.fee_step),
    circuitVersion: p.circuitVersion,
    minerPk: p.minerPk,
    payoutAddrHash: p.payoutAddrHash,
    target: p.target,
    nonce: 0n,
  };
}

// ── Minimal Durable Object boundary backed by a real node:sqlite database ──
class NodeCursor<T> implements SqlCursorLike<T> {
  constructor(private readonly rows: T[]) {}
  toArray(): T[] {
    return this.rows;
  }
  one(): T {
    if (this.rows.length === 0) throw new Error('cursor.one() on empty result');
    return this.rows[0]!;
  }
}

class NodeSql implements SqlStorageLike {
  readonly db = new DatabaseSync(':memory:');
  exec<T = Record<string, unknown>>(query: string, ...bindings: SqlBinding[]): SqlCursorLike<T> {
    const params = bindings.map((b) => (b instanceof ArrayBuffer ? new Uint8Array(b) : b));
    const trimmed = query.trim();
    const upper = trimmed.toUpperCase();
    // Translate ?NNN → ? (node:sqlite cannot bind numbered placeholders).
    const re = /\?(\d+)/g;
    let sql = trimmed;
    let args: SqlBinding[] = params;
    if (re.test(trimmed)) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      let last = 0;
      sql = '';
      args = [];
      while ((m = re.exec(trimmed)) !== null) {
        const n = Number(m[1]);
        args.push(params[n - 1]!);
        sql += trimmed.slice(last, m.index) + '?';
        last = m.index + m[0].length;
      }
      sql += trimmed.slice(last);
    }
    const returnsRows = upper.startsWith('SELECT') || upper.startsWith('PRAGMA') || upper.startsWith('WITH') || /\bRETURNING\b/.test(upper);
    if (returnsRows) {
      const rows = this.db.prepare(sql).all(...(args as never[])) as Record<string, unknown>[];
      return new NodeCursor<T>(rows.map((r) => ({ ...r }) as T));
    }
    if (/^(CREATE|INSERT|UPDATE|DELETE|REPLACE)/.test(upper)) this.db.prepare(sql).run(...(args as never[]));
    else this.db.exec(sql);
    return new NodeCursor<T>([]);
  }
  execScript(script: string): void {
    for (const stmt of splitSqlStatements(script)) this.db.exec(stmt);
  }
}

class NodeDoStorage implements DurableObjectStorageLike {
  readonly sql = new NodeSql();
  alarmAt: number | null = null;
  transactionSync<T>(fn: () => T): T {
    return fn();
  }
  async setAlarm(when: number | Date): Promise<void> {
    this.alarmAt = when instanceof Date ? when.getTime() : when;
  }
  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }
  async deleteAlarm(): Promise<void> {
    this.alarmAt = null;
  }
}

const SECURITY_HEADERS: Record<string, string> = {
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-Robots-Tag': 'noindex, nofollow',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
  'Cache-Control': 'no-store',
};

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
};

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const infoIdx = args.indexOf('--info');
  const infoPath = infoIdx >= 0 ? args[infoIdx + 1] : null;
  const portArgIdx = args.indexOf('--port');
  const portArg = portArgIdx >= 0 ? Number(args[portArgIdx + 1]) : 0;

  const wasmModule = await compileGate();
  const realVk2Digest = toHex(sha256(readFixture('vk23.bin')));
  expectEq(fs.readFileSync(path.join(FIXTURE_DIR, 'vk23.sha256'), 'utf8').trim(), realVk2Digest);

  const clock = { value: Math.floor(Date.now() / 1000) };
  const storage = new NodeDoStorage();
  const ctx: DurableObjectStateLike = { storage, blockConcurrencyWhile: async (fn) => fn() };
  const doObj = new ChainDO(ctx, {
    GENESIS_HASH: undefined,
    PVK_SHA256: realVk2Digest,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    NOW: () => clock.value,
  });
  const meta = doObj.readMeta();
  const logs: string[] = [];
  const env: WorkerEnv = {
    CHAIN_DO: {
      idFromName: () => 'live-node',
      get: () => ({ fetch: (input: Request | string, init?: RequestInit) => {
        const req = typeof input === 'string' ? new Request(input, init) : input;
        return doObj.fetch(req);
      } }),
    },
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    EXPECTED_PVK_SHA256: realVk2Digest,
    NODE_ID: 'livecloud1',
    LEC_STORAGE: 'do',
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: null,
    LOGGER: { log: (l) => logs.push(l) },
    NOW: () => clock.value,
    GATE_WASM_MODULE: wasmModule,
    PINNED_VERIFIER_KEYS: pinnedKeys(),
  };

  const server = http.createServer((req, res) => {
    void handle(req, res).catch((err) => {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end(`server error: ${String(err)}`);
    });
  });
  await new Promise<void>((resolve) => server.listen(portArg, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : portArg;
  const baseUrl = `http://127.0.0.1:${port}`;

  async function httpInProc(method: string, p: string, body?: Uint8Array, headers: Record<string, string> = {}) {
    const res = await handleRequest(
      new Request(baseUrl + p, { method, headers, ...(body ? { body: body as unknown as BodyInit } : {}) }),
      env,
    );
    const text = await res.text();
    return { status: res.status, body: text ? (JSON.parse(text) as Record<string, any>) : null };
  }

  // ── Real chain setup: 3 Light-PoW blocks (block 2 carries the real bundle23 proof) ──
  const bundle23 = readFixture('bundle23.bin');
  const blockHashes: string[] = [];
  const blockHeights: number[] = [];
  for (let i = 1; i <= 3; i++) {
    clock.value += 60;
    const pow = (await httpInProc('GET', '/v1/pow')).body!;
    const win = doObj.getPowWindow();
    const header = headerFromTip(win.tip, {
      networkId: win.chain.network_id,
      circuitVersion: win.chain.circuit_version,
      target: BigInt(pow.expected_target),
      timestamp: BigInt(clock.value),
      minerPk: bytes32(`live-miner-${i}`),
      payoutAddrHash: bytes32(`live-payout-${i}`),
    });
    const solved = await solveLightPow(header, { genesisHash: win.chain.genesis_hash, chainId: win.chain.chain_id }, { maxIterations: 10_000_000n });
    const withNonce = { ...header, nonce: solved.nonce };
    const wire = encodeBlockWire(withNonce, i === 2 ? [bundle23] : []);
    const r = await httpInProc('POST', '/v1/block', wire, { 'content-type': 'application/lec-block' });
    if (r.status !== 202) throw new Error(`live setup block ${i} rejected: ${r.status} ${JSON.stringify(r.body)}`);
    blockHashes.push(String(r.body!.hash));
    blockHeights.push(Number(r.body!.height));
  }
  // Archive note bundle for epoch 0 so /v1/bundles/:height returns real data.
  const noteBundle = utf8Encode('phase4-live-epoch-0-note-bundle-payload');
  doObj.putNoteBundle(0, noteBundle);

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const u = new URL(req.url ?? '/', baseUrl);
    const p = decodeURIComponent(u.pathname);
    if (p === '/health' || p.startsWith('/v1/')) {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
      }
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const body = chunks.length ? Buffer.concat(chunks) : undefined;
      const request = new Request(baseUrl + (req.url ?? '/'), {
        method: req.method ?? 'GET',
        headers,
        ...(body ? { body: new Uint8Array(body) } : {}),
      });
      const response = await handleRequest(request, env);
      const out: Record<string, string> = {};
      response.headers.forEach((v, k) => {
        if (k === 'content-length' || k === 'transfer-encoding' || k === 'connection') return;
        out[k] = v;
      });
      res.writeHead(response.status, out);
      res.end(Buffer.from(await response.arrayBuffer()));
      return;
    }
    // Static explorer dist with the production `_headers` security policy.
    const clean = p === '/' ? 'index.html' : p.replace(/^\/+/, '');
    let full = path.resolve(DIST, clean);
    if (!full.startsWith(DIST) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      full = path.join(DIST, 'index.html');
    }
    const ext = path.extname(full);
    const headers: Record<string, string> = { ...SECURITY_HEADERS, 'Content-Type': MIME[ext] ?? 'application/octet-stream' };
    if (full.includes(`${path.sep}assets${path.sep}`)) headers['Cache-Control'] = 'public, max-age=31536000, immutable';
    res.writeHead(200, headers);
    res.end(fs.readFileSync(full));
  }

  const tip = (await httpInProc('GET', '/v1/tip')).body!;
  const info = {
    port,
    base_url: baseUrl,
    genesis_hash: meta.genesis_hash,
    pvk_sha256: meta.pvk_sha256,
    tip: { height: tip.height, hash: tip.hash },
    blocks: blockHeights.map((h, i) => ({ height: h, hash: blockHashes[i] })),
    bundle23_height: 2,
    note_bundle_epoch0_sha256: toHex(sha256(noteBundle)),
    note_bundle_epoch0_bytes: noteBundle.length,
  };
  if (infoPath) fs.writeFileSync(infoPath, JSON.stringify(info, null, 2));
  console.log(`READY ${port}`);
  const shutdown = (): void => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 500);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

function expectEq(a: string, b: string): void {
  if (a !== b) throw new Error(`expected ${a} === ${b}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

void HERE;
void (undefined as unknown as PowDomain);
void (undefined as unknown as ParsedBundle);
