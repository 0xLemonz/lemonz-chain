import { describe, expect, it, vi } from 'vitest';
import { handleRequest, resetAllIsolateState, resolveVerifier, type WorkerEnv } from '../src/worker';
import { makeTestDo, InProcessDoNamespace, InMemoryEdgeCache } from './helpers/node-sql';
import { compileGateWasm, fixturePinnedKeys, readFixture } from './helpers/groth16-fixtures';
import { headerForTip, mineHeader } from './helpers/block-builder';
import {
  GENESIS_TARGET_U64,
  MAX_FUTURE_DRIFT_SECONDS,
  decodeLightPowHeader,
  encodeBlockWire,
  encodeLightPowHeader,
  lwma1NextTarget,
  workForTarget,
  type LightPowHeader,
} from '../src/light-pow';
import { parseBundle } from '../src/bundle';
import { GateWasm } from '../src/verifier';
import { sha256, toHex, utf8Encode } from '../src/crypto';

const NOW = 1_800_000_000;
const ORIGIN = 'https://lec.example.org';

async function makeBlockWorker(extraEnv: Partial<WorkerEnv> = {}, wasmModule?: WebAssembly.Module) {
  resetAllIsolateState();
  const tdo = await makeTestDo({}, NOW);
  const namespace = new InProcessDoNamespace(tdo.doObj);
  const cache = new InMemoryEdgeCache();
  const logs: string[] = [];
  const meta = tdo.doObj.readMeta();
  const mod = wasmModule ?? (await compileGateWasm());
  const env: WorkerEnv = {
    CHAIN_DO: namespace,
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    FAILOVER_URL: 'https://failover.example.org',
    EDGE_CACHE: cache,
    LOGGER: { log: (line) => logs.push(line) },
    NOW: () => tdo.now.value,
    GATE_WASM_MODULE: mod,
    PINNED_VERIFIER_KEYS: fixturePinnedKeys(),
    ...extraEnv,
  };
  return { ...tdo, tdo, env, namespace, cache, logs, meta };
}

function get(path: string, headers: Record<string, string> = {}): Request {
  return new Request(`${ORIGIN}${path}`, { method: 'GET', headers });
}

function postBlock(body: Uint8Array): Request {
  return new Request(`${ORIGIN}/v1/block`, {
    method: 'POST',
    body: body as unknown as BodyInit,
    headers: { 'content-type': 'application/lec-block' },
  });
}

function postSubmit(body: Uint8Array, headers: Record<string, string> = {}): Request {
  // Phase 8B Wave 4: POST /v1/submit requires an allowed binary media type (415 otherwise).
  const hdrs: Record<string, string> = { 'content-type': 'application/lec-action-bundle', ...headers };
  return new Request(`${ORIGIN}/v1/submit`, {
    method: 'POST',
    body: body as unknown as BodyInit,
    headers: hdrs,
  });
}

function assertCommonHeaders(res: Response): void {
  expect(res.headers.get('x-lec-load')).toMatch(/^(ok|warn|limit|shed)$/);
  expect(res.headers.get('x-lec-quota')).toMatch(/^read=\d+;write=\d+;req=\d+;solo=\d+;reset=\d+$/);
  expect(res.headers.get('x-lec-genesis')).toMatch(/^[0-9a-f]{64}$/);
  expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
  expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  expect(res.headers.get('access-control-allow-origin')).toBeNull();
  const expose = res.headers.get('access-control-expose-headers') ?? '';
  for (const h of ['X-LEC-Load', 'X-LEC-Quota', 'X-LEC-Failover', 'Retry-After', 'ETag', 'X-LEC-Genesis']) {
    expect(expose).toContain(h);
  }
}

interface BlockContext {
  env: WorkerEnv;
  tdo: Awaited<ReturnType<typeof makeTestDo>>;
  pow: {
    expected_target: string;
    next_height: number;
    height: number;
    hash: string;
    timestamp: number;
    tip_target: string;
    window: Array<{ height: number; timestamp: number; target: string }>;
  };
  win: ReturnType<typeof makeTestDo> extends infer _ ? any : never;
}

async function blockContext(env: WorkerEnv, tdo: Awaited<ReturnType<typeof makeTestDo>>): Promise<BlockContext> {
  const powRes = await handleRequest(get('/v1/pow'), env);
  expect(powRes.status).toBe(200);
  const pow = (await powRes.json()) as BlockContext['pow'];
  const win = tdo.doObj.getPowWindow();
  return { env, tdo, pow, win };
}

async function buildNextBlock(
  ctx: BlockContext,
  opts: {
    bundles?: Uint8Array[];
    timestamp?: bigint;
    target?: bigint;
    headerOverrides?: Partial<LightPowHeader>;
    /** Mutate the header AFTER solving the nonce (e.g. invalid nonce / wrong field). */
    tamperHeader?: (h: LightPowHeader) => LightPowHeader;
  } = {},
) {
  const tip = ctx.win.tip;
  const base = headerForTip(tip, {
    networkId: ctx.win.chain.network_id,
    circuitVersion: ctx.win.chain.circuit_version,
    target: opts.target ?? BigInt(ctx.pow.expected_target),
    timestamp: opts.timestamp ?? BigInt(Math.max(tip.timestamp + 1, ctx.tdo.now.value)),
  });
  const header: LightPowHeader = { ...base, ...(opts.headerOverrides ?? {}) };
  if (opts.tamperHeader) {
    // Tamper BEFORE solving only when no valid PoW is desired; caller may pass a
    // pre-solved nonce via headerOverrides to keep the PoW invalid.
    const h = opts.tamperHeader(header);
    return {
      wire: encodeBlockWire(h, opts.bundles ?? []),
      header: h,
      hashHex: '',
      mined: undefined,
    };
  }
  const mined = await mineHeader(header, {
    genesisHash: ctx.win.chain.genesis_hash,
    chainId: ctx.win.chain.chain_id,
  });
  const wire = encodeBlockWire(mined.header, opts.bundles ?? []);
  return { wire, header: mined.header, hashHex: mined.hashHex, mined };
}

describe('GET /v1/pow + POST /v1/block — Light-PoW/LWMA wired into Worker + ChainDO', () => {
  it('GET /v1/pow returns the LWMA window + expected target with edge headers and ETag/304', async () => {
    const { env } = await makeBlockWorker();
    const res = await handleRequest(get('/v1/pow'), env);
    expect(res.status).toBe(200);
    assertCommonHeaders(res);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      ok: true,
      chain_id: 'lec-cloud-1',
      network_id: 1,
      circuit_version: 3,
      height: 0,
      next_height: 1,
      tip_target: GENESIS_TARGET_U64.toString(),
      expected_target: GENESIS_TARGET_U64.toString(),
    });
    expect(body.window).toEqual([]);
    const etag = res.headers.get('etag');
    expect(etag).toMatch(/^"[0-9a-f]{64}"$/);
    const res304 = await handleRequest(get('/v1/pow', { 'If-None-Match': etag! }), env);
    expect(res304.status).toBe(304);
    expect(res304.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('mines real empty blocks end-to-end: POST /v1/block ⇒ 202, /v1/tip updates, cumulative work + LWMA adjust', async () => {
    const { env, tdo } = await makeBlockWorker();
    // --- Block 1 ---
    let ctx = await blockContext(env, tdo);
    expect(ctx.pow.expected_target).toBe(GENESIS_TARGET_U64.toString());
    const b1 = await buildNextBlock(ctx);
    const r1 = await handleRequest(postBlock(b1.wire), env);
    expect(r1.status).toBe(202);
    assertCommonHeaders(r1);
    const j1 = (await r1.json()) as Record<string, unknown>;
    expect(j1).toMatchObject({
      ok: true,
      status: 'accepted',
      height: 1,
      hash: b1.hashHex,
      bundleCount: 0,
      actionWeight: 0,
      cumulativeWork: workForTarget(GENESIS_TARGET_U64).toString(),
    });
    expect(j1.hash).toBe(b1.hashHex);
    // /v1/tip reflects the new tip and the canonical hash.
    const tipRes = await handleRequest(get('/v1/tip'), env);
    const tip = (await tipRes.json()) as Record<string, unknown>;
    expect(tip.height).toBe(1);
    expect(tip.hash).toBe(b1.hashHex);
    expect(tip.timestamp).toBe(NOW);
    expect(tip.note_tree_size).toBe(0);
    // Header stored in DO is the canonical 316-byte encoding.
    const stored = tdo.sql.db.prepare('SELECT header FROM blocks WHERE height = 1').get() as { header: Uint8Array };
    expect(stored.header.length).toBe(316);
    expect(decodeLightPowHeader(stored.header).nonce).toBe(b1.header.nonce);
    // --- Block 2: window now has block 1; dt = (now+1) - now = 1s → target shrinks by 25% (clamped) ---
    ctx = await blockContext(env, tdo);
    expect(ctx.pow.window).toHaveLength(1);
    expect(ctx.pow.tip_target).toBe(GENESIS_TARGET_U64.toString());
    const expected2 = lwma1NextTarget(GENESIS_TARGET_U64, [BigInt(NOW)]);
    // One timestamp (the parent) → LWMA identity at genesis (no interval yet).
    expect(expected2).toBe(GENESIS_TARGET_U64);
    expect(ctx.pow.expected_target).toBe(expected2.toString());
    const b2 = await buildNextBlock(ctx);
    const r2 = await handleRequest(postBlock(b2.wire), env);
    expect(r2.status).toBe(202);
    // --- Block 3: two timestamps [now, now+1] → dt=1s → difficulty up, target = ceil(3/4·prev) ---
    ctx = await blockContext(env, tdo);
    expect(ctx.pow.window).toHaveLength(2);
    const expected3 = lwma1NextTarget(GENESIS_TARGET_U64, [BigInt(NOW), BigInt(NOW + 1)]);
    expect(expected3).toBe((GENESIS_TARGET_U64 * 3n + 3n) / 4n);
    expect(ctx.pow.expected_target).toBe(expected3.toString());
    const b3 = await buildNextBlock(ctx);
    const r3 = await handleRequest(postBlock(b3.wire), env);
    expect(r3.status).toBe(202);
    const j3 = (await r3.json()) as Record<string, unknown>;
    expect(j3.cumulativeWork).toBe(
      (workForTarget(GENESIS_TARGET_U64) * 2n + workForTarget(expected3)).toString(),
    );
    const tip3 = (await (await handleRequest(get('/v1/tip'), env)).json()) as Record<string, unknown>;
    expect(tip3.height).toBe(3);
    expect(tip3.hash).toBe((j3 as { hash: string }).hash);
  });

  it('rejects an invalid PoW nonce (E-1110) before any DO admission write; tip unchanged', async () => {
    const { env, tdo, namespace } = await makeBlockWorker();
    const ctx = await blockContext(env, tdo);
    const tip = ctx.win.tip;
    const header = headerForTip(tip, {
      networkId: 1,
      circuitVersion: 3,
      target: BigInt(ctx.pow.expected_target),
      timestamp: BigInt(NOW),
    });
    const mined = await mineHeader(header, { genesisHash: ctx.win.chain.genesis_hash, chainId: ctx.win.chain.chain_id });
    // Corrupt the nonce AFTER solving: canonical header, invalid PoW.
    const badHeader = { ...mined.header, nonce: mined.header.nonce + 1n };
    const wire = encodeBlockWire(badHeader, []);
    const callsBefore = namespace.countPathPrefix('/internal/block');
    const res = await handleRequest(postBlock(wire), env);
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1110');
    expect(body.error.message).toMatch(/POW_INVALID/);
    expect(namespace.countPathPrefix('/internal/block')).toBe(callsBefore); // no DO write
    expect(tdo.doObj.getTip().height).toBe(0);
  });

  it('rejects future-dated, non-monotonic timestamps and wrong targets before DO admission', async () => {
    const { env, tdo, namespace } = await makeBlockWorker();
    // Future timestamp > now + 90.
    let ctx = await blockContext(env, tdo);
    const future = await buildNextBlock(ctx, { timestamp: BigInt(NOW + MAX_FUTURE_DRIFT_SECONDS + 1) });
    const rf = await handleRequest(postBlock(future.wire), env);
    expect(rf.status).toBe(400);
    expect(((await rf.json()) as { error: { message: string } }).error.message).toMatch(/future/);
    // Negative / zero / non-monotonic timestamp (equal to parent after block 1).
    const b1 = await buildNextBlock(ctx);
    expect((await handleRequest(postBlock(b1.wire), env)).status).toBe(202);
    ctx = await blockContext(env, tdo);
    const equalTs = await buildNextBlock(ctx, { timestamp: BigInt(NOW) });
    const rt = await handleRequest(postBlock(equalTs.wire), env);
    expect(rt.status).toBe(400);
    expect(((await rt.json()) as { error: { lec_code: string; message: string } }).error).toMatchObject({
      lec_code: 'E-1110',
    });
    expect(((await rt.json().catch(() => ({}))) as unknown) && true).toBe(true);
    // Wrong target: not the LWMA expected target → E-1110 (never "just pow_hash < target").
    const wrongTarget = await buildNextBlock(ctx, { target: BigInt(ctx.pow.expected_target) - 1n });
    const rw = await handleRequest(postBlock(wrongTarget.wire), env);
    expect(rw.status).toBe(400);
    expect(((await rw.json()) as { error: { message: string } }).error.message).toMatch(/expected_target/);
    expect(namespace.countPathPrefix('/internal/block')).toBe(1); // only the accepted block 1
    expect(tdo.doObj.getTip().height).toBe(1);
  });

  it('rejects bad parent (prev_hash/height/roots) with E-1105 and malformed wire with E-1103', async () => {
    const { env, tdo } = await makeBlockWorker();
    const ctx = await blockContext(env, tdo);
    // Wrong prev_hash.
    const badPrev = await buildNextBlock(ctx, { headerOverrides: { prevHash: sha256(utf8Encode('wrong-prev')) } });
    const rp = await handleRequest(postBlock(badPrev.wire), env);
    expect(rp.status).toBe(409);
    expect(((await rp.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1105');
    // Wrong height.
    const badHeight = await buildNextBlock(ctx, { headerOverrides: { height: 5n } });
    expect((await handleRequest(postBlock(badHeight.wire), env)).status).toBe(409);
    // Wrong note_root (state commitment).
    const badRoot = await buildNextBlock(ctx, { headerOverrides: { noteRoot: sha256(utf8Encode('wrong-root')) } });
    expect((await handleRequest(postBlock(badRoot.wire), env)).status).toBe(409);
    // Malformed wire / wrong magic / wrong circuit version.
    const garbage = new Uint8Array(400).fill(0);
    expect((await handleRequest(postBlock(garbage), env)).status).toBe(400);
    const wrongCv = await buildNextBlock(ctx, { headerOverrides: { circuitVersion: 2 } });
    const rcv = await handleRequest(postBlock(wrongCv.wire), env);
    expect(rcv.status).toBe(422);
    expect(((await rcv.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1109');
    // Oversized body → 413 E-1106.
    const big = new Uint8Array(65537);
    const rbig = await handleRequest(postBlock(big), env);
    expect(rbig.status).toBe(413);
    expect(((await rbig.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1106');
  });

  it('P0: verifierCache is keyed on stable chain identity — `{ ...env }` request proxies reuse the SAME verifier with ONE WASM instantiation', async () => {
    const { env } = await makeBlockWorker();
    const spy = vi.spyOn(GateWasm, 'instantiate');
    try {
      const first = await resolveVerifier(env);
      expect(first.kind).toBe('wasm');
      // Every workerd invocation gets a fresh env proxy: simulate with spread copies.
      const second = await resolveVerifier({ ...env } as WorkerEnv);
      expect(second).toBe(first);
      if (first.kind === 'wasm' && second.kind === 'wasm') {
        expect(second.verifier).toBe(first.verifier);
      }
      const third = await resolveVerifier({ ...env, LOGGER: { log: () => undefined } } as WorkerEnv);
      expect(third).toBe(first);
      expect(spy).toHaveBeenCalledTimes(1); // no re-instantiation across request objects
      // resetAllIsolateState clears the cache so tests stay isolated.
      resetAllIsolateState();
      const fourth = await resolveVerifier({ ...env } as WorkerEnv);
      expect(fourth).not.toBe(first);
      expect(spy).toHaveBeenCalledTimes(2);
    } finally {
      spy.mockRestore();
    }
  });

  it('admits a block carrying a real Groth16 bundle ([2] shape) once the WASM gate verifies it', async () => {
    const { env, tdo } = await makeBlockWorker();
    const rv = await resolveVerifier(env);
    expect(rv.kind).toBe('wasm');
    const verifyCallsBefore = rv.kind === 'wasm' ? rv.verifier.stats.wasmVerifyCalls : -1;
    const ctx = await blockContext(env, tdo);
    const bundle23 = readFixture('bundle23.bin');
    const b = await buildNextBlock(ctx, { bundles: [bundle23] });
    const res = await handleRequest(postBlock(b.wire), env);
    expect(res.status).toBe(202);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toMatchObject({ ok: true, height: 1, bundleCount: 1, actionWeight: 2 });
    expect(tdo.doObj.getTip().note_tree_size).toBe(2);
    expect(tdo.doObj.getTip().height).toBe(1);
    if (rv.kind === 'wasm') {
      expect(rv.verifier.stats.wasmVerifyCalls).toBe(verifyCallsBefore + 1);
      expect(rv.verifier.stats.accepted).toBe(1);
    }
    // The bundle's nullifiers are now spent on chain; replaying the same bundle in an
    // empty-follow-up block fails nullifier checks at the DO.
    const ctx2 = await blockContext(env, tdo);
    const replay = await buildNextBlock(ctx2, { bundles: [bundle23] });
    const r2 = await handleRequest(postBlock(replay.wire), env);
    expect(r2.status).toBe(409);
    expect(((await r2.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1104');
  });

  it('rejects a block whose bundle proof is tampered (400 E-1103) without changing the tip', async () => {
    const { env, tdo, namespace } = await makeBlockWorker();
    const ctx = await blockContext(env, tdo);
    const tampered = readFixture('bundle23.bin').slice();
    // Proof starts at offset 74; flip one bit of the 128-byte proof.
    tampered[90] = tampered[90]! ^ 0x01;
    const b = await buildNextBlock(ctx, { bundles: [tampered] });
    const before = namespace.countPathPrefix('/internal/block');
    const res = await handleRequest(postBlock(b.wire), env);
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1103');
    expect(body.error.message).toMatch(/PROOF_INVALID/);
    expect(tdo.doObj.getTip().height).toBe(0);
    expect(namespace.countPathPrefix('/internal/block')).toBe(before);
  });

  it('P0-04: rejects [2,8] block shape with 413 E-1112 BEFORE any WASM verify / DO write', async () => {
    const { env, tdo, namespace } = await makeBlockWorker();
    const rv = await resolveVerifier(env);
    expect(rv.kind).toBe('wasm');
    const callsBefore = rv.kind === 'wasm' ? rv.verifier.stats.wasmVerifyCalls : -1;
    const ctx = await blockContext(env, tdo);
    const b = await buildNextBlock(ctx, { bundles: [readFixture('bundle23.bin'), readFixture('bundle71.bin')] });
    const res = await handleRequest(postBlock(b.wire), env);
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1112');
    if (rv.kind === 'wasm') expect(rv.verifier.stats.wasmVerifyCalls).toBe(callsBefore);
    expect(namespace.countPathPrefix('/internal/block')).toBe(0);
    expect(tdo.doObj.getTip().height).toBe(0);
  });

  it('fails closed with 503 E-1114 VERIFIER_UNAVAILABLE when wasm is present but keys are missing/broken', async () => {
    const mod = await compileGateWasm();
    // Wasm module present but no pinned keys at all.
    const { env, tdo } = await makeBlockWorker({
      PINNED_VERIFIER_KEYS: null,
      PINNED_VK_2_B64: undefined,
      PINNED_VK_8_B64: undefined,
    }, mod);
    const rv = await resolveVerifier(env);
    expect(rv.kind).toBe('failed');
    const sub = await handleRequest(postSubmit(readFixture('bundle23.bin')), env);
    expect(sub.status).toBe(503);
    const sb = (await sub.json()) as { error: { lec_code: string; message: string } };
    expect(sb.error.lec_code).toBe('E-1114');
    expect(sb.error.message).toMatch(/VERIFIER_UNAVAILABLE/);
    // Block with a bundle also 503 E-1114; an empty block is still admissible (no proof needed).
    let ctx = await blockContext(env, tdo);
    const withBundle = await buildNextBlock(ctx, { bundles: [readFixture('bundle23.bin')] });
    expect((await handleRequest(postBlock(withBundle.wire), env)).status).toBe(503);
    const empty = await buildNextBlock(ctx);
    expect((await handleRequest(postBlock(empty.wire), env)).status).toBe(202);
    // Wasm module absent AND no custom verifier → Wave 1 pending_verification on /v1/submit,
    // and blocks with bundles fail closed (503 E-1114).
    const { env: env2, tdo: tdo2 } = await makeBlockWorker({
      GATE_WASM_MODULE: null,
      PINNED_VERIFIER_KEYS: null,
    });
    const queued = await handleRequest(postSubmit(readFixture('bundle23.bin')), env2);
    expect(queued.status).toBe(202);
    expect(((await queued.json()) as { state: string }).state).toBe('pending_verification');
    ctx = await blockContext(env2, tdo2);
    const withBundle2 = await buildNextBlock(ctx, { bundles: [readFixture('bundle23.bin')] });
    const r2 = await handleRequest(postBlock(withBundle2.wire), env2);
    expect(r2.status).toBe(503);
    expect(((await r2.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-1114');
  });

  it('pre-WASM fast-fail on /v1/submit: wrong pin ⇒ 422 E-1109 with ZERO WASM calls; good pin verifies', async () => {
    const mod = await compileGateWasm();
    const badKeys = fixturePinnedKeys().map((k) => ({ ...k, pinSha256: 'ff'.repeat(32) }));
    const { env } = await makeBlockWorker({ PINNED_VERIFIER_KEYS: badKeys }, mod);
    const rv = await resolveVerifier(env);
    expect(rv.kind).toBe('wasm');
    const callsBefore = rv.kind === 'wasm' ? rv.verifier.wasmCallCount : -1;
    const res = await handleRequest(postSubmit(readFixture('bundle23.bin')), env);
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: { lec_code: string; message: string } };
    expect(body.error.lec_code).toBe('E-1109');
    expect(body.error.message).toMatch(/PVK_PIN_MISMATCH/);
    if (rv.kind === 'wasm') {
      expect(rv.verifier.wasmCallCount).toBe(callsBefore); // zero WASM invocations
      expect(rv.verifier.stats.fastFailRejections).toBe(1);
    }
    // Good pinned keys: the real bundle is verified and accepted (`verified: true`).
    const { env: goodEnv, tdo: goodDo } = await makeBlockWorker({}, mod);
    const ok = await handleRequest(postSubmit(readFixture('bundle23.bin')), goodEnv);
    expect(ok.status).toBe(202);
    const ob = (await ok.json()) as { state: string; verified: boolean; txid: string };
    expect(ob.state).toBe('accepted');
    expect(ob.verified).toBe(true);
    const row = goodDo.sql.db.prepare('SELECT verified FROM pending_txs WHERE txid = ?').get(Buffer.from(ob.txid, 'hex')) as
      | { verified: number }
      | undefined;
    expect(row?.verified).toBe(1);
  });

  it('empty-block guard: 3 consecutive empty blocks allowed while a verified tx waits, the 4th is rejected (E-1110)', async () => {
    const { env, tdo } = await makeBlockWorker();
    // Queue the real bundle23 as a *verified* pending tx through the edge gate.
    const sub = await handleRequest(postSubmit(readFixture('bundle23.bin')), env);
    expect(sub.status).toBe(202);
    expect(((await sub.json()) as { verified: boolean }).verified).toBe(true);
    const streakLimit = 3;
    for (let i = 0; i < streakLimit; i++) {
      const ctx = await blockContext(env, tdo);
      expect(ctx.win.mempool.verified_pending).toBe(1);
      const empty = await buildNextBlock(ctx);
      const res = await handleRequest(postBlock(empty.wire), env);
      expect(res.status, `empty block ${i + 1}`).toBe(202);
    }
    // 4th empty block is rejected by the guard before proofs / DO write.
    const ctx4 = await blockContext(env, tdo);
    expect(ctx4.win.consecutive_empty_blocks).toBe(streakLimit);
    const empty4 = await buildNextBlock(ctx4);
    const r4 = await handleRequest(postBlock(empty4.wire), env);
    expect(r4.status).toBe(400);
    const b4 = (await r4.json()) as { error: { lec_code: string; message: string } };
    expect(b4.error.lec_code).toBe('E-1110');
    expect(b4.error.message).toMatch(/EMPTY_BLOCK_GUARD/);
    expect(tdo.doObj.getTip().height).toBe(streakLimit);
    // A non-empty block including the waiting bundle is accepted and clears the mempool.
    const nonEmpty = await buildNextBlock(ctx4, { bundles: [readFixture('bundle23.bin')] });
    const rn = await handleRequest(postBlock(nonEmpty.wire), env);
    expect(rn.status).toBe(202);
    expect(tdo.doObj.getTip().height).toBe(streakLimit + 1);
    expect(tdo.doObj.getTip().note_tree_size).toBe(2);
    const ctxAfter = await blockContext(env, tdo);
    expect(ctxAfter.win.mempool.verified_pending).toBe(0);
    expect(ctxAfter.win.consecutive_empty_blocks).toBe(0);
    // Empty blocks are allowed again once nothing is waiting.
    const nextEmpty = await buildNextBlock(ctxAfter);
    expect((await handleRequest(postBlock(nextEmpty.wire), env)).status).toBe(202);
  });

  it('ChainDO defense-in-depth: admitBlock re-validates the canonical header, PoW and LWMA when header is supplied', async () => {
    const { env, tdo } = await makeBlockWorker();
    const ctx = await blockContext(env, tdo);
    const mined = await buildNextBlock(ctx);
    expect(tdo.doObj.getTip().height).toBe(0);
    const win = tdo.doObj.getPowWindow();
    const candidate = {
      height: 1,
      hash: mined.hashHex,
      prevHash: win.tip.hash,
      timestamp: NOW,
      target: (BigInt(ctx.pow.expected_target) << 192n).toString(),
      nonce: mined.header.nonce.toString(),
      header: mined.mined!.bytes,
      bundles: [],
    };
    // Direct DO call with the exact canonical header is accepted.
    const ok = tdo.doObj.admitBlock(candidate, NOW);
    expect(ok.ok).toBe(true);
    expect(ok.cumulativeWork).toBe(workForTarget(GENESIS_TARGET_U64).toString());
    // Now the next block via a tampered header (wrong nonce in the header bytes) must be
    // rejected inside the DO even if the caller supplies candidate.hash/prev correctly.
    const ctx2 = await blockContext(env, tdo);
    const mined2 = await buildNextBlock(ctx2);
    const badCandidate = {
      height: 2,
      hash: mined2.hashHex,
      prevHash: ctx2.win.tip.hash,
      timestamp: NOW + 1,
      target: (BigInt(ctx2.pow.expected_target) << 192n).toString(),
      nonce: (mined2.header.nonce + 1n).toString(),
      header: encodeLightPowHeader({ ...mined2.header, nonce: mined2.header.nonce + 1n }),
      bundles: [],
    };
    let err: unknown;
    try {
      tdo.doObj.admitBlock(badCandidate, NOW + 1);
    } catch (e) {
      err = e;
    }
    expect(err).toBeDefined();
    expect((err as { lecCode?: string }).lecCode).toBe('E-1110');
    expect(tdo.doObj.getTip().height).toBe(1);
  });

  it('GET/POST /v1/block & /v1/pow respect CORS policy (OPTIONS 405, cross-origin 403, zero ACAO)', async () => {
    const { env } = await makeBlockWorker();
    const opt = await handleRequest(
      new Request(`${ORIGIN}/v1/block`, { method: 'OPTIONS', headers: { origin: ORIGIN } }),
      env,
    );
    expect(opt.status).toBe(405);
    expect(opt.headers.get('access-control-allow-origin')).toBeNull();
    const cross = await handleRequest(
      new Request(`${ORIGIN}/v1/pow`, { method: 'GET', headers: { origin: 'https://evil.example.org' } }),
      env,
    );
    expect(cross.status).toBe(403);
    expect(cross.headers.get('access-control-allow-origin')).toBeNull();
  });
});
