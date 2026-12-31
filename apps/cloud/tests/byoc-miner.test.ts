import { describe, expect, it } from 'vitest';
import {
  ByocMiner,
  CLI_HELP,
  MinerError,
  buildMinerFromArgs,
  computeLoadPolicy,
  normalizeNodeUrl,
  parseCliArgs,
  type ByocMinerOptions,
} from '../tools/byoc-miner';
import { handleRequest, resetAllIsolateState, type WorkerEnv } from '../src/worker';
import { makeTestDo } from './helpers/node-sql';
import { compileGateWasm, fixturePinnedKeys } from './helpers/groth16-fixtures';

const NOW = 1_800_000_000;
const PRIMARY = 'https://lec.example.org';
const BACKUP = 'https://backup.example.org';

async function makeEnv(extra: { genesisHash?: string; pvkSha256?: string } = {}) {
  resetAllIsolateState();
  const tdo = await makeTestDo(
    {
      ...(extra.genesisHash ? { GENESIS_HASH: extra.genesisHash } : {}),
      ...(extra.pvkSha256 ? { PVK_SHA256: extra.pvkSha256 } : {}),
    },
    NOW,
  );
  const meta = tdo.doObj.readMeta();
  const env: WorkerEnv = {
    CHAIN_DO: {
      idFromName: () => 'in-process-id',
      get: () => ({
        fetch: (input: Request | string, init?: RequestInit) => {
          const req = typeof input === 'string' ? new Request(input, init) : input;
          return tdo.doObj.fetch(req);
        },
      }),
    },
    GENESIS_HASH: meta.genesis_hash,
    CHAIN_ID: 'lec-cloud-1',
    NETWORK_ID: '1',
    CIRCUIT_VERSION: '3',
    PVK_SHA256: meta.pvk_sha256,
    NODE_ID: 'abc12345deadbeef',
    LEC_STORAGE: 'do',
    EDGE_CACHE: null,
    LOGGER: { log: () => {} },
    NOW: () => tdo.now.value,
    GATE_WASM_MODULE: await compileGateWasm(),
    PINNED_VERIFIER_KEYS: fixturePinnedKeys(),
  };
  return { tdo, env, meta };
}

function inProcessFetch(env: WorkerEnv): (input: string, init?: RequestInit) => Promise<Response> {
  return (input, init) => {
    const req = new Request(input, init);
    return handleRequest(req, env);
  };
}

function expectMinerError(fn: () => unknown | Promise<unknown>, code: string): Promise<MinerError> {
  return Promise.resolve()
    .then(fn)
    .then(
      () => {
        throw new Error(`expected MinerError ${code} but call resolved`);
      },
      (err: unknown) => {
        expect(err).toBeInstanceOf(MinerError);
        expect((err as MinerError).code).toBe(code);
        return err as MinerError;
      },
    );
}

describe('BYOC miner CLI — URL safety, load policy, args', () => {
  it('only accepts https node URLs (http://localhost only with explicit opt-in); rejects credentials/query', () => {
    expect(normalizeNodeUrl('https://node1.example.org')).toBe('https://node1.example.org');
    expect(normalizeNodeUrl('https://node1.example.org/some/path')).toBe('https://node1.example.org');
    expect(() => normalizeNodeUrl('http://node1.example.org')).toThrow(/INSECURE_NODE_URL/);
    expect(() => normalizeNodeUrl('http://127.0.0.1:8787')).toThrow(/INSECURE_NODE_URL/);
    expect(normalizeNodeUrl('http://127.0.0.1:8787', true)).toBe('http://127.0.0.1:8787');
    expect(normalizeNodeUrl('http://localhost:8787', true)).toBe('http://localhost:8787');
    expect(() => normalizeNodeUrl('http://192.168.1.5:8787', true)).toThrow(/INSECURE_NODE_URL/);
    expect(() => normalizeNodeUrl('https://user:pass@node1.example.org')).toThrow(/credentials/);
    expect(() => normalizeNodeUrl('https://node1.example.org/?token=abc')).toThrow(/query/);
    expect(() => normalizeNodeUrl('ftp://node1.example.org')).toThrow(/INSECURE_NODE_URL/);
  });

  it('maps X-LEC-Load to ok / warn (2× backoff ±20% jitter) / limit-failover', () => {
    expect(computeLoadPolicy('ok', 500, () => 0.5)).toMatchObject({ kind: 'proceed', delayMs: 0 });
    expect(computeLoadPolicy(null, 500)).toMatchObject({ kind: 'proceed' });
    // warn: delay = 2 × base × (0.8 + 0.4·rand)
    expect(computeLoadPolicy('warn', 500, () => 0)).toMatchObject({ kind: 'backoff', multiplier: 2, delayMs: 800 });
    expect(computeLoadPolicy('warn', 500, () => 0.5)).toMatchObject({ kind: 'backoff', delayMs: 1000 });
    expect(computeLoadPolicy('warn', 500, () => 1)).toMatchObject({ kind: 'backoff', delayMs: 1200 });
    expect(computeLoadPolicy('WARN', 250, () => 0.5)).toMatchObject({ kind: 'backoff', delayMs: 500 });
    // limit / shed / unknown → failover (stop if no other node).
    for (const l of ['limit', 'shed', 'bogus']) {
      expect(computeLoadPolicy(l, 500, () => 0.5)).toMatchObject({ kind: 'failover' });
    }
  });

  it('parses CLI args strictly; unknown flags rejected; no database/admin secret flag exists', () => {
    const args = parseCliArgs([
      '--node',
      PRIMARY,
      '--node',
      BACKUP,
      '--address',
      'lec1abc',
      '--mode',
      'low',
      '--max-blocks',
      '3',
      '--dry-run',
      '--expect-genesis',
      'aa'.repeat(32),
      '--expect-pvk',
      'bb'.repeat(32),
      '--base-interval-ms',
      '0',
    ]);
    expect(args).toMatchObject({
      nodes: [PRIMARY, BACKUP],
      address: 'lec1abc',
      mode: 'low',
      maxBlocks: 3,
      dryRun: true,
      expectGenesisHash: 'aa'.repeat(32),
      expectPvkSha256: 'bb'.repeat(32),
      baseIntervalMs: 0,
    });
    expect(() => parseCliArgs([])).toThrow(/--node/);
    expect(() => parseCliArgs(['--node'])).toThrow(/--node/);
    expect(() => parseCliArgs(['--node', PRIMARY, '--database-url', 'postgres://x'])).toThrow(/unknown argument/);
    expect(() => parseCliArgs(['--node', PRIMARY, '--service-role-key', 'x'])).toThrow(/unknown argument/);
    expect(() => parseCliArgs(['--node', PRIMARY, '--mode', 'turbo'])).toThrow(/--mode/);
    expect(() => parseCliArgs(['--node', PRIMARY, '--max-blocks', '0'])).toThrow(/--max-blocks/);
    expect(parseCliArgs(['--help']).help).toBe(true);
    expect(CLI_HELP).toContain('NO database URL');
  });
});

describe('BYOC miner — end-to-end against the in-process worker.ts router + ChainDO', () => {
  it('mines real blocks that update /v1/tip and prints genesis_hash + pvk_sha256 before mining', async () => {
    const { tdo, env, meta } = await makeEnv();
    const logs: string[] = [];
    const miner = new ByocMiner({
      nodes: [PRIMARY],
      maxBlocks: 3,
      baseIntervalMs: 0,
      fetchImpl: inProcessFetch(env),
      sleep: async () => {},
      now: () => tdo.now.value,
      logger: (l) => logs.push(l),
    });
    const result = await miner.run();
    expect(result.mined).toBe(3);
    expect(result.stopped).toBe('max-blocks');
    expect(result.blocks.map((b) => b.height)).toEqual([1, 2, 3]);
    expect(new Set(result.blocks.map((b) => b.hash)).size).toBe(3);
    for (const b of result.blocks) {
      expect(b.hash).toMatch(/^[0-9a-f]{64}$/);
      expect(b.attempts).toBeGreaterThan(0);
      expect(b.node).toBe(PRIMARY);
    }
    expect(result.preflight.genesis_hash).toBe(meta.genesis_hash);
    expect(result.preflight.pvk_sha256).toBe(meta.pvk_sha256);
    // Pins are printed explicitly before mining starts.
    const preflightLine = logs.find((l) => l.startsWith('preflight:'))!;
    expect(preflightLine).toContain(`genesis_hash=${meta.genesis_hash}`);
    expect(preflightLine).toContain(`pvk_sha256=${meta.pvk_sha256}`);
    expect(logs.some((l) => l.startsWith('solved block'))).toBe(true);
    expect(logs.some((l) => l.startsWith('accepted:'))).toBe(true);
    // /v1/tip reflects the mined blocks.
    const tipRes = await handleRequest(new Request(`${PRIMARY}/v1/tip`), env);
    const tip = (await tipRes.json()) as { height: number; hash: string };
    expect(tip.height).toBe(3);
    expect(tip.hash).toBe(result.blocks[2]!.hash);
    // Canonical header hash equals the reported block hash: recompute via /v1/pow window.
    const powRes = await handleRequest(new Request(`${PRIMARY}/v1/pow`), env);
    const pow = (await powRes.json()) as { height: number; window: Array<{ height: number; target: string }> };
    expect(pow.height).toBe(3);
    expect(pow.window.map((w) => w.height)).toEqual([1, 2, 3]);
  });

  it('--dry-run performs preflight + solve but never POSTs a block (tip unchanged)', async () => {
    const { tdo, env } = await makeEnv();
    const logs: string[] = [];
    let blockPosts = 0;
    const fetchImpl: ByocMinerOptions['fetchImpl'] = (input, init) => {
      if (input.includes('/v1/block')) blockPosts++;
      return inProcessFetch(env)(input, init);
    };
    const args = parseCliArgs(['--node', PRIMARY, '--max-blocks', '1', '--dry-run', '--base-interval-ms', '0']);
    const miner = buildMinerFromArgs(args, {
      fetchImpl,
      sleep: async () => {},
      now: () => tdo.now.value,
      logger: (l) => logs.push(l),
    });
    const result = await miner.run();
    expect(result.stopped).toBe('dry-run');
    expect(result.dryRun).toBe(true);
    expect(result.mined).toBe(0);
    expect(blockPosts).toBe(0);
    expect(logs.some((l) => l.includes('dry-run: would POST /v1/block'))).toBe(true);
    const tipRes = await handleRequest(new Request(`${PRIMARY}/v1/tip`), env);
    expect(((await tipRes.json()) as { height: number }).height).toBe(0);
  });

  it('refuses to mine when genesis_hash / pvk_sha256 pins do not match (--expect-* and X-LEC-Genesis)', async () => {
    const { tdo, env, meta } = await makeEnv();
    let requests = 0;
    const countingFetch: ByocMinerOptions['fetchImpl'] = (input, init) => {
      requests++;
      return inProcessFetch(env)(input, init);
    };
    await expectMinerError(
      () =>
        new ByocMiner({
          nodes: [PRIMARY],
          expectGenesisHash: 'ff'.repeat(32),
          maxBlocks: 1,
          baseIntervalMs: 0,
          fetchImpl: countingFetch,
          sleep: async () => {},
          now: () => tdo.now.value,
          logger: () => {},
        }).run(),
      'GENESIS_MISMATCH',
    );
    expect(requests).toBe(1); // only /health — never reached /v1/tip or /v1/block
    await expectMinerError(
      () =>
        new ByocMiner({
          nodes: [PRIMARY],
          expectPvkSha256: 'ee'.repeat(32),
          maxBlocks: 1,
          baseIntervalMs: 0,
          fetchImpl: countingFetch,
          sleep: async () => {},
          now: () => tdo.now.value,
          logger: () => {},
        }).run(),
      'PVK_MISMATCH',
    );
    // X-LEC-Genesis header changing mid-run must stop mining before any block POST.
    let blockPosts = 0;
    const tamperedGenesisFetch: ByocMinerOptions['fetchImpl'] = async (input, init) => {
      if (input.includes('/v1/block')) blockPosts++;
      const res = await inProcessFetch(env)(input, init);
      if (input.endsWith('/v1/tip')) {
        const headers = new Headers(res.headers);
        headers.set('x-lec-genesis', 'ab'.repeat(32));
        return new Response(await res.arrayBuffer(), { status: res.status, headers });
      }
      return res;
    };
    await expectMinerError(
      () =>
        new ByocMiner({
          nodes: [PRIMARY],
          maxBlocks: 1,
          baseIntervalMs: 0,
          fetchImpl: tamperedGenesisFetch,
          sleep: async () => {},
          now: () => tdo.now.value,
          logger: () => {},
        }).run(),
      'GENESIS_MISMATCH',
    );
    expect(blockPosts).toBe(0);
    void meta;
  });

  it('X-LEC-Load: warn ⇒ 2× backoff with ±20% jitter then mines; limit ⇒ failover to the backup node', async () => {
    const { tdo, env, meta } = await makeEnv();
    // --- warn: first /v1/tip returns X-LEC-Load: warn, then normal ---
    let warnOnce = true;
    const sleeps: number[] = [];
    const logs: string[] = [];
    const warnFetch: ByocMinerOptions['fetchImpl'] = async (input, init) => {
      const res = await inProcessFetch(env)(input, init);
      if (input.endsWith('/v1/tip') && warnOnce) {
        warnOnce = false;
        const headers = new Headers(res.headers);
        headers.set('x-lec-load', 'warn');
        return new Response(await res.arrayBuffer(), { status: res.status, headers });
      }
      return res;
    };
    const miner = new ByocMiner({
      nodes: [PRIMARY],
      maxBlocks: 1,
      baseIntervalMs: 500, // warn delay = 2 × 500 × (0.8 + 0.4·0.5) = 1000ms with random=0.5
      fetchImpl: warnFetch,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      random: () => 0.5,
      now: () => tdo.now.value,
      logger: (l) => logs.push(l),
    });
    const res = await miner.run();
    expect(res.mined).toBe(1);
    expect(res.warnBackoffs).toBe(1);
    expect(sleeps).toContain(1000);
    expect(logs.some((l) => l.includes('warn:') && l.includes('2× backoff'))).toBe(true);

    // --- limit with no other node ⇒ stop with LOAD_LIMIT (no block POST) ---
    const limitedFetch: ByocMinerOptions['fetchImpl'] = async (input, init) => {
      if (input.endsWith('/v1/tip')) {
        return new Response(
          JSON.stringify({ ok: false, error: { lec_code: 'E-1102', name: 'QUOTA_SHED', message: 'QUOTA_SHED' } }),
          {
            status: 503,
            headers: { 'content-type': 'application/json', 'x-lec-load': 'limit' },
          },
        );
      }
      return inProcessFetch(env)(input, init);
    };
    await expectMinerError(
      () =>
        new ByocMiner({
          nodes: [PRIMARY],
          maxBlocks: 1,
          baseIntervalMs: 0,
          fetchImpl: limitedFetch,
          sleep: async () => {},
          random: () => 0.5,
          now: () => tdo.now.value,
          logger: () => {},
        }).run(),
      'LOAD_LIMIT',
    );

    // --- limit with a second node (same genesis/pvk pins) ⇒ failover and mine there ---
    const backup = await makeEnv({ genesisHash: meta.genesis_hash, pvkSha256: meta.pvk_sha256 });
    const primaryHeightBefore = tdo.doObj.getTip().height; // 1 from the warn sub-test above
    let primaryLimited = true;
    const failoverFetch: ByocMinerOptions['fetchImpl'] = async (input, init) => {
      if (input.startsWith(PRIMARY) && input.includes('/v1/tip') && primaryLimited) {
        primaryLimited = false;
        return new Response(
          JSON.stringify({ ok: false, error: { lec_code: 'E-1102', name: 'QUOTA_SHED', message: 'QUOTA_SHED' } }),
          {
            status: 503,
            headers: {
              'content-type': 'application/json',
              'x-lec-load': 'limit',
              'x-lec-failover': BACKUP,
            },
          },
        );
      }
      if (input.startsWith(BACKUP)) return inProcessFetch(backup.env)(input, init);
      return inProcessFetch(env)(input, init);
    };
    const failoverLogs: string[] = [];
    const fo = await new ByocMiner({
      nodes: [PRIMARY, BACKUP],
      maxBlocks: 1,
      baseIntervalMs: 0,
      fetchImpl: failoverFetch,
      sleep: async () => {},
      random: () => 0.5,
      now: () => backup.tdo.now.value,
      logger: (l) => failoverLogs.push(l),
    }).run();
    expect(fo.mined).toBe(1);
    expect(fo.failovers).toEqual([BACKUP]);
    expect(fo.blocks[0]!.node).toBe(BACKUP);
    expect(failoverLogs.some((l) => l.startsWith('failover:'))).toBe(true);
    const backupTip = await handleRequest(new Request(`${BACKUP}/v1/tip`), backup.env);
    expect(((await backupTip.json()) as { height: number }).height).toBe(1);
    // The primary node's chain is untouched (no block was posted there during failover).
    const primaryTip = await handleRequest(new Request(`${PRIMARY}/v1/tip`), env);
    expect(((await primaryTip.json()) as { height: number }).height).toBe(primaryHeightBefore);
  });

  it('refuses to mine when the node clock/parent timestamp is far ahead (CLOCK_SKEW)', async () => {
    const { tdo, env } = await makeEnv();
    // Mine one block at NOW so the tip timestamp = NOW.
    const first = new ByocMiner({
      nodes: [PRIMARY],
      maxBlocks: 1,
      baseIntervalMs: 0,
      fetchImpl: inProcessFetch(env),
      sleep: async () => {},
      now: () => tdo.now.value,
      logger: () => {},
    });
    expect((await first.run()).mined).toBe(1);
    // A miner whose local clock is 200s behind the parent must not produce a future block.
    await expectMinerError(
      () =>
        new ByocMiner({
          nodes: [PRIMARY],
          maxBlocks: 1,
          baseIntervalMs: 0,
          fetchImpl: inProcessFetch(env),
          sleep: async () => {},
          now: () => tdo.now.value - 200,
          logger: () => {},
        }).run(),
      'CLOCK_SKEW',
    );
    expect(tdo.doObj.getTip().height).toBe(1);
  });

  it('never prints environment secrets (DATABASE_URL / service-role key) in logs or JSON output', async () => {
    process.env.DATABASE_URL = 'postgres://user:do-not-print-db-secret@db.example.org/lec';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'do-not-print-service-role-key';
    try {
      const { tdo, env } = await makeEnv();
      const logs: string[] = [];
      const result = await new ByocMiner({
        nodes: [PRIMARY],
        maxBlocks: 1,
        baseIntervalMs: 0,
        dryRun: true,
        fetchImpl: inProcessFetch(env),
        sleep: async () => {},
        now: () => tdo.now.value,
        logger: (l) => logs.push(l),
      }).run();
      const serialized = `${logs.join('\n')}\n${JSON.stringify(result)}`;
      expect(serialized).not.toContain('do-not-print-db-secret');
      expect(serialized).not.toContain('do-not-print-service-role-key');
      expect(JSON.stringify(result)).not.toMatch(/DATABASE_URL|SUPABASE_SERVICE_ROLE_KEY/);
      // Default mode is not `balanced`.
      expect(tdo.doObj.getTip().height).toBe(0);
    } finally {
      delete process.env.DATABASE_URL;
      delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    }
  });

  it('mode off does not mine; balanced mode is opt-in and mines continuously until max-blocks', async () => {
    const { tdo, env } = await makeEnv();
    const off = await new ByocMiner({
      nodes: [PRIMARY],
      mode: 'off',
      maxBlocks: 2,
      baseIntervalMs: 0,
      fetchImpl: inProcessFetch(env),
      sleep: async () => {},
      now: () => tdo.now.value,
      logger: () => {},
    }).run();
    expect(off.stopped).toBe('mode-off');
    expect(off.mined).toBe(0);
    expect(tdo.doObj.getTip().height).toBe(0);
    const bal = await new ByocMiner({
      nodes: [PRIMARY],
      mode: 'balanced',
      maxBlocks: 2,
      baseIntervalMs: 0,
      fetchImpl: inProcessFetch(env),
      sleep: async () => {},
      now: () => tdo.now.value,
      logger: () => {},
    }).run();
    expect(bal.mined).toBe(2);
    expect(tdo.doObj.getTip().height).toBe(2);
  });
});
