import { describe, expect, it, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup } from 'react-dom/server';
import * as core from '../src/index';
import {
  TrustBadge,
  ObservedValue,
  AddressDiff,
  MonoAddress,
  PrivacyImplicationsSheet,
  ViewingKeyWarningDialog,
  SyncProgressBar,
  GraftingStatus,
  ErrorCard,
  AppShell,
} from '../src/index';

const {
  tokens,
  formatLem,
  parseLecToLem,
  describeError,
  errorMessage,
  validateDestination,
  checkAddressPoisoning,
  buildAddressDiff,
  base64UrlEncodeUnpadded,
  buildUri,
  parseUri,
  detectWasmCapabilities,
  resolveTrustState,
  isLoopbackUrl,
  TransportController,
  OHTTP_BUCKET,
  MemoryBlobStore,
  assertEncryptedEnvelope,
  selectStorageBackend,
  openBlobStore,
  WorkerBridge,
  WorkerRouter,
  createProgressThrottle,
  assertWalletSyncPath,
  IndexerClient,
  initWasmFromBytes,
} = core;

const wasmBytes = readFileSync(
  fileURLToPath(new URL('../src/wasm/pkg/lec_wasm_bg.wasm', import.meta.url)),
);
let wasm: Awaited<ReturnType<typeof core.loadWasm>>;
let zu = '';
let tu = '';
let zuNext = '';

beforeAll(async () => {
  wasm = await initWasmFromBytes(new Uint8Array(wasmBytes));
  const d = JSON.parse(wasm.derive_keys_json('11'.repeat(32), 0, 0x4c, 0));
  zu = d.zu;
  tu = d.tu;
  zuNext = d.zu_next;
});

describe('tokens & contrast (WCAG AA)', () => {
  it('all text/status tokens meet AA on canvas and surface1', () => {
    const fgColors = [
      tokens.text.primary,
      tokens.text.secondary,
      tokens.text.tertiary,
      tokens.accent,
      tokens.success,
      tokens.warning,
      tokens.danger,
      tokens.info,
      tokens.violet,
    ];
    for (const bg of [tokens.bg.canvas, tokens.bg.surface1, tokens.bg.surface2]) {
      for (const fg of fgColors) {
        expect(core.contrastRatio(fg, bg), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });
  it('formats and parses LEC amounts strictly', () => {
    expect(formatLem(125_000_000n)).toBe('1.25');
    expect(formatLem(1n)).toBe('0.00000001');
    expect(formatLem(100_000_000n)).toBe('1');
    expect(parseLecToLem('1.25')).toBe(125_000_000n);
    expect(parseLecToLem('0.00000001')).toBe(1n);
    expect(parseLecToLem('1.123456789')).toBeNull();
    expect(parseLecToLem('1,25')).toBeNull();
    expect(parseLecToLem('0')).toBeNull();
    expect(parseLecToLem('-1')).toBeNull();
  });
});

describe('error taxonomy', () => {
  it('maps E-xxxx codes with actionable messages', () => {
    expect(describeError('E-0301').en).toContain('never as zero');
    expect(describeError('E-0301').retryable).toBe(true);
    expect(describeError('E-0501').fa).toContain('Fail-Closed');
    expect(describeError('E-0604').en).toContain('1,440');
    expect(errorMessage('E-9999', 'en')).toContain('Something went wrong');
    expect(errorMessage('E-0702', 'fa')).toContain('عبارت بازیابی');
  });
});

describe('address validation & WASM parity', () => {
  it('accepts real WASM-derived zu/tu addresses and reports kind', () => {
    expect(zu.startsWith('zu1')).toBe(true);
    expect(tu.startsWith('tu1')).toBe(true);
    const r1 = validateDestination(zu, 0x4c);
    expect(r1.ok).toBe(true);
    if (r1.ok) {
      expect(r1.kind).toBe('shielded-zu');
      expect(r1.memoAllowed).toBe(true);
      expect(r1.canonical).toBe(zu);
    }
    const r2 = validateDestination(tu, 0x4c);
    expect(r2.ok).toBe(true);
    if (r2.ok) expect(r2.kind).toBe('transparent-tu');
    // WASM validation agrees.
    const w = JSON.parse(wasm.validate_address_json(zu, 0x4c));
    expect(w.ok).toBe(true);
    expect(w.kind).toBe('shielded-zu');
  });
  it('gives actionable errors for tu/zu/network/checksum/case/empty', () => {
    const wrongNet = validateDestination(zu, 0x54);
    expect(wrongNet.ok).toBe(false);
    if (!wrongNet.ok) {
      expect(wrongNet.reason).toBe('wrong-network');
      expect(wrongNet.message).toContain('different network');
    }
    const tuWrong = validateDestination(tu, 0x54);
    expect(tuWrong.ok).toBe(false);
    if (!tuWrong.ok) expect(tuWrong.message).toContain('Transparent');
    // Corrupt one char in the middle → checksum failure.
    const i = Math.floor(zu.length / 2);
    const corrupt = zu.slice(0, i) + (zu[i] === 'q' ? 'p' : 'q') + zu.slice(i + 1);
    const bad = validateDestination(corrupt, 0x4c);
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.reason).toBe('checksum');
      expect(bad.message).toContain('zu…');
    }
    const upper = validateDestination(zu.toUpperCase(), 0x4c);
    expect(!upper.ok && upper.reason).toBe('uppercase');
    const empty = validateDestination('', 0x4c);
    expect(!empty.ok && empty.reason).toBe('empty');
    const ws = validateDestination(` ${zu} `, 0x4c);
    expect(!ws.ok && ws.reason).toBe('whitespace');
    const notLec = validateDestination('bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 0x4c);
    expect(!notLec.ok && notLec.reason).toBe('not-lemonz');
  });
});

describe('ZIP-321 URI', () => {
  it('builds and parses a canonical shielded URI with memo + message', () => {
    const memo = new TextEncoder().encode('invoice #7');
    const built = buildUri({ address: zu, networkId: 0x4c, amountLem: 125_000_000n, memo, message: 'for lunch' });
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.uri).toContain(`lemonz:${zu}?amount=1.25&memo=`);
    const parsed = parseUri(built.uri, 0x4c);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.uri.amountLem).toBe(125_000_000n);
      expect(new TextDecoder().decode(parsed.uri.memo!)).toBe('invoice #7');
      expect(parsed.uri.message).toBe('for lunch');
      expect(parsed.uri.destination.kind).toBe('shielded-zu');
    }
    // WASM parser agrees on the same URI.
    const w = JSON.parse(wasm.parse_uri_json(built.uri, 0x4c));
    expect(w.ok).toBe(true);
    expect(String(w.amount_lem)).toBe('125000000');
  });
  it('rejects invalid amounts, memos on tu, unknown and secret params', () => {
    const tuUri = `lemonz:${tu}?memo=${base64UrlEncodeUnpadded(new Uint8Array([1, 2]))}`;
    const r1 = parseUri(tuUri, 0x4c);
    expect(!r1.ok && r1.code).toBe('E-0103');
    const r2 = parseUri(`lemonz:${zu}?amount=1.123456789`, 0x4c);
    expect(!r2.ok && r2.code).toBe('E-0106');
    const r3 = parseUri(`lemonz:${zu}?foo=bar`, 0x4c);
    expect(!r3.ok && r3.code).toBe('E-0105');
    const r4 = parseUri(`lemonz:${zu}?viewkey=abc`, 0x4c);
    expect(!r4.ok && r4.code).toBe('E-0105');
    const r5 = parseUri(`lemonz:${zu}?amount=1&amount=2`, 0x4c);
    expect(!r5.ok && r5.code).toBe('E-0105');
    const r6 = parseUri(`http://${zu}`, 0x4c);
    expect(!r6.ok && r6.code).toBe('E-0107');
    const r7 = parseUri(`lemonz:${zu}#frag`, 0x4c);
    expect(!r7.ok && r7.code).toBe('E-0107');
  });
});

describe('address poisoning (Jack #311)', () => {
  it('flags a lookalike and builds a red diff; siblings are not flagged', () => {
    const mid = Math.floor(zu.length / 2);
    const lookalike = zu.slice(0, mid) + (zu[mid] === 'q' ? 'p' : 'q') + zu.slice(mid + 1);
    const finding = checkAddressPoisoning(lookalike, [zu]);
    expect(finding).not.toBeNull();
    expect(finding!.previous).toBe(zu);
    expect(finding!.sharedPrefix).toBeGreaterThan(10);
    expect(finding!.sharedSuffix).toBeGreaterThan(6);
    const diff = finding!.diff;
    expect(diff.some((d) => d.differs)).toBe(true);
    expect(diff.filter((d) => d.differs).length).toBe(1);
    // Identical address and same-account sibling are not poisoning.
    expect(checkAddressPoisoning(zu, [zu])).toBeNull();
    expect(checkAddressPoisoning(zuNext, [zu])).toBeNull();
    // Diff aligns equal lengths.
    const d2 = buildAddressDiff('abc', 'axc');
    expect(d2.map((x) => x.differs)).toEqual([false, true, false]);
  });
});

describe('trust & fail-closed transport', () => {
  it('resolves trust states and blocks without fallback', async () => {
    expect(resolveTrustState({ mode: 'live' })).toBe('live');
    expect(resolveTrustState({ mode: 'local', localUrl: 'http://127.0.0.1:17101' })).toBe('local');
    expect(resolveTrustState({ mode: 'local', localUrl: 'https://evil.example' })).toBe('blocked');
    expect(isLoopbackUrl('http://localhost:17101')).toBe(true);
    expect(isLoopbackUrl('http://10.0.0.2:17101')).toBe(false);
    expect(resolveTrustState({ mode: 'ohttp' })).toBe('blocked');
    // Hardened (#564/#568): a gateway without a DISTINCT https relay is fail-closed.
    expect(resolveTrustState({ mode: 'ohttp', ohttpGateway: 'https://gw.example', ohttpConfigListHex: 'aa' })).toBe('blocked');
    expect(
      resolveTrustState({
        mode: 'ohttp',
        ohttpGateway: 'https://gw.example',
        ohttpRelay: 'https://gw.example',
        ohttpConfigListHex: 'aa',
      }),
    ).toBe('blocked');
    expect(
      resolveTrustState({
        mode: 'ohttp',
        ohttpGateway: 'https://gw.example',
        ohttpRelay: 'https://relay.example',
        ohttpConfigListHex: 'aa',
      }),
    ).toBe('ohttp');
    expect(resolveTrustState({ mode: 'tor', torUrl: 'http://127.0.0.1:8118', torAvailable: false })).toBe('blocked');
    expect(resolveTrustState({ mode: 'tor', torUrl: 'http://127.0.0.1:8118', torAvailable: true })).toBe('tor');

    let calls = 0;
    const spyFetch: core.FetchFn = async () => {
      calls++;
      return new Response('{}');
    };
    const blocked = new TransportController({ mode: 'ohttp' }, spyFetch);
    expect(blocked.trustState).toBe('blocked');
    expect(blocked.broadcastAllowed).toBe(false);
    await expect(blocked.fetch('/v1/tip')).rejects.toMatchObject({ code: 'E-0501' });
    expect(calls).toBe(0);

    const local = new TransportController({ mode: 'local', localUrl: 'http://127.0.0.1:17101' }, async (input) => {
      calls++;
      return new Response(JSON.stringify({ height: 7, url: String(input) }), { status: 200 });
    });
    const tip = await local.fetchJson<{ height: number; url: string }>('/v1/tip');
    expect(tip.height).toBe(7);
    expect(tip.url).toBe('http://127.0.0.1:17101/v1/tip');
    expect(calls).toBe(1);
    await expect(local.fetch('/v1/tip?viewkey=secret')).rejects.toMatchObject({ code: 'E-0404' });

    // Live testnet mode is same-origin `/v1/*` only (strict CSP connect-src 'self').
    let liveUrl = '';
    let liveInit: RequestInit | undefined;
    const live = new TransportController({ mode: 'live' }, async (input, init) => {
      liveUrl = String(input);
      liveInit = init;
      return new Response(JSON.stringify({ height: 0 }), { status: 200 });
    });
    expect(live.trustState).toBe('live');
    expect(live.broadcastAllowed).toBe(false);
    const liveTip = await live.fetchJson<{ height: number }>('/v1/tip');
    expect(liveTip.height).toBe(0);
    expect(liveUrl).toBe('/v1/tip');
    expect(liveInit?.credentials).toBe('omit');
    expect(liveInit?.cache).toBe('no-store');
    await expect(live.fetch('/other/path')).rejects.toMatchObject({ code: 'E-0404' });
  });

  it('OHTTP mode seals 16,384-byte single frames and rejects bad responses', async () => {
    const frame = '00'.repeat(OHTTP_BUCKET);
    let sealedArgs: unknown[] = [];
    let openedArg = '';
    let openedId = -1;
    const abortedIds: number[] = [];
    const sealer = {
      async seal(...args: unknown[]) {
        sealedArgs = args;
        return { ok: true, request_id: 7, request_hex: frame };
      },
      async open(requestId: number, hex: string) {
        openedId = requestId;
        openedArg = hex;
        return {
          ok: true,
          status: 200,
          headers: [['content-type', 'application/json']] as Array<[string, string]>,
          body_hex: Buffer.from('{"height":42}').toString('hex'),
        };
      },
      async abort(requestId: number) {
        abortedIds.push(requestId);
      },
    };
    let relayRequest: RequestInit | undefined;
    let relayUrl = '';
    const fetchSpy: core.FetchFn = async (input, init) => {
      relayUrl = String(input);
      relayRequest = init;
      return new Response(new Uint8Array(OHTTP_BUCKET), { status: 200 });
    };
    const t = new TransportController(
      {
        mode: 'ohttp',
        ohttpGateway: 'https://gw.lemonz.example',
        ohttpRelay: 'https://relay.lemonz.example',
        ohttpConfigListHex: 'abcd',
      },
      fetchSpy,
      sealer,
    );
    expect(t.trustState).toBe('ohttp');
    const data = await t.fetchJson<{ height: number }>('/v1/tip');
    expect(data.height).toBe(42);
    expect(sealedArgs[0]).toBe('abcd');
    expect(sealedArgs[1]).toBe(16384);
    expect(sealedArgs[2]).toBe('GET');
    expect(sealedArgs[3]).toBe('gw.lemonz.example');
    expect(sealedArgs[4]).toBe('/v1/tip');
    expect(relayUrl).toBe('https://relay.lemonz.example/ohttp');
    expect(relayRequest?.credentials).toBe('omit');
    expect(relayRequest?.redirect).toBe('error');
    expect((relayRequest?.body as Uint8Array).length).toBe(16384);
    expect(openedArg.length).toBe(OHTTP_BUCKET * 2);
    expect(openedId).toBe(7);
    // Wrong-size response is rejected (single-frame contract).
    const bad = new TransportController(
      {
        mode: 'ohttp',
        ohttpGateway: 'https://gw.lemonz.example',
        ohttpRelay: 'https://relay.lemonz.example',
        ohttpConfigListHex: 'abcd',
      },
      async () => new Response(new Uint8Array(1234), { status: 200 }),
      sealer,
    );
    await expect(bad.fetch('/v1/tip')).rejects.toMatchObject({ code: 'E-0201' });
    // Relay failure marks transport blocked (no fallback).
    const down = new TransportController(
      {
        mode: 'ohttp',
        ohttpGateway: 'https://gw.lemonz.example',
        ohttpRelay: 'https://relay.lemonz.example',
        ohttpConfigListHex: 'abcd',
      },
      async () => {
        throw new Error('network down');
      },
      sealer,
    );
    await expect(down.fetch('/v1/tip')).rejects.toMatchObject({ code: 'E-0501' });
    expect(down.trustState).toBe('blocked');
    // Relay failure aborts the pending wasm exchange (frees the 16-slot map).
    expect(abortedIds).toContain(7);
    // Wrong-size response also aborts the pending exchange.
    expect(abortedIds.length).toBeGreaterThanOrEqual(2);
  });

  it('caller AbortError does not block the OHTTP route; malformed relay URL is rejected (Agent #585)', async () => {
    // Relay with query/hash/path is rejected at trust resolution (never string-concatenated).
    const base = { mode: 'ohttp' as const, ohttpGateway: 'https://gw.lemonz.example', ohttpConfigListHex: 'abcd' };
    expect(resolveTrustState({ ...base, ohttpRelay: 'https://relay.lemonz.example/?x=1' })).toBe('blocked');
    expect(resolveTrustState({ ...base, ohttpRelay: 'https://relay.lemonz.example#frag' })).toBe('blocked');
    expect(resolveTrustState({ ...base, ohttpRelay: 'https://relay.lemonz.example/path' })).toBe('blocked');
    expect(resolveTrustState({ ...base, ohttpRelay: 'https://relay.lemonz.example' })).toBe('ohttp');

    const frame = '00'.repeat(OHTTP_BUCKET);
    const aborted: number[] = [];
    const sealer = {
      async seal() {
        return { ok: true, request_id: 11, request_hex: frame };
      },
      async open() {
        return { ok: true, status: 200, headers: [] as Array<[string, string]>, body_hex: '7b7d' };
      },
      async abort(id: number) {
        aborted.push(id);
      },
    };
    let mode: 'abort' | 'ok' = 'abort';
    const fetchSpy: core.FetchFn = async (_input, init) => {
      if (mode === 'abort') {
        const err = new Error('The operation was aborted.');
        err.name = 'AbortError';
        throw err;
      }
      expect(init?.redirect).toBe('error');
      return new Response(new Uint8Array(OHTTP_BUCKET), { status: 200 });
    };
    const t = new TransportController(
      {
        mode: 'ohttp',
        ohttpGateway: 'https://gw.lemonz.example',
        ohttpRelay: 'https://relay.lemonz.example',
        ohttpConfigListHex: 'abcd',
      },
      fetchSpy,
      sealer,
    );
    const ctrl = new AbortController();
    ctrl.abort();
    await expect(t.fetch('/v1/tip', { signal: ctrl.signal })).rejects.toMatchObject({ name: 'AbortError' });
    // Cancellation must NOT flip the transport to blocked; the pending exchange is freed.
    expect(t.trustState).toBe('ohttp');
    expect(aborted).toContain(11);
    // A later normal request still works.
    mode = 'ok';
    await expect(t.fetch('/v1/tip')).resolves.toBeInstanceOf(Response);
    expect(t.trustState).toBe('ohttp');
  });
});

describe('encrypted storage (OPFS / IndexedDB / memory)', () => {
  it('selects backend and refuses plaintext blobs', async () => {
    expect(selectStorageBackend({ opfs: () => null })).toBe('opfs');
    expect(selectStorageBackend({ indexedDB: {} })).toBe('indexeddb');
    expect(selectStorageBackend({})).toBe('memory');
    const store = new MemoryBlobStore();
    const envelope = new Uint8Array(1 + 8 + 24 + 16 + 8);
    envelope[0] = 1;
    for (let i = 1; i < envelope.length; i++) envelope[i] = (i * 37) & 0xff;
    await store.put('vault', envelope);
    expect(await store.get('vault')).toEqual(envelope);
    expect(await store.list()).toEqual(['vault']);
    await store.delete('vault');
    expect(await store.get('vault')).toBeNull();
    // Plaintext JSON is rejected.
    const json = new Uint8Array(Buffer.from('{"seed":"aaaa","notes":[]}'));
    expect(() => assertEncryptedEnvelope(json)).toThrow();
    await expect(store.put('plain', json)).rejects.toThrow();
    await expect(store.put('Bad Key!', envelope)).rejects.toThrow();
    const opened = await openBlobStore({});
    expect(opened.backend).toBe('memory');
  });
});

describe('web worker bridge', () => {
  it('routes request/response and throttles progress (max 5/s)', async () => {
    const listeners = new Set<(ev: MessageEvent) => void>();
    const fakeWorker = {
      postMessage(msg: unknown) {
        const req = msg as core.WorkerRequest;
        if (req.op === 'fail') {
          queueMicrotask(() => {
            for (const l of listeners) l({ data: { id: req.id, ok: false, code: 'E-0402', message: 'graft' } } as MessageEvent);
          });
          return;
        }
        for (const l of listeners) {
          l({ data: { progress: true, event: { id: req.id, kind: req.kind, stage: 'scan', current: 1, total: 2, pct: 50 } } } as MessageEvent);
        }
        queueMicrotask(() => {
          for (const l of listeners) l({ data: { id: req.id, ok: true, result: { echo: req.payload } } } as MessageEvent);
        });
      },
      addEventListener(type: string, l: (ev: MessageEvent) => void) {
        listeners.add(l);
      },
      removeEventListener(type: string, l: (ev: MessageEvent) => void) {
        listeners.delete(l);
      },
    };
    const bridge = new WorkerBridge(fakeWorker as unknown as core.WorkerLike, 5000);
    const progress: core.WorkerProgress[] = [];
    bridge.onProgress((p) => progress.push(p));
    const res = await bridge.request<{ echo: { x: number } }>('lec.sync/1', 'scan', { x: 5 });
    expect(res.echo.x).toBe(5);
    expect(progress.length).toBe(1);
    await expect(bridge.request('lec.sync/1', 'fail')).rejects.toMatchObject({ code: 'E-0402' });
    bridge.dispose();

    // Throttle: simulated clock — 20 rapid updates → at most 5 in 1 second.
    let nowMs = 0;
    const seen: number[] = [];
    const throttled = createProgressThrottle((p) => seen.push(p.id), 200, () => nowMs);
    for (let i = 0; i < 20; i++) {
      nowMs += 50;
      throttled({ id: i, kind: 'lec.sync/1', stage: 'scan', current: i, total: 20, pct: i * 5 });
    }
    throttled.flush();
    expect(seen.length).toBeLessThanOrEqual(6);

    // Router dispatches registered ops.
    const router = new WorkerRouter();
    router.register('lec.sync/1', 'ping', async () => ({ pong: true }));
    const ok = await router.handle({ id: 9, kind: 'lec.sync/1', op: 'ping' });
    expect(ok).toMatchObject({ id: 9, ok: true, result: { pong: true } });
    const bad = await router.handle({ id: 10, kind: 'lec.sync/1', op: 'missing' });
    expect(bad).toMatchObject({ ok: false, code: 'E-0611' });
  });
});

describe('privacy allowlist & explorer URL safety', () => {
  it('wallet sync only via /v1/compact and /v1/subtrees', () => {
    expect(() => assertWalletSyncPath('/v1/compact?start=1&count=10')).not.toThrow();
    expect(() => assertWalletSyncPath('/v1/subtrees?pool=1&start=0&count=4')).not.toThrow();
    expect(() => assertWalletSyncPath('/v1/tx/abc')).toThrow();
    expect(() => assertWalletSyncPath('/v1/compact?viewkey=1')).not.toThrow(); // path check only; transport rejects secrets
    const blocked = new TransportController({ mode: 'ohttp' });
    const client = new IndexerClient(blocked);
    expect(() => client.fetchTxById('aa'.repeat(32))).toThrow(/privacy/);
  });
  it('IndexerClient normalizes live wire shapes (metadata/finality_state/lowercase provenance) and rejects HTML', async () => {
    const live = new TransportController({ mode: 'live' }, async (input) => {
      const url = String(input);
      if (url === '/v1/compact?start=0&count=1') {
        return new Response(
          JSON.stringify({
            snapshot: { height: 0, hash: 'aa'.repeat(32), provenance: 'state' },
            start: 0,
            count: 1,
            blocks: [
              {
                height: 0,
                hash: 'bb'.repeat(32),
                prev_hash: '00'.repeat(32),
                timestamp: 1798618364,
                finality_state: 'POW_UNFINALIZED',
                metadata: {
                  note_root: '11'.repeat(32),
                  note_tree_size: 0,
                  nullifier_root: '22'.repeat(32),
                  nullifier_tree_size: 0,
                },
                txs: [],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url === '/v1/value-pools') {
        return new Response(
          JSON.stringify({
            snapshot: { height: 0, hash: 'aa'.repeat(32), provenance: 'state' },
            transparent_supply: '0',
            shielded_pool_supply: '0',
            lockbox_supply: '0',
            total_supply: '0',
            cumulative_issuance: '0',
            cumulative_fees: '0',
            turnstile_root: '33'.repeat(32),
            height: 0,
            epoch: 0,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('<html>Spa fallback</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    });
    const client = new IndexerClient(live);
    const page = await client.compact(0, 1);
    expect(page.snapshot?.provenance).toBe('State');
    expect(page.blocks[0]!.finality).toBe('POW_UNFINALIZED');
    expect(page.blocks[0]!.note_root).toBe('11'.repeat(32));
    expect(page.blocks[0]!.nullifier_tree_size).toBe(0);
    const vp = await client.valuePools();
    expect(vp.snapshot?.provenance).toBe('State');
    await expect(client.feeSchedule()).rejects.toMatchObject({ code: 'E-0404' });
    const blocked = new TransportController({ mode: 'live' }, async () =>
      new Response(JSON.stringify({ ok: false, error: { lec_code: 'E-0903', message: 'not found: /v1/nope' } }), { status: 404 }),
    );
    await expect(new IndexerClient(blocked).tip()).rejects.toMatchObject({ code: 'E-0903', status: 404 });
  });
  it('never places viewkey/txid/memo in explorer URLs and strips incoming ones', () => {
    expect(core.explorerPath({ name: 'home' })).toBe('/');
    expect(core.explorerPath({ name: 'block', height: 12 })).toBe('/block/12');
    expect(core.explorerPath({ name: 'verify' })).toBe('/verify');
    expect(core.explorerPath({ name: 'verify' }).includes('?')).toBe(false);
    expect(core.isSafeExplorerUrl('/verify')).toBe(true);
    expect(core.isSafeExplorerUrl('/verify?viewkey=abc')).toBe(false);
    expect(core.isSafeExplorerUrl('/tx?txid=deadbeef')).toBe(false);
    expect(core.isSafeExplorerUrl('/tx?memo=hello')).toBe(false);
    expect(core.isSafeExplorerUrl('/tx#viewkey=abc')).toBe(false);
    expect(core.findSensitiveUrlParams('/tx?txid=aa&foo=1')).toEqual(['txid']);
    let replaced: string | null = null;
    const hist = { replaceState: (_d: unknown, _u: string, url?: string | URL | null) => { replaced = String(url); } };
    const dirty = core.sanitizeExplorerLocation({ pathname: '/verify', search: '?viewkey=zz', hash: '' }, hist);
    expect(dirty).toBe(true);
    expect(replaced).toBe('/verify');
    const clean = core.sanitizeExplorerLocation({ pathname: '/verify', search: '', hash: '' }, hist);
    expect(clean).toBe(false);
    expect(core.analyticsAllowedOnRoute('verify')).toBe(false);
    expect(core.analyticsAllowedOnRoute('home')).toBe(true);
    // Local decode never hits the network.
    const tx = core.decodeCompactTxLocal({
      txid: 'ab'.repeat(32),
      fee_lem: 160000,
      action_slots: 2,
      actions: [{ cmx: 'cd'.repeat(32), view_tag: 7, enc_ciphertext_prefix: 'ee'.repeat(256) }],
    });
    expect(tx.ok).toBe(true);
    if (tx.ok) {
      expect(tx.tx.actions[0]!.prefixOnly).toBe(true);
      expect(tx.tx.actions[0]!.viewTag).toBe('0x07');
      expect(tx.tx.feeLem).toBe('160000');
    }
    expect(core.decodeMemoHexLocal('6869')).toEqual({ ok: true, text: 'hi', bytes: 2 });
    expect(core.decodeMemoHexLocal('zz').ok).toBe(false);
  });
});

describe('privacy implications sheet & viewing key warning (Jack #311)', () => {
  it('flags transparent/pool-crossing/memo/dust and gates consent', () => {
    const trans = core.evaluatePrivacyImplications({
      recipientKind: 'transparent-tu',
      addressPoisoning: false,
      addressReused: false,
      isNewAddress: false,
      sendMax: false,
      transport: 'ohttp',
      hasMemo: false,
      amountLem: 500_000_000n,
      poolCrossing: true,
    });
    const ids = trans.map((x) => x.id);
    expect(ids).toContain('PI-UNSHIELDED');
    expect(ids).toContain('PI-POOL-CROSS');
    expect(ids).toContain('PI-TIMING');
    expect(ids).not.toContain('PI-MEMO-RETENTION');
    expect(core.requiresConsent(trans)).toBe(true);
    expect(core.allConsentGiven(trans, [])).toBe(false);
    expect(core.allConsentGiven(trans, ['PI-UNSHIELDED', 'PI-POOL-CROSS'])).toBe(true);

    const shield = core.evaluatePrivacyImplications({
      recipientKind: 'shielded-zu',
      addressPoisoning: true,
      addressReused: true,
      isNewAddress: true,
      sendMax: true,
      transport: 'clearnet',
      hasMemo: true,
      amountLem: 5_000n,
      poolCrossing: false,
    });
    const sids = shield.map((x) => x.id);
    expect(sids).toEqual(
      expect.arrayContaining(['PI-ADDR-REUSE', 'PI-CLEARNET', 'PI-MEMO-RETENTION', 'PI-DUST', 'PI-SEND-MAX', 'PI-NEW-ADDR']),
    );
    expect(core.clearnetWarning('clearnet')?.id).toBe('PI-CLEARNET');
    expect(core.clearnetWarning('ohttp')).toBeNull();
  });
  it('viewing key export requires warning + typed confirmation', () => {
    expect(core.canExportViewingKey({ warningRead: false, confirmChecked: false, typedWord: '' })).toBe(false);
    expect(core.canExportViewingKey({ warningRead: true, confirmChecked: true, typedWord: 'revoke-nothing' })).toBe(true);
    expect(core.canExportViewingKey({ warningRead: true, confirmChecked: true, typedWord: 'yes' })).toBe(false);
    expect(core.VIEWING_KEY_EXPORT_WARNING.bodyEn).toContain('cannot take that access back');
  });
});

describe('send evaluation & onboarding state', () => {
  it('onboarding supports 1-tap + deferred backup', () => {
    let s = core.initialOnboarding;
    s = core.onboardingReducer(s, { type: 'create-start' });
    expect(s.step).toBe('creating');
    s = core.onboardingReducer(s, { type: 'create-ready', recoveryPhrase: 'a '.repeat(24).trim(), accountPath: "m/32'/19525'/0'/0'" });
    s = core.onboardingReducer(s, { type: 'defer-backup' });
    expect(s.step).toBe('ready');
    expect(s.backupDeferred).toBe(true);
    s = core.onboardingReducer(s, { type: 'backup-saved' });
    expect(s.backupDeferred).toBe(false);
    expect(s.phraseSaved).toBe(true);
  });
  it('evaluateSend validates and surfaces poisoning + implications', () => {
    const ev = core.evaluateSend({
      input: { address: zu, amountText: '0.00005', memoText: 'hi', addressReused: false },
      networkId: 0x4c,
      history: [],
      transport: 'ohttp',
    });
    expect(ev.canReview).toBe(true);
    expect(ev.destination.ok).toBe(true);
    expect(ev.implications.map((x) => x.id)).toEqual(expect.arrayContaining(['PI-MEMO-RETENTION', 'PI-DUST']));
    const badAmt = core.evaluateSend({
      input: { address: zu, amountText: '1.123456789', memoText: '', addressReused: false },
      networkId: 0x4c,
      history: [],
      transport: 'ohttp',
    });
    expect(badAmt.amountError).toBe(true);
    expect(badAmt.canReview).toBe(false);
    // Valid-checksum lookalike: flip a payload byte and re-encode bech32m.
    const dec = core.bech32mDecode(zu);
    if ('error' in dec) throw new Error('decode');
    const mutated = new Uint8Array(dec.payload);
    mutated[60] = mutated[60]! ^ 0x01;
    const lookalike = core.bech32mEncode('zu', mutated);
    expect(validateDestination(lookalike, 0x4c).ok).toBe(true);
    const pois = core.evaluateSend({
      input: { address: lookalike, amountText: '1', memoText: '', addressReused: false },
      networkId: 0x4c,
      history: [zu],
      transport: 'ohttp',
    });
    expect(pois.poisoning).not.toBeNull();
    expect(pois.implications.map((x) => x.id)).toContain('PI-ADDR-REUSE');
  });
});

describe('WASM capabilities & real WASM OHTTP export presence', () => {
  it('detects COOP/COEP + Safari memory cap + single-thread fallback', () => {
    const isolated = detectWasmCapabilities({ crossOriginIsolated: true, sharedArrayBuffer: true, webAuthn: true, storageGetDirectory: true, isSecureContext: true });
    expect(isolated.threads).toBe('multi-thread');
    expect(isolated.memoryCapBytes).toBe(512 * 1024 * 1024);
    expect(isolated.webAuthnPrfAvailable).toBe(true);
    expect(isolated.opfsAvailable).toBe(true);
    const safari = detectWasmCapabilities({ crossOriginIsolated: false, sharedArrayBuffer: false, webAuthn: false, storageGetDirectory: false, isSecureContext: true });
    expect(safari.threads).toBe('single-thread-fallback');
    expect(safari.webAuthnPrfAvailable).toBe(false);
    expect(safari.memoryCapBytes).toBe(512 * 1024 * 1024);
  });
  it('WASM exports OHTTP seal/open and rejects non-buckets', () => {
    expect(typeof wasm.ohttp_seal_request_json).toBe('function');
    expect(typeof wasm.ohttp_open_response_json).toBe('function');
    const bad = JSON.parse(wasm.ohttp_seal_request_json('aa', 1000, 'GET', 'a', '/x', '', ''));
    expect(bad.ok).toBe(false);
    expect(bad.code).toBe('E-0201');
    const missing = JSON.parse(wasm.ohttp_open_response_json(1, '00'.repeat(16384)));
    expect(missing.ok).toBe(false);
    expect(missing.code).toBe('E-0202');
  });
});

describe('VaultClient with WASM LecVault (multi-wrap DEK, PRF/recovery/password)', () => {
  it('creates, locks, unlocks with all three factors, and enforces policy', async () => {
    const phrase = wasm.generate_recovery_phrase();
    expect(wasm.validate_recovery_phrase(phrase)).toBe(true);
    expect(phrase.split(/\s+/).length).toBe(24);
    const prfHex = '99'.repeat(32);
    const vc = await core.VaultClient.create(wasm, {
      createdAt: 1_767_000_000,
      password: 'pw-123',
      recoveryPhrase: phrase,
      prfOutputHex: prfHex,
      credentialId: 'cred-1',
      body: JSON.stringify({ notes: [] }),
    });
    const info = vc.info();
    expect(info.wraps).toEqual(['password', 'recovery', 'webauthn-prf']);
    expect(info.policyOk).toBe(true);
    expect(info.hasRecovery).toBe(true);
    vc.sealBodyJson({ notes: [1, 2] });
    expect(vc.readBodyJson()).toEqual({ notes: [1, 2] });
    const hex = vc.toBytesHex();
    vc.lock();
    expect(vc.isUnlocked()).toBe(false);

    const v2 = await core.VaultClient.load(wasm, hex);
    expect(() => v2.unlockWithPassword('wrong')).toThrow(/E-0701/);
    v2.unlockWithPassword('pw-123');
    expect(v2.readBodyJson()).toEqual({ notes: [1, 2] });
    v2.lock();
    v2.unlockWithRecovery(phrase);
    expect(v2.isUnlocked()).toBe(true);
    v2.lock();
    expect(() => v2.unlockWithPrf(prfHex, 'other-cred')).toThrow(/E-0703/);
    v2.unlockWithPrf(prfHex, 'cred-1');
    expect(v2.readBodyJson()).toEqual({ notes: [1, 2] });
    v2.free();

    // Deferred backup: password-only vault is unlocked but policy incomplete (E-0702).
    const v3 = await core.VaultClient.create(wasm, {
      createdAt: 1,
      password: 'pw',
      body: JSON.stringify({ notes: [] }),
    });
    const i3 = v3.info();
    expect(i3.policyOk).toBe(false);
    expect(i3.policyCode).toBe('E-0702');
    expect(i3.hasRecovery).toBe(false);
    v3.addRecoveryWrap(phrase);
    expect(v3.info().policyOk).toBe(true);
    expect(v3.info().wraps).toEqual(['password', 'recovery']);
    v3.free();

    // WebAuthn PRF detection matrix.
    expect(core.detectPrfSupport({ credentials: false, publicKeyCredential: false, secureContext: true }).supported).toBe(false);
    expect(core.detectPrfSupport({ credentials: true, publicKeyCredential: true, secureContext: false }).reason).toBe('insecure-context');
    expect(core.detectPrfSupport({ credentials: true, publicKeyCredential: true, clientCapabilitiesPrf: false, secureContext: true }).reason).toBe('no-prf-extension');
    expect(core.detectPrfSupport({ credentials: true, publicKeyCredential: true, secureContext: true }).supported).toBe(true);
  });
});

describe('shared components (SSR render)', () => {
  it('TrustBadge renders all four states', () => {
    for (const [state, label] of [
      ['live', 'Live Testnet'],
      ['local', 'Local node'],
      ['ohttp', 'OHTTP'],
      ['tor', 'Tor'],
      ['blocked', 'Fail-Closed'],
    ] as const) {
      const html = renderToStaticMarkup(<TrustBadge state={state} lang="en" />);
      expect(html).toContain(`data-trust="${state}"`);
      expect(html).toContain(label);
    }
    const blocked = renderToStaticMarkup(<TrustBadge state="blocked" onRetry={() => {}} />);
    expect(blocked).toContain('Retry');
  });
  it('TrustBadge compact shows the short label, keeps the full label as aria-label and hides Retry under sm', () => {
    const compact = renderToStaticMarkup(<TrustBadge state="blocked" compact onRetry={() => {}} />);
    expect(compact).toContain('aria-label="No protected route — sending stopped (Fail-Closed)"');
    expect(compact).toMatch(/sr-only sm:not-sr-only">Fail-Closed</);
    expect(compact).toContain('shrink-0 whitespace-nowrap');
    expect(compact).toContain('hidden sm:inline-flex');
    const live = renderToStaticMarkup(<TrustBadge state="live" compact />);
    expect(live).toMatch(/sr-only sm:not-sr-only">Live Testnet</);
  });
  it('ObservedValue shows — with the code for unknown, never 0', () => {
    const unk = renderToStaticMarkup(<ObservedValue observed={{ unknown: 'E-0301' }} lang="en" />);
    expect(unk).toContain('—');
    expect(unk).toContain('E-0301');
    expect(unk).toContain('data-testid="observed-unknown"');
    expect(unk).not.toMatch(/>0</);
    const known = renderToStaticMarkup(<ObservedValue observed={{ known: 125_000_000 }} lang="en" />);
    expect(known).toContain('1.25');
    expect(known).toContain('<bdi dir="ltr"');
    expect(known).toContain('tabular-nums');
  });
  it('AddressDiff renders side-by-side candidate/previous with differing cells highlighted', () => {
    const finding = checkAddressPoisoning(
      zu.slice(0, 40) + (zu[40] === 'q' ? 'p' : 'q') + zu.slice(41),
      [zu],
    )!;
    expect(finding).not.toBeNull();
    const html = renderToStaticMarkup(<AddressDiff finding={finding} lang="en" />);
    expect(html).toContain('data-testid="address-diff"');
    expect(html).toContain('data-testid="diff-candidate"');
    expect(html).toContain('data-testid="diff-previous"');
    expect(html).toContain('bg-danger/25');
    expect(html).toContain('role="alert"');
  });
  it('MonoAddress uses bdi dir=ltr + monospace + tabular nums', () => {
    const html = renderToStaticMarkup(<MonoAddress value={zu} full />);
    expect(html).toContain('<bdi dir="ltr"');
    expect(html).toContain('font-mono');
    expect(html).toContain('tabular-nums');
  });
  it('PrivacyImplicationsSheet disables proceed until all consents are checked', () => {
    const list = core.evaluatePrivacyImplications({
      recipientKind: 'transparent-tu',
      addressPoisoning: false,
      addressReused: false,
      isNewAddress: false,
      sendMax: false,
      transport: 'ohttp',
      hasMemo: false,
      amountLem: 500_000_000n,
      poolCrossing: true,
    });
    const closed = renderToStaticMarkup(
      <PrivacyImplicationsSheet open={false} implications={list} accepted={[]} onToggle={() => {}} onClose={() => {}} onProceed={() => {}} lang="en" />,
    );
    expect(closed).toBe('');
    const openHtml = renderToStaticMarkup(
      <PrivacyImplicationsSheet open implications={list} accepted={[]} onToggle={() => {}} onClose={() => {}} onProceed={() => {}} lang="en" />,
    );
    expect(openHtml).toContain('data-testid="privacy-sheet"');
    expect(openHtml).toContain('PI-UNSHIELDED');
    expect(openHtml).toContain('PI-POOL-CROSS');
    expect(openHtml).toContain('Becomes public');
    expect(openHtml).toContain('Stays private');
    expect(openHtml).toMatch(/<button[^>]*disabled=""[^>]*data-testid="privacy-proceed"/);
    const accepted = renderToStaticMarkup(
      <PrivacyImplicationsSheet open implications={list} accepted={['PI-UNSHIELDED', 'PI-POOL-CROSS']} onToggle={() => {}} onClose={() => {}} onProceed={() => {}} lang="en" />,
    );
    expect(accepted).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="privacy-proceed"/);
  });
  it('ViewingKeyWarningDialog requires reading warning + typed word', () => {
    const blocked = renderToStaticMarkup(
      <ViewingKeyWarningDialog open ack={{ warningRead: false, confirmChecked: false, typedWord: '' }} onChange={() => {}} onClose={() => {}} onConfirm={() => {}} lang="en" />,
    );
    expect(blocked).toContain('Viewing access cannot be revoked');
    expect(blocked).toContain('cannot take that access back');
    expect(blocked).toMatch(/<button[^>]*disabled=""[^>]*data-testid="viewkey-confirm"/);
    const ok = renderToStaticMarkup(
      <ViewingKeyWarningDialog open ack={{ warningRead: true, confirmChecked: true, typedWord: 'REVOKE-NOTHING' }} onChange={() => {}} onClose={() => {}} onConfirm={() => {}} lang="en" />,
    );
    expect(ok).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="viewkey-confirm"/);
  });
  it('SyncProgressBar and GraftingStatus render progress states', () => {
    const html = renderToStaticMarkup(
      <SyncProgressBar progress={{ height: 10, target_height: 1000, blocks_left: 990, pct: 1, eta_seconds: null, show_blocks_only: true }} />,
    );
    expect(html).toContain('Blocks only');
    expect(html).toContain('990 blocks left');
    expect(html).toContain('1%');
    const almost = renderToStaticMarkup(
      <SyncProgressBar progress={{ height: 990, target_height: 1000, blocks_left: 10, pct: 99, eta_seconds: 5, show_blocks_only: false }} />,
    );
    expect(almost).toContain('Almost done');
    const graft = renderToStaticMarkup(<GraftingStatus size={65536} completeSubtrees={4} grafted={2} verified={1} />);
    expect(graft).toContain('VERIFY_EVERY = 16');
    expect(graft).toContain('1');
    expect(graft).toContain('/ 2');
    // Wave 5: idle (sync not started) is a clean honest state — never 0/0 or E-0402.
    const idle = renderToStaticMarkup(<GraftingStatus size={0} completeSubtrees={0} grafted={0} verified={0} idle />);
    expect(idle).toContain('data-state="idle"');
    expect(idle).toContain('No subtree roots applied yet');
    expect(idle).not.toContain('0/0');
    expect(idle).not.toContain('E-0402');
  });
  it('ErrorCard and AppShell render (RTL + skip link)', () => {
    const err = renderToStaticMarkup(<ErrorCard code="E-0402" onRetry={() => {}} />);
    expect(err).toContain('E-0402');
    expect(err).toContain('Subtree grafting');
    const rtl = renderToStaticMarkup(
      <AppShell appName="Lemonz Wallet" lang="fa" nav={[{ key: 'home', label: 'خانه', href: '/', active: true }]}>
        <div>سلام</div>
      </AppShell>,
    );
    expect(rtl).toContain('dir="rtl"');
    expect(rtl).toContain('پرش به محتوا');
    const ltr = renderToStaticMarkup(
      <AppShell appName="Lemonz Wallet" lang="en">
        <div>hello</div>
      </AppShell>,
    );
    expect(ltr).toContain('dir="ltr"');
  });
});
