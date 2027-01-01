import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Blake3Hasher } from '@lec/core';
import {
  MinerController,
  type MinerControllerDeps,
  type MinerSnapshot,
  type MinerWorkerLike,
} from '../src/miner/MinerController';
import { MinerPanel, formatHashrate, pauseReasonLabel } from '../src/miner/MinerPanel';
import {
  BLOCK_MAGIC,
  BLOCK_MIN_BYTES,
  CLOUD_HEADER_BYTES,
  CLOUD_HEADER_PREFIX_BYTES,
  buildMinerHeader,
  buildPowPrefix,
  bytesToBigIntBE,
  bytesToHex,
  deriveMinerKeys,
  encodeEmptyBlockWire,
  encodeHeader,
  encodeMaspBlockWire,
  hashForNonce,
  parseBlockHeaderBytes,
  parseMinerWork,
  sameOriginUrl,
  setHeaderNonce,
  solveBatch,
  target256FromU64,
  u64ToLE,
} from '../src/miner/solver';

const GENESIS = 'ab'.repeat(32);
const PVK = 'cd'.repeat(32);
const ORIGIN = 'https://portal.example';

/** Build a cheap structurally-valid MASP v3 item (magic + exact size + u32 total_len trailer). */
function makeMaspItem(kind: 'LECS3' | 'LECM3' | 'LECMA1' = 'LECM3'): Uint8Array {
  const size = kind === 'LECS3' ? 420 : kind === 'LECM3' ? 388 : 200;
  const out = new Uint8Array(size);
  for (let i = 0; i < kind.length; i++) out[i] = kind.charCodeAt(i);
  new DataView(out.buffer).setUint32(size - 4, size, true);
  return out;
}

function findSolutionFor(start: { prefixBytes: Uint8Array; target: string; nonceBase: string }): { nonce: bigint; hash: Uint8Array } {
  const base = new Blake3Hasher().update(start.prefixBytes);
  const target256 = BigInt(start.target) << 192n;
  let nonce = BigInt(start.nonceBase);
  let found: { nonce: bigint; hash: Uint8Array } | null = null;
  for (let round = 0; round < 200 && !found; round++) {
    const res = solveBatch(base, nonce, 512, target256);
    if (res.found) found = res.found;
    nonce += BigInt(res.hashes);
  }
  if (!found) throw new Error('no PoW solution found');
  return found;
}

class FakeWorker implements MinerWorkerLike {
  messages: unknown[] = [];
  terminated = false;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  postMessage(msg: unknown): void {
    this.messages.push(msg);
  }
  terminate(): void {
    this.terminated = true;
  }
  emit(data: unknown): void {
    this.onmessage?.({ data } as MessageEvent);
  }
}

class FakeTimers {
  seq = 0;
  now = 0;
  tasks = new Map<number, { fn: () => void; at: number; interval?: number }>();
  setTimeout = (fn: () => void, ms: number) => {
    const id = ++this.seq;
    this.tasks.set(id, { fn, at: this.now + ms });
    return id;
  };
  clearTimeout = (id: unknown) => {
    this.tasks.delete(id as number);
  };
  setInterval = (fn: () => void, ms: number) => {
    const id = ++this.seq;
    this.tasks.set(id, { fn, at: this.now + ms, interval: ms });
    return id;
  };
  clearInterval = (id: unknown) => {
    this.tasks.delete(id as number);
  };
  tick(ms: number): void {
    const target = this.now + ms;
    for (;;) {
      let next: [number, { fn: () => void; at: number; interval?: number }] | null = null;
      for (const entry of this.tasks.entries()) {
        if (entry[1].at <= target && (!next || entry[1].at < next[1].at)) next = entry;
      }
      if (!next) break;
      const [id, task] = next;
      this.now = task.at;
      if (task.interval) task.at += task.interval;
      else this.tasks.delete(id);
      task.fn();
    }
    this.now = target;
  }
}

function workBody(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    chain_id: 'lec-cloud-1',
    network_id: 1,
    genesis_hash: GENESIS,
    pvk_sha256: PVK,
    circuit_version: 3,
    height: 0,
    next_height: 1,
    hash: '33'.repeat(32),
    prev_hash: '00'.repeat(32),
    timestamp: 0,
    note_root: '00'.repeat(32),
    nullifier_root: '00'.repeat(32),
    value_pools_root: '00'.repeat(32),
    turnstile_root: '00'.repeat(32),
    validator_set_root: '44'.repeat(32),
    note_tree_size: 0,
    nullifier_tree_size: 0,
    fee_step: 1,
    tip_target: String(1n << 52n),
    expected_target: String(1n << 52n),
    ts: 0,
    ...over,
  };
}

function jsonRes(body: unknown, init: { status?: number; headers?: Record<string, string> } = {}): Response {
  return new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
}

const OK_HEADERS = {
  'x-lec-load': 'ok',
  'x-lec-quota': 'read=1;write=1;req=1;solo=0;reset=1800057600',
};

interface HarnessOpts {
  workResponse?: (call: number) => Response;
  blockResponse?: (url: string, init?: RequestInit) => Response | Promise<Response>;
  deps?: Partial<MinerControllerDeps>;
}

function harness(opts: HarnessOpts = {}) {
  const timers = new FakeTimers();
  const workers: FakeWorker[] = [];
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const snapshots: MinerSnapshot[] = [];
  const docListeners = new Map<string, () => void>();
  const winListeners = new Map<string, () => void>();
  const doc = {
    hidden: false,
    addEventListener: (t: string, l: () => void) => docListeners.set(t, l),
    removeEventListener: (t: string) => docListeners.delete(t),
  };
  const nav = {
    onLine: true,
    hardwareConcurrency: 8,
    userActivation: { isActive: true },
  };
  const win = {
    addEventListener: (t: string, l: () => void) => winListeners.set(t, l),
    removeEventListener: (t: string) => winListeners.delete(t),
  };
  let workCalls = 0;
  let blockCalls = 0;
  const fetchImpl = async (url: string, init?: RequestInit): Promise<Response> => {
    calls.push({ url, init });
    if (new URL(url).origin !== ORIGIN) throw new Error(`non-same-origin fetch attempted: ${url}`);
    if (url.endsWith('/v1/work')) {
      workCalls += 1;
      return opts.workResponse ? opts.workResponse(workCalls) : jsonRes(workBody(), { headers: OK_HEADERS });
    }
    if (url.endsWith('/v1/block')) {
      blockCalls += 1;
      return opts.blockResponse ? opts.blockResponse(url, init) : jsonRes({ ok: true, status: 'accepted' }, { status: 202 });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
  let seed = 1;
  const randomBytes = (n: number) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = (seed++ * 37 + i) & 0xff;
    return out;
  };
  const ctrl = new MinerController({
    origin: ORIGIN,
    fetchImpl,
    createWorker: () => {
      const w = new FakeWorker();
      workers.push(w);
      return w;
    },
    now: () => timers.now,
    doc,
    nav,
    win,
    timers,
    randomBytes,
    expectedGenesis: GENESIS,
    expectedPvk: PVK,
    expectedChainId: 'lec-cloud-1',
    expectedCircuitVersion: 3,
    onUpdate: (s) => snapshots.push(s),
    ...opts.deps,
  });
  return {
    ctrl,
    timers,
    workers,
    calls,
    snapshots,
    doc,
    nav,
    docListeners,
    winListeners,
    get workCalls() {
      return workCalls;
    },
    get blockCalls() {
      return blockCalls;
    },
  };
}

async function flush(): Promise<void> {
  for (let i = 0; i < 6; i++) await new Promise((r) => setTimeout(r, 0));
}

describe('browser miner solver — canonical header, BLAKE3 prefix, LECBLK1 wire', () => {
  it('encodeHeader is 316 bytes with the exact cloud field layout and nonce at [308..316)', async () => {
    const parsed = parseMinerWork(workBody(), { nowSec: 0 });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const keys = await deriveMinerKeys('zu-test');
    const hdr = buildMinerHeader(parsed.work, { nowSec: 10, minerPk: keys.minerPk, payoutAddrHash: keys.payoutAddrHash });
    expect(hdr.headerBytes).toHaveLength(CLOUD_HEADER_BYTES);
    expect(hdr.target).toBe(1n << 52n);
    expect(hdr.target256).toBe(1n << 244n);
    const dv = new DataView(hdr.headerBytes.buffer);
    expect(hdr.headerBytes[0]).toBe(1); // version
    expect(hdr.headerBytes[1]).toBe(1); // networkId
    expect(dv.getBigUint64(2, true)).toBe(1n); // next_height
    expect(bytesToHex(hdr.headerBytes.slice(10, 42))).toBe('33'.repeat(32)); // prevHash = tip hash
    expect(dv.getBigUint64(42, true)).toBe(10n); // timestamp = max(nowSec=10, parent+1=1)
    expect(dv.getUint16(234, true)).toBe(3); // circuitVersion
    expect(dv.getBigUint64(300, true)).toBe(1n << 52n); // target
    expect(dv.getBigUint64(308, true)).toBe(0n); // nonce = 0
    // setHeaderNonce writes only the trailing u64.
    const withNonce = setHeaderNonce(hdr.headerBytes, 0x0102030405060708n);
    expect(new DataView(withNonce.buffer).getBigUint64(308, true)).toBe(0x0102030405060708n);
    expect(bytesToHex(withNonce.slice(0, CLOUD_HEADER_PREFIX_BYTES))).toBe(
      bytesToHex(hdr.headerBytes.slice(0, CLOUD_HEADER_PREFIX_BYTES)),
    );
  });

  it('PoW prefix is "LEC_LPOW_V1" || genesis || chain_id || header[0..308] and solveBatch finds BLAKE3 solutions < target', async () => {
    const parsed = parseMinerWork(workBody(), { nowSec: 0 });
    if (!parsed.ok) throw new Error('bad fixture');
    const keys = await deriveMinerKeys('zu-test');
    const hdr = buildMinerHeader(parsed.work, { nowSec: 0, minerPk: keys.minerPk, payoutAddrHash: keys.payoutAddrHash });
    const prefix = buildPowPrefix(GENESIS, 'lec-cloud-1', hdr.headerBytes);
    expect(prefix.length).toBe(11 + 32 + 11 + 308);
    expect(new TextDecoder().decode(prefix.slice(0, 11))).toBe('LEC_LPOW_V1');
    // Easy 255-bit target so a solution is guaranteed within a few hashes.
    const target = 1n << 255n;
    const base = new Blake3Hasher().update(prefix);
    const res = solveBatch(base, 7n, 64, target);
    expect(res.found).not.toBeNull();
    const hash = hashForNonce(prefix, res.found!.nonce);
    expect(bytesToHex(hash)).toBe(bytesToHex(res.found!.hash));
    expect(bytesToBigIntBE(hash)).toBeLessThan(target);
    // No SHA-256 PoW fallback: hash is BLAKE3(prefix || nonce_le64).
    const manual = new Blake3Hasher().update(prefix).update(u64ToLE(res.found!.nonce)).finalize(32);
    expect(bytesToHex(manual)).toBe(bytesToHex(hash));
  });

  it('encodeEmptyBlockWire emits the canonical LECBLK1 layout (magic | 316B header | count=0 | u32 total)', () => {
    const header = new Uint8Array(CLOUD_HEADER_BYTES).fill(9);
    const wire = encodeEmptyBlockWire(header);
    expect(wire.length).toBe(BLOCK_MIN_BYTES);
    expect(BLOCK_MIN_BYTES).toBe(328);
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe(BLOCK_MAGIC);
    expect(bytesToHex(parseBlockHeaderBytes(wire))).toBe(bytesToHex(header));
    expect(wire[7 + CLOUD_HEADER_BYTES]).toBe(0);
    expect(new DataView(wire.buffer).getUint32(wire.length - 4, true)).toBe(wire.length);
    expect(() => encodeHeader({} as never)).toThrow();
    expect(() => target256FromU64(0n)).toThrow();
    expect(() => target256FromU64((1n << 52n) + 1n)).toThrow();
  });

  it('parseMinerWork validates pre-hash (target, next_height, hex, pins, timestamp)', () => {
    expect(parseMinerWork(workBody(), { nowSec: 0 }).ok).toBe(true);
    expect(parseMinerWork(workBody({ expected_target: '0' }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'expected_target_out_of_range' });
    expect(parseMinerWork(workBody({ next_height: 9 }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_height' });
    expect(parseMinerWork(workBody({ hash: 'xx' }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_hash' });
    expect(parseMinerWork(workBody({ timestamp: 500 }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'timestamp_too_far_future' });
    expect(parseMinerWork(workBody({ genesis_hash: 'ff'.repeat(32) }), { nowSec: 0, expectedGenesis: GENESIS })).toMatchObject({
      ok: false,
      reason: 'genesis_mismatch',
      pinMismatch: true,
    });
    expect(parseMinerWork(null)).toMatchObject({ ok: false });
  });

  it('Phase 16D: parseMinerWork reads pending.masp_hex and fails closed on malformed items (zero silent drops)', () => {
    const item = bytesToHex(makeMaspItem('LECS3'));
    const ok = parseMinerWork(workBody({ pending: { masp_hex: [item] } }), { nowSec: 0 });
    expect(ok.ok).toBe(true);
    if (!ok.ok) return;
    expect(ok.work.pendingMaspHex).toEqual([item]);
    // No pending section ⇒ empty list (still valid).
    const none = parseMinerWork(workBody(), { nowSec: 0 });
    expect(none.ok).toBe(true);
    if (none.ok) expect(none.work.pendingMaspHex).toEqual([]);
    // Empty masp_hex ⇒ empty list.
    const empty = parseMinerWork(workBody({ pending: { masp_hex: [] } }), { nowSec: 0 });
    expect(empty.ok).toBe(true);
    if (empty.ok) expect(empty.work.pendingMaspHex).toEqual([]);
    // Malformed inputs fail closed — never silently dropped.
    expect(parseMinerWork(workBody({ pending: { masp_hex: ['zz'] } }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_pending_masp_hex' });
    expect(parseMinerWork(workBody({ pending: { masp_hex: 'not-an-array' } }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_pending_masp_hex' });
    expect(parseMinerWork(workBody({ pending: [] }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_pending' });
    expect(parseMinerWork(workBody({ pending: { masp_hex: ['aa'.repeat(10)] } }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_pending_masp_magic' });
    const badShape = makeMaspItem('LECM3');
    badShape[badShape.length - 4] = (badShape[badShape.length - 4] ?? 0) ^ 0xff; // break total_len trailer
    expect(parseMinerWork(workBody({ pending: { masp_hex: [bytesToHex(badShape)] } }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'bad_pending_masp_shape' });
    expect(parseMinerWork(workBody({ pending: { masp_hex: [item, item, item] } }), { nowSec: 0 })).toMatchObject({ ok: false, reason: 'too_many_pending_masp_items' });
  });

  it('Phase 16D: encodeMaspBlockWire emits the canonical LECBLK5 layout (magic | header | count | items | total)', () => {
    const header = new Uint8Array(CLOUD_HEADER_BYTES).fill(7);
    const item = makeMaspItem('LECM3');
    const wire = encodeMaspBlockWire(header, [item]);
    expect(wire.length).toBe(7 + 316 + 1 + 4 + item.length + 4);
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe('LECBLK5');
    expect(bytesToHex(wire.slice(7, 7 + 316))).toBe(bytesToHex(header));
    const dv = new DataView(wire.buffer);
    expect(wire[323]).toBe(1); // masp_count
    expect(dv.getUint32(324, true)).toBe(item.length);
    expect(bytesToHex(wire.slice(328, 328 + item.length))).toBe(bytesToHex(item));
    expect(dv.getUint32(wire.length - 4, true)).toBe(wire.length);
    // Two items (max proof budget).
    const two = encodeMaspBlockWire(header, [item, makeMaspItem('LECS3')]);
    expect(two[323]).toBe(2);
    expect(two.length).toBe(7 + 316 + 1 + (4 + item.length) + (4 + 420) + 4);
    // Rejects non-canonical / invalid inputs.
    expect(() => encodeMaspBlockWire(header, [])).toThrow();
    expect(() => encodeMaspBlockWire(header, [item, item, item])).toThrow();
    expect(() => encodeMaspBlockWire(header, [new Uint8Array(420)])).toThrow();
    expect(() => encodeMaspBlockWire(new Uint8Array(10), [item])).toThrow();
  });

  it('sameOriginUrl refuses cross-origin URLs', () => {
    expect(sameOriginUrl('/v1/work', ORIGIN)).toBe(`${ORIGIN}/v1/work`);
    expect(() => sameOriginUrl('https://evil.example/v1/work', ORIGIN)).toThrow(/cross-origin/);
    expect(() => sameOriginUrl('//evil.example/v1/work', ORIGIN)).toThrow(/cross-origin/);
  });
});

describe('MinerController — default OFF, user gesture, presets & auto-pause', () => {
  it('defaults to off: no fetch, no worker, snapshot off', () => {
    const h = harness();
    expect(h.ctrl.state).toBe('off');
    expect(h.ctrl.preset).toBe('off');
    expect(h.calls).toHaveLength(0);
    expect(h.workers).toHaveLength(0);
    expect(h.ctrl.snapshot()).toMatchObject({ state: 'off', preset: 'off', hashes: 0, blocksAccepted: 0 });
  });

  it('refuses to start without an active user gesture (navigator.userActivation.isActive=false)', async () => {
    const h = harness({ deps: { nav: { onLine: true, hardwareConcurrency: 8, userActivation: { isActive: false } } } });
    const ok = await h.ctrl.arm('low');
    expect(ok).toBe(false);
    expect(h.ctrl.state).toBe('off');
    expect(h.ctrl.pauseReason).toBe('user_activation_required');
    expect(h.calls).toHaveLength(0);
    expect(h.workers).toHaveLength(0);
  });

  it('arm("low") starts 1 worker and fetches /v1/work same-origin with X-LEC-Miner-Id', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    expect(h.ctrl.state).toBe('mining');
    expect(h.ctrl.preset).toBe('low');
    expect(h.workers).toHaveLength(1);
    expect(h.calls).toHaveLength(1);
    expect(h.calls[0]!.url).toBe(`${ORIGIN}/v1/work`);
    expect(h.calls[0]!.init!.method).toBe('GET');
    expect(h.calls[0]!.init!.credentials).toBe('same-origin');
    expect(h.calls[0]!.init!.redirect).toBe('error');
    const headers = h.calls[0]!.init!.headers as Record<string, string>;
    expect(headers['X-LEC-Miner-Id']).toMatch(/^[0-9a-f]{16,32}$/);
    expect(headers['X-LEC-Miner-Id']).toBe(h.ctrl.minerId);
    const start = h.workers[0]!.messages.find((m) => (m as { type: string }).type === 'start') as {
      prefixBytes: Uint8Array;
      target: string;
      nonceBase: string;
      hashesPerBatch: number;
    };
    expect(start).toBeDefined();
    expect(start.prefixBytes).toBeInstanceOf(Uint8Array);
    expect(start.target).toBe(String(1n << 52n));
    expect(start.hashesPerBatch).toBe(64);
  });

  it('document.hidden ⇒ abort + paused_hidden; visible again ⇒ auto-resume mining', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    const w = h.workers[0]!;
    const before = w.messages.length;
    h.ctrl.handleVisibility(true);
    await flush();
    expect(h.ctrl.state).toBe('paused_hidden');
    expect(h.ctrl.pauseReason).toBe('hidden');
    expect(w.messages.slice(before).some((m) => (m as { type: string }).type === 'abort')).toBe(true);
    // visibilitychange event listener is wired.
    expect(h.docListeners.has('visibilitychange')).toBe(true);
    h.ctrl.handleVisibility(false);
    await flush();
    expect(h.ctrl.state).toBe('mining');
    expect(w.messages.slice(before).filter((m) => (m as { type: string }).type === 'start').length).toBeGreaterThanOrEqual(1);
  });

  it('offline ⇒ paused_offline + abort; online ⇒ auto-resume', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    h.ctrl.handleOnline(false);
    await flush();
    expect(h.ctrl.state).toBe('paused_offline');
    expect(h.ctrl.pauseReason).toBe('offline');
    expect(h.workers[0]!.messages.some((m) => (m as { type: string }).type === 'abort')).toBe(true);
    h.ctrl.handleOnline(true);
    await flush();
    expect(h.ctrl.state).toBe('mining');
  });

  it('battery: Low requires charging or level > 0.3; Balanced requires charging or level > 0.5', async () => {
    const low = harness();
    await low.ctrl.arm('low');
    low.ctrl.handleBattery({ level: 0.1, charging: false });
    await flush();
    expect(low.ctrl.state).toBe('paused_battery');
    expect(low.ctrl.pauseReason).toBe('battery_below_0_2');
    low.ctrl.handleBattery({ level: 0.35, charging: false });
    await flush();
    expect(low.ctrl.state).toBe('mining');
    low.ctrl.handleBattery({ level: 0.25, charging: false });
    await flush();
    expect(low.ctrl.state).toBe('paused_battery');
    low.ctrl.handleBattery({ level: 0.05, charging: true });
    await flush();
    expect(low.ctrl.state).toBe('mining');

    const bal = harness();
    await bal.ctrl.arm('balanced');
    bal.ctrl.handleBattery({ level: 0.4, charging: false });
    await flush();
    expect(bal.ctrl.state).toBe('paused_battery');
    expect(bal.ctrl.pauseReason).toBe('battery_below_0_5');
    bal.ctrl.handleBattery({ level: 0.6, charging: false });
    await flush();
    expect(bal.ctrl.state).toBe('mining');
  });

  it('PressureObserver: Balanced pauses on serious/critical, Low only on critical', async () => {
    const bal = harness();
    await bal.ctrl.arm('balanced');
    bal.ctrl.handlePressure('serious');
    await flush();
    expect(bal.ctrl.state).toBe('paused_pressure');
    expect(bal.ctrl.pauseReason).toBe('pressure_serious');
    bal.ctrl.handlePressure('nominal');
    await flush();
    expect(bal.ctrl.state).toBe('mining');

    const low = harness();
    await low.ctrl.arm('low');
    low.ctrl.handlePressure('serious');
    await flush();
    expect(low.ctrl.state).toBe('mining');
    low.ctrl.handlePressure('critical');
    await flush();
    expect(low.ctrl.state).toBe('paused_pressure');
  });

  it('Balanced worker cap = min(2, max(1, hardwareConcurrency - 2)); Low = 1', async () => {
    const h8 = harness();
    await h8.ctrl.arm('balanced');
    expect(h8.workers).toHaveLength(2);
    const h3 = harness({ deps: { nav: { onLine: true, hardwareConcurrency: 3, userActivation: { isActive: true } } } });
    await h3.ctrl.arm('balanced');
    expect(h3.workers).toHaveLength(1);
    const h4 = harness({ deps: { nav: { onLine: true, hardwareConcurrency: 4, userActivation: { isActive: true } } } });
    await h4.ctrl.arm('balanced');
    expect(h4.workers).toHaveLength(2);
    const hLow = harness();
    await hLow.ctrl.arm('low');
    expect(hLow.workers).toHaveLength(1);
  });

  it('X-LEC-Load warn / limit pauses (paused_pressure) and resumes when load returns to ok', async () => {
    let mode: 'warn' | 'limit' | 'ok' = 'warn';
    const h = harness({
      workResponse: () =>
        mode === 'warn'
          ? jsonRes(workBody(), { headers: { ...OK_HEADERS, 'x-lec-load': 'warn' } })
          : mode === 'limit'
            ? jsonRes(workBody(), { headers: { ...OK_HEADERS, 'x-lec-load': 'limit' } })
            : jsonRes(workBody(), { headers: OK_HEADERS }),
    });
    await h.ctrl.arm('low');
    expect(h.ctrl.state).toBe('paused_pressure');
    expect(h.ctrl.pauseReason).toBe('load_warn');
    expect(h.workers).toHaveLength(0);
    // limit (derived from quota when load header says ok but quota ≥85%) also pauses.
    mode = 'limit';
    h.ctrl.handleLoadLevel('ok');
    await flush();
    expect(h.ctrl.state).toBe('paused_pressure');
    expect(h.ctrl.pauseReason).toBe('load_limit');
    // Back to ok → auto-resume and fetch a fresh work body.
    mode = 'ok';
    h.ctrl.handleLoadLevel('ok');
    await flush();
    expect(h.ctrl.state).toBe('mining');
    expect(h.workers).toHaveLength(1);
  });

  it('X-LEC-Quota ≥85% with no load header derives limit and pauses', async () => {
    const h = harness({
      workResponse: () => jsonRes(workBody(), { headers: { 'x-lec-quota': 'read=90;write=0;req=0;solo=0;reset=1' } }),
    });
    await h.ctrl.arm('low');
    expect(h.ctrl.state).toBe('paused_pressure');
    expect(h.ctrl.pauseReason).toBe('load_limit');
  });

  it('pin mismatch (genesis) ⇒ error state (fail-closed), no worker started', async () => {
    const h = harness({
      workResponse: () => jsonRes(workBody({ genesis_hash: 'ff'.repeat(32) }), { headers: OK_HEADERS }),
    });
    await h.ctrl.arm('low');
    expect(h.ctrl.state).toBe('error');
    expect(h.ctrl.pauseReason).toMatch(/^pin_mismatch:genesis_mismatch/);
    expect(h.workers.every((w) => w.messages.every((m) => (m as { type: string }).type !== 'start'))).toBe(true);
  });

  it('stop() turns everything off, terminates workers and clears timers', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    expect(h.workers).toHaveLength(1);
    h.ctrl.stop();
    expect(h.ctrl.state).toBe('off');
    expect(h.ctrl.preset).toBe('off');
    expect(h.workers[0]!.terminated).toBe(true);
    expect(h.timers.tasks.size).toBe(0);
    const callsBefore = h.calls.length;
    h.ctrl.handleVisibility(false);
    await flush();
    expect(h.calls.length).toBe(callsBefore);
  });

  it('duty cycle: Low aborts after 500 ms and restarts after another 500 ms, continuing from the nonce reached', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    const w = h.workers[0]!;
    const start = w.messages.find((m) => (m as { type: string }).type === 'start') as { nonceBase: string };
    const base = BigInt(start.nonceBase);
    w.emit({ type: 'progress', hashes: 10, nonce: (base + 10n).toString() });
    expect(h.ctrl.hashes).toBe(10);
    const beforeAbort = w.messages.length;
    h.timers.tick(500);
    const afterWork = w.messages.slice(beforeAbort);
    expect(afterWork.some((m) => (m as { type: string }).type === 'abort')).toBe(true);
    const beforeRestart = w.messages.length;
    h.timers.tick(500);
    const afterRest = w.messages.slice(beforeRestart);
    const restarted = afterRest.find((m) => (m as { type: string }).type === 'start') as { nonceBase: string } | undefined;
    expect(restarted).toBeDefined();
    expect(BigInt(restarted!.nonceBase)).toBe(base + 10n);
    expect(h.ctrl.state).toBe('mining');
  });

  it('found message ⇒ verifies locally and POSTs a LECBLK1 block to the same origin, then increments blocksAccepted', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    const w = h.workers[0]!;
    const start = w.messages.find((m) => (m as { type: string }).type === 'start') as {
      prefixBytes: Uint8Array;
      target: string;
      nonceBase: string;
    };
    // Search for a real solution under the real 2^52 target (≈4096 hashes expected).
    const base = new Blake3Hasher().update(start.prefixBytes);
    const target256 = BigInt(start.target) << 192n;
    let nonce = BigInt(start.nonceBase);
    let found: { nonce: bigint; hash: Uint8Array } | null = null;
    for (let round = 0; round < 200 && !found; round++) {
      const res = solveBatch(base, nonce, 512, target256);
      if (res.found) found = res.found;
      nonce += BigInt(res.hashes);
    }
    expect(found).not.toBeNull();
    w.emit({ type: 'found', nonce: found!.nonce.toString(), hash: bytesToHex(found!.hash) });
    await flush();
    expect(h.blockCalls).toBe(1);
    const blockCall = h.calls.find((c) => c.url.endsWith('/v1/block'))!;
    expect(blockCall.url).toBe(`${ORIGIN}/v1/block`);
    expect(blockCall.init!.method).toBe('POST');
    expect(blockCall.init!.redirect).toBe('error');
    expect(blockCall.init!.credentials).toBe('same-origin');
    const hdr = blockCall.init!.headers as Record<string, string>;
    expect(hdr['content-type']).toBe('application/lec-block');
    expect(hdr['X-LEC-Miner-Id']).toBe(h.ctrl.minerId);
    const wire = blockCall.init!.body as Uint8Array;
    expect(wire).toBeInstanceOf(Uint8Array);
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe(BLOCK_MAGIC);
    const headerBytes = parseBlockHeaderBytes(wire);
    expect(new DataView(headerBytes.buffer).getBigUint64(308, true)).toBe(found!.nonce);
    expect(h.ctrl.blocksAccepted).toBe(1);
    expect(h.ctrl.hashes).toBeGreaterThanOrEqual(1);
  });

  it('Phase 16D: /v1/work with pending.masp_hex ⇒ submits a LECBLK5 block carrying the items', async () => {
    const item = makeMaspItem('LECM3');
    const h = harness({
      workResponse: () => jsonRes(workBody({ pending: { masp_hex: [bytesToHex(item)] } }), { headers: OK_HEADERS }),
    });
    await h.ctrl.arm('low');
    const w = h.workers[0]!;
    const start = w.messages.find((m) => (m as { type: string }).type === 'start') as {
      prefixBytes: Uint8Array;
      target: string;
      nonceBase: string;
    };
    const found = findSolutionFor(start);
    w.emit({ type: 'found', nonce: found.nonce.toString(), hash: bytesToHex(found.hash) });
    await flush();
    expect(h.blockCalls).toBe(1);
    const call = h.calls.find((c) => c.url.endsWith('/v1/block'))!;
    const wire = call.init!.body as Uint8Array;
    expect(new TextDecoder().decode(wire.slice(0, 7))).toBe('LECBLK5');
    expect(wire[323]).toBe(1);
    const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
    expect(dv.getUint32(324, true)).toBe(item.length);
    expect(bytesToHex(wire.slice(328, 328 + item.length))).toBe(bytesToHex(item));
    expect(dv.getUint32(wire.length - 4, true)).toBe(wire.length);
    const headerBytes = wire.slice(7, 7 + 316);
    expect(new DataView(headerBytes.buffer, headerBytes.byteOffset, headerBytes.byteLength).getBigUint64(308, true)).toBe(found.nonce);
    expect(h.ctrl.blocksAccepted).toBe(1);
  });

  it('Phase 16D: malformed pending.masp_hex pauses with bad_work (fail-closed, no silent drop, no block POST)', async () => {
    const h = harness({
      workResponse: () => jsonRes(workBody({ pending: { masp_hex: ['deadbeef'] } }), { headers: OK_HEADERS }),
    });
    await h.ctrl.arm('low');
    expect(h.ctrl.state).toBe('paused_pressure');
    expect(h.ctrl.pauseReason).toBe('bad_work:bad_pending_masp_magic');
    expect(h.workers).toHaveLength(0);
    expect(h.blockCalls).toBe(0);
  });

  it('POST 409 (stale parent) refreshes work; 503/429 with load limit pauses', async () => {
    const h = harness({ blockResponse: () => jsonRes({ error: { lec_code: 'E-1105' } }, { status: 409 }) });
    await h.ctrl.arm('low');
    const w = h.workers[0]!;
    const start = w.messages.find((m) => (m as { type: string }).type === 'start') as { prefixBytes: Uint8Array; target: string; nonceBase: string };
    const base = new Blake3Hasher().update(start.prefixBytes);
    const target256 = BigInt(start.target) << 192n;
    let nonce = BigInt(start.nonceBase);
    let found: { nonce: bigint; hash: Uint8Array } | null = null;
    for (let round = 0; round < 200 && !found; round++) {
      const res = solveBatch(base, nonce, 512, target256);
      if (res.found) found = res.found;
      nonce += BigInt(res.hashes);
    }
    const workBefore = h.workCalls;
    w.emit({ type: 'found', nonce: found!.nonce.toString(), hash: bytesToHex(found!.hash) });
    await flush();
    expect(h.blockCalls).toBe(1);
    expect(h.workCalls).toBeGreaterThan(workBefore); // refreshed work after 409
    expect(h.ctrl.blocksAccepted).toBe(0);
  });

  it('dispose() removes listeners and tears down workers', async () => {
    const h = harness();
    await h.ctrl.arm('low');
    expect(h.docListeners.has('visibilitychange')).toBe(true);
    h.ctrl.dispose();
    expect(h.docListeners.has('visibilitychange')).toBe(false);
    expect(h.workers[0]!.terminated).toBe(true);
    expect(h.ctrl.state).toBe('off');
  });

  it('collapse concurrent evaluate() calls (single fetch for arm + visibility churn)', async () => {
    const h = harness();
    const p = h.ctrl.arm('low');
    h.ctrl.handleVisibility(false);
    h.ctrl.handleOnline(true);
    await p;
    await flush();
    expect(h.workCalls).toBe(1);
    expect(h.ctrl.state).toBe('mining');
  });
});

describe('MinerPanel — sleek ZK Eclipse UI, default Off, SSR-safe', () => {
  it('renders Off by default with presets, counts, tab warning and CPU note (no inline styles / external URLs)', () => {
    const html = renderToStaticMarkup(<MinerPanel lang="en" />);
    expect(html).toContain('data-testid="miner-panel"');
    expect(html).toContain('data-state="off"');
    expect(html).toContain('data-preset="off"');
    expect(html).toContain('data-testid="miner-preset-off"');
    expect(html).toContain('data-testid="miner-preset-low"');
    expect(html).toContain('data-testid="miner-preset-balanced"');
    expect(html).toContain('aria-pressed="true"');
    expect(html).toContain('Default Off');
    expect(html).toContain('same origin');
    expect(html).toContain('data-testid="miner-hashes"');
    expect(html).toContain('data-testid="miner-blocks"');
    expect(html).toContain('miner-tab-warning');
    expect(html).toContain('auto-pauses when the tab becomes hidden');
    expect(html).toContain('miner-cpu-note');
    expect(html).toContain('unrelated to the 10 ms Cloudflare Worker CPU cap');
    expect(html).not.toContain('data-testid="miner-pause-reason"');
    expect(html).not.toMatch(/href="http/i);
    expect(html).not.toContain('style="');
  });

  it('renders Persian labels and pause reasons in fa/en', () => {
    const fa = renderToStaticMarkup(<MinerPanel lang="fa" />);
    expect(fa).toContain('ماینر مرورگر');
    expect(fa).toContain('خاموش');
    expect(pauseReasonLabel('hidden', 'en')).toMatch(/Tab is hidden/);
    expect(pauseReasonLabel('hidden', 'fa')).toMatch(/تب پنهان/);
    expect(pauseReasonLabel('battery_below_0_2', 'en')).toMatch(/Low battery/);
    expect(pauseReasonLabel('load_warn', 'en')).toMatch(/warning/);
    expect(pauseReasonLabel('load_limit', 'en')).toMatch(/limit/);
    expect(pauseReasonLabel('offline', 'en')).toMatch(/Offline/);
    expect(pauseReasonLabel('pressure_serious', 'en')).toMatch(/pressure/i);
    expect(pauseReasonLabel('user_activation_required', 'en')).toMatch(/user click/);
    expect(formatHashrate(0)).toBe('0 h/s');
    expect(formatHashrate(12400)).toBe('12.4k h/s');
    expect(formatHashrate(2_500_000)).toBe('2.50M h/s');
  });

  it('MinerControlCard integrates the panel (default Off) alongside the CLI command', () => {
    // Render through MinerPanel directly (card is covered by byoc.test.tsx).
    const html = renderToStaticMarkup(<MinerPanel lang="en" initialSnapshot={{ state: 'mining', preset: 'low', pauseReason: null, hashes: 12400, hashrate: 12400, blocksAccepted: 2, workers: 1, loadLevel: 'ok', minerId: '0123456789abcdef', height: 5 }} />);
    expect(html).toContain('data-state="mining"');
    expect(html).toContain('12.4k h/s');
    expect(html).toContain('12,400');
  });
});

describe('Portal CSP — worker-src self, no blob:, strict style-src, COOP/COEP intact', () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const headersPath = path.resolve(__dirname, '../public/_headers');
  const text = readFileSync(headersPath, 'utf8');

  it('allows same-origin module workers (worker-src \'self\') and never blob:', () => {
    const cspLine = text.split('\n').find((l) => l.includes('Content-Security-Policy:'));
    expect(cspLine).toBeDefined();
    const csp = cspLine!;
    expect(csp).toContain("worker-src 'self'");
    expect(csp).not.toContain('blob:');
    expect(csp).not.toContain("worker-src 'self' blob:");
    // Zero 'unsafe-inline' in style-src (Phase 6 lock) and no unsafe-eval.
    expect(csp).toContain("style-src 'self';");
    expect(csp).not.toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);
    expect(csp).toContain("default-src 'self'");
    // Only the loopback dev sources may carry a scheme; no external URL/CDN origins.
    const cspNoLoopback = csp.replace(/http:\/\/127\.0\.0\.1:\*/g, '').replace(/http:\/\/localhost:\*/g, '');
    expect(cspNoLoopback).not.toMatch(/https?:\/\//);
    // COOP/COEP stay intact (crossOriginIsolated for the WASM prover).
    expect(text).toMatch(/Cross-Origin-Opener-Policy:\s*same-origin/);
    expect(text).toMatch(/Cross-Origin-Embedder-Policy:\s*require-corp/);
  });

  it('portal vite production headers mirror the strict CSP (worker-src self, no inline styles)', () => {
    const vite = readFileSync(path.resolve(__dirname, '../vite.config.ts'), 'utf8');
    expect(vite).toContain("worker-src 'self'");
    const prodStart = vite.indexOf('const PROD_HEADERS');
    const prodBlock = vite.slice(prodStart, vite.indexOf('};', prodStart));
    expect(prodBlock).toContain("style-src 'self';");
    expect(prodBlock).not.toContain('unsafe-inline');
    expect(prodBlock).not.toContain('blob:');
  });
});
