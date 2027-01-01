/**
 * Phase 7 Wave 2 — `apps/portal/src/miner/MinerController.ts`
 *
 * Browser WebWorker miner controller (blueprint §9, Suçuk `#600` checklist):
 *  - **Default OFF**; starts only after an explicit user gesture
 *    (`navigator.userActivation.isActive` is checked when available);
 *  - presets:
 *      Low      → 1 worker, duty 50% (500 ms work / 500 ms rest);
 *                 battery: charging or level > 0.3 required;
 *      Balanced → min(2, max(1, hardwareConcurrency − 2)) workers, duty 80% (800/200 ms);
 *                 battery: charging or level > 0.5 required; pauses on pressure serious/critical;
 *  - automatic pause: `document.hidden` → paused_hidden; low battery → paused_battery;
 *    offline → paused_offline; PressureObserver → paused_pressure;
 *    `X-LEC-Load: warn|limit|shed` (or `X-LEC-Quota` ≥ 85%) → paused_pressure;
 *  - **same-origin only**: `/v1/work` and `/v1/block` resolved against `origin` and
 *    verified with `sameOriginUrl`; no node URL from a PeerCard is ever used;
 *  - **Phase 16D**: `pending.masp_hex` from `/v1/work` is packed into a canonical
 *    `LECBLK5` block (empty blocks remain `LECBLK1`); malformed pending items fail
 *    closed instead of being silently dropped;
 *  - `AbortController`-style teardown: every worker gets `{type:'abort'}` on
 *    visibilitychange / pause / unmount (`dispose()`), and on stop they are terminated;
 *  - no `localStorage` / `sessionStorage`, no secrets, no `eval`, no `blob:` worker.
 */

import { parseLoadHeaders } from '@lec/core';
import {
  WORK_HASHES_PER_BATCH,
  buildMinerHeader,
  buildPowPrefix,
  bytesToBigIntBE,
  deriveMinerKeys,
  encodeEmptyBlockWire,
  encodeMaspBlockWire,
  hashForNonce,
  hexToBytes,
  parseMinerWork,
  randomMinerId,
  randomNonceBase,
  sameOriginUrl,
  setHeaderNonce,
  type MinerWork,
} from './solver';

export type MinerPreset = 'off' | 'low' | 'balanced';
export type MinerState =
  | 'off'
  | 'arming'
  | 'mining'
  | 'paused_hidden'
  | 'paused_battery'
  | 'paused_pressure'
  | 'paused_offline'
  | 'error';

export type LoadLevel = 'ok' | 'warn' | 'limit' | 'shed' | 'unknown';
export type PressureState = 'nominal' | 'fair' | 'serious' | 'critical' | 'unknown';

export interface MinerWorkerLike {
  postMessage(msg: unknown): void;
  terminate(): void;
  onmessage: ((ev: MessageEvent) => void) | null;
  addEventListener?(type: string, listener: (ev: MessageEvent) => void): void;
}

export interface BatteryLike {
  level: number;
  charging: boolean;
  addEventListener?(type: string, listener: () => void): void;
  removeEventListener?(type: string, listener: () => void): void;
}

export interface DocumentLike {
  hidden: boolean;
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

export interface NavigatorLike {
  onLine?: boolean;
  hardwareConcurrency?: number;
  userActivation?: { isActive?: boolean };
  getBattery?: () => Promise<BatteryLike>;
}

export interface WindowLike {
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

export interface PressureObserverLike {
  observe(source: string): Promise<void> | void;
  disconnect?(): void;
}

export interface MinerTimers {
  setTimeout(handler: () => void, ms: number): unknown;
  clearTimeout(id: unknown): void;
  setInterval(handler: () => void, ms: number): unknown;
  clearInterval(id: unknown): void;
}

export interface MinerControllerDeps {
  origin?: string;
  fetchImpl?: (input: string, init?: RequestInit) => Promise<Response>;
  createWorker?: () => MinerWorkerLike;
  now?: () => number;
  doc?: DocumentLike | null;
  nav?: NavigatorLike | null;
  win?: WindowLike | null;
  timers?: MinerTimers;
  pressureObserver?: PressureObserverLike | null;
  expectedGenesis?: string;
  expectedPvk?: string;
  expectedChainId?: string;
  expectedCircuitVersion?: number;
  payoutAddress?: string;
  minerId?: string;
  randomBytes?: (n: number) => Uint8Array;
  onUpdate?: (snapshot: MinerSnapshot) => void;
  logger?: (line: string) => void;
}

export interface MinerSnapshot {
  state: MinerState;
  preset: MinerPreset;
  pauseReason: string | null;
  hashes: number;
  hashrate: number;
  blocksAccepted: number;
  workers: number;
  loadLevel: LoadLevel;
  minerId: string;
  height: number | null;
}

interface WorkerSlot {
  worker: MinerWorkerLike;
  base: bigint;
  hashesDone: bigint;
  running: boolean;
}

interface BuiltWork {
  work: MinerWork;
  headerBytes: Uint8Array;
  target: bigint;
  target256: bigint;
  prefixBytes: Uint8Array;
  /** Phase 16D — validated pending MASP v3 items (`LECBLK5`); empty ⇒ `LECBLK1`. */
  maspItems: Uint8Array[];
}

const WORK_REFRESH_MS = 30_000;
const LOW_WORK_MS = 500;
const LOW_REST_MS = 500;
const BAL_WORK_MS = 800;
const BAL_REST_MS = 200;

const defaultTimers: MinerTimers = {
  setTimeout: (handler, ms) => setTimeout(handler, ms),
  clearTimeout: (id) => clearTimeout(id as ReturnType<typeof setTimeout>),
  setInterval: (handler, ms) => setInterval(handler, ms),
  clearInterval: (id) => clearInterval(id as ReturnType<typeof setInterval>),
};

function defaultWorkerFactory(): MinerWorkerLike {
  // Same-origin module worker (CSP `worker-src 'self'`; no blob:, no eval).
  return new Worker(new URL('./powWorker.ts', import.meta.url), { type: 'module' }) as unknown as MinerWorkerLike;
}

export class MinerController {
  private readonly origin: string;
  private readonly fetchImpl: (input: string, init?: RequestInit) => Promise<Response>;
  private readonly createWorker: () => MinerWorkerLike;
  private readonly now: () => number;
  private readonly doc: DocumentLike | null;
  private readonly nav: NavigatorLike | null;
  private readonly win: WindowLike | null;
  private readonly timers: MinerTimers;
  private readonly expectedGenesis?: string;
  private readonly expectedPvk?: string;
  private readonly expectedChainId?: string;
  private readonly expectedCircuitVersion?: number;
  private readonly payoutAddress: string;
  private readonly randomBytes?: (n: number) => Uint8Array;
  private readonly onUpdate?: (snapshot: MinerSnapshot) => void;
  private readonly logger?: (line: string) => void;
  readonly minerId: string;

  private _state: MinerState = 'off';
  private _preset: MinerPreset = 'off';
  private _pauseReason: string | null = null;
  private _hashes = 0;
  private _blocksAccepted = 0;
  private _loadLevel: LoadLevel = 'ok';
  private _hidden: boolean;
  private _online: boolean;
  private _battery: BatteryLike | null = null;
  private _pressure: PressureState = 'nominal';
  private slots: WorkerSlot[] = [];
  private built: BuiltWork | null = null;
  private workFetchedAt = 0;
  private fetchingWork: Promise<boolean> | null = null;
  private evaluating: Promise<void> | null = null;
  private pendingEval = false;
  private dutyTimer: unknown = null;
  private restTimer: unknown = null;
  private refreshTimer: unknown = null;
  private hashSamples: Array<{ t: number; h: number }> = [];
  private disposed = false;
  private pressureObserver: PressureObserverLike | null = null;
  private readonly onVisibility = () => this.handleVisibility(this.doc ? this.doc.hidden : false);
  private readonly onOnline = () => this.handleOnline(true);
  private readonly onOffline = () => this.handleOnline(false);
  private readonly onBattery = () => {
    if (this._battery) this.handleBattery(this._battery);
  };

  constructor(deps: MinerControllerDeps = {}) {
    const loc = (globalThis as unknown as { location?: { origin?: string } }).location;
    this.origin = deps.origin ?? loc?.origin ?? 'https://portal.invalid';
    this.fetchImpl = deps.fetchImpl ?? ((input, init) => fetch(input, init));
    this.createWorker = deps.createWorker ?? defaultWorkerFactory;
    this.now = deps.now ?? (() => Date.now());
    this.doc = deps.doc === undefined ? (typeof document !== 'undefined' ? (document as unknown as DocumentLike) : null) : deps.doc;
    this.nav = deps.nav === undefined ? (typeof navigator !== 'undefined' ? (navigator as unknown as NavigatorLike) : null) : deps.nav;
    this.win = deps.win === undefined ? (typeof window !== 'undefined' ? (window as unknown as WindowLike) : null) : deps.win;
    this.timers = deps.timers ?? defaultTimers;
    this.expectedGenesis = deps.expectedGenesis;
    this.expectedPvk = deps.expectedPvk;
    this.expectedChainId = deps.expectedChainId;
    this.expectedCircuitVersion = deps.expectedCircuitVersion;
    this.payoutAddress = deps.payoutAddress ?? 'portal-web-miner';
    this.randomBytes = deps.randomBytes;
    this.onUpdate = deps.onUpdate;
    this.logger = deps.logger;
    this.minerId = deps.minerId ?? randomMinerId(this.randomBytes);
    this._hidden = this.doc ? this.doc.hidden : false;
    this._online = this.nav?.onLine ?? true;

    if (this.doc) this.doc.addEventListener('visibilitychange', this.onVisibility);
    if (this.win) {
      this.win.addEventListener('online', this.onOnline);
      this.win.addEventListener('offline', this.onOffline);
    }
    if (this.nav?.getBattery) {
      this.nav
        .getBattery()
        .then((b) => {
          if (this.disposed) return;
          this._battery = b;
          b.addEventListener?.('levelchange', this.onBattery);
          b.addEventListener?.('chargingchange', this.onBattery);
          void this.evaluate();
        })
        .catch(() => undefined);
    }
    if (deps.pressureObserver !== undefined) {
      this.pressureObserver = deps.pressureObserver;
    } else if (typeof (globalThis as unknown as { PressureObserver?: unknown }).PressureObserver === 'function') {
      try {
        const Ctor = (globalThis as unknown as { PressureObserver: new (cb: (records: Array<{ state?: string }>) => void) => PressureObserverLike }).PressureObserver;
        const po = new Ctor((records) => {
          const last = records[records.length - 1];
          if (last?.state) this.handlePressure(last.state as PressureState);
        });
        void po.observe('cpu');
        this.pressureObserver = po;
      } catch {
        this.pressureObserver = null;
      }
    }
  }

  // ───────────────────────────── Read-only view ─────────────────────────────

  get state(): MinerState {
    return this._state;
  }
  get preset(): MinerPreset {
    return this._preset;
  }
  get pauseReason(): string | null {
    return this._pauseReason;
  }
  get hashes(): number {
    return this._hashes;
  }
  get blocksAccepted(): number {
    return this._blocksAccepted;
  }
  get loadLevel(): LoadLevel {
    return this._loadLevel;
  }
  get workerCount(): number {
    return this.slots.length;
  }
  get hashrate(): number {
    const now = this.now();
    this.hashSamples = this.hashSamples.filter((s) => now - s.t <= 5_000);
    this.hashSamples.push({ t: now, h: this._hashes });
    if (this.hashSamples.length < 2) return 0;
    const first = this.hashSamples[0]!;
    const last = this.hashSamples[this.hashSamples.length - 1]!;
    const dt = last.t - first.t;
    if (dt <= 0) return 0;
    return Math.max(0, Math.round(((last.h - first.h) / dt) * 1000));
  }

  snapshot(): MinerSnapshot {
    return {
      state: this._state,
      preset: this._preset,
      pauseReason: this._pauseReason,
      hashes: this._hashes,
      hashrate: this.hashrate,
      blocksAccepted: this._blocksAccepted,
      workers: this.workerCount,
      loadLevel: this._loadLevel,
      minerId: this.minerId,
      height: this.built ? this.built.work.height : null,
    };
  }

  private emit(): void {
    try {
      this.onUpdate?.(this.snapshot());
    } catch {
      /* UI callbacks never break the controller */
    }
  }

  // ───────────────────────────── Public control ─────────────────────────────

  /**
   * Arm the miner with a preset. Requires a user gesture: when the browser exposes
   * `navigator.userActivation`, `isActive === false` refuses to start.
   */
  async arm(preset: 'low' | 'balanced'): Promise<boolean> {
    if (this.disposed) return false;
    const ua = this.nav?.userActivation;
    if (ua && ua.isActive === false) {
      this._pauseReason = 'user_activation_required';
      this.emit();
      return false;
    }
    this._preset = preset;
    this._state = 'arming';
    this._pauseReason = null;
    this.emit();
    await this.evaluate();
    const after = this._state as MinerState;
    return after === 'mining' || after.startsWith('paused_');
  }

  /** Turn the miner Off: abort all workers, terminate them, clear every timer. */
  stop(): void {
    this._preset = 'off';
    this._state = 'off';
    this._pauseReason = null;
    this.clearTimers();
    this.abortWorkers();
    this.terminateWorkers();
    this.built = null;
    this.emit();
  }

  /** Remove listeners and release all workers (call on unmount). */
  dispose(): void {
    if (this.disposed) return;
    this.stop();
    this.disposed = true;
    this.doc?.removeEventListener('visibilitychange', this.onVisibility);
    this.win?.removeEventListener('online', this.onOnline);
    this.win?.removeEventListener('offline', this.onOffline);
    this._battery?.removeEventListener?.('levelchange', this.onBattery);
    this._battery?.removeEventListener?.('chargingchange', this.onBattery);
    try {
      this.pressureObserver?.disconnect?.();
    } catch {
      /* ignore */
    }
  }

  // ───────────────────────────── Event inputs ─────────────────────────────

  handleVisibility(hidden: boolean): void {
    this._hidden = hidden;
    void this.evaluate();
  }

  handleOnline(online: boolean): void {
    this._online = online;
    void this.evaluate();
  }

  handleBattery(battery: BatteryLike): void {
    this._battery = battery;
    void this.evaluate();
  }

  handlePressure(state: PressureState): void {
    this._pressure = state;
    void this.evaluate();
  }

  handleLoadLevel(level: LoadLevel): void {
    this._loadLevel = level;
    void this.evaluate();
  }

  // ───────────────────────────── State machine ─────────────────────────────

  private evaluate(): Promise<void> {
    if (this.evaluating) {
      this.pendingEval = true;
      return this.evaluating;
    }
    const run = (async () => {
      do {
        this.pendingEval = false;
        await this.evaluateOnce();
      } while (this.pendingEval && !this.disposed);
    })().finally(() => {
      this.evaluating = null;
    });
    this.evaluating = run;
    return run;
  }

  private async evaluateOnce(): Promise<void> {
    if (this.disposed) return;
    if (this._preset === 'off') {
      if (this._state !== 'off') {
        this._state = 'off';
        this._pauseReason = null;
        this.clearTimers();
        this.abortWorkers();
        this.terminateWorkers();
        this.built = null;
        this.emit();
      }
      return;
    }

    if (this._state === 'error') return; // stick until stop()/re-arm
    if (!this._online) return this.pause('paused_offline', 'offline');
    if (this._hidden) return this.pause('paused_hidden', 'hidden');

    const b = this._battery;
    if (b && !b.charging) {
      if (b.level < 0.2) return this.pause('paused_battery', 'battery_below_0_2');
      const minLevel = this._preset === 'low' ? 0.3 : 0.5;
      if (b.level <= minLevel) {
        return this.pause('paused_battery', this._preset === 'low' ? 'battery_below_0_3' : 'battery_below_0_5');
      }
    }
    if (this._preset === 'balanced' && (this._pressure === 'serious' || this._pressure === 'critical')) {
      return this.pause('paused_pressure', `pressure_${this._pressure}`);
    }
    if (this._preset === 'low' && this._pressure === 'critical') {
      return this.pause('paused_pressure', 'pressure_critical');
    }
    if (this._loadLevel === 'warn') return this.pause('paused_pressure', 'load_warn');
    if (this._loadLevel === 'limit' || this._loadLevel === 'shed') return this.pause('paused_pressure', 'load_limit');
    if (this._loadLevel === 'unknown') return this.pause('paused_pressure', 'load_unknown');

    // Work fresh enough? Refresh when missing or older than WORK_REFRESH_MS.
    const stale = !this.built || this.now() - this.workFetchedAt > WORK_REFRESH_MS;
    if (stale) {
      const ok = await this.fetchWork();
      if (!ok) return; // fetchWork set the pause/error state
    }
    if ((this._state as MinerState) === 'error') return;
    if (this._hidden || !this._online) return this.evaluateOnce();
    const levelAfter = this._loadLevel as LoadLevel;
    if (levelAfter === 'warn' || levelAfter === 'limit' || levelAfter === 'shed' || levelAfter === 'unknown') {
      return this.evaluateOnce();
    }
    this.startMining();
  }

  private pause(state: MinerState, reason: string): void {
    this.clearDuty();
    this.abortWorkers();
    const changed = this._state !== state || this._pauseReason !== reason;
    this._state = state;
    this._pauseReason = reason;
    if (changed) this.emit();
  }

  // ───────────────────────────── Work fetch (same-origin) ─────────────────────────────

  private fetchWork(): Promise<boolean> {
    if (this.fetchingWork) return this.fetchingWork;
    this.fetchingWork = (async (): Promise<boolean> => {
      let url: string;
      try {
        url = sameOriginUrl('/v1/work', this.origin);
      } catch {
        this._state = 'error';
        this._pauseReason = 'same_origin_required';
        this.emit();
        return false;
      }
      let res: Response;
      try {
        res = await this.fetchImpl(url, {
          method: 'GET',
          credentials: 'same-origin',
          redirect: 'error',
          cache: 'no-store',
          headers: { accept: 'application/json', 'X-LEC-Miner-Id': this.minerId },
        });
      } catch {
        this.pause('paused_offline', 'work_fetch_failed');
        return false;
      }
      const lh = parseLoadHeaders(res.headers);
      this._loadLevel = lh.level;
      if (lh.level === 'warn' || lh.level === 'limit' || lh.level === 'shed' || lh.level === 'unknown') {
        this.pause('paused_pressure', lh.level === 'warn' ? 'load_warn' : lh.level === 'unknown' ? 'load_unknown' : 'load_limit');
        return false;
      }
      if (res.status !== 200) {
        this.pause('paused_pressure', `work_http_${res.status}`);
        return false;
      }
      let body: unknown;
      try {
        body = await res.json();
      } catch {
        this.pause('paused_pressure', 'work_bad_json');
        return false;
      }
      const nowSec = Math.floor(this.now() / 1000);
      const parsed = parseMinerWork(body, {
        ...(this.expectedGenesis ? { expectedGenesis: this.expectedGenesis } : {}),
        ...(this.expectedPvk ? { expectedPvk: this.expectedPvk } : {}),
        ...(this.expectedChainId ? { expectedChainId: this.expectedChainId } : {}),
        ...(this.expectedCircuitVersion !== undefined ? { expectedCircuitVersion: this.expectedCircuitVersion } : {}),
        nowSec,
      });
      if (!parsed.ok) {
        if (parsed.pinMismatch) {
          this.clearDuty();
          this.abortWorkers();
          this._state = 'error';
          this._pauseReason = `pin_mismatch:${parsed.reason}`;
          this.emit();
        } else {
          this.pause('paused_pressure', `bad_work:${parsed.reason}`);
        }
        return false;
      }
      const keys = await deriveMinerKeys(this.payoutAddress);
      let hdr;
      try {
        hdr = buildMinerHeader(parsed.work, { nowSec, minerPk: keys.minerPk, payoutAddrHash: keys.payoutAddrHash });
      } catch {
        this.pause('paused_pressure', 'work_clock_skew');
        return false;
      }
      const prefixBytes = buildPowPrefix(parsed.work.genesis_hash, parsed.work.chain_id, hdr.headerBytes);
      const changedTip =
        !this.built || this.built.work.height !== parsed.work.height || this.built.work.hash !== parsed.work.hash;
      this.built = {
        work: parsed.work,
        headerBytes: hdr.headerBytes,
        target: hdr.target,
        target256: hdr.target256,
        prefixBytes,
        maspItems: parsed.work.pendingMaspHex.map((hex) => hexToBytes(hex)),
      };
      this.workFetchedAt = this.now();
      if (changedTip) this.resetSlotsForWork();
      this._loadLevel = 'ok';
      return true;
    })().finally(() => {
      this.fetchingWork = null;
    });
    return this.fetchingWork;
  }

  private resetSlotsForWork(): void {
    for (const slot of this.slots) {
      if (slot.running) slot.worker.postMessage({ type: 'abort' });
      slot.running = false;
      slot.base = randomNonceBase(this.randomBytes);
      slot.hashesDone = 0n;
    }
  }

  // ───────────────────────────── Mining loop ─────────────────────────────

  private desiredWorkers(): number {
    if (this._preset === 'low') return 1;
    const hc = this.nav?.hardwareConcurrency ?? 4;
    return Math.min(2, Math.max(1, hc - 2));
  }

  private ensureWorkers(): void {
    const want = this.desiredWorkers();
    while (this.slots.length < want) {
      const worker = this.createWorker();
      const index = this.slots.length;
      const slot: WorkerSlot = { worker, base: randomNonceBase(this.randomBytes), hashesDone: 0n, running: false };
      const handler = (ev: MessageEvent) => this.onWorkerMessage(index, ev.data);
      if (typeof worker.addEventListener === 'function') worker.addEventListener('message', handler);
      else worker.onmessage = handler;
      this.slots.push(slot);
    }
    while (this.slots.length > want) {
      const slot = this.slots.pop()!;
      if (slot.running) slot.worker.postMessage({ type: 'abort' });
      slot.worker.terminate();
    }
  }

  private startMining(): void {
    if (!this.built) return;
    this.ensureWorkers();
    const wasMining = (this._state as MinerState) === 'mining';
    this._state = 'mining';
    this._pauseReason = null;
    this.startWorkerLoop();
    if (!wasMining || this.dutyTimer === null) this.scheduleDuty();
    // Periodic work refresh while mining (picks up new tip / load changes).
    if (this.refreshTimer === null) {
      this.refreshTimer = this.timers.setInterval(() => {
        if (this._state === 'mining') void this.refreshWorkIfStale();
      }, 10_000);
    }
    this.emit();
  }

  private async refreshWorkIfStale(): Promise<void> {
    if (this.now() - this.workFetchedAt > WORK_REFRESH_MS || !this.built) {
      this.fetchingWork = null;
      await this.evaluate();
    }
  }

  private startWorkerLoop(): void {
    if (!this.built) return;
    for (const slot of this.slots) {
      if (slot.running) continue;
      if (slot.base === undefined) slot.base = randomNonceBase(this.randomBytes);
      slot.worker.postMessage({
        type: 'start',
        prefixBytes: this.built.prefixBytes,
        target: this.built.target.toString(),
        nonceBase: (slot.base + slot.hashesDone).toString(),
        hashesPerBatch: WORK_HASHES_PER_BATCH,
      });
      slot.running = true;
    }
  }

  private abortWorkers(): void {
    for (const slot of this.slots) {
      if (slot.running) {
        slot.worker.postMessage({ type: 'abort' });
        slot.running = false;
      }
    }
  }

  private terminateWorkers(): void {
    for (const slot of this.slots) {
      slot.worker.terminate();
    }
    this.slots = [];
  }

  private scheduleDuty(): void {
    this.clearDuty();
    const workMs = this._preset === 'low' ? LOW_WORK_MS : BAL_WORK_MS;
    const restMs = this._preset === 'low' ? LOW_REST_MS : BAL_REST_MS;
    this.dutyTimer = this.timers.setTimeout(() => {
      this.dutyTimer = null;
      if (this._state !== 'mining') return;
      this.abortWorkers();
      this.restTimer = this.timers.setTimeout(() => {
        this.restTimer = null;
        if (this._state !== 'mining') return;
        this.startWorkerLoop();
        this.scheduleDuty();
      }, restMs);
    }, workMs);
  }

  private clearDuty(): void {
    if (this.dutyTimer !== null) {
      this.timers.clearTimeout(this.dutyTimer);
      this.dutyTimer = null;
    }
    if (this.restTimer !== null) {
      this.timers.clearTimeout(this.restTimer);
      this.restTimer = null;
    }
  }

  private clearTimers(): void {
    this.clearDuty();
    if (this.refreshTimer !== null) {
      this.timers.clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  // ───────────────────────────── Worker messages ─────────────────────────────

  private onWorkerMessage(index: number, data: unknown): void {
    if (!this.built) return;
    const slot = this.slots[index];
    if (!slot) return;
    if (data === null || typeof data !== 'object') return;
    const msg = data as { type?: string; hashes?: number; nonce?: string; hash?: string };
    if (msg.type === 'progress') {
      const hashes = typeof msg.hashes === 'number' && Number.isFinite(msg.hashes) ? Math.max(0, Math.floor(msg.hashes)) : 0;
      this._hashes += hashes;
      if (typeof msg.nonce === 'string') {
        try {
          slot.hashesDone = (BigInt(msg.nonce) - slot.base) & 0xffff_ffff_ffff_ffffn;
        } catch {
          slot.hashesDone += BigInt(hashes);
        }
      } else {
        slot.hashesDone += BigInt(hashes);
      }
      this.emit();
      return;
    }
    if (msg.type === 'found' && typeof msg.nonce === 'string') {
      let nonce: bigint;
      try {
        nonce = BigInt(msg.nonce);
      } catch {
        return;
      }
      slot.hashesDone = (nonce - slot.base) & 0xffff_ffff_ffff_ffffn;
      slot.running = false;
      this._hashes += 1;
      void this.submitFound(nonce);
      return;
    }
    if (msg.type === 'stopped') {
      slot.running = false;
    }
  }

  private async submitFound(nonce: bigint): Promise<void> {
    if (!this.built) return;
    const built = this.built;
    const hash = hashForNonce(built.prefixBytes, nonce);
    if (bytesToBigIntBE(hash) >= built.target256) return; // sanity: never POST a non-solution
    const headerBytes = setHeaderNonce(built.headerBytes, nonce);
    let wire: Uint8Array;
    try {
      wire =
        built.maspItems.length > 0
          ? encodeMaspBlockWire(headerBytes, built.maspItems)
          : encodeEmptyBlockWire(headerBytes);
    } catch {
      // Never silently drop pending items or POST a malformed block: pause and refresh work.
      this.built = null;
      this.workFetchedAt = 0;
      this.pause('paused_pressure', 'bad_masp_item');
      return;
    }
    let url: string;
    try {
      url = sameOriginUrl('/v1/block', this.origin);
    } catch {
      this._state = 'error';
      this._pauseReason = 'same_origin_required';
      this.emit();
      return;
    }
    try {
      const res = await this.fetchImpl(url, {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers: {
          'content-type': 'application/lec-block',
          accept: 'application/json',
          'X-LEC-Miner-Id': this.minerId,
        },
        body: wire,
      });
      const lh = parseLoadHeaders(res.headers);
      if (res.status === 202 || res.status === 200) {
        this._blocksAccepted += 1;
        this.emit();
        this.built = null;
        this.workFetchedAt = 0;
        await this.evaluate();
        return;
      }
      if (res.status === 409) {
        // Stale parent: fetch fresh work and continue.
        this.built = null;
        this.workFetchedAt = 0;
        await this.evaluate();
        return;
      }
      if (res.status === 429 || res.status === 503) {
        if (lh.level === 'limit' || lh.level === 'shed' || lh.level === 'warn') this._loadLevel = lh.level;
        else this._loadLevel = 'limit';
        await this.evaluate();
      }
    } catch {
      /* transient network error: keep mining; the periodic refresh picks up a new tip */
    }
  }
}
