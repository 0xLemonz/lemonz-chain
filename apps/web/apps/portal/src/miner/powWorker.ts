/**
 * Phase 7 Wave 2 — `apps/portal/src/miner/powWorker.ts`
 *
 * Dedicated module Web Worker (`new Worker(new URL('./powWorker.ts', import.meta.url), { type: 'module' })`):
 *  - loaded from the same origin (CSP `worker-src 'self'`, no `blob:`, no `eval`);
 *  - pure BLAKE3 `LEC_LPOW_V1` scan in bounded batches of ≤ 64 hashes;
 *  - yields to the event loop between batches so `abort` messages are processed
 *    promptly (visibilitychange / pause / duty-cycle rest);
 *  - reports `progress`, `found` and `stopped` messages only.
 */

import { Blake3Hasher } from '../../../../packages/core/src/blake3';
import { bytesToHex, solveBatch, u64ToLE } from './solver';

export interface PowWorkerStartMessage {
  type: 'start';
  prefixBytes: Uint8Array;
  target: string;
  nonceBase: string;
  hashesPerBatch: number;
}

export interface PowWorkerAbortMessage {
  type: 'abort';
}

export type PowWorkerInMessage = PowWorkerStartMessage | PowWorkerAbortMessage;

export interface PowWorkerProgressMessage {
  type: 'progress';
  hashes: number;
  nonce: string;
}

export interface PowWorkerFoundMessage {
  type: 'found';
  nonce: string;
  hash: string;
}

export interface PowWorkerStoppedMessage {
  type: 'stopped';
  hashes: number;
}

export type PowWorkerOutMessage = PowWorkerProgressMessage | PowWorkerFoundMessage | PowWorkerStoppedMessage;

interface WorkerScopeLike {
  onmessage: ((ev: MessageEvent) => void) | null;
  postMessage(msg: PowWorkerOutMessage): void;
}

const scope = self as unknown as WorkerScopeLike;
const MAX_BATCH = 64;

let running = false;
let aborted = false;
let batchTimer: ReturnType<typeof setTimeout> | null = null;
let generation = 0;

function post(msg: PowWorkerOutMessage): void {
  scope.postMessage(msg);
}

function runBatch(
  myGen: number,
  base: Blake3Hasher,
  target256: bigint,
  state: { nonce: bigint; total: number },
  hashesPerBatch: number,
): void {
  if (myGen !== generation || aborted || !running) {
    post({ type: 'stopped', hashes: state.total });
    return;
  }
  const res = solveBatch(base, state.nonce, hashesPerBatch, target256);
  state.nonce = (state.nonce + BigInt(res.hashes)) & 0xffff_ffff_ffff_ffffn;
  state.total += res.hashes;
  if (res.found) {
    running = false;
    post({ type: 'progress', hashes: state.total, nonce: state.nonce.toString() });
    post({ type: 'found', nonce: res.found.nonce.toString(), hash: bytesToHex(res.found.hash) });
    return;
  }
  post({ type: 'progress', hashes: state.total, nonce: state.nonce.toString() });
  batchTimer = setTimeout(() => runBatch(myGen, base, target256, state, hashesPerBatch), 0);
}

scope.onmessage = (ev: MessageEvent) => {
  const msg = ev.data as PowWorkerInMessage;
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'abort') {
    aborted = true;
    if (batchTimer !== null) {
      clearTimeout(batchTimer);
      batchTimer = null;
    }
    if (running) {
      running = false;
      post({ type: 'stopped', hashes: 0 });
    }
    return;
  }
  if (msg.type === 'start') {
    if (batchTimer !== null) {
      clearTimeout(batchTimer);
      batchTimer = null;
    }
    if (running) {
      running = false;
    }
    generation += 1;
    const myGen = generation;
    aborted = false;
    running = true;
    let target256: bigint;
    let nonce: bigint;
    try {
      target256 = BigInt(msg.target);
      nonce = BigInt(msg.nonceBase) & 0xffff_ffff_ffff_ffffn;
    } catch {
      running = false;
      post({ type: 'stopped', hashes: 0 });
      return;
    }
    if (!(msg.prefixBytes instanceof Uint8Array) || msg.prefixBytes.length === 0) {
      running = false;
      post({ type: 'stopped', hashes: 0 });
      return;
    }
    // Touch the nonce encoder so bundlers keep it referenced (shared with solver tests).
    void u64ToLE(0n);
    const hashesPerBatch = Math.max(1, Math.min(MAX_BATCH, Math.floor(msg.hashesPerBatch) || MAX_BATCH));
    const base = new Blake3Hasher().update(msg.prefixBytes);
    const state = { nonce, total: 0 };
    batchTimer = setTimeout(() => runBatch(myGen, base, target256, state, hashesPerBatch), 0);
  }
};
