/**
 * Phase 8B Wave 7C-4 — main-thread client for the dedicated shielded prover
 * Web Worker. Spawns `prover.worker.ts` via a static Vite-bundled same-origin
 * module URL (`worker-src 'self'`, NO `blob:`), transfers the 2,555 B `LECW1`
 * witness, forwards the real 4 progress stages with the live elapsed timer, and
 * returns the canonical 404 B `LECS1` bundle.
 *
 * `cancel()` calls `worker.terminate()` immediately — the WASM linear memory
 * (with the ~132 MiB loaded proving key) is freed right away. After a proof
 * completes (or fails) the worker is terminated too; the next proof respawns a
 * fresh worker and hits the integrity-checked Cache API warm path (~66 ms).
 */
import {
  ProverError,
  type ProverCircuit,
  type ProverEventMsg,
  type ProverProgress,
  type ProverRequestMsg,
  type ProverStage,
  type ProverStageV2,
} from './prover-protocol';

/** Minimal Web Worker surface used here (injectable for tests). */
export interface ProverWorkerLike {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((ev: MessageEvent) => void) | null;
  onerror: ((ev: ErrorEvent) => void) | null;
}

export interface ShieldedProverClientOptions {
  /** Test seam; defaults to a static Vite-bundled `new Worker(new URL(...))`. */
  workerFactory?: () => ProverWorkerLike;
  now?: () => number;
}

export type ProveProgressHandler = (p: ProverProgress) => void;

export class ShieldedProverClient {
  private worker: ProverWorkerLike | null = null;
  private seq = 0;
  private pending: {
    id: number;
    resolve: (bundle: Uint8Array) => void;
    reject: (err: unknown) => void;
    onProgress: ProveProgressHandler;
  } | null = null;

  constructor(private readonly opts: ShieldedProverClientOptions = {}) {}

  /** True while a proof is in flight. */
  get busy(): boolean {
    return this.pending !== null;
  }

  private spawnWorker(): ProverWorkerLike {
    if (this.opts.workerFactory) return this.opts.workerFactory();
    // Static pattern so Vite emits the worker as a same-origin asset (CSP worker-src 'self').
    const w = new Worker(new URL('./prover.worker.ts', import.meta.url), {
      type: 'module',
      name: 'lec-shielded-prover',
    });
    return w as unknown as ProverWorkerLike;
  }

  private ensureWorker(): ProverWorkerLike {
    if (!this.worker) this.worker = this.spawnWorker();
    return this.worker;
  }

  private terminateWorker(): void {
    const w = this.worker;
    this.worker = null;
    if (w) {
      try {
        w.onmessage = null;
        w.onerror = null;
        w.terminate();
      } catch {
        /* already terminated */
      }
    }
  }

  /**
   * Prove a canonical `LECW1` (v1, 2,555 B) or `LECW2` (v2, 2,667 B) witness. The
   * witness buffer is copied and the copy is transferred to the worker (no
   * structured-clone duplicate).
   */
  prove(witness: Uint8Array, onProgress: ProveProgressHandler, version: 1 | 2 | ProverCircuit = 1): Promise<Uint8Array> {
    if (this.pending) {
      return Promise.reject(new ProverError('E-0501', 'a shielded proof is already running'));
    }
    if (!(witness instanceof Uint8Array) || witness.length === 0) {
      return Promise.reject(new ProverError('E-1113', 'WITNESS_INVALID: empty witness'));
    }
    return new Promise<Uint8Array>((resolve, reject) => {
      let worker: ProverWorkerLike;
      try {
        worker = this.ensureWorker();
      } catch {
        reject(new ProverError('E-0611', 'could not start the shielded prover worker'));
        return;
      }
      const id = ++this.seq;
      this.pending = { id, resolve, reject, onProgress };

      worker.onmessage = (ev: MessageEvent) => {
        const msg = ev.data as ProverEventMsg;
        const p = this.pending;
        if (!p || !msg || msg.id !== p.id) return;
        if (msg.type === 'stage') {
          p.onProgress({
            stage: msg.stage,
            elapsedMs: msg.elapsedMs,
            ...(msg.loaded !== undefined ? { loaded: msg.loaded } : {}),
            ...(msg.total !== undefined ? { total: msg.total } : {}),
            ...(msg.source ? { source: msg.source } : {}),
            ...(msg.message ? { message: msg.message } : {}),
          });
          return;
        }
        if (msg.type === 'done') {
          const raw = msg.bundle;
          const bundle = raw instanceof Uint8Array ? raw : new Uint8Array(raw as ArrayBuffer);
          this.pending = null;
          this.terminateWorker();
          resolve(bundle);
          return;
        }
        if (msg.type === 'error') {
          this.pending = null;
          this.terminateWorker();
          reject(new ProverError(msg.code || 'E-1113', msg.message || 'prover failed'));
        }
      };
      worker.onerror = (ev: ErrorEvent) => {
        const p = this.pending;
        if (!p || p.id !== id) return;
        this.pending = null;
        this.terminateWorker();
        reject(new ProverError('E-0611', ev?.message || 'prover worker crashed'));
      };

      const copy = new Uint8Array(witness);
      const req: ProverRequestMsg =
        version === 'lecs3' || version === 'lecm3' || version === 'mint_note' || version === 'lecs2' || version === 'lecs1'
          ? { id, type: 'prove', version: version === 'lecs2' ? 2 : version === 'lecs1' ? 1 : 3, circuit: version, witness: copy.buffer }
          : { id, type: 'prove', version, witness: copy.buffer };
      try {
        worker.postMessage(req, [copy.buffer]);
      } catch (e) {
        this.pending = null;
        this.terminateWorker();
        reject(new ProverError('E-0611', e instanceof Error ? e.message : 'could not post witness to worker'));
      }
    });
  }

  /**
   * Cancel an in-flight proof: `worker.terminate()` immediately frees WASM RAM.
   * The pending promise rejects with `E-0501` (cancelled).
   */
  cancel(): void {
    const p = this.pending;
    this.pending = null;
    this.terminateWorker();
    if (p) p.reject(new ProverError('E-0501', 'shielded proving cancelled'));
  }

  /** Terminate any live worker (pagehide / wallet lock / account switch). */
  dispose(): void {
    this.cancel();
  }
}

export interface ProveAndSubmitArgs {
  client: ShieldedProverClient;
  witness: Uint8Array;
  /** Circuit of the witness (`1` LECW1→LECS1, `2` LECW2→LECS2, `'lecs3'` LECW3/LECW3F→LECS3, `'lecm3'` LEMW3→LECM3, `'mint_note'` generic LEMW3→264 B embedded mint bundle). */
  version?: 1 | 2 | ProverCircuit;
  /** POST the bundle to `/v1/submit` (application/lecs1 | lecs2 | lecunshield2, NO retry). */
  submit: (bundle: Uint8Array) => Promise<unknown>;
  onProgress: (p: ProverProgress) => void;
  now?: () => number;
}

/**
 * Full browser send pipeline with the 4 real progress stages:
 * `downloading_pk` → `preparing_witness` → `proving_groth16` → `submitting_lecs1|lecs2`.
 * `elapsedMs` is measured from the start of the whole send (live timer).
 */
export async function proveAndSubmitShielded<T>(args: ProveAndSubmitArgs): Promise<{ bundle: Uint8Array; response: T }> {
  const now = args.now ?? (() => Date.now());
  const start = now();
  const version = args.version ?? 1;
  const isV2 = version === 2 || version === 'lecs2';
  const isV3 = version === 'lecs3';
  const isMint = version === 'lecm3';
  const isMintNote = version === 'mint_note';
  const progress = (p: ProverProgress): void => {
    args.onProgress({ ...p, elapsedMs: now() - start });
  };
  let bundle: Uint8Array;
  try {
    bundle = await args.client.prove(args.witness, progress, version);
  } finally {
    // Never leave witness secrets in main-thread memory after the attempt.
    try {
      args.witness.fill(0);
    } catch {
      /* detached */
    }
  }
  const submitting: ProverStage | ProverStageV2 = isMintNote
    ? 'submitting_lecma1'
    : isMint
      ? 'submitting_lecm3'
      : isV3
        ? 'submitting_lecs3'
        : isV2
          ? 'submitting_lecs2'
          : 'submitting_lecs1';
  progress({ stage: submitting, elapsedMs: now() - start });
  const response = (await args.submit(bundle)) as T;
  return { bundle, response };
}
