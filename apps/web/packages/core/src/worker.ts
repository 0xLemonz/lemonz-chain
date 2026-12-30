/**
 * Web Worker bridge for the wallet PWA. All WASM calls (key derivation, compact sync,
 * subtree grafting, proving) run off the main thread; transferables move byte buffers
 * without copies and progress events are throttled (max 5/s).
 */
export type WorkerRequestKind = 'lec.vault/1' | 'lec.sync/1' | 'lec.prove/1';

export interface WorkerRequest {
  id: number;
  kind: WorkerRequestKind;
  op: string;
  payload?: Record<string, unknown>;
  transfer?: ArrayBuffer[];
}

export interface WorkerProgress {
  id: number;
  kind: WorkerRequestKind;
  stage: string;
  current: number;
  total: number;
  pct: number;
}

export type WorkerResponse =
  | { id: number; ok: true; result: unknown; transfer?: ArrayBuffer[] }
  | { id: number; ok: false; code: string; message: string };

/** Minimal structural interface so tests can use a fake worker. */
export interface WorkerLike {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  addEventListener(type: 'message' | 'error', listener: (ev: MessageEvent | ErrorEvent) => void): void;
  removeEventListener(type: 'message' | 'error', listener: (ev: MessageEvent | ErrorEvent) => void): void;
  terminate?(): void;
}

export type ProgressHandler = (p: WorkerProgress) => void;

export const PROGRESS_MIN_INTERVAL_MS = 200;

/** Leading-edge throttle for progress callbacks (5 updates/second max). */
export function createProgressThrottle(
  handler: ProgressHandler,
  minIntervalMs: number = PROGRESS_MIN_INTERVAL_MS,
  now: () => number = () => Date.now(),
): ProgressHandler & { flush(): void } {
  let last = -Infinity;
  let pending: WorkerProgress | null = null;
  const emit = (p: WorkerProgress) => handler(p);
  const fn = ((p: WorkerProgress) => {
    const t = now();
    if (t - last >= minIntervalMs) {
      last = t;
      pending = null;
      emit(p);
    } else {
      pending = p;
    }
  }) as ProgressHandler & { flush(): void };
  fn.flush = () => {
    if (pending) {
      last = now();
      const p = pending;
      pending = null;
      emit(p);
    }
  };
  return fn;
}

export class WorkerBridge {
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private readonly progressHandlers = new Set<ProgressHandler>();
  private readonly listener = (ev: MessageEvent | ErrorEvent) => this.onMessage(ev);

  constructor(
    private readonly worker: WorkerLike,
    private readonly timeoutMs: number = 120_000,
  ) {
    worker.addEventListener('message', this.listener);
    worker.addEventListener('error', this.listener);
  }

  onProgress(handler: ProgressHandler): () => void {
    this.progressHandlers.add(handler);
    return () => this.progressHandlers.delete(handler);
  }

  request<T = unknown>(
    kind: WorkerRequestKind,
    op: string,
    payload?: Record<string, unknown>,
    transfer: ArrayBuffer[] = [],
    signal?: AbortSignal,
  ): Promise<T> {
    if (signal?.aborted) return Promise.reject(new Error('aborted'));
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`worker timeout after ${this.timeoutMs} ms`));
      }, this.timeoutMs);
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });
      if (signal) {
        signal.addEventListener(
          'abort',
          () => {
            const p = this.pending.get(id);
            if (p) {
              clearTimeout(p.timer);
              this.pending.delete(id);
              p.reject(new Error('aborted'));
            }
          },
          { once: true },
        );
      }
      const msg: WorkerRequest = { id, kind, op, payload };
      if (transfer.length) msg.transfer = transfer;
      this.worker.postMessage(msg, transfer);
    });
  }

  private onMessage(ev: MessageEvent | ErrorEvent): void {
    if ('error' in ev && typeof (ev as ErrorEvent).message === 'string' && !('data' in ev)) {
      // Worker script failed to load: reject everything.
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(new Error((ev as ErrorEvent).message || 'worker error'));
      }
      this.pending.clear();
      return;
    }
    const data = (ev as MessageEvent).data as
      | (WorkerResponse & { progress?: false })
      | { progress: true; event: WorkerProgress };
    if (!data || typeof data !== 'object') return;
    if ('progress' in data && data.progress) {
      for (const h of this.progressHandlers) h(data.event);
      return;
    }
    const resp = data as WorkerResponse;
    const p = this.pending.get(resp.id);
    if (!p) return;
    clearTimeout(p.timer);
    this.pending.delete(resp.id);
    if (resp.ok) p.resolve(resp.result);
    else {
      const err = new Error(resp.message) as Error & { code?: string };
      err.code = resp.code;
      p.reject(err);
    }
  }

  dispose(): void {
    this.worker.removeEventListener('message', this.listener);
    this.worker.removeEventListener('error', this.listener);
    for (const [, p] of this.pending) clearTimeout(p.timer);
    this.pending.clear();
    this.progressHandlers.clear();
  }
}

/**
 * Worker-side dispatcher: routes `WorkerRequest`s to registered async handlers.
 * The wallet worker registers `lec.vault/1`, `lec.sync/1` and `lec.prove/1`.
 */
export class WorkerRouter {
  private readonly handlers = new Map<string, (payload: Record<string, unknown>) => Promise<unknown>>();

  register(kind: WorkerRequestKind, op: string, handler: (payload: Record<string, unknown>) => Promise<unknown>): void {
    this.handlers.set(`${kind}:${op}`, handler);
  }

  async handle(req: WorkerRequest): Promise<WorkerResponse> {
    const h = this.handlers.get(`${req.kind}:${req.op}`);
    if (!h) {
      return { id: req.id, ok: false, code: 'E-0611', message: `unknown worker op ${req.kind}:${req.op}` };
    }
    try {
      const result = await h(req.payload ?? {});
      return { id: req.id, ok: true, result };
    } catch (e) {
      const err = e as Error & { code?: string };
      return { id: req.id, ok: false, code: err.code ?? 'E-0611', message: err.message ?? 'worker handler failed' };
    }
  }
}
