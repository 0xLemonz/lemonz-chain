/**
 * Tab-suspend / resume resilience helpers (live mobile bug, steering Wave 3 #8599).
 *
 * Android Chrome suspends background tabs and aborts in-flight fetches; on return the
 * promise rejects with `AbortError` (or a transient `TypeError: Failed to fetch`). The
 * old live fetchers coerced ANY error to `E-0404` and wiped the valid card state — so
 * `/v1/status` stayed green while `/v1/tip` flashed `Fail-Closed — no data shown / E-0404`
 * until a manual Retry.
 *
 * Rules implemented here:
 *   1. `AbortError` / caller cancellation is NEVER a data error: the previous valid state
 *      is kept as-is (no wipe, no red error flash, no fake `E-0404`).
 *   2. A real HTTP/network failure still fails closed: data cleared + accurate code.
 *   3. `attachResumeRefresh` binds `visibilitychange` + `pageshow` (bfcache) so returning
 *      to the tab triggers exactly one clean refresh.
 */

/** True for `AbortError` / caller-cancelled fetch (tab suspend, bfcache, unmount). */
export function isAbortError(e: unknown): boolean {
  if (e === null || e === undefined || typeof e !== 'object') return false;
  const err = e as { name?: string; code?: string | number };
  if (err.name === 'AbortError') return true;
  if (err.code === 'ABORT_ERR' || err.code === 20) return true;
  return false;
}

/** Extract a real `E-xxxx` code from an error; never fabricate one for an abort. */
export function fetchErrorCode(e: unknown, fallback = 'E-0404'): string {
  const err = e as { code?: string; message?: string; name?: string } | null;
  if (err?.code && /^E-\d{4}$/.test(String(err.code))) return String(err.code);
  const m = /E-\d{4}/.exec(err?.message ?? '');
  if (m) return m[0];
  // A timeout is a transient unavailability, not a 404.
  if (err?.name === 'TimeoutError') return 'E-1102';
  return fallback;
}

/** Minimal live-fetch UI state used by the resilient fetch helpers. */
export interface LiveFetchState<T> {
  data: T | null;
  error: string | null;
  status: 'idle' | 'loading' | 'ok' | 'error';
}

/**
 * Apply a failed fetch to the existing UI state:
 *  - `AbortError` ⇒ state returned UNCHANGED (valid data stays on screen, no error);
 *  - real HTTP/network failure ⇒ fail-closed: data cleared, status `error`, real code.
 */
export function applyFetchFailure<T>(prev: LiveFetchState<T>, e: unknown, fallback = 'E-0404'): LiveFetchState<T> {
  if (isAbortError(e)) return prev;
  return { data: null, error: fetchErrorCode(e, fallback), status: 'error' };
}

/** Apply a successful fetch. */
export function applyFetchSuccess<T>(prev: LiveFetchState<T>, data: T): LiveFetchState<T> {
  void prev;
  return { data, error: null, status: 'ok' };
}

/** Minimal EventTarget-like window/document surface (testable without a DOM). */
export interface ResumeTargetLike {
  addEventListener(type: string, listener: () => void): void;
  removeEventListener(type: string, listener: () => void): void;
}

export interface ResumeDocLike extends ResumeTargetLike {
  visibilityState?: string;
}

export interface ResumeRefreshOptions {
  /** Coalesce the `visibilitychange` + `pageshow` pair into one refresh (ms). */
  debounceMs?: number;
  /** Injectable clock for tests. */
  now?: () => number;
}

/**
 * Refresh once when the tab becomes visible again (`visibilitychange` → visible) or is
 * restored from bfcache (`pageshow`). Returns an unsubscribe function.
 */
export function attachResumeRefresh(
  target: { win: ResumeTargetLike; doc?: ResumeDocLike | null },
  refresh: () => void,
  opts: ResumeRefreshOptions = {},
): () => void {
  const { win, doc } = target;
  const debounceMs = opts.debounceMs ?? 250;
  const now = opts.now ?? (() => Date.now());
  let lastFired = -Infinity;
  const fire = () => {
    const t = now();
    if (t - lastFired < debounceMs) return;
    lastFired = t;
    try {
      refresh();
    } catch {
      /* a refresh callback error must never break tab resume */
    }
  };
  const onVisibility = () => {
    if (doc && doc.visibilityState === 'visible') fire();
  };
  const onPageShow = () => fire();
  doc?.addEventListener('visibilitychange', onVisibility);
  win.addEventListener('pageshow', onPageShow);
  return () => {
    doc?.removeEventListener('visibilitychange', onVisibility);
    win.removeEventListener('pageshow', onPageShow);
  };
}
