import { describe, expect, it } from 'vitest';
import {
  IndexerClient,
  IndexerError,
  TransportController,
  applyFetchFailure,
  applyFetchSuccess,
  attachResumeRefresh,
  fetchErrorCode,
  isAbortError,
  type LiveFetchState,
  type ResumeDocLike,
  type ResumeTargetLike,
  type TipResponse,
} from '@lec/core';

class FakeEvents implements ResumeTargetLike {
  private listeners = new Map<string, Set<() => void>>();
  addEventListener(type: string, listener: () => void): void {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type)!.add(listener);
  }
  removeEventListener(type: string, listener: () => void): void {
    this.listeners.get(type)?.delete(listener);
  }
  dispatch(type: string): void {
    for (const l of [...(this.listeners.get(type) ?? [])]) l();
  }
  count(type: string): number {
    return this.listeners.get(type)?.size ?? 0;
  }
}

class FakeDoc extends FakeEvents implements ResumeDocLike {
  visibilityState: string = 'hidden';
}

function abortError(): DOMException {
  return new DOMException('The operation was aborted.', 'AbortError');
}

const TIP: TipResponse = {
  height: 1,
  hash: 'aa'.repeat(32),
  prev_hash: '00'.repeat(32),
  timestamp: 1_800_000_000,
  epoch: 0,
  finality_state: 'POW_UNFINALIZED',
  finalized_epoch: 0,
  finalized_height: 0,
  finalized_hash: null,
  note_tree_size: 0,
  nullifier_tree_size: 0,
  note_root: '00'.repeat(32),
  nullifier_root: '00'.repeat(32),
  value_pools_root: '00'.repeat(32),
  turnstile_root: '00'.repeat(32),
  validator_set_root: '00'.repeat(32),
  fee_step: 1,
  marginal_fee_lem: 1,
};

describe('tab-suspend / resume resilience (#8599) — AbortError never wipes valid data or flashes E-0404', () => {
  it('isAbortError recognises DOMException AbortError + ABORT_ERR and ignores real errors', () => {
    expect(isAbortError(abortError())).toBe(true);
    expect(isAbortError({ name: 'AbortError' })).toBe(true);
    expect(isAbortError({ code: 'ABORT_ERR' })).toBe(true);
    expect(isAbortError(new TypeError('Failed to fetch'))).toBe(false);
    expect(isAbortError(new IndexerError('E-0404', 'nope', 404))).toBe(false);
    expect(isAbortError(null)).toBe(false);
  });

  it('applyFetchFailure: an AbortError or transient tab-resume refresh keeps the existing tip and no error', () => {
    const good: LiveFetchState<TipResponse> = applyFetchSuccess({ data: null, error: null, status: 'idle' }, TIP);
    expect(good).toEqual({ data: TIP, error: null, status: 'ok' });

    // Tab suspended → fetch rejected with AbortError: state must stay byte-identical.
    const afterAbort = applyFetchFailure(good, abortError(), 'E-0404');
    expect(afterAbort).toBe(good);
    expect(afterAbort.data?.height).toBe(1);
    expect(afterAbort.error).toBeNull();
    expect(afterAbort.status).toBe('ok');

    // A second transient abort (visibility resume refresh) still does not wipe or flash E-0404.
    expect(applyFetchFailure(afterAbort, abortError()).error).toBeNull();
    expect(applyFetchFailure(afterAbort, abortError()).data).toEqual(TIP);
  });

  it('applyFetchFailure: a REAL non-abort failure still fails closed with an accurate code (never a fake 404 on abort)', () => {
    const good: LiveFetchState<TipResponse> = { data: TIP, error: null, status: 'ok' };
    const quota = applyFetchFailure(good, new IndexerError('E-1102', 'QUOTA_SHED', 503), 'E-0404');
    expect(quota).toEqual({ data: null, error: 'E-1102', status: 'error' });

    const notFound = applyFetchFailure(good, new IndexerError('E-0404', 'not found', 404), 'E-0404');
    expect(notFound).toEqual({ data: null, error: 'E-0404', status: 'error' });

    // A timeout is reported as transient unavailability (E-1102), NOT as E-0404.
    const timeout = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
    expect(fetchErrorCode(timeout, 'E-0404')).toBe('E-1102');
    expect(applyFetchFailure(good, timeout, 'E-0404').error).toBe('E-1102');
  });

  it('IndexerClient surfaces an aborted live fetch as AbortError (not E-0404), so callers can ignore it', async () => {
    const transport = new TransportController({ mode: 'live' }, async () => {
      throw abortError();
    });
    const client = new IndexerClient(transport);
    let caught: unknown;
    try {
      await client.tip();
    } catch (e) {
      caught = e;
    }
    expect(isAbortError(caught)).toBe(true);
    expect(caught).not.toBeInstanceOf(IndexerError);
  });

  it('live tip fetch: good tip → tab-suspend AbortError keeps it → resume refresh succeeds cleanly', async () => {
    let mode: 'ok' | 'abort' | 'ok2' = 'ok';
    const transport = new TransportController({ mode: 'live' }, async () => {
      if (mode === 'abort') throw abortError();
      const body = mode === 'ok' ? TIP : { ...TIP, height: 2 };
      return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json', 'x-lec-load': 'ok' } });
    });
    const client = new IndexerClient(transport);
    let state: LiveFetchState<TipResponse> = { data: null, error: null, status: 'idle' };

    const load = async () => {
      try {
        state = applyFetchSuccess(state, await client.tip());
      } catch (e) {
        state = applyFetchFailure(state, e, 'E-0404'); // abort ⇒ unchanged
      }
    };

    await load();
    expect(state.data?.height).toBe(1);

    mode = 'abort'; // Android Chrome suspends the tab mid-request
    await load();
    expect(state.data?.height).toBe(1); // NOT wiped
    expect(state.error).toBeNull(); // no Fail-Closed flash
    expect(state.error).not.toBe('E-0404');

    mode = 'ok2'; // resume refresh runs cleanly once
    await load();
    expect(state.data?.height).toBe(2);
    expect(state.error).toBeNull();
    expect(state.status).toBe('ok');
  });

  it('attachResumeRefresh fires exactly once on visibilitychange(visible)+pageshow pair, ignores hidden, and unsubscribes', () => {
    const win = new FakeEvents();
    const doc = new FakeDoc();
    let clock = 1000;
    let calls = 0;
    const off = attachResumeRefresh({ win, doc }, () => calls++, { debounceMs: 250, now: () => clock });

    // Hidden → visible: one refresh.
    doc.visibilityState = 'hidden';
    doc.dispatch('visibilitychange');
    expect(calls).toBe(0);

    doc.visibilityState = 'visible';
    doc.dispatch('visibilitychange');
    expect(calls).toBe(1);

    // The paired pageshow (bfcache) right after is coalesced — still one refresh.
    doc.dispatch('pageshow');
    expect(calls).toBe(1);

    // A later resume (after the debounce window) refreshes again.
    clock += 1000;
    doc.visibilityState = 'visible';
    doc.dispatch('visibilitychange');
    expect(calls).toBe(2);

    clock += 1000;
    win.dispatch('pageshow');
    expect(calls).toBe(3);

    // A throwing refresh callback never breaks resume.
    const off2 = attachResumeRefresh({ win, doc }, () => {
      throw new Error('boom');
    });
    expect(() => doc.dispatch('pageshow')).not.toThrow();
    off2();

    off();
    clock += 1000;
    doc.dispatch('pageshow');
    expect(calls).toBe(3);
    expect(doc.count('visibilitychange')).toBe(0);
    expect(win.count('pageshow')).toBe(0);
  });
});
