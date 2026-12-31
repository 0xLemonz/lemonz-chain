// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import { initWasmFromBytes, initialOnboarding, type CloudStatusResponse, type LecWasm } from '@lec/core';
import { OnboardingScreen, UnlockWalletScreen } from '../src/screens';

// Phase 8 Wave 4 mock: loadWasm is deferred per-test so P1 (loading guard) and P2 (live refresh)
// can be exercised on the real WalletApp without touching the real 4.34 MB fetch path.
const hoisted = vi.hoisted(() => ({ loadWasm: null as null | (() => Promise<unknown>) }));
vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return { ...actual, loadWasm: () => hoisted.loadWasm!() };
});

import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};
let realWasm: LecWasm;
const originalFetch = globalThis.fetch;

beforeAll(async () => {
  const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
  realWasm = await initWasmFromBytes(new Uint8Array(bytes));
});

let mounted: Root | null = null;
let container: HTMLDivElement | null = null;

function mount(node: ReactElement): HTMLDivElement {
  container = document.createElement('div');
  document.body.appendChild(container);
  mounted = createRoot(container);
  act(() => {
    mounted!.render(node);
  });
  return container;
}

function click(el: Element | null): void {
  if (!el) throw new Error('click: element missing');
  act(() => {
    (el as HTMLElement).click();
  });
}

async function flush(ms = 30): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}

async function waitFor(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return;
    await flush(15);
  }
  throw new Error('waitFor: timeout');
}

afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
  globalThis.fetch = originalFetch;
  hoisted.loadWasm = null;
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function statusBody(height: number): CloudStatusResponse {
  return {
    ok: true,
    chain_id: 'lec-cloud-1',
    network_id: 0x54,
    genesis_hash: 'ab'.repeat(32),
    height,
    finalized_height: height - 1,
    epoch: 0,
    qc_phase: 'bootstrap_5_7',
    finality_model: 'single-operator testnet bootstrap set (7 keys, 5/7)',
    finality_quorum: '5/7',
    validator_count: 7,
    load: 'ok',
  };
}

function accountBody(address: string, height: number) {
  return {
    ok: true,
    account_id: '11'.repeat(20),
    address,
    confirmed_lem: 0,
    pending_in_lem: 0,
    pending_out_lem: 0,
    finalized_height: height - 1,
    height,
    utxo_count: 0,
    utxos: [],
    incoming_pending: [],
  };
}

function faucetBalanceBody(address: string) {
  return {
    ok: true,
    address,
    balance_lem: 0,
    claim_count: 0,
    last_claim_at: 0,
    next_claim_at: 0,
    cooldown_remaining_s: 0,
    cooldown_s: 600,
    day_utc: '2026-12-31',
    claims_today: 0,
    max_claims_per_day: 50,
    testnet_only: true,
  };
}

describe('Phase 8 Wave 4 — P1: WASM-ready guard on onboarding/unlock CTAs', () => {
  it('disables Create/Restore with a crisp bilingual loading hint while wasmReady=false (EN + FA)', () => {
    const base = {
      state: initialOnboarding,
      onStart: noop,
      onRestore: noop,
      onDeferBackup: noop,
      onGoToBackup: noop,
      onPhraseSaved: noop,
      onReset: noop,
    };
    const en = renderToStaticMarkup(<OnboardingScreen lang="en" wasmReady={false} {...base} />);
    expect(en).toContain('data-testid="wasm-loading-hint"');
    expect(en).toContain('Loading WASM crypto engine…');
    expect(en).toMatch(/<button[^>]*disabled=""[^>]*data-testid="create-wallet"/);
    expect(en).toMatch(/<button[^>]*disabled=""[^>]*data-testid="restore-wallet"/);

    const fa = renderToStaticMarkup(<OnboardingScreen lang="fa" wasmReady={false} {...base} />);
    expect(fa).toContain('data-testid="wasm-loading-hint"');
    expect(fa).toContain('در حال بارگذاری موتور رمزنگاری WASM…');
    expect(fa).toMatch(/<button[^>]*disabled=""[^>]*data-testid="create-wallet"/);

    // The moment WASM is ready the CTAs enable and the hint disappears — no reload needed.
    const ready = renderToStaticMarkup(<OnboardingScreen lang="en" wasmReady {...base} />);
    expect(ready).not.toContain('data-testid="wasm-loading-hint"');
    expect(ready).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="create-wallet"/);
    expect(ready).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="restore-wallet"/);
    expect(ready).toContain('Create wallet (1 tap)');
  });

  it('disables the Restore toggle too while wasmReady=false so the restore panel cannot open', () => {
    const c = mount(
      <OnboardingScreen
        lang="en"
        state={initialOnboarding}
        wasmReady={false}
        onStart={noop}
        onRestore={noop}
        onDeferBackup={noop}
        onGoToBackup={noop}
        onPhraseSaved={noop}
        onReset={noop}
      />,
    );
    // Restore toggle is disabled while loading, so the panel cannot even open.
    expect((c.querySelector('[data-testid="restore-wallet"]') as HTMLButtonElement).disabled).toBe(true);
    expect(c.querySelector('[data-testid="restore-panel"]')).toBeNull();
  });

  it('keeps Unlock disabled while wasmReady=false (even with a passphrase) and ignores Enter', () => {
    const onUnlock = vi.fn();
    const c = mount(
      <UnlockWalletScreen
        lang="en"
        password="hunter2"
        wasmReady={false}
        onPassword={noop}
        onUnlock={onUnlock}
        errorCode={null}
        onResetConfirmed={noop}
      />,
    );
    const btn = c.querySelector('[data-testid="unlock-wallet-button"]') as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    expect(c.querySelector('[data-testid="wasm-loading-hint"]')?.textContent).toContain('Loading WASM crypto engine…');
    const input = c.querySelector('[data-testid="unlock-wallet-password"]') as HTMLInputElement;
    act(() => {
      input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    });
    expect(onUnlock).not.toHaveBeenCalled();

    const fa = renderToStaticMarkup(
      <UnlockWalletScreen
        lang="fa"
        password="hunter2"
        wasmReady={false}
        onPassword={noop}
        onUnlock={noop}
        errorCode={null}
        onResetConfirmed={noop}
      />,
    );
    expect(fa).toContain('در حال بارگذاری موتور رمزنگاری WASM…');
    expect(fa).toMatch(/<button[^>]*disabled=""[^>]*data-testid="unlock-wallet-button"/);
  });

  it('WalletApp keeps Create disabled with the hint until loadWasm resolves, then enables it without a reload', async () => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith('/v1/status')) return jsonResponse(statusBody(10));
      return jsonResponse({ ok: true });
    }) as typeof fetch;

    let resolveWasm: (w: unknown) => void = () => {};
    hoisted.loadWasm = () =>
      new Promise((res) => {
        resolveWasm = res;
      });

    const c = mount(<WalletApp />);
    await flush(20);
    const createBtn = () => c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null;
    expect(createBtn()).not.toBeNull();
    expect(createBtn()!.disabled).toBe(true);
    expect(c.querySelector('[data-testid="wasm-loading-hint"]')?.textContent).toContain('Loading WASM crypto engine…');

    await act(async () => {
      resolveWasm(realWasm);
      await new Promise((r) => setTimeout(r, 40));
    });
    expect(createBtn()!.disabled).toBe(false);
    expect(c.querySelector('[data-testid="wasm-loading-hint"]')).toBeNull();
    expect(createBtn()!.textContent).toContain('Create wallet (1 tap)');
  });
});

describe('Phase 8 Wave 4 — P2: Live Testnet node card refreshes together with the public account', () => {
  it('updates Live Testnet node tip/finalized height when the Public LEC Refresh confirms a newer block', async () => {
    let tip = 10;
    let statusCalls = 0;
    let accountCalls = 0;
    const seen: string[] = [];

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      seen.push(url);
      if (url.startsWith('/v1/status')) {
        statusCalls += 1;
        return jsonResponse(statusBody(tip));
      }
      if (url.startsWith('/v1/public/account')) {
        accountCalls += 1;
        const m = /address=([^&]+)/.exec(url);
        const address = m ? decodeURIComponent(m[1]!) : '';
        return jsonResponse(accountBody(address, tip));
      }
      if (url.startsWith('/v1/faucet/balance')) {
        const m = /address=([^&]+)/.exec(url);
        const address = m ? decodeURIComponent(m[1]!) : '';
        return jsonResponse(faucetBalanceBody(address));
      }
      return jsonResponse({ ok: true });
    }) as typeof fetch;

    hoisted.loadWasm = async () => realWasm;

    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    click(c.querySelector('[data-testid="create-wallet"]'));

    // Wallet ready → Home tab with Live Testnet node card showing the initial snapshot (height 10).
    await waitFor(() => c.querySelector('[data-testid="live-node-height"]') !== null);
    await waitFor(() => c.querySelector('[data-testid="live-node-height"]')?.textContent === '10');
    // Public Ed25519 identity derivation finishes asynchronously → public-refresh becomes enabled.
    await waitFor(() => {
      const b = c.querySelector('[data-testid="public-refresh"]') as HTMLButtonElement | null;
      return b !== null && b.disabled === false;
    });
    // Let the initial public-account effect settle before measuring the refresh delta.
    await flush(40);

    const statusBefore = statusCalls;
    const accountBefore = accountCalls;
    tip = 11; // a new block confirmed on the node

    click(c.querySelector('[data-testid="public-refresh"]'));

    // P2: the node card must now show the new tip 11 without clicking the node card Refresh.
    await waitFor(() => c.querySelector('[data-testid="live-node-height"]')?.textContent === '11');
    const liveValues = c.querySelector('[data-testid="live-node-values"]')?.textContent ?? '';
    expect(liveValues).toContain('11');
    expect(liveValues).toContain('10'); // finalized height 10

    // Exactly one /v1/status and one /v1/public/account request per refresh — no request storm.
    expect(statusCalls - statusBefore).toBe(1);
    expect(accountCalls - accountBefore).toBe(1);
    await flush(50);
    expect(statusCalls - statusBefore).toBe(1);

    // The node card Refresh button itself refreshes /v1/status exactly once.
    tip = 12;
    const statusBeforeBtn = statusCalls;
    click(c.querySelector('[data-testid="live-node-refresh"]'));
    await waitFor(() => c.querySelector('[data-testid="live-node-height"]')?.textContent === '12');
    expect(statusCalls - statusBeforeBtn).toBe(1);
    expect(seen.some((u) => u.startsWith('/v1/status'))).toBe(true);
  });
});
