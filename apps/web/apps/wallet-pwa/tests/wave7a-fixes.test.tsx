// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  anchorStatusNote,
  initWasmFromBytes,
  type CloudStatusResponse,
  type LecWasm,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { ShieldedPoolCard, scanStateLabel } from '../src/screens';

// Same deferred loadWasm mock as wave8-wave4-fixes — the real WalletApp runs, the 4.34 MB
// fetch path does not.
const hoisted = vi.hoisted(() => ({ loadWasm: null as null | (() => Promise<unknown>) }));
vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return { ...actual, loadWasm: () => hoisted.loadWasm!() };
});

import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};
const ROOT = 'ab'.repeat(32);
const originalFetch = globalThis.fetch;

let realWasm: LecWasm;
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

async function waitFor(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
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

describe('Phase 8B Wave 7A — honest pre-sync scan state (no E-0403 before the first sync)', () => {
  it('shows "not synced yet" before any sync and keeps E-0403 only after a real incomplete scan', () => {
    expect(scanStateLabel(false, true, 'en')).toBe('not synced yet');
    expect(scanStateLabel(false, true, 'en')).not.toContain('E-0403');
    expect(scanStateLabel(false, true, 'fa')).toBe('هنوز همگام‌نشده');
    expect(scanStateLabel(false, true, 'fa')).not.toContain('E-0403');
    expect(scanStateLabel(false, false, 'en')).toBe('incomplete — E-0403');
    expect(scanStateLabel(false, false, 'fa')).toBe('ناتمام — E-0403');
    expect(scanStateLabel(true, false, 'en')).toBe('complete');
    expect(scanStateLabel(true, true, 'en')).toBe('complete');
    expect(scanStateLabel(true, false, 'fa')).toBe('کامل');
  });
});

describe('Phase 8B Wave 7A — calm empty-pool anchor note instead of fake E-0604', () => {
  const base = { ok: false, scanComplete: true, finalizedHeight: 7, lastHeight: 7, lang: 'en' as const };

  it('replaces the misleading E-0604 note when shielded_note_tree_size === 0 on-chain (EN + FA)', () => {
    const en = anchorStatusNote({ ...base, shieldedNoteTreeSize: 0 });
    expect(en).toBe('No shielded notes on-chain yet — pool is empty (0 notes).');
    expect(en).not.toContain('E-0604');
    expect(en).not.toContain('sync before spending');

    const fa = anchorStatusNote({ ...base, shieldedNoteTreeSize: 0, lang: 'fa' });
    expect(fa).toBe('هنوز هیچ نوت شیلددی روی زنجیره ثبت نشده — استخر خصوصی خالی است (۰ نوت).');
    expect(fa).not.toContain('E-0604');
  });

  it('keeps E-0604 when shielded notes exist or when the user has not synced yet', () => {
    const withNotes = anchorStatusNote({ ...base, shieldedNoteTreeSize: 5 });
    expect(withNotes).toContain('E-0604');
    expect(withNotes).toContain('sync before spending');

    const notSynced = anchorStatusNote({ ...base, scanComplete: false, shieldedNoteTreeSize: 0, lastHeight: 1 });
    expect(notSynced).toContain('E-0604');

    const unknownPool = anchorStatusNote({ ...base });
    expect(unknownPool).toContain('E-0604');
  });

  it('still reports a valid anchor verbatim when ok', () => {
    expect(
      anchorStatusNote({
        ok: true,
        anchorHeight: 3,
        remainingSeconds: 900,
        scanComplete: true,
        finalizedHeight: 7,
        lastHeight: 7,
        shieldedNoteTreeSize: 0,
        lang: 'en',
      }),
    ).toBe('Spend-before-Sync anchor: block 3 · valid for 900 s');
  });
});

describe('Phase 8B Wave 7A — F-3: wallet ShieldedPoolCard stat labels wrap (no clipped identifiers)', () => {
  const status: ShieldedStatusResponse = {
    ok: true,
    height: 12,
    shielded_circuit_version: 1,
    shielded_domain_id: 5_505_025,
    shielded_note_tree_size: 0,
    shielded_note_root: ROOT,
    shielded_nullifier_count: 0,
    shielded_valid_anchor_count: 0,
    shielded_tx_count: 0,
    shielded_pending_count: 0,
  };
  const params: ShieldedParamsResponse = {
    ok: true,
    shielded_circuit_version: 1,
    shielded_domain_id: 5_505_025,
    shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
    shielded_wire_magic: 'LECS1',
    shielded_wire_version: 1,
    vk2_shielded_sha256: '7f'.repeat(32),
    vk8_shielded_sha256: 'f5'.repeat(32),
    empty_root_bn254: ROOT,
  };

  it('adds break-words + [overflow-wrap:anywhere] to the stat() label div', () => {
    const html = renderToStaticMarkup(
      <ShieldedPoolCard
        lang="en"
        status={status}
        statusError={null}
        params={params}
        paramsError={null}
        blocked={false}
        onRefresh={noop}
        onSubmit={noop}
        submitState={{ phase: 'idle' }}
      />,
    );
    for (const label of ['shielded_valid_anchor_count', 'shielded_note_tree_size', 'shielded_tx_count']) {
      const labelTag = html.match(new RegExp(`<div class="([^"]*)">${label}</div>`))?.[1] ?? '';
      expect(labelTag, label).toContain('break-words');
      expect(labelTag, label).toContain('[overflow-wrap:anywhere]');
    }
  });
});

describe('Phase 8B Wave 7A — gentle one-shot auto-sync on wallet open', () => {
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

  const shieldedStatusBody: ShieldedStatusResponse = {
    ok: true,
    height: 7,
    shielded_circuit_version: 1,
    shielded_domain_id: 5_505_025,
    shielded_note_tree_size: 0,
    shielded_note_root: ROOT,
    shielded_nullifier_count: 0,
    shielded_valid_anchor_count: 0,
    shielded_tx_count: 0,
    shielded_block_count: 0,
    shielded_last_height: null,
    shielded_pending_count: 0,
    shielded_pending_includable: 0,
  };

  const shieldedParamsBody: ShieldedParamsResponse = {
    ok: true,
    shielded_circuit_version: 1,
    shielded_chain_id: 0x54,
    shielded_domain_id: 5_505_025,
    shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
    shielded_wire_magic: 'LECS1',
    shielded_wire_version: 1,
    shielded_bundle_kinds: [2, 8],
    vk2_shielded_sha256: '7f'.repeat(32),
    vk8_shielded_sha256: 'f5'.repeat(32),
    empty_root_bn254: ROOT,
  };

  it('runs exactly one /v1/compact sync after the wallet is unlocked, never loops, and keeps manual Sync now working', async () => {
    let compactCalls = 0;
    let subtreeCalls = 0;
    let leavesCalls = 0;

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith('/v1/status')) return jsonResponse(statusBody(7));
      if (url.startsWith('/v1/shielded/status')) return jsonResponse(shieldedStatusBody);
      if (url.startsWith('/v1/shielded/params')) return jsonResponse(shieldedParamsBody);
      if (url.startsWith('/v1/shielded/leaves')) {
        leavesCalls += 1;
        return jsonResponse({
          ok: true,
          leaf_index_start: 0,
          leaf_index_end: -1,
          count: 0,
          total: 0,
          note_tree_size: 0,
          note_root: ROOT,
          empty_roots_bn254: [],
          leaves: [],
        });
      }
      if (url.startsWith('/v1/compact')) {
        compactCalls += 1;
        return jsonResponse({ ok: true, blocks: [] });
      }
      if (url.startsWith('/v1/subtrees')) {
        subtreeCalls += 1;
        return jsonResponse({ ok: true, entries: [] });
      }
      if (url.startsWith('/v1/public/account')) {
        return jsonResponse({
          ok: true,
          account_id: '11'.repeat(20),
          address: 'tut1placeholder',
          confirmed_lem: 0,
          pending_in_lem: 0,
          pending_out_lem: 0,
          finalized_height: 6,
          height: 7,
          utxo_count: 0,
          utxos: [],
          incoming_pending: [],
        });
      }
      if (url.startsWith('/v1/faucet/balance')) {
        return jsonResponse({
          ok: true,
          address: 'tut1placeholder',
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
        });
      }
      return jsonResponse({ ok: true });
    }) as typeof fetch;

    hoisted.loadWasm = async () => realWasm;

    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    // Before a wallet exists nothing syncs.
    expect(compactCalls).toBe(0);

    click(c.querySelector('[data-testid="create-wallet"]'));
    // Unlock/create → the one-shot auto-sync fires without any click on Sync now.
    await waitFor(() => compactCalls >= 1);
    await waitFor(() => c.querySelector('[data-testid="sync-button"]') !== null);
    await flush(120);
    expect(compactCalls).toBe(1);
    expect(subtreeCalls).toBe(1);
    // Gentle one-shot Shielded BN254 leaf sync also fired once on wallet create (no manual click).
    expect(leavesCalls).toBe(1);
    await waitFor(() => c.querySelector('[data-testid="balance-private"]')?.getAttribute('data-known') === 'true');
    expect(c.querySelector('[data-testid="balance-private-value"]')?.textContent).toBe('0');
    expect(c.querySelector('[data-testid="legacy-halo2-sync-details"]')?.hasAttribute('open')).toBe(false);

    // The manual Sync now button still syncs exactly one more time (and only once).
    const btn = () => c.querySelector('[data-testid="sync-button"]') as HTMLButtonElement | null;
    await waitFor(() => btn() !== null && btn()!.disabled === false);
    click(btn());
    await waitFor(() => compactCalls >= 2);
    await flush(120);
    expect(leavesCalls).toBe(1);
    expect(compactCalls).toBe(2);
  });
});
