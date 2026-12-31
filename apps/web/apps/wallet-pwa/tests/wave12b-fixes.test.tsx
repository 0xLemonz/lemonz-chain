// @vitest-environment jsdom
/**
 * Phase 12B — regression tests for the 2 REAL bugs + 1 P3 from PHASE12-FINAL-QA-REPORT:
 *
 *  F-1 [P1] — Live Cloud-LEC (BN254 Groth16) chain: block #10 has `note_tree_size: 3`
 *             from shielded mints with ZERO legacy Halo2 actions. Auto-sync must NOT call
 *             the legacy Halo2 frontier scan with that page (which would always fail with
 *             E-0403 / IncompleteData) and must show a calm honest BN254 leaf-tree status.
 *             A genuinely malformed/truncated LEGACY compact page (with actions) still
 *             surfaces a real E-0403.
 *  F-2 [P2] — "New one-time address" retires previous `fresh` entries (tested in
 *             wave9b-unshield-app.test.tsx against the encrypted vault + UI badges).
 *  O-1 [P3] — <Banner data-testid="…"> now forwards data-testid to the DOM (tested in
 *             wave10-tokens-ui.test.tsx for tokens-public-notice / swap-honest-notice).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  isBn254LeafTreeCompactPage,
  initWasmFromBytes,
  type CloudStatusResponse,
  type CompactBlockJson,
  type LecWasm,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { bn254ScanStateLabel } from '../src/screens';

// Same deferred loadWasm mock as wave7a-fixes — the real WalletApp runs, the 4.34 MB
// fetch path does not.
const hoisted = vi.hoisted(() => ({ loadWasm: null as null | (() => Promise<unknown>) }));
vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return { ...actual, loadWasm: () => hoisted.loadWasm!() };
});

import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ROOT = 'ab'.repeat(32);
const ROOT_3 = '657c5fee25e38dee648dceeac432ec32e1b51937f8a7188191eb54fb3001ec19';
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

async function waitFor(predicate: () => boolean, timeoutMs = 5000): Promise<void> {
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

const shieldedStatusBody: ShieldedStatusResponse = {
  ok: true,
  height: 12,
  shielded_circuit_version: 1,
  shielded_domain_id: 5_505_025,
  shielded_note_tree_size: 3,
  shielded_note_root: ROOT_3,
  shielded_nullifier_count: 0,
  shielded_valid_anchor_count: 1,
  shielded_tx_count: 0,
  shielded_block_count: 0,
  shielded_last_height: 10,
  shielded_pending_count: 0,
  shielded_pending_includable: 0,
  shielded_leaf_count: 3,
  shielded_mint_count: 3,
  shielded_pool_supply_lem: '3000000000',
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

function hex32(n: number): string {
  return n.toString(16).padStart(64, '0');
}

/** Live Cloud-LEC `/v1/compact` wire page: blocks #0..#10, block #10 has note_tree_size 3
 * from BN254 shielded mints and ZERO legacy Halo2 actions (public `mint` tx only). */
function bn254WireBlocks(): unknown[] {
  const blocks: unknown[] = [];
  for (let h = 0; h <= 10; h++) {
    const grown = h === 10;
    blocks.push({
      height: h,
      hash: hex32(h + 1),
      prev_hash: h === 0 ? '00'.repeat(32) : hex32(h),
      timestamp: 1_800_000_000 + h,
      finality_state: 'FINALIZED_QC',
      shielded_leaf_count: grown ? 3 : 0,
      shielded_bundle_count: 0,
      txs: grown
        ? [
            {
              txid: 'a1'.repeat(32),
              fee_lem: 0,
              kind: 'public',
              actions: [],
              public: { type: 'mint', in_count: 0, out_count: 1 },
            },
          ]
        : [],
      metadata: { note_tree_size: grown ? 3 : 0, note_root: grown ? ROOT_3 : ROOT },
    });
  }
  return blocks;
}

const leavesBody = {
  ok: true,
  leaf_index_start: 0,
  leaf_index_end: 2,
  count: 3,
  total: 3,
  note_tree_size: 3,
  note_root: ROOT_3,
  empty_roots_bn254: [],
  leaves: [
    { leaf_index: 0, cm_hex: '11'.repeat(32), height: 10, source: 'mint' },
    { leaf_index: 1, cm_hex: '22'.repeat(32), height: 10, source: 'mint' },
    { leaf_index: 2, cm_hex: '33'.repeat(32), height: 10, source: 'mint' },
  ],
};

function installLiveFetch(compactBody: unknown): {
  compactCalls: () => number;
  subtreeCalls: () => number;
  leavesCalls: () => number;
} {
  let compactCalls = 0;
  let subtreeCalls = 0;
  let leavesCalls = 0;
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith('/v1/status')) return jsonResponse(statusBody(12));
    if (url.startsWith('/v1/shielded/status')) return jsonResponse(shieldedStatusBody);
    if (url.startsWith('/v1/shielded/params')) return jsonResponse(shieldedParamsBody);
    if (url.startsWith('/v1/shielded/leaves')) {
      leavesCalls += 1;
      return jsonResponse(leavesBody);
    }
    if (url.startsWith('/v1/compact')) {
      compactCalls += 1;
      return jsonResponse(compactBody);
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
        finalized_height: 11,
        height: 12,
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
  return {
    compactCalls: () => compactCalls,
    subtreeCalls: () => subtreeCalls,
    leavesCalls: () => leavesCalls,
  };
}

describe('Phase 12B F-1 — isBn254LeafTreeCompactPage detection (pure)', () => {
  const block = (over: Partial<CompactBlockJson>): CompactBlockJson => ({
    height: 10,
    hash: hex32(11),
    prev_hash: hex32(10),
    timestamp: 1_800_000_010,
    finality: 'FINALIZED_QC',
    txs: [],
    ...over,
  });

  it('detects a live Cloud-LEC page: note_tree_size > 0 + zero legacy Halo2 actions', () => {
    const wire: CompactBlockJson[] = [
      block({ height: 9, note_tree_size: 0, note_root: ROOT }),
      block({
        height: 10,
        note_tree_size: 3,
        note_root: ROOT_3,
        txs: [{ txid: 'a1'.repeat(32), fee_lem: 0, kind: 'public', actions: [] }],
      }),
    ];
    expect(isBn254LeafTreeCompactPage(wire)).toBe(true);
    // Raw nested metadata shape (before normalization) also counts.
    const nested: CompactBlockJson[] = [
      block({ height: 10, metadata: { note_tree_size: 3, note_root: ROOT_3 } }),
    ];
    expect(isBn254LeafTreeCompactPage(nested)).toBe(true);
  });

  it('never treats a page with a legacy Halo2 action as BN254 (real E-0403 preserved)', () => {
    const legacy = [
      block({
        height: 10,
        note_tree_size: 2,
        note_root: ROOT_3,
        txs: [
          {
            txid: 'b2'.repeat(32),
            fee_lem: 0,
            actions: [{ cmx: 'cc'.repeat(32), enc_ciphertext_prefix: 'aabb' }],
          },
        ],
      }),
    ];
    expect(isBn254LeafTreeCompactPage(legacy)).toBe(false);
  });

  it('is false when the note tree has not grown (note_tree_size 0) or the page is empty', () => {
    expect(isBn254LeafTreeCompactPage([])).toBe(false);
    expect(isBn254LeafTreeCompactPage([block({ height: 3, note_tree_size: 0, note_root: ROOT })])).toBe(false);
    expect(isBn254LeafTreeCompactPage([block({ height: 3 })])).toBe(false);
  });
});

describe('Phase 12B F-1 — calm honest BN254 scan-state label (EN + FA, never E-0403)', () => {
  it('shows the BN254 shielded-leaf sync status without any E-0403 badge', () => {
    const en = bn254ScanStateLabel(12, true, 'en');
    expect(en).toBe('Synced via BN254 shielded leaves (tip height 12)');
    expect(en).not.toContain('E-0403');
    const fa = bn254ScanStateLabel(12, true, 'fa');
    expect(fa).toContain('BN254');
    expect(fa).not.toContain('E-0403');

    const awaitingEn = bn254ScanStateLabel(12, false, 'en');
    expect(awaitingEn).toContain('BN254');
    expect(awaitingEn).not.toContain('E-0403');
    const awaitingFa = bn254ScanStateLabel(12, false, 'fa');
    expect(awaitingFa).toContain('BN254');
    expect(awaitingFa).not.toContain('E-0403');
  });
});

describe('Phase 12B F-1 — App auto-sync on live Cloud-LEC (block #10 note_tree_size=3, 0 legacy actions)', () => {
  it('does NOT surface E-0403, skips the legacy Halo2 scan, and shows the BN254 leaf-tree status', async () => {
    const calls = installLiveFetch({ ok: true, start: 0, count: 20, snapshot: { height: 12 }, blocks: bn254WireBlocks() });
    hoisted.loadWasm = async () => realWasm;

    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    expect(calls.compactCalls()).toBe(0);

    click(c.querySelector('[data-testid="create-wallet"]'));
    await waitFor(() => calls.compactCalls() >= 1);
    await waitFor(() => c.querySelector('[data-testid="scan-state"]')?.getAttribute('data-scan-source') === 'bn254-leaves');
    await flush(120);

    // Calm honest status instead of "incomplete — E-0403".
    const scanState = c.querySelector('[data-testid="scan-state"]');
    expect(scanState?.textContent).not.toContain('E-0403');
    expect(scanState?.textContent).toContain('BN254');
    await waitFor(() => c.querySelector('[data-testid="scan-state"]')?.textContent?.includes('Synced via BN254 shielded leaves (tip height 12)') === true);

    // No E-0403 error card anywhere in the legacy Halo2 sync inspector.
    expect(c.querySelector('[data-testid="error-card"][data-code="E-0403"]')).toBeNull();
    expect(c.querySelector('[data-testid="legacy-halo2-bn254-note"]')).not.toBeNull();
    // Legacy /v1/subtrees graft is not requested for the BN254 chain.
    expect(calls.subtreeCalls()).toBe(0);
    // The one-shot BN254 leaf sync still ran exactly once on wallet create.
    expect(calls.leavesCalls()).toBe(1);

    // Manual "Sync now" re-detects the BN254 page and still never reports E-0403.
    const btn = () => c.querySelector('[data-testid="sync-button"]') as HTMLButtonElement | null;
    await waitFor(() => btn() !== null && btn()!.disabled === false);
    click(btn());
    await waitFor(() => calls.compactCalls() >= 2);
    await flush(120);
    expect(c.querySelector('[data-testid="scan-state"]')?.textContent).not.toContain('E-0403');
    expect(c.querySelector('[data-testid="error-card"][data-code="E-0403"]')).toBeNull();
  });

  it('keeps a REAL E-0403 when a legacy compact page carries Halo2 actions but a mismatched note_tree_size', async () => {
    const legacyBlocks = [
      {
        height: 0,
        hash: '11'.repeat(32),
        prev_hash: '00'.repeat(32),
        timestamp: 1_800_000_000,
        finality_state: 'FINALIZED_QC',
        txs: [
          {
            txid: '22'.repeat(32),
            fee_lem: 0,
            action_slots: 1,
            actions: [
              {
                cmx: '33'.repeat(32),
                nullifier: '00'.repeat(32),
                ephemeral_key: '44'.repeat(32),
                view_tag: 0,
                enc_ciphertext_prefix: 'aabb',
              },
            ],
          },
        ],
        metadata: { note_tree_size: 2, note_root: '55'.repeat(32) },
      },
    ];
    const calls = installLiveFetch({ ok: true, start: 0, count: 20, snapshot: { height: 0 }, blocks: legacyBlocks });
    hoisted.loadWasm = async () => realWasm;

    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    click(c.querySelector('[data-testid="create-wallet"]'));
    await waitFor(() => calls.compactCalls() >= 1);
    await waitFor(() => c.querySelector('[data-testid="legacy-halo2-sync-details"]') !== null);
    await waitFor(() => c.querySelector('[data-testid="error-card"][data-code="E-0403"]') !== null);

    expect(c.querySelector('[data-testid="scan-state"]')?.textContent).toBe('incomplete — E-0403');
    expect(c.querySelector('[data-testid="scan-state"]')?.getAttribute('data-scan-source')).toBe('legacy-halo2');
    expect(c.querySelector('[data-testid="error-card"][data-code="E-0403"]')).not.toBeNull();
  });
});
