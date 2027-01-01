// @vitest-environment jsdom
/**
 * Phase 15 Package B — Final Release Audit fixes for `wallet-pwa`:
 *  1. Home MASP v3 assets directory: live `GET /v1/masp/assets` + local notes +
 *     `creatorKeys`, honest `Live` / `Pending · awaiting next block` /
 *     `Created · no minted notes yet` badges, truncated `asset_id` inside `<bdi dir="ltr">`.
 *  2. Send asset selector visible even at 0 balance, with honest copy explaining why
 *     Send is disabled.
 *  3. `PrivateAssetsCard`: local creator-key tokens missing from `maspAssets` show
 *     `Pending · awaiting next mined block` (distinguishing unmined YY from mined 0-supply).
 *  4. `navigator.storage.persist()` fire-and-forget safe guard (never throws / rejects).
 *  5. `.example` placeholders removed from the wallet UI.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  MemoryVaultRecordStore,
  encodeWalletVaultBodyHex,
  encryptVaultRecord,
  initWasmFromBytes,
  type CloudStatusResponse,
  type CreatorKeyRecord,
  type LecWasm,
  type MaspAssetView,
  type ShieldedNoteRecord,
  type ShieldedStatusResponse,
} from '@lec/core';
import { HomeScreen, ShieldedSendCard, type ShieldedFlowProps } from '../src/screens';
import { TokensScreen } from '../src/tokens-screens';

const hoisted = vi.hoisted(() => ({
  loadWasm: null as null | (() => Promise<unknown>),
  store: null as null | MemoryVaultRecordStore,
}));

vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return {
    ...actual,
    loadWasm: () => hoisted.loadWasm!(),
    openVaultRecordStore: async () => hoisted.store!,
  };
});

import WalletApp, { requestStoragePersistence } from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const LEC = 100_000_000n;
const YY_ASSET = '71bea1f0940915280b1e445392b793b8ac15bfc4eae4c4a33de1d85883bb7c04';
const PASSWORD = 'correct horse battery staple';
const ROOT_EMPTY = 'ab'.repeat(32);
const originalFetch = globalThis.fetch;
const ORIGINAL_NAVIGATOR_DESCRIPTOR = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

const CREATOR_KEY: CreatorKeyRecord = {
  asset_id_hex: YY_ASSET,
  seed_hex: '11'.repeat(32),
  creator_ot_pk_hex: '22'.repeat(32),
  symbol: 'YY',
  decimals: 0,
  max_supply: '1000000',
  created_at: 1_800_000_000,
};

const YY_LIVE: MaspAssetView = {
  asset_id: YY_ASSET,
  symbol: 'YY',
  name: 'Yellow Yarn',
  decimals: 0,
  total_supply: '0',
  max_supply: '1000000',
  mint_enabled: true,
  created_height: 32,
  txid: 'c1'.repeat(32),
};

const YY_LIVE_MINTED: MaspAssetView = { ...YY_LIVE, total_supply: '500' };

const noop = () => {};
const syncedTen = { synced: true, confirmedLem: 10n * LEC, pendingLem: 0n, confirmedCount: 1, pendingCount: 0 };

function mkFlow(over: Partial<ShieldedFlowProps> = {}): ShieldedFlowProps {
  return {
    ownerPkHex: 'ab'.repeat(32),
    notes: [],
    spendableLem: 10n * LEC,
    faucetState: { phase: 'idle' },
    recipient: '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07',
    onRecipient: noop,
    amountText: '2.5',
    onAmountText: noop,
    sendState: { phase: 'idle' },
    onSend: noop,
    ...over,
  } as ShieldedFlowProps;
}

function renderTokens(opts: {
  lang?: 'en' | 'fa';
  notes?: ShieldedNoteRecord[];
  creatorKeys?: CreatorKeyRecord[];
  maspAssets?: MaspAssetView[];
}): string {
  return renderToStaticMarkup(
    <TokensScreen
      lang={opts.lang ?? 'en'}
      transport={null as never}
      liveNode={null}
      notes={opts.notes ?? []}
      shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '22'.repeat(32) }}
      otAddresses={[]}
      creatorKeys={opts.creatorKeys ?? []}
      maspAssets={opts.maspAssets}
      onApplyNotes={async () => true}
      onSaveCreatorKey={async () => true}
      onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
      blocked={false}
      initialSubTab="assets"
    />,
  );
}

describe('Phase 15 Package B — Home MASP v3 assets directory', () => {
  it('renders honest Live / Pending / Created badges, zero balances and truncated asset_id inside <bdi dir="ltr">', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        shielded={syncedTen}
        assets={[
          {
            assetIdHex: YY_ASSET,
            symbol: 'YY',
            decimals: 0,
            spendable: 0n,
            pending: 0n,
            noteCount: 0,
            status: 'pending',
          },
          {
            assetIdHex: 'aa'.repeat(32),
            symbol: 'LIVE',
            decimals: 2,
            spendable: 125n,
            pending: 0n,
            noteCount: 2,
            status: 'live',
            totalSupply: '1000',
            maxSupply: '5000',
          },
          {
            assetIdHex: 'bb'.repeat(32),
            symbol: 'ZERO',
            decimals: 0,
            spendable: 0n,
            pending: 0n,
            noteCount: 0,
            status: 'created',
            totalSupply: '0',
            maxSupply: '42',
          },
        ]}
      />,
    );
    expect(html).toContain('data-testid="masp-assets-list"');
    expect(html.match(/data-testid="masp-asset-row"/g)?.length).toBe(3);
    // Pending YY is shown even with a 0 balance and 0 notes.
    expect(html).toContain(`data-asset-id="${YY_ASSET}"`);
    expect(html).toContain('data-status="pending"');
    expect(html).toContain('Pending · awaiting next block');
    expect(html).toContain('data-testid="masp-asset-badge"');
    expect(html).toContain('Live');
    expect(html).toContain('Created · no minted notes yet');
    // Truncated asset_id lives inside a bidi-isolated <bdi dir="ltr">.
    expect(html).toMatch(/<bdi[^>]*dir="ltr"[^>]*data-testid="masp-asset-id"[^>]*>71bea1f094091528…83bb7c04<\/bdi>/);
    expect(html).toContain('1.25'); // live spendable formatted with decimals
    expect(html).toContain('Supply');
    expect(html).toContain('10 / 50'); // 1000/100 and 5000/100
    // No legacy Public/tut leaks.
    expect(html).not.toContain('tut…');
    expect(html).not.toContain('data-testid="balance-public"');
  });

  it('FA (RTL): Persian badges + bdi ltr asset_id', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="fa"
        shielded={syncedTen}
        assets={[
          { assetIdHex: YY_ASSET, symbol: 'YY', decimals: 0, spendable: 0n, pending: 0n, noteCount: 0, status: 'pending' },
        ]}
      />,
    );
    expect(html).toContain('در انتظار · منتظر بلاک بعدی');
    expect(html).toContain('masp-asset-id');
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('0');
  });
});

describe('Phase 15 Package B — Send asset selector at 0 balance', () => {
  it('shows a non-LEC token with 0 balance in the selector, labels it honestly and explains the disabled Send', () => {
    const html = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({
          notes: [],
          assets: [
            { assetIdHex: '0'.repeat(64), symbol: 'LEC', decimals: 8, spendable: 10n * LEC, noteCount: 1 },
            { assetIdHex: YY_ASSET, symbol: 'YY', decimals: 0, spendable: 0n, noteCount: 0 },
          ],
          assetIdHex: YY_ASSET,
        })}
      />,
    );
    expect(html).toContain('data-testid="shielded-send-asset"');
    expect(html).toContain('YY — 0 (mint or receive first)');
    expect(html).toContain('data-testid="shielded-send-zero-balance-hint"');
    expect(html).toContain('YY has no confirmed notes yet');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
  });

  it('FA (RTL): Persian zero-balance option and hint', () => {
    const html = renderToStaticMarkup(
      <ShieldedSendCard
        lang="fa"
        blocked={false}
        flow={mkFlow({
          notes: [],
          assets: [
            { assetIdHex: '0'.repeat(64), symbol: 'LEC', decimals: 8, spendable: 10n * LEC, noteCount: 1 },
            { assetIdHex: YY_ASSET, symbol: 'YY', decimals: 0, spendable: 0n, noteCount: 0 },
          ],
          assetIdHex: YY_ASSET,
        })}
      />,
    );
    expect(html).toContain('YY — 0 (ابتدا Mint یا دریافت کنید)');
    expect(html).toContain('data-testid="shielded-send-zero-balance-hint"');
    expect(html).toContain('YY هنوز یادداشت تأییدشده‌ای ندارد');
  });

  it('stays hidden when only LEC exists (no non-LEC assets)', () => {
    const html = renderToStaticMarkup(<ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ notes: [] })} />);
    expect(html).not.toContain('data-testid="shielded-send-asset"');
    expect(html).not.toContain('shielded-send-zero-balance-hint');
  });

  it('rejects a 0 amount for a token (Send stays disabled)', () => {
    const html = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({
          notes: [],
          amountText: '0',
          assets: [
            { assetIdHex: '0'.repeat(64), symbol: 'LEC', decimals: 8, spendable: 10n * LEC, noteCount: 1 },
            { assetIdHex: YY_ASSET, symbol: 'YY', decimals: 0, spendable: 5n, noteCount: 1 },
          ],
          assetIdHex: YY_ASSET,
        })}
      />,
    );
    expect(html).toContain('data-testid="shielded-send-amount-error"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
  });
});

describe('Phase 15 Package B — PrivateAssetsCard Pending vs Created vs Live', () => {
  const confirmedNote: ShieldedNoteRecord = {
    cm_hex: '33'.repeat(32),
    value_lem: '5',
    rho_hex: '44'.repeat(32),
    rcm_hex: '55'.repeat(32),
    owner_pk_hex: '22'.repeat(32),
    leaf_index: 3,
    height: 32,
    status: 'confirmed',
    asset_id_hex: YY_ASSET,
    asset_symbol: 'YY',
    asset_decimals: 0,
  };

  it('creator key missing from a synced maspAssets registry → Pending · awaiting next mined block', () => {
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [], maspAssets: [] });
    expect(html).toContain('data-testid="token-asset-row"');
    expect(html).toContain('data-testid="token-asset-pending"');
    expect(html).toContain('Pending · awaiting next mined block');
    expect(html).not.toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('>0<');
  });

  it('mined 0-supply token in maspAssets → Created · no minted notes yet (not Pending)', () => {
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [], maspAssets: [YY_LIVE] });
    expect(html).toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('Created · no minted notes yet');
    expect(html).not.toContain('data-testid="token-asset-pending"');
  });

  it('minted token in maspAssets with notes → Live + real note balance', () => {
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [confirmedNote], maspAssets: [YY_LIVE_MINTED] });
    expect(html).toContain('data-testid="token-asset-live"');
    expect(html).toContain('Live');
    expect(html).toContain('1 private note');
    expect(html).not.toContain('data-testid="token-asset-pending"');
    expect(html).not.toContain('data-testid="token-asset-created-only"');
  });

  it('FA (RTL): Persian pending badge', () => {
    const html = renderTokens({ lang: 'fa', creatorKeys: [CREATOR_KEY], notes: [], maspAssets: [] });
    expect(html).toContain('data-testid="token-asset-pending"');
    expect(html).toContain('در انتظار · منتظر بلاک استخراج بعدی');
    expect(html).not.toContain('data-testid="token-asset-created-only"');
  });

  it('without maspAssets (offline/unknown) keeps the honest legacy Created badge (never a fake Pending)', () => {
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [] });
    expect(html).toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('Created · no minted notes yet');
    expect(html).not.toContain('data-testid="token-asset-pending"');
  });

  it('Create/Mint result panels expose copyable txid and cm via CopyHash buttons', () => {
    const src = readFileSync(resolve(process.cwd(), 'apps/wallet-pwa/src/tokens-screens.tsx'), 'utf8');
    expect(src).toContain('buttonTestId="token-create-txid-copy-button"');
    expect(src).toContain('buttonTestId="token-create-asset-id-copy-button"');
    expect(src).toContain('buttonTestId="token-manage-mint-cm-copy-button"');
    expect(src).toContain('buttonTestId="token-manage-mint-txid-copy-button"');
    expect(src).toContain('<CopyHash');
  });
});

describe('Phase 15 Package B — navigator.storage.persist() safe guard', () => {
  const nav = globalThis.navigator as Navigator & { storage?: { persist?: () => Promise<boolean> } };
  const originalDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

  afterEach(() => {
    try {
      if (originalDescriptor) Object.defineProperty(globalThis, 'navigator', originalDescriptor);
      else delete (globalThis as { navigator?: unknown }).navigator;
    } catch {
      /* ignore */
    }
    try {
      Object.defineProperty(nav, 'storage', { value: undefined, configurable: true });
    } catch {
      /* ignore */
    }
  });

  function setStorage(value: unknown): void {
    Object.defineProperty(globalThis, 'navigator', { value: { storage: value }, configurable: true, writable: true });
  }

  it('calls persist() and swallows a rejected promise (no unhandled rejection, no throw)', async () => {
    let calls = 0;
    setStorage({
      persist: () => {
        calls += 1;
        return Promise.reject(new Error('QuotaExceeded'));
      },
    });
    expect(() => requestStoragePersistence()).not.toThrow();
    await new Promise((r) => setTimeout(r, 0));
    expect(calls).toBe(1);
  });

  it('swallows a synchronous throw from persist()', () => {
    setStorage({
      persist: () => {
        throw new Error('SecurityError');
      },
    });
    expect(() => requestStoragePersistence()).not.toThrow();
  });

  it('never throws when navigator or navigator.storage is missing (SSR / test env)', () => {
    Object.defineProperty(globalThis, 'navigator', { value: undefined, configurable: true, writable: true });
    expect(() => requestStoragePersistence()).not.toThrow();
    Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true, writable: true });
    expect(() => requestStoragePersistence()).not.toThrow();
    Object.defineProperty(globalThis, 'navigator', { value: { storage: {} }, configurable: true, writable: true });
    expect(() => requestStoragePersistence()).not.toThrow();
  });

  it('resolves true when persist() resolves', async () => {
    let called = false;
    setStorage({
      persist: async () => {
        called = true;
        return true;
      },
    });
    requestStoragePersistence();
    await new Promise((r) => setTimeout(r, 0));
    expect(called).toBe(true);
  });
});

describe('Phase 15 Package B — .example placeholders removed', () => {
  it('wallet UI sources contain no .example placeholder URLs', () => {
    for (const rel of ['apps/wallet-pwa/src/App.tsx', 'apps/wallet-pwa/src/screens.tsx']) {
      const src = readFileSync(resolve(process.cwd(), rel), 'utf8');
      // Only comments/tests may mention historical `.example`; placeholders/help text must not.
      expect(src).not.toMatch(/placeholder="[^"]*\.example/i);
      expect(src).not.toMatch(/مثال:[^\n]*\.example/i);
      expect(src).not.toMatch(/e\.g\.[^\n]*\.example/i);
    }
    const app = readFileSync(resolve(process.cwd(), 'apps/wallet-pwa/src/App.tsx'), 'utf8');
    expect(app).toContain('placeholder="https://node.your-domain.org"');
    expect(app).toContain('placeholder="https://gateway.your-domain.org"');
    expect(app).toContain('placeholder="https://relay.your-domain.org"');
  });
});

// ---------------------------------------------------------------------------------------------
// App integration — live /v1/masp/assets fetch, fail-soft offline, Send selector, persist call
// ---------------------------------------------------------------------------------------------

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
async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 8000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await flush(20);
  }
  throw new Error('waitFor: timeout');
}
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}
function setNativeValue(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  setter?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}
function navItem(c: HTMLElement, label: string): Element | null {
  const items = [...c.querySelectorAll('[data-testid="sidebar-nav-item"]')];
  return items.find((el) => (el.textContent ?? '').toLowerCase().includes(label.toLowerCase())) ?? null;
}

const statusBody: CloudStatusResponse = {
  ok: true,
  height: 31,
  finalized_height: 31,
  epoch: 1,
  qc_phase: 'ok',
  load: 'ok',
  genesis_hash: 'aa'.repeat(32),
};
const shieldedStatusBody: ShieldedStatusResponse = {
  ok: true,
  height: 31,
  shielded_circuit_version: 3,
  shielded_domain_id: 5_505_025,
  shielded_note_tree_size: 0,
  shielded_note_root: ROOT_EMPTY,
  shielded_nullifier_count: 0,
  shielded_valid_anchor_count: 0,
  shielded_tx_count: 0,
  shielded_block_count: 0,
  shielded_last_height: null,
  shielded_pending_count: 0,
  shielded_pending_includable: 0,
};

let maspCalls = 0;
function installFetch(maspResponse: () => Response): void {
  maspCalls = 0;
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith('/v1/status')) return jsonResponse(statusBody);
    if (url.startsWith('/v1/shielded/status')) return jsonResponse(shieldedStatusBody);
    if (url.startsWith('/v1/shielded/params')) return jsonResponse({ ok: true, shielded_circuit_version: 3 });
    if (url.startsWith('/v1/shielded/v3/params')) return jsonResponse({ ok: true, masp_v3_active: true });
    if (url.startsWith('/v1/shielded/leaves')) {
      return jsonResponse({
        ok: true,
        leaf_index_start: 0,
        leaf_index_end: -1,
        count: 0,
        total: 0,
        note_tree_size: 0,
        note_root: ROOT_EMPTY,
        empty_roots_bn254: [],
        leaves: [],
      });
    }
    if (url.startsWith('/v1/masp/assets')) {
      maspCalls += 1;
      return maspResponse();
    }
    if (url.startsWith('/v1/compact')) return jsonResponse({ ok: true, blocks: [] });
    if (url.startsWith('/v1/subtrees')) return jsonResponse({ ok: true, entries: [] });
    return jsonResponse({ ok: true });
  }) as typeof fetch;
}

async function preseedVaultWithYY(): Promise<void> {
  const phrase = realWasm.generate_recovery_phrase();
  const bodyHex = encodeWalletVaultBodyHex({
    v: 2,
    network: 0x54,
    history: [],
    phrase,
    addressCount: 1,
    shieldedNotes: [],
    creatorKeys: [CREATOR_KEY],
  });
  const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
  const record = await encryptVaultRecord(vault.toBytesHex(), PASSWORD, 0x54);
  hoisted.store = new MemoryVaultRecordStore();
  await hoisted.store.save(record);
}

async function unlockPreSeededVault(c: HTMLElement): Promise<void> {
  await waitFor(() => c.querySelector('[data-testid="unlock-wallet-password"]') !== null);
  act(() => setNativeValue(c.querySelector('[data-testid="unlock-wallet-password"]') as HTMLInputElement, PASSWORD));
  click(c.querySelector('[data-testid="unlock-wallet-button"]'));
  await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
  await flush(40);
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
  hoisted.store = null;
  try {
    if (ORIGINAL_NAVIGATOR_DESCRIPTOR) {
      Object.defineProperty(globalThis, 'navigator', ORIGINAL_NAVIGATOR_DESCRIPTOR);
    }
  } catch {
    /* ignore */
  }
});

describe('Phase 15 Package B — App: live MASP registry + Send selector + persist call', () => {
  it('fetches /v1/masp/assets, shows YY as Pending with 0 balance on Home, lists it in Send, and calls storage.persist() on unlock', async () => {
    await preseedVaultWithYY();
    hoisted.loadWasm = async () => realWasm;
    installFetch(() => jsonResponse({ ok: true, assets: [], pending_count: 1 }));

    let persistCalls = 0;
    Object.defineProperty(globalThis, 'navigator', {
      value: {
        storage: {
          persist: async () => {
            persistCalls += 1;
            return true;
          },
        },
      },
      configurable: true,
      writable: true,
    });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);

    await waitFor(() => c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`) !== null);
    expect(maspCalls).toBeGreaterThanOrEqual(1);
    const row = c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`)!;
    expect(row.getAttribute('data-status')).toBe('pending');
    expect(row.textContent).toContain('YY');
    expect(row.textContent).toContain('Pending · awaiting next block');
    expect(row.textContent).toContain('0');
    const idEl = row.querySelector('[data-testid="masp-asset-id"]')!;
    expect(idEl.tagName.toLowerCase()).toBe('bdi');
    expect(idEl.getAttribute('dir')).toBe('ltr');
    expect(idEl.textContent).toBe('71bea1f094091528…83bb7c04');
    // Real persist request fired on unlock.
    expect(persistCalls).toBeGreaterThanOrEqual(1);

    // Send tab: YY appears in the asset selector even at 0 balance, with an honest hint.
    click(navItem(c, 'Send'));
    await waitFor(() => c.querySelector('[data-testid="send-tab"]') !== null);
    const select = c.querySelector('[data-testid="shielded-send-asset"]') as HTMLSelectElement | null;
    expect(select).not.toBeNull();
    expect(select!.textContent).toContain('YY — 0 (mint or receive first)');
    act(() => {
      select!.value = YY_ASSET;
      select!.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await waitFor(() => c.querySelector('[data-testid="shielded-send-zero-balance-hint"]') !== null);
    expect(c.querySelector('[data-testid="shielded-send-zero-balance-hint"]')?.textContent).toContain(
      'has no confirmed notes yet',
    );
    const sendBtn = c.querySelector('[data-testid="shielded-send-button"]') as HTMLButtonElement;
    expect(sendBtn.disabled).toBe(true);
  });

  it('fails soft when /v1/masp/assets is rate-limited (429): Home still renders local YY without a fake Pending badge', async () => {
    await preseedVaultWithYY();
    hoisted.loadWasm = async () => realWasm;
    installFetch(() => jsonResponse({ ok: false, error: { lec_code: 'E-1101', message: 'rate limited' } }, 429));
    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    await waitFor(() => c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`) !== null);
    const row = c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`)!;
    // Local-only fallback: never claim "Pending" when the registry could not be read.
    expect(row.getAttribute('data-status')).toBe('created');
    expect(row.textContent).toContain('Created · no minted notes yet');
    expect(row.textContent).not.toContain('Pending · awaiting next block');
    expect(c.querySelector('[data-testid="home-screen"]')).not.toBeNull();
    expect(maspCalls).toBeGreaterThanOrEqual(1);
  });

  it('marks YY Created (mined 0-supply) when the registry lists it with total_supply 0', async () => {
    await preseedVaultWithYY();
    hoisted.loadWasm = async () => realWasm;
    installFetch(() => jsonResponse({ ok: true, assets: [YY_LIVE] }));
    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    await waitFor(() => c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`) !== null);
    const row = c.querySelector(`[data-testid="masp-asset-row"][data-asset-id="${YY_ASSET}"]`)!;
    expect(row.getAttribute('data-status')).toBe('created');
    expect(row.textContent).toContain('Created · no minted notes yet');
    expect(row.textContent).toContain('Supply');
  });
});
