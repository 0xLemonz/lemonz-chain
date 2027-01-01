// @vitest-environment jsdom
/**
 * Phase 14D — Shielded-Only MASP v3 frontend contract.
 *
 * Locks:
 *  1. Wallet UI shows ZERO `Public` tile / ZERO `tut…` / ZERO `Bridge` tab — EN + FA RTL.
 *  2. Proxy: `410 GONE E-1116 SHIELDED_ONLY_CHAIN` on every deprecated public/legacy route & media.
 *  3. Proxy: `413` BEFORE any body read / magic check for lecs3 / lecm3 / lecma1.
 *  4. Auto-sync accepts the new chain leaf sources (`coinbase_shielded`, `masp_tx`, `swap_lp`, `mint_v3`).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  SHIELDED_LEAF_SOURCES_V3,
  encodeOneTimeShieldedAddress,
  encodeStaticShieldedAddress,
  isKnownShieldedLeafSource,
  initWasmFromBytes,
  type LecWasm,
} from '@lec/core';
import {
  HomeScreen,
  ReceiveScreen,
  ShieldedPoolCard,
  ShieldedSendCard,
  type ShieldedFlowProps,
} from '../src/screens';
import { TokensScreen } from '../src/tokens-screens';
import { handleProxy } from '../functions/v1/[[path]]';

// Same deferred loadWasm mock as wave12b-fixes — the real WalletApp runs, the 4 MB fetch path does not.
const hoisted = vi.hoisted(() => ({ loadWasm: null as null | (() => Promise<unknown>) }));
vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return { ...actual, loadWasm: () => hoisted.loadWasm!() };
});

import WalletApp, { sidebarShieldedAddressOf } from '../src/App';

const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const noop = () => {};
const LEC = 100_000_000n;
const ZERO_ASSET = '0'.repeat(64);

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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
afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
});

const flow = (over: Partial<ShieldedFlowProps> = {}): ShieldedFlowProps => ({
  ownerPkHex: 'ab'.repeat(32),
  notes: [],
  spendableLem: 0n,
  faucetState: { phase: 'idle' },
  recipient: '',
  onRecipient: noop,
  amountText: '',
  onAmountText: noop,
  sendState: { phase: 'idle' },
  sendOn: noop,
  onSend: noop,
  ...over,
} as ShieldedFlowProps);

function assertShieldedOnlySurface(html: string, lang: 'en' | 'fa') {
  // ZERO Public tile / card / copy, ZERO tut… address, ZERO Bridge / Unshield tab copy.
  expect(html).not.toContain('data-testid="balance-public"');
  expect(html).not.toContain('data-testid="balance-total"');
  expect(html).not.toContain('data-testid="public-lec-card"');
  expect(html).not.toContain('data-testid="public-send-card"');
  expect(html).not.toContain('data-testid="bridge-card"');
  expect(html).not.toContain('data-testid="faucet-card"');
  expect(html).not.toMatch(/tut1[a-z0-9]/i);
  expect(html).not.toContain('tut…');
  expect(html).not.toContain('Public — not private');
  expect(html).not.toContain('Unshield');
  expect(html).not.toContain('Shield (t→z)');
  expect(html).not.toContain('LECT1');
  // Shielded-Only v3 surface present.
  expect(html).toContain('data-testid="home-screen"');
  expect(html).toContain('data-testid="balance-private"');
  expect(html).toContain('data-testid="balance-notes"');
  expect(html).toContain('data-testid="balance-legacy"');
  expect(html).toContain('data-testid="masp-assets-card"');
  if (lang === 'fa') {
    expect(html).toContain('LEC خصوصی');
    expect(html).toContain('میراث v1');
  } else {
    expect(html).toContain('Private LEC');
    expect(html).toContain('Legacy v1');
  }
}

describe('Phase 14D — Wallet UI is Shielded-Only (EN + FA RTL)', () => {
  it('Home: one unified Private LEC card + MASP v3 assets list, zero Public tile / tut… (EN + FA)', () => {
    const shielded = { synced: true, confirmedLem: 10n * LEC, pendingLem: 0n, confirmedCount: 1, pendingCount: 0 };
    for (const lang of ['en', 'fa'] as const) {
      const html = renderToStaticMarkup(<HomeScreen lang={lang} shielded={shielded} assets={[]} />);
      assertShieldedOnlySurface(html, lang);
      expect(html).toContain('dir="ltr"');
    }
  });

  it('Receive: primary zuot1… one-time address + zu21… static shielded address, zero tut… in EN + FA', () => {
    for (const lang of ['en', 'fa'] as const) {
      const html = renderToStaticMarkup(
        <ReceiveScreen
          lang={lang}
          shieldedOwnerPkHex={'ab'.repeat(32)}
          addresses={[]}
          activeIndex={0}
          onActiveIndex={noop}
          onNewAddress={noop}
          amountText=""
          onAmountText={noop}
          memoText=""
          onMemoText={noop}
          messageText=""
          onMessageText={noop}
          builtUri={null}
          onBuildUri={noop}
          uriError={null}
          oneTimeAddresses={[]}
          onNewOneTimeAddress={noop}
          oneTimeBusy={false}
          oneTimeMessage={null}
          networkId={0x54}
        />,
      );
      expect(html).toContain('data-testid="receive-onetime-card"');
      expect(html).toContain('data-testid="receive-static-address-block"');
      expect(html).toContain('data-testid="receive-shielded-card"');
      expect(html).not.toContain('data-testid="receive-public-card"');
      expect(html).not.toContain('data-testid="receive-public-address"');
      expect(html).not.toMatch(/tut1[a-z0-9]/i);
      expect(html).not.toContain('tut…');
      expect(html).not.toContain('Public — not private');
      expect(html).toContain('zuot1…');
      expect(html).toContain('zu2…');
    }
  });

  it('Send: single Shielded Transfer (LECS3 / MASP v3) card — hides sender, receiver, amount & asset type; no Bridge/Public forms', () => {
    for (const lang of ['en', 'fa'] as const) {
      const html = renderToStaticMarkup(
        <ShieldedSendCard lang={lang} flow={flow({ notes: [], spendableLem: 0n })} blocked={false} />,
      );
      expect(html).toContain('data-testid="shielded-send-section"');
      expect(html).toContain('LECS3');
      expect(html).toContain('MASP v3');
      expect(html).not.toContain('data-testid="public-send-card"');
      expect(html).not.toContain('data-testid="bridge-card"');
      expect(html).not.toContain('Unshield');
      expect(html).not.toContain('tut…');
      if (lang === 'fa') {
        expect(html).toContain('ارسال محرمانه (LECS3 / MASP v3)');
        expect(html).toContain('نوع دارایی پنهان است');
      } else {
        expect(html).toContain('Send Shielded (LECS3 / MASP v3)');
        expect(html).toContain('Sender, receiver, amount &amp; asset type stay hidden');
      }
    }
  });

  it('Shielded pool card exposes v3 / Shielded-Only stats + voucher faucet card (no public faucet button wired to /v1/faucet)', () => {
    for (const lang of ['en', 'fa'] as const) {
      const html = renderToStaticMarkup(
        <ShieldedPoolCard
          lang={lang}
          status={{
            ok: true,
            height: 40,
            shielded_circuit_version: 3,
            shielded_domain_id: 5_505_025,
            shielded_note_tree_size: 5,
            shielded_note_root: 'ab'.repeat(32),
            shielded_nullifier_count: 2,
            shielded_valid_anchor_count: 5,
            shielded_tx_count: 3,
            shielded_block_count: 2,
            shielded_last_height: 38,
            shielded_pending_count: 0,
            shielded_pending_includable: 0,
            shielded_pool_supply_lem: '1000000000',
            shielded_leaf_count: 5,
            masp_v3_enabled: true,
            shielded_only_active: true,
            shielded_only_height: 30,
            burned_public_supply_lem: '1000000000',
            masp_asset_count: 0,
            masp_tx_count: 3,
          }}
          statusError={null}
          params={null}
          paramsError={null}
          loading={false}
          blocked={false}
          onRefresh={noop}
          onSubmit={noop}
          submitBusy={false}
          submitState={{ phase: 'idle' }}
          onClearSubmitState={noop}
          flow={flow()}
        />,
      );
      expect(html).toContain('data-testid="shielded-masp-v3-enabled"');
      expect(html).toContain('data-testid="shielded-only-active"');
      expect(html).toContain('data-testid="shielded-pool-supply"');
      expect(html).toContain('data-testid="shielded-leaf-count"');
      expect(html).toContain('data-testid="shielded-burned-public-supply"');
      expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
      expect(html).not.toMatch(/tut1[a-z0-9]/i);
      expect(html).not.toContain('tut…');
    }
  });

  it('Tokens screen is the private MASP v3 token factory (LECMA1) — no public LECTK1/LECAMM1 swap forms', () => {
    for (const lang of ['en', 'fa'] as const) {
      const html = renderToStaticMarkup(
        <TokensScreen
          lang={lang}
          transport={null as never}
          liveNode={null}
          notes={[]}
          shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '22'.repeat(32) }}
          otAddresses={[]}
          creatorKeys={[]}
          onApplyNotes={async () => true}
          onSaveCreatorKey={async () => true}
          onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
          blocked={false}
          initialSubTab="create"
        />,
      );
      expect(html).toContain('data-testid="token-create-card"');
      expect(html).toContain('LECMA1');
      expect(html).not.toContain('LECTK1');
      expect(html).not.toContain('LECAMM1');
      expect(html).not.toContain('Swap');
      expect(html).not.toContain('tut…');
    }
  });

  it('Wallet App nav has NO Bridge / Public tab and renders zero tut… copy after creating a wallet', async () => {
    const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
    const wasm: LecWasm = await initWasmFromBytes(new Uint8Array(bytes));
    hoisted.loadWasm = async () => wasm;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/shielded/leaves')) {
        return new Response(
          JSON.stringify({
            ok: true,
            leaf_index_start: 0,
            leaf_index_end: -1,
            count: 0,
            total: 0,
            note_tree_size: 0,
            note_root: 'ab'.repeat(32),
            empty_roots_bn254: [],
            leaves: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/v1/shielded/v3/params')) {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url.includes('/v1/shielded/status')) {
        return new Response(
          JSON.stringify({ ok: true, height: 1, masp_v3_enabled: true, shielded_only_active: true, shielded_only_height: 1, shielded_note_tree_size: 0, shielded_note_root: 'ab'.repeat(32) }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/v1/status')) {
        return new Response(
          JSON.stringify({ ok: true, height: 1, finalized_height: 1, epoch: 0, qc_phase: 'ok', load: 'ok', genesis_hash: 'aa'.repeat(32) }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ ok: true, blocks: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const c = mount(<WalletApp />);
    await vi.waitFor(() => expect((c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled).toBe(false), { timeout: 5000 });
    act(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement).click());
    await vi.waitFor(() => expect(c.querySelector('[data-testid="shielded-owner-pk"]')).not.toBeNull(), { timeout: 5000 });
    // Phase 14F (F-W-1): the sidebar account chip (data-testid="account-address") is the MASP v3
    // static `zu21…` shielded address — NEVER the legacy Halo2 `zut1…` address (Send rejects it).
    await vi.waitFor(() => expect(c.querySelector('[data-testid="account-address"]')).not.toBeNull(), { timeout: 5000 });
    const accountAddress = c.querySelector('[data-testid="account-address"] bdi')?.getAttribute('title') ?? '';
    expect(accountAddress).toMatch(/^zu21[a-z0-9]{20,}$/);
    expect(accountAddress).not.toMatch(/^zut1/);
    expect(accountAddress).not.toContain('zut1');
    expect(c.querySelector('[data-testid="account-address-copy"]')).not.toBeNull();
    const navText = [...c.querySelectorAll('nav button, nav a, [role="tab"], [data-testid^="nav-"]')].map((n) => n.textContent ?? '').join(' | ');
    expect(navText).not.toMatch(/Bridge/i);
    expect(navText).not.toMatch(/Public/i);
    expect(navText).not.toMatch(/پل/);
    expect(c.textContent ?? '').not.toMatch(/tut1[a-z0-9]/i);
    expect(c.textContent ?? '').not.toContain('tut…');
    expect(c.querySelector('[data-testid="balance-public"]')).toBeNull();
    expect(c.querySelector('[data-testid="balance-private"]')).not.toBeNull();
    void wasm;
    void bytes;
  });
});

describe('Phase 14F (F-W-1) — sidebar account chip is a v2 shielded address (zuot1…/zu21…), never legacy zut1…', () => {
  // Golden wave9b-shielded-v2 vectors (canonical little-endian Fr / 11-byte diversifier).
  const OWNER = '94771768cd5542ab6bf691c59b0ad87293cbec2444863c9bc1932b9a9bf58f18';
  const D_HEX = '0102030405060708090a0b';
  const PK_D = '12220cd312173ed973ffa6a5dcd4d70e347eac6e0594f670422bb6f1e7cc8526';
  const STATIC_ADDR = encodeStaticShieldedAddress({ ownerPkHex: OWNER, networkId: 0x54 });
  const ONETIME_ADDR = encodeOneTimeShieldedAddress({ dHex: D_HEX, pkDHex: PK_D, networkId: 0x54 });

  it('sidebar address prefers the active one-time zuot1…, falls back to static zu21… — never zut1…', () => {
    expect(STATIC_ADDR.startsWith('zu21')).toBe(true);
    expect(ONETIME_ADDR.startsWith('zuot1')).toBe(true);
    const onlyStatic = sidebarShieldedAddressOf({ otAddresses: [], ownerPkHex: OWNER, networkId: 0x54 });
    expect(onlyStatic).toBe(STATIC_ADDR);
    expect(onlyStatic).not.toMatch(/^zut1/);
    const withOt = sidebarShieldedAddressOf({
      otAddresses: [{ index: 0, d_hex: D_HEX, owner_pk_hex: PK_D, status: 'fresh', created_at: 1 }],
      ownerPkHex: OWNER,
      networkId: 0x54,
    });
    expect(withOt).toBe(ONETIME_ADDR);
    expect(withOt).not.toMatch(/^zut1/);
    // No shielded identity yet ⇒ empty (chip shows "No account yet") — never a legacy address.
    expect(sidebarShieldedAddressOf({ otAddresses: [], ownerPkHex: null, networkId: 0x54 })).toBe('');
  });

  it('Send recipient gate accepts zu21… static and zuot1… one-time, rejects legacy zut1…', () => {
    const legacyZut1 = `zut1${'q'.repeat(40)}`;
    for (const [addr, ok] of [[STATIC_ADDR, true], [ONETIME_ADDR, true], [legacyZut1, false]] as const) {
      const html = renderToStaticMarkup(
        <ShieldedSendCard lang="en" blocked={false} flow={flow({ recipient: addr, notes: [], spendableLem: 0n })} />,
      );
      if (ok) {
        expect(html, addr).not.toContain('data-testid="shielded-send-recipient-error"');
      } else {
        expect(html, addr).toContain('data-testid="shielded-send-recipient-error"');
      }
    }
  });
});

describe('Phase 14D — proxy 410 E-1116 on deprecated routes & 413 before body/magic on v3 media', () => {
  const json = (payload: unknown, status = 200) =>
    new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });
  const headers = (ct: string) => ({ 'content-type': ct, origin: WALLET_ORIGIN });

  it('answers 410 E-1116 SHIELDED_ONLY_CHAIN for deprecated GET/POST routes and submit media', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called += 1;
      return json({});
    }) as typeof fetch;
    const cases: Array<[string, RequestInit]> = [
      ['/v1/public/account?address=tut1qqq', {}],
      ['/v1/faucet/balance', {}],
      ['/v1/tokens?limit=10', {}],
      ['/v1/pools', {}],
      ['/v1/faucet', { method: 'POST', headers: headers('application/json'), body: '{}' }],
    ];
    for (const ct of ['application/lect1', 'application/lecshield1', 'application/lecunshield1', 'application/lecunshield2', 'application/lectk1', 'application/lecamm1']) {
      cases.push(['/v1/submit', { method: 'POST', headers: headers(ct), body: new Uint8Array(8) }]);
    }
    for (const [path, init] of cases) {
      const res = await handleProxy(new Request(`${WALLET_ORIGIN}${path}`, init), { fetchImpl });
      expect(res.status, path).toBe(410);
      const body = (await res.json()) as { error: { lec_code: string; message: string } };
      expect(body.error.lec_code).toBe('E-1116');
      expect(body.error.message).toContain('SHIELDED_ONLY_CHAIN');
    }
    expect(called).toBe(0);
  });

  it('returns 413 BEFORE reading the body / magic check for oversized lecs3 / lecm3 / lecma1 (declared and streamed)', async () => {
    let called = 0;
    const fetchImpl = (async () => {
      called += 1;
      return json({ ok: true });
    }) as typeof fetch;
    // Declared Content-Length over cap → 413 even though the body has NO valid magic at all.
    for (const [ct, cap] of [['application/lecs3', 512], ['application/lecm3', 512], ['application/lecma1', 4096]] as const) {
      const huge = new Uint8Array(cap + 1); // all zeros — would be a magic mismatch if read
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: headers(ct), body: huge }),
        { fetchImpl },
      );
      expect(res.status, ct).toBe(413);
      const body = (await res.json()) as { error: { lec_code: string; message: string } };
      expect(body.error.lec_code).toBe('E-1106');
      // The 413 error is about the size (never MEDIA_MAGIC_MISMATCH) — body/magic were never inspected.
      expect(body.error.message).not.toContain('MAGIC');
    }
    // Streamed body with NO Content-Length: the cap trips mid-stream before magic validation.
    for (const [ct, cap] of [['application/lecs3', 512], ['application/lecm3', 512], ['application/lecma1', 4096]] as const) {
      let pulled = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          pulled += 1;
          controller.enqueue(new Uint8Array(128)); // zeros, not magic
          if (pulled > 100) controller.close();
        },
      });
      const req = new Request(`${WALLET_ORIGIN}/v1/submit`, {
        method: 'POST',
        headers: headers(ct),
        body: stream,
        // @ts-expect-error duplex is required by undici for streamed bodies
        duplex: 'half',
      });
      const res = await handleProxy(req, { fetchImpl });
      expect(res.status, `stream ${ct}`).toBe(413);
      const body = (await res.json()) as { error: { lec_code: string; message: string } };
      expect(body.error.lec_code).toBe('E-1106');
      expect(body.error.message).not.toContain('MAGIC');
      expect(pulled).toBeLessThan(100); // reading stopped at the cap — never consumed the whole stream
    }
    expect(called).toBe(0);
  });

  it('accepts exact-size lecs3/lecm3/lecma1 with matching magic and rejects mismatched magic 400 before any upstream call', async () => {
    const seen: string[] = [];
    const fetchImpl = (async (_i: RequestInfo | URL, init?: RequestInit) => {
      seen.push(String((init?.headers as Record<string, string>)['Content-Type'] ?? ''));
      return json({ ok: true, txid: 'ab' });
    }) as typeof fetch;
    const lecs3 = (() => {
      const b = new Uint8Array(420);
      b.set([0x4c, 0x45, 0x43, 0x53, 0x33], 0);
      b[5] = 1;
      b[6] = 2;
      b[416] = 420 & 0xff;
      b[417] = 420 >> 8;
      return b;
    })();
    const lecm3 = (() => {
      const b = new Uint8Array(388);
      b.set([0x4c, 0x45, 0x43, 0x4d, 0x33], 0);
      b[5] = 1;
      b[6] = 2;
      b[384] = 388 & 0xff;
      b[385] = 388 >> 8;
      return b;
    })();
    const lecma1 = (() => {
      const b = new Uint8Array(158);
      b.set([0x4c, 0x45, 0x43, 0x4d, 0x41, 0x31], 0);
      b[6] = 1;
      b[7] = 1; // CREATE_ASSET
      b[8] = 0;
      b[154] = 158;
      return b;
    })();
    for (const [ct, body] of [['application/lecs3', lecs3], ['application/lecm3', lecm3], ['application/lecma1', lecma1]] as const) {
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: headers(ct), body }),
        { fetchImpl },
      );
      expect(res.status, ct).toBe(200);
    }
    expect(seen).toEqual(['application/lecs3', 'application/lecm3', 'application/lecma1']);
    // Same bytes under the wrong Content-Type ⇒ 400 MEDIA_MAGIC_MISMATCH, never forwarded.
    for (const [ct, body] of [['application/lecs3', lecm3], ['application/lecm3', lecs3], ['application/lecma1', lecs3]] as const) {
      const res = await handleProxy(
        new Request(`${WALLET_ORIGIN}/v1/submit`, { method: 'POST', headers: headers(ct), body }),
        { fetchImpl },
      );
      expect(res.status, `mismatch ${ct}`).toBe(400);
    }
    expect(seen).toHaveLength(3);
  });
});

describe('Phase 14D — auto-sync accepts the new MASP v3 leaf sources (no E-0403)', () => {
  it('registers coinbase_shielded, masp_tx, swap_lp and mint_v3 as known sources', () => {
    for (const src of ['coinbase_shielded', 'masp_tx', 'swap_lp', 'mint_v3']) {
      expect(SHIELDED_LEAF_SOURCES_V3 as readonly string[]).toContain(src);
      expect(isKnownShieldedLeafSource(src)).toBe(true);
    }
    expect(isKnownShieldedLeafSource('mint')).toBe(true);
    expect(isKnownShieldedLeafSource('shield')).toBe(true);
    expect(isKnownShieldedLeafSource(null)).toBe(false);
    expect(isKnownShieldedLeafSource('something_else')).toBe(false);
  });

  it('wallet App syncs leaves with the new sources without surfacing E-0403', async () => {
    const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
    const realWasm = await initWasmFromBytes(new Uint8Array(bytes));
    hoisted.loadWasm = async () => realWasm;
    const cm = '11'.repeat(32);
    const root = 'ab'.repeat(32);
    let leavesCalls = 0;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/v1/shielded/leaves')) {
        leavesCalls += 1;
        const from = Number(new URL(url, WALLET_ORIGIN).searchParams.get('from') ?? '0');
        const all = [
          { leaf_index: 0, cm_hex: cm, height: 5, source: 'coinbase_shielded' },
          { leaf_index: 1, cm_hex: '22'.repeat(32), height: 6, source: 'masp_tx' },
          { leaf_index: 2, cm_hex: '33'.repeat(32), height: 7, source: 'swap_lp' },
          { leaf_index: 3, cm_hex: '44'.repeat(32), height: 8, source: 'mint_v3' },
        ];
        const page = all.slice(from, from + 2);
        return new Response(
          JSON.stringify({
            ok: true,
            leaf_index_start: from,
            leaf_index_end: from + page.length - 1,
            count: page.length,
            total: all.length,
            note_tree_size: all.length,
            note_root: root,
            empty_roots_bn254: [],
            leaves: page,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/v1/shielded/v3/params')) return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      if (url.includes('/v1/shielded/status')) {
        return new Response(
          JSON.stringify({
            ok: true,
            height: 10,
            shielded_circuit_version: 3,
            shielded_domain_id: 5_505_025,
            shielded_note_tree_size: 4,
            shielded_note_root: root,
            shielded_nullifier_count: 0,
            shielded_valid_anchor_count: 4,
            shielded_tx_count: 0,
            shielded_block_count: 0,
            shielded_last_height: 9,
            shielded_pending_count: 0,
            shielded_pending_includable: 0,
            shielded_pool_supply_lem: '1000000000',
            shielded_leaf_count: 4,
            masp_v3_enabled: true,
            shielded_only_active: true,
            shielded_only_height: 1,
            burned_public_supply_lem: '0',
            masp_asset_count: 0,
            masp_tx_count: 0,
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/v1/status')) {
        return new Response(
          JSON.stringify({ ok: true, height: 10, finalized_height: 10, epoch: 0, qc_phase: 'ok', load: 'ok', genesis_hash: 'aa'.repeat(32), masp_v3_enabled: true, shielded_only_active: true, shielded_only_height: 1 }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      if (url.includes('/v1/shielded/params')) {
        return new Response(JSON.stringify({ ok: true, shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)', shielded_wire_magic: 'LECS1', shielded_wire_version: 1, shielded_bundle_kinds: [2, 8], vk2_shielded_sha256: '7f'.repeat(32), vk8_shielded_sha256: 'f5'.repeat(32), empty_root_bn254: root }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true, blocks: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const c = mount(<WalletApp />);
    await vi.waitFor(() => expect((c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled).toBe(false), { timeout: 5000 });
    act(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement).click());
    await vi.waitFor(() => expect(c.querySelector('[data-testid="shielded-owner-pk"]')).not.toBeNull(), { timeout: 5000 });
    // Trigger a leaf sync and let it settle.
    await vi.waitFor(() => expect(c.querySelector('[data-testid="shielded-sync-button"]')).not.toBeNull(), { timeout: 5000 });
    act(() => (c.querySelector('[data-testid="shielded-sync-button"]') as HTMLButtonElement).click());
    await new Promise((r) => setTimeout(r, 300));
    // The paged leaf sync consumed every new MASP v3 source and the Home surface never shows E-0403/E-0404
    // (the closed legacy Halo2 drawer is a debugging surface only).
    expect(leavesCalls).toBeGreaterThanOrEqual(2); // pages: from=0 (2 rows) then from=2 (2 rows)
    const home = c.querySelector('[data-testid="home-screen"]')?.textContent ?? '';
    expect(home).not.toContain('E-0403');
    expect(home).not.toContain('E-0404');
    expect(c.querySelector('[data-testid="shielded-leaf-count"]')).not.toBeNull();
    void realWasm;
  });
});
