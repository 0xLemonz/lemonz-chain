import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ShieldedParamsResponse, ShieldedStatusResponse } from '@lec/core';
import { ShieldedPanel } from '../src/cloud';
import {
  ALLOWED_SHIELDED_GET_PATHS,
  LIVE_INDEXER_BASE,
  SHIELDED_LEAVES_MAX_LIMIT,
  handleProxy,
  validateShieldedLeavesQuery,
} from '../functions/v1/[[path]]';

const EXPLORER_ORIGIN = 'https://lemonz-explorer-6zt.pages.dev';
const jsonUpstream = (payload: unknown, status = 200) =>
  new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } });

const params: ShieldedParamsResponse = {
  ok: true,
  shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
};

describe('Phase 8B Wave 7C-4 — Explorer proxy: GET /v1/shielded/leaves (read-only, bounded query)', () => {
  it('allowlists leaves and forwards only bounded from/limit to the pinned live edge (no-store)', async () => {
    expect(ALLOWED_SHIELDED_GET_PATHS).toContain('/v1/shielded/leaves');
    expect(SHIELDED_LEAVES_MAX_LIMIT).toBe(512);
    let seenUrl = '';
    const fetchImpl = (async (input: RequestInfo | URL) => {
      seenUrl = String(input);
      return jsonUpstream({ ok: true, leaves: [], note_root: 'ab'.repeat(32), note_tree_size: 0, total: 0, leaf_index_start: 0, leaf_index_end: -1, count: 0 });
    }) as typeof fetch;
    const res = await handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/shielded/leaves?from=0&limit=256`), { fetchImpl });
    expect(res.status).toBe(200);
    expect(seenUrl).toBe(`${LIVE_INDEXER_BASE}/v1/shielded/leaves?from=0&limit=256`);
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('x-robots-tag')).toBe('noindex, nofollow');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('rejects out-of-contract queries 400 E-0903 and keeps POST rejected 405', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return jsonUpstream({});
    }) as typeof fetch;
    for (const q of ['?foo=1', '?limit=513', '?limit=0', '?from=abc', '?from=1&from=2']) {
      const res = await handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/shielded/leaves${q}`), { fetchImpl });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: { lec_code: string } }).error.lec_code).toBe('E-0903');
    }
    expect(validateShieldedLeavesQuery(new URL('https://x.test/v1/shielded/leaves?from=0&limit=512'))).toBeNull();
    expect(called).toBe(false);
    // POST stays rejected 405 on the read-only explorer proxy (no mint/submit from explorer).
    for (const path of ['/v1/faucet/shielded', '/v1/shielded/leaves', '/v1/submit']) {
      const res = await handleProxy(
        new Request(`${EXPLORER_ORIGIN}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: EXPLORER_ORIGIN }, body: JSON.stringify({ cm_hex: '01' + '00'.repeat(31) }) }),
        { fetchImpl },
      );
      expect(res.status).toBe(405);
    }
    expect(called).toBe(false);
    // status/params still refuse any query string.
    const st = await handleProxy(new Request(`${EXPLORER_ORIGIN}/v1/shielded/status?x=1`), { fetchImpl });
    expect(st.status).toBe(400);
  });
});

describe('Phase 8B Wave 7C-4 — Explorer ShieldedPanel: live supply (LEC) + mint counters', () => {
  const status: ShieldedStatusResponse = {
    ok: true,
    height: 9,
    shielded_note_tree_size: 3,
    shielded_note_root: 'cd'.repeat(32),
    shielded_tx_count: 1,
    shielded_block_count: 1,
    shielded_pending_count: 0,
    shielded_pending_includable: 0,
    shielded_nullifier_count: 0,
    shielded_valid_anchor_count: 3,
    shielded_circuit_version: 1,
    shielded_domain_id: 5_505_025,
    shielded_last_height: 9,
    shielded_pool_supply_lem: '3000000000',
    shielded_mint_count: 3,
    shielded_pending_mint_count: 2,
    shielded_leaf_count: 5,
  };
  const base = { status, statusError: null, params, paramsError: null, lang: 'en' as const, onRetry: () => {} };

  it('shows shielded_pool_supply_lem formatted in LEC and the mint / pending-mint / leaf counters', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} />);
    const after = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 600) ?? '';
    expect(after('shielded-pool-supply')).toContain('>30 LEC<');
    expect(after('shielded-mint-count')).toContain('>3<');
    expect(after('shielded-pending-mint-count')).toContain('>2<');
    expect(after('shielded-leaf-count')).toContain('>5<');
    // Still honest: badges remain, no /v1/tx/.
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('MASP v3 — amount &amp; asset hidden');
    expect(html).not.toContain('/v1/tx/');
  });

  it('never invents supply/mint numbers: a legacy node response shows — (E-code) instead of zeros', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} status={{ ok: true, height: 1 }} />);
    const after = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 400) ?? '';
    for (const id of ['shielded-pool-supply', 'shielded-mint-count', 'shielded-pending-mint-count', 'shielded-leaf-count']) {
      expect(after(id)).toContain('—');
      expect(after(id)).not.toContain('>0<');
    }
  });

  it('renders the new tiles in Persian RTL', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} lang="fa" />);
    expect(html).toContain('data-testid="shielded-pool-supply"');
    expect(html).toContain('30 LEC');
    expect(html).toContain('استخر محرمانه');
  });
});
