/**
 * Phase 9 Wave 2B — Explorer `Shielded Pool Turnstile` card + honest projection label +
 * block-detail `SHIELD` badge. Covers OK · conserved and TURNSTILE VIOLATION states,
 * EN + FA RTL, fail-closed empty state, and the read-only explorer proxy (`POST → 405`).
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ShieldedStatusResponse, ValuePools } from '@lec/core';
import { ShieldedPanel, TurnstileCard } from '../src/cloud';
import { BlockDetailCard, ValuePoolsCard } from '../src/screens';
import { handleProxy } from '../functions/v1/[[path]]';

const noop = () => {};

const statusOk: ShieldedStatusResponse = {
  ok: true,
  height: 12,
  shield_tx_count: 1,
  masp_v3_enabled: true,
  shielded_only_active: true,
  masp_tx_count: 2,
  masp_asset_count: 1,
  burned_public_supply_lem: '9000000000',
  public_to_shielded_count: 1,
  shield_pending_count: 0,
  shield_last_height: 12,
  total_shielded_in_lem: '420000000',
  shielded_faucet_minted_lem: '3000000000',
  total_unshielded_out_lem: '0',
  shielded_pool_supply_lem: '3420000000',
  shielded_pool_balance_lem: '3420000000',
  turnstile_ok: true,
  turnstile_violation: false,
  turnstile_root_v1: 'ab'.repeat(32),
};

const pools: ValuePools = {
  snapshot: { height: 12, hash: 'aa'.repeat(32) },
  transparent_supply: '3500000000',
  shielded_pool_supply: '0',
  lockbox_supply: '1500000000',
  total_supply: '5000000000',
  cumulative_issuance: '5000000000',
  cumulative_fees: '0',
  turnstile_root: '00'.repeat(32),
  value_pools_root: 'cc'.repeat(32),
  public_utxo_supply_lem: 8580000000,
  testnet_faucet_minted_lem: 9000000000,
  public_tx_count: 9,
  public_utxo_count: 4,
  projection_note: 'transparent_supply/shielded_pool_supply/lockbox_supply/cumulative_issuance are a height-schedule projection, not a UTXO ledger',
  shielded_pool_supply_lem: '3420000000',
  shielded_mint_count: 3,
  shield_tx_count: 1,
  public_to_shielded_count: 1,
  shielded_faucet_minted_lem: '3000000000',
  total_shielded_in_lem: '420000000',
  total_unshielded_out_lem: '0',
  shielded_pool_balance_lem: '3420000000',
  tracked_issuance_lem: '12000000000',
  public_plus_shielded_lem: '12000000000',
  turnstile_ok: true,
  turnstile_violation: false,
  turnstile_root_v1: 'ab'.repeat(32),
  value_pools_v2_active: true,
  value_pools_root_v2: 'dd'.repeat(32),
  height: 12,
  epoch: 1,
};

describe('Phase 9 Wave 2B — Explorer TurnstileCard: OK · conserved (green)', () => {
  it('shows Total Shielded In, Faucet Shielded Minted, Total Unshielded Out, Current Pool Balance and Public → Shielded Txs', () => {
    const html = renderToStaticMarkup(<TurnstileCard status={statusOk} pools={pools} lang="en" onRetry={noop} />);
    expect(html).toContain('data-testid="turnstile-panel"');
    expect(html).toContain('Shielded Pool Turnstile');
    const tile = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 500) ?? '';
    // Total Shielded In (t→z) = 4.2 LEC
    expect(tile('turnstile-in')).toContain('Total Shielded In (t→z)');
    expect(tile('turnstile-in')).toContain('4.2 LEC');
    // Faucet Shielded Minted = 30 LEC
    expect(tile('turnstile-faucet-minted')).toContain('Faucet Shielded Minted');
    expect(tile('turnstile-faucet-minted')).toContain('30 LEC');
    // Total Unshielded Out (z→t) = 0 LEC (a real zero, not a fake)
    expect(tile('turnstile-out')).toContain('Total Unshielded Out (z→t)');
    expect(tile('turnstile-out')).toContain('0 LEC');
    // Current Pool Balance = 34.2 LEC
    expect(tile('turnstile-balance')).toContain('Current Pool Balance (in − out)');
    expect(tile('turnstile-balance')).toContain('34.2 LEC');
    // Public → Shielded Txs = 1
    expect(tile('turnstile-shield-count')).toContain('Public → Shielded Txs');
    expect(tile('turnstile-shield-count')).toContain('1');
    // Status badge: green OK · conserved; no violation alert.
    expect(html).toContain('data-testid="turnstile-status"');
    const afterStatus = html.split('data-testid="turnstile-status"')[1]?.slice(0, 300) ?? '';
    expect(afterStatus).toContain('text-success');
    expect(html).toContain('OK · conserved');
    expect(html).not.toContain('TURNSTILE VIOLATION');
    expect(html).not.toContain('data-testid="turnstile-violation"');
    // Formula line + turnstile_root_v1 present; no /v1/tx/.
    expect(html).toContain('data-testid="turnstile-formula"');
    expect(html).toContain('data-testid="turnstile-root-v1"');
    expect(html).not.toContain('/v1/tx/');
  });

  it('falls back to /v1/value-pools fields when the status response is absent', () => {
    const html = renderToStaticMarkup(<TurnstileCard status={null} pools={pools} lang="en" />);
    expect(html).toContain('4.2 LEC');
    expect(html).toContain('30 LEC');
    expect(html).toContain('34.2 LEC');
    expect(html).toContain('OK · conserved');
  });

  it('renders the Persian RTL copy (honest counters + formula)', () => {
    const html = renderToStaticMarkup(<TurnstileCard status={statusOk} pools={pools} lang="fa" />);
    expect(html).toContain('گردش ارزش استخر محرمانه');
    expect(html).toContain('کل ورودی Shield (t→z)');
    expect(html).toContain('کل خروجی Unshield (z→t)');
    expect(html).toContain('موجودی فعلی استخر');
    expect(html).toContain('OK · محفوظ');
    expect(html).toContain('4.2 LEC');
  });
});

describe('Phase 9 Wave 2B — Explorer TurnstileCard: TURNSTILE VIOLATION (red)', () => {
  it('shows a red TURNSTILE VIOLATION alert when turnstile_violation === true', () => {
    const bad: ShieldedStatusResponse = { ...statusOk, turnstile_violation: true, turnstile_ok: false };
    const html = renderToStaticMarkup(<TurnstileCard status={bad} pools={null} lang="en" />);
    expect(html).toContain('data-testid="turnstile-violation"');
    expect(html).toContain('TURNSTILE VIOLATION');
    expect(html).toContain('Do not trust this chain');
    expect(html).not.toContain('OK · conserved');
    const afterStatus = html.split('data-testid="turnstile-status"')[1]?.slice(0, 300) ?? '';
    expect(afterStatus).toContain('text-danger');
  });

  it('also flags a violation when turnstile_ok === false (not conserved) or the pool balance is negative', () => {
    const notConserved: ShieldedStatusResponse = { ...statusOk, turnstile_ok: false, turnstile_violation: false };
    const html1 = renderToStaticMarkup(<TurnstileCard status={notConserved} pools={null} lang="en" />);
    expect(html1).toContain('data-testid="turnstile-violation"');
    expect(html1).toContain('TURNSTILE VIOLATION');
    expect(html1).not.toContain('OK · conserved');

    const negativePool: ShieldedStatusResponse = {
      ...statusOk,
      shielded_pool_supply_lem: '-500000000',
      turnstile_ok: true,
      turnstile_violation: false,
    };
    const html2 = renderToStaticMarkup(<TurnstileCard status={negativePool} pools={null} lang="en" />);
    expect(html2).toContain('data-testid="turnstile-violation"');
    expect(html2).toContain('TURNSTILE VIOLATION');
    expect(html2).toContain('-5 LEC');
    expect(html2).not.toContain('OK · conserved');
  });

  it('fails closed when neither status nor value-pools are available (no invented numbers)', () => {
    const html = renderToStaticMarkup(<TurnstileCard status={null} pools={null} errorCode="E-0404" lang="en" onRetry={noop} />);
    expect(html).toContain('data-testid="turnstile-fail-closed"');
    expect(html).not.toContain('data-testid="turnstile-values"');
    expect(html).not.toMatch(/0 LEC/);
  });

  it('shows — (never a fake 0) for fields an older node does not report', () => {
    const legacy: ShieldedStatusResponse = { ok: true, height: 3 };
    const html = renderToStaticMarkup(<TurnstileCard status={legacy} pools={null} lang="en" />);
    expect(html).toContain('data-testid="turnstile-in"');
    expect(html).not.toContain('OK · conserved');
    expect(html).toContain('E-0404');
    expect(html).not.toMatch(/0 LEC/);
  });
});

describe('Phase 9 Wave 2B — Explorer ShieldedPanel new Shield counters', () => {
  it('renders total_shielded_in_lem / public_to_shielded_count / shield_pending_count / shield_last_height tiles', () => {
    const html = renderToStaticMarkup(
      <ShieldedPanel status={statusOk} statusError={null} params={{ ok: true }} paramsError={null} lang="en" onRetry={noop} />,
    );
    const tile = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 400) ?? '';
    expect(tile('shielded-total-in')).toContain('shielded_pool_supply_lem');
    expect(tile('shielded-total-in')).toContain('4.2 LEC');
    expect(tile('shielded-masp-v3-enabled')).toContain('masp_v3_enabled');
    expect(tile('shielded-masp-v3-enabled')).toContain('true');
    expect(tile('shielded-only-active')).toContain('shielded_only_active');
    expect(tile('shielded-masp-tx-count')).toContain('masp_tx_count');
  });
});

describe('Phase 9 Wave 2B — Explorer ValuePoolsCard: honest issuance schedule projection label', () => {
  it('labels the old 35 + 0 + 15 = 50 LEC schedule projection as distinct from live faucet/bridge sums', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={pools} status="ok" errorCode={null} provenance="state" lang="en" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="projection-label"');
    expect(html).toContain('Issuance schedule projection (distinct from live faucet/bridge sums)');
    // The projection rows themselves stay under their existing test ids (35 + 0 + 15 = 50 LEC).
    expect(html.split('data-testid="pool-transparent"')[1]?.slice(0, 400)).toContain('>35<');
    expect(html.split('data-testid="pool-shielded"')[1]?.slice(0, 400)).toContain('>0<');
    expect(html.split('data-testid="pool-lockbox"')[1]?.slice(0, 400)).toContain('>15<');
    expect(html.split('data-testid="pool-total"')[1]?.slice(0, 400)).toContain('>50<');
    // The real on-chain public sums block stays separate.
    expect(html).toContain('data-testid="public-onchain-pools"');
    expect(html).not.toContain('/v1/tx/');
  });

  it('renders the Persian projection label in RTL', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={pools} status="ok" errorCode={null} provenance="state" lang="fa" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="projection-label"');
    expect(html).toContain('پیش‌بینی جدول صدور (جدا از جمع‌های زندهٔ فاست/بریج)');
  });
});

describe('Phase 9 Wave 2B — Explorer /block/:height SHIELD badge (no private tx/key link)', () => {
  it('shows the SHIELD badge + count when shield_tx_count > 0 and labels the kind=3 row "shield" with net value', () => {
    const block = {
      height: 12,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      note_root: 'cc'.repeat(32),
      note_tree_size: 4,
      shielded_bundle_count: 0,
      shielded_leaf_count: 1,
      shield_tx_count: 1,
      txs: [
        {
          txid: '99'.repeat(32),
          kind: 'public',
          public: {
            type: 'shield',
            in_count: 1,
            out_count: 1,
            inputs: [{ txid: '88'.repeat(32), vout: 0 }],
            outputs: [{ value_lem: 580_000_000, account_id: '11'.repeat(20) }],
            shield_value_lem: 420_000_000,
            cm_out: 'cd'.repeat(32),
          },
        },
      ],
    };
    const html = renderToStaticMarkup(<BlockDetailCard height={12} block={block} lang="en" errorCode={null} onFetchHeader={noop} />);
    expect(html).toContain('data-testid="block-shield-row"');
    expect(html).toContain('data-testid="block-shield-badge"');
    expect(html).toContain('SHIELD');
    expect(html).toContain('data-testid="block-shield-count"');
    const kind = [...html.matchAll(/data-testid="block-public-tx-kind"[^>]*>([^<]+)</g)].map((m) => m[1]);
    expect(kind).toEqual(['shield']);
    expect(html).toContain('net shielded');
    expect(html).toContain('4.2 LEC');
    // No tx lookup link anywhere (text-only txid) and no private key material.
    expect(html).not.toContain('/v1/tx/');
    expect(html).not.toMatch(/href="[^"]*tx/);
  });

  it('omits the SHIELD badge when shield_tx_count is 0/absent', () => {
    const block = {
      height: 10,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      shield_tx_count: 0,
      txs: [],
    };
    const html = renderToStaticMarkup(<BlockDetailCard height={10} block={block} lang="en" errorCode={null} onFetchHeader={noop} />);
    expect(html).not.toContain('data-testid="block-shield-badge"');
  });

  it('renders the SHIELD badge copy in Persian RTL', () => {
    const block = {
      height: 12,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      shield_tx_count: 2,
      txs: [],
    };
    const html = renderToStaticMarkup(<BlockDetailCard height={12} block={block} lang="fa" errorCode={null} onFetchHeader={noop} />);
    expect(html).toContain('data-testid="block-shield-badge"');
    expect(html).toContain('SHIELD');
    expect(html).toContain('ورودی تاریخی Shield (t→z) پیش از کات‌اور در این بلاک');
  });
});

describe('Phase 9 Wave 2B — Explorer proxy keeps POST /v1/submit rejected 405 (read-only)', () => {
  it('rejects POST /v1/submit with application/lecshield1 405 before any upstream call', async () => {
    let called = false;
    const fetchImpl = (async () => {
      called = true;
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const res = await handleProxy(
      new Request('https://lemonz-explorer-6zt.pages.dev/v1/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/lecshield1', origin: 'https://lemonz-explorer-6zt.pages.dev' },
        body: new Uint8Array(225),
      }),
      { fetchImpl },
    );
    expect(res.status).toBe(405);
    expect(called).toBe(false);
    expect(res.headers.get('cache-control')).toBe('no-store');
  });
});
