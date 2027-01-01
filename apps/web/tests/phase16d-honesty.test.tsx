/**
 * Phase 16D — Web honesty / cleanup regression tests:
 *  - MASP-inclusive `total_shielded_lec_lem` supply display (fallback `shielded_pool_supply_lem`),
 *  - wallet faucet 429/503 real cooldown (Retry-After / retry_after_sec) + "Your existing notes are safe",
 *  - accurate per-IP + daily testnet faucet wording,
 *  - dead legacy Bridge/Unshield types removed from wallet App.tsx while legacy v1/v2 upgrade stays.
 */
import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { renderToStaticMarkup } from 'react-dom/server';
import { IndexerClient, IndexerError, shieldedLecPoolTotal, type ShieldedStatusResponse } from '@lec/core';
import { ShieldedPanel, TurnstileCard } from '../apps/explorer/src/cloud';
import {
  ShieldedPoolCard,
  ShieldedVoucherFaucetCard,
  formatRetryCooldown,
} from '../apps/wallet-pwa/src/screens';

const noop = () => {};

const baseStatus: ShieldedStatusResponse = {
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
  shielded_pool_supply_lem: '3420000000',
  shielded_leaf_count: 5,
  masp_v3_enabled: true,
  shielded_only_active: true,
  shielded_only_height: 30,
  burned_public_supply_lem: '9000000000',
  masp_asset_count: 1,
  masp_tx_count: 2,
};

describe('Phase 16D — honest shielded pool supply display (total_shielded_lec_lem → fallback)', () => {
  it('helper prefers total_shielded_lec_lem and falls back to shielded_pool_supply_lem (never invents)', () => {
    expect(shieldedLecPoolTotal({ total_shielded_lec_lem: '5000000000', shielded_pool_supply_lem: '3420000000' })).toBe('5000000000');
    expect(shieldedLecPoolTotal({ shielded_pool_supply_lem: '3420000000' })).toBe('3420000000');
    expect(shieldedLecPoolTotal({ total_shielded_lec_lem: 'bad', shielded_pool_supply_lem: '3420000000' })).toBe('3420000000');
    expect(shieldedLecPoolTotal(null)).toBeUndefined();
    expect(shieldedLecPoolTotal({})).toBeUndefined();
  });

  it('Explorer ShieldedPanel shows total_shielded_lec_lem when present and falls back honestly', () => {
    const withTotal = renderToStaticMarkup(
      <ShieldedPanel
        status={{ ...baseStatus, total_shielded_lec_lem: '5000000000' }}
        statusError={null}
        params={{ ok: true }}
        paramsError={null}
        lang="en"
        onRetry={noop}
      />,
    );
    const supplyTile = withTotal.split('data-testid="shielded-pool-supply"')[1]?.slice(0, 600) ?? '';
    expect(supplyTile).toContain('total_shielded_lec_lem');
    expect(supplyTile).toContain('50 LEC');
    expect(supplyTile).not.toContain('34.2 LEC');

    const legacyOnly = renderToStaticMarkup(
      <ShieldedPanel
        status={baseStatus}
        statusError={null}
        params={{ ok: true }}
        paramsError={null}
        lang="en"
        onRetry={noop}
      />,
    );
    const legacyTile = legacyOnly.split('data-testid="shielded-pool-supply"')[1]?.slice(0, 600) ?? '';
    expect(legacyTile).toContain('shielded_pool_supply_lem');
    expect(legacyTile).toContain('34.2 LEC');
  });

  it('Explorer TurnstileCard displays the MASP-inclusive total when present, keeps legacy violation check', () => {
    const html = renderToStaticMarkup(
      <TurnstileCard
        status={{ ...baseStatus, total_shielded_lec_lem: '5000000000', turnstile_ok: true, turnstile_violation: false }}
        pools={null}
        lang="en"
      />,
    );
    const balance = html.split('data-testid="turnstile-balance"')[1]?.slice(0, 500) ?? '';
    expect(balance).toContain('50 LEC');
    expect(html).toContain('total_shielded_lec_lem');

    // Negative legacy v1/v2 balance still flags TURNSTILE VIOLATION even if total looks positive.
    const bad = renderToStaticMarkup(
      <TurnstileCard
        status={{
          ...baseStatus,
          shielded_pool_supply_lem: '-500000000',
          total_shielded_lec_lem: '5000000000',
          turnstile_ok: true,
          turnstile_violation: false,
        }}
        pools={null}
        lang="en"
      />,
    );
    expect(bad).toContain('TURNSTILE VIOLATION');
  });

  it('Wallet ShieldedPoolCard prefers total_shielded_lec_lem and keeps the legacy fallback', () => {
    const render = (status: ShieldedStatusResponse, lang: 'en' | 'fa' = 'en') =>
      renderToStaticMarkup(
        <ShieldedPoolCard
          lang={lang}
          status={status}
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
        />,
      );
    const withTotal = render({ ...baseStatus, total_shielded_lec_lem: '5000000000' });
    const tile = withTotal.split('data-testid="shielded-pool-supply"')[1]?.slice(0, 500) ?? '';
    expect(tile).toContain('total_shielded_lec_lem');
    expect(tile).toContain('50');
    const legacy = render(baseStatus);
    const legacyTile = legacy.split('data-testid="shielded-pool-supply"')[1]?.slice(0, 500) ?? '';
    expect(legacyTile).toContain('shielded_pool_supply_lem');
    expect(legacyTile).toContain('34.2');
    const fa = render({ ...baseStatus, total_shielded_lec_lem: '5000000000' }, 'fa');
    expect(fa).toContain('کل استخر خصوصی LEC (شامل MASP v3)');
  });
});

describe('Phase 16B/16D — wallet voucher faucet 429/503 cooldown + honest wording', () => {
  it('formatRetryCooldown renders real seconds/minutes in EN and FA', () => {
    expect(formatRetryCooldown(125)).toBe('2m 5s');
    expect(formatRetryCooldown(3600)).toBe('60m');
    expect(formatRetryCooldown(45)).toBe('45s');
    expect(formatRetryCooldown(125, true)).toBe('2 دقیقه و 5 ثانیه');
    expect(formatRetryCooldown(45, true)).toBe('45 ثانیه');
  });

  it('HTTP 429 shows the real Retry-After cooldown and reassures existing notes are safe (EN + FA)', () => {
    const en = renderToStaticMarkup(
      <ShieldedVoucherFaucetCard
        lang="en"
        state={{
          phase: 'error',
          errorCode: 'E-1101',
          errorMessage: 'FAUCET_VOUCHER_RATE_LIMITED: retry in 125s',
          httpStatus: 429,
          retryAfterSec: 125,
        }}
        busy={false}
        blocked={false}
        onRequest={noop}
        onDismiss={noop}
      />,
    );
    expect(en).toContain('data-testid="voucher-faucet-error"');
    expect(en).toContain('HTTP 429');
    expect(en).toContain('data-testid="voucher-faucet-retry-after"');
    expect(en).toContain('data-retry-after-sec="125"');
    expect(en).toContain('2m 5s (125 s)');
    expect(en).toContain('data-testid="voucher-faucet-notes-safe"');
    expect(en).toContain('Your existing notes are safe');

    const fa = renderToStaticMarkup(
      <ShieldedVoucherFaucetCard
        lang="fa"
        state={{ phase: 'error', errorCode: 'E-1101', httpStatus: 429, retryAfterSec: 125 }}
        busy={false}
        blocked={false}
        onRequest={noop}
      />,
    );
    expect(fa).toContain('HTTP 429');
    expect(fa).toContain('2 دقیقه و 5 ثانیه');
    expect(fa).toContain('یادداشت‌های موجود شما در امان‌اند');
  });

  it('HTTP 503 (load shed) also reassures existing notes are safe and shows Retry-After when present', () => {
    const html = renderToStaticMarkup(
      <ShieldedVoucherFaucetCard
        lang="en"
        state={{
          phase: 'error',
          errorCode: 'E-1102',
          errorMessage: 'QUOTA_SHED: faucet voucher paused while node load is "limit"',
          httpStatus: 503,
          retryAfterSec: 3600,
        }}
        busy={false}
        blocked={false}
        onRequest={noop}
      />,
    );
    expect(html).toContain('HTTP 503');
    expect(html).toContain('Your existing notes are safe');
    expect(html).toContain('data-retry-after-sec="3600"');
    expect(html).toContain('60m (3600 s)');
  });

  it('wording reflects the real per-IP + daily testnet cap (no stale fake claim)', () => {
    const en = renderToStaticMarkup(
      <ShieldedVoucherFaucetCard lang="en" state={{ phase: 'idle' }} busy={false} blocked={false} onRequest={noop} />,
    );
    expect(en).toContain('per IP');
    expect(en).toContain('daily testnet limit');
    expect(en).not.toContain('IP-rate-limited at claim time');
    const fa = renderToStaticMarkup(
      <ShieldedVoucherFaucetCard lang="fa" state={{ phase: 'idle' }} busy={false} blocked={false} onRequest={noop} />,
    );
    expect(fa).toContain('به‌ازای هر IP');
    expect(fa).toContain('سقف روزانهٔ تست‌نت');
  });

  it('IndexerClient maps Retry-After header and body retry_after_sec into IndexerError.retryAfterSec', async () => {
    const makeClient = (res: Response) =>
      new IndexerClient({ fetch: async () => res } as never);
    const headerClient = makeClient(
      new Response(JSON.stringify({ ok: false, error: { lec_code: 'E-1101', message: 'rate limited' } }), {
        status: 429,
        headers: { 'content-type': 'application/json', 'retry-after': '42' },
      }),
    );
    await headerClient.faucetVoucher().then(
      () => expect.unreachable('expected 429'),
      (err: unknown) => {
        expect(err).toBeInstanceOf(IndexerError);
        expect((err as IndexerError).status).toBe(429);
        expect((err as IndexerError).retryAfterSec).toBe(42);
      },
    );
    const bodyClient = makeClient(
      new Response(JSON.stringify({ ok: false, error: { lec_code: 'E-1101', message: 'rate limited', retry_after_sec: 77 } }), {
        status: 429,
        headers: { 'content-type': 'application/json' },
      }),
    );
    await bodyClient.faucetVoucher().then(
      () => expect.unreachable('expected 429'),
      (err: unknown) => {
        expect((err as IndexerError).retryAfterSec).toBe(77);
      },
    );
  });
});

describe('Phase 16D — dead legacy Bridge/Unshield wallet code removed (legacy v1/v2 upgrade kept)', () => {
  it('wallet App.tsx no longer imports/uses BridgeShieldUiState, BridgeTab or BridgeUnshieldUiState', () => {
    const appFile = path.resolve(process.cwd(), 'apps/wallet-pwa/src/App.tsx');
    const src = fs.readFileSync(appFile, 'utf8');
    expect(src).not.toContain('BridgeShieldUiState');
    expect(src).not.toContain('BridgeUnshieldUiState');
    expect(src).not.toMatch(/\bBridgeTab\b/);
    expect(src).not.toContain('handleShieldBridge');
    expect(src).not.toContain('handleUnshieldV2');
    // Active flows and v1/v2 legacy note upgrade stay wired.
    expect(src).toContain('handleSendShielded');
    expect(src).toContain('handleUpgradeLegacyV2');
    expect(src).toContain('buildSelfTransferWitnessV2');
    expect(src).toContain('ShieldedVoucherFaucetCard');
    expect(src).toContain('ShieldedPoolCard');
  });
});
