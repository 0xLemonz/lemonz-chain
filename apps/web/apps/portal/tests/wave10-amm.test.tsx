/**
 * Phase 10 Wave 2B — Portal live AMM market section (read-only, no keys).
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { PoolQuoteResponse, PoolView } from '@lec/core';
import { PortalAmmSection } from '../src/amm';

const ASSET = '1a2b'.repeat(16);
const PAIR = 'ef'.repeat(32);
const WALLET = 'https://lemonz-wallet-3kz.pages.dev';

const pool: PoolView = {
  pair_id: PAIR,
  asset_a: { asset_id: '00'.repeat(32), symbol: 'LEC', name: 'Lemonz Chain', decimals: 8, native: true, official_testnet: false, unverified: false, icon_url: null },
  asset_b: { asset_id: ASSET, symbol: 'tUSDT', name: 'Test USDT', decimals: 6, native: false, official_testnet: true, unverified: false, icon_url: `/v1/tokens/${ASSET}/icon` },
  reserve_a: '3000000000',
  reserve_b: '90000000000',
  spot: { asset_b_per_asset_a: '30', asset_a_per_asset_b: '0.0333' },
  lp_supply: '16431666',
  lp_locked: '1000',
  lp_locked_pkh: '0x' + '00'.repeat(20),
  fee_bps: 30,
  swap_count: 0,
  created_height: 11,
  last_swap_height: null,
  volume_a: '0',
  volume_b: '0',
  k_last: '270000000000000000000',
  seed: 'official_testnet',
  labels: ['TESTNET LIQUIDITY'],
};

const quote: PoolQuoteResponse = {
  ok: true,
  pair_id: PAIR,
  direction: 0,
  asset_in: '00'.repeat(32),
  asset_out: ASSET,
  amount_in: '100000000',
  amount_out: '29790974436',
  fee_bps: 30,
  reserve_in: '3000000000',
  reserve_out: '90000000000',
  spot_price: '30',
  price_impact_bps: 132,
  note: 'pool reserve ratio only — no USD oracle',
};

const baseProps = {
  lang: 'en' as const,
  pools: [pool],
  loading: false,
  errorCode: null,
  walletUrl: WALLET,
  selectedPairId: PAIR,
  onSelectPair: () => {},
  direction: 0 as const,
  onDirection: () => {},
  amount: '100000000',
  onAmount: () => {},
  slippageBps: 50,
  onSlippageBps: () => {},
  onQuote: () => {},
  quote: null,
  quoteLoading: false,
  quoteError: null,
};

describe('Wave 10 — Portal live AMM section', () => {
  it('shows honest empty state when there are zero pools (no invented numbers)', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} pools={[]} />);
    expect(html).toContain('data-testid="portal-amm-empty"');
    expect(html).toContain('No AMM pools exist on-chain yet');
    expect(html).toContain('data-testid="portal-amm-open-wallet"');
    expect(html).toContain(WALLET);
  });

  it('shows the Public/Transparent v1 notice and deep-link to Wallet (never collects keys)', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} />);
    expect(html).toContain('data-testid="portal-amm-public-notice"');
    expect(html).toContain('legacy transparent AMM view is retired on the Shielded-Only chain');
    expect(html).not.toContain('Public/Transparent');
    expect(html).toContain('Portal never collects private keys');
    expect(html).toContain('href="https://lemonz-wallet-3kz.pages.dev/#swap"');
    expect(html).toContain('Open in Wallet to sign &amp; swap');
  });

  it('renders live pools with reserves, LP supply, spot ratio and TESTNET LIQUIDITY badge', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} />);
    expect(html).toContain('data-testid="portal-amm-pools"');
    expect(html).toContain(`data-testid="portal-amm-pool-${PAIR}"`);
    expect(html).toContain('LEC / tUSDT');
    expect(html).toContain('data-testid="portal-amm-testnet-liquidity"');
    expect(html).toContain('TESTNET LIQUIDITY');
    expect(html).toContain('30');
    expect(html).toContain('16431666');
    expect(html).toContain(PAIR.slice(0, 16));
  });

  it('renders the live quote: Estimated Out, Price Impact % and Min Received from slippage', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} quote={quote} />);
    expect(html).toContain('data-testid="portal-amm-quote"');
    expect(html).toContain('data-testid="portal-amm-estimated-out"');
    expect(html).toContain('29790974436');
    expect(html).toContain('data-testid="portal-amm-price-impact"');
    expect(html).toContain('1.32%');
    // 0.5% slippage → floor(out * 9950 / 10000)
    expect(html).toContain('29642019563');
    expect(html).toContain('data-testid="portal-amm-min-received"');
  });

  it('colors price impact yellow ≥3% and red ≥10%', () => {
    const yellow = renderToStaticMarkup(<PortalAmmSection {...baseProps} quote={{ ...quote, price_impact_bps: 350 }} />);
    expect(yellow).toContain('text-warning');
    const red = renderToStaticMarkup(<PortalAmmSection {...baseProps} quote={{ ...quote, price_impact_bps: 1200 }} />);
    expect(red).toContain('text-danger');
    const green = renderToStaticMarkup(<PortalAmmSection {...baseProps} quote={{ ...quote, price_impact_bps: 100 }} />);
    expect(green).toContain('text-success');
  });

  it('renders FA RTL labels + Persian deep link copy', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} lang="fa" />);
    expect(html).toContain('بازار زندهٔ AMM');
    expect(html).toContain('باز کردن در کیف‌پول');
    expect(html).toContain('این بخش AMM شفاف قدیمی روی زنجیرهٔ Shielded-Only بازنشسته شده است');
    expect(html).toContain('TESTNET LIQUIDITY');
  });

  it('renders an honest error card when pools failed to load', () => {
    const html = renderToStaticMarkup(<PortalAmmSection {...baseProps} pools={[]} errorCode="E-0404" />);
    expect(html).toContain('E-0404');
  });
});
