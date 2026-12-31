/**
 * Phase 10 Wave 2B — Explorer `Tokens & Pools` tab (live read-only gallery).
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { explorerPath, type PoolView, type TokenView } from '@lec/core';
import { TokensPoolsPanel } from '../src/tokens';
import { EXPLORER_NAV, parseExplorerRoute } from '../src/routing';

const ASSET = '1a2b'.repeat(16);
const ASSET2 = '9f0e'.repeat(16);
const PAIR = 'ef'.repeat(32);
const ACCT = 'ab'.repeat(20);

const token = (over: Partial<TokenView> = {}): TokenView => ({
  asset_id: ASSET,
  asset_id_short: '0x1a2b…1a2b',
  symbol: 'LEMD',
  name: 'Lemonz Demo',
  decimals: 6,
  total_supply: '1000000000',
  max_supply: '9000000000',
  initial_supply: '1000000000',
  minted_total: '1000000000',
  burned_total: '0',
  mint_authority_pkh: ACCT,
  freeze_authority_pkh: ACCT,
  metadata_mutable: true,
  metadata_locked: false,
  official_testnet: false,
  unverified: true,
  has_icon: true,
  icon_sha256: '77'.repeat(32),
  icon_mime: 'image/png',
  icon: { sha256: '77'.repeat(32), mime: 'image/png', width: 64, height: 64, byte_len: 100, url: `/v1/tokens/${ASSET}/icon` },
  description: 'demo',
  metadata_hash: '00'.repeat(32),
  creator_pkh: ACCT,
  creator_pk: '22'.repeat(32),
  creation_txid: '44'.repeat(32),
  created_height: 12,
  holders: 1,
  labels: [],
  ...over,
});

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
  swap_count: 2,
  created_height: 11,
  last_swap_height: 20,
  volume_a: '1000',
  volume_b: '30000',
  k_last: '270000000000000000000',
  seed: 'official_testnet',
  labels: ['TESTNET LIQUIDITY'],
};

const base = {
  lang: 'en' as const,
  tokens: [token()],
  tokensError: null,
  tokensStatus: 'ok' as const,
  pools: [pool],
  poolsError: null,
  poolsStatus: 'ok' as const,
  onRetry: () => {},
};

describe('Wave 10 — Explorer Tokens & Pools routing', () => {
  it('parses /tokens and builds explorerPath({name:"tokens"})', () => {
    expect(parseExplorerRoute('/tokens')).toEqual({ name: 'tokens' });
    expect(parseExplorerRoute('/tokens/')).toEqual({ name: 'tokens' });
    expect(explorerPath({ name: 'tokens' })).toBe('/tokens');
    expect(EXPLORER_NAV.some((n) => n.key === 'tokens' && n.href === '/tokens')).toBe(true);
  });
});

describe('Wave 10 — Explorer TokensPoolsPanel', () => {
  it('shows honest empty states when no tokens/pools exist yet', () => {
    const html = renderToStaticMarkup(
      <TokensPoolsPanel {...base} tokens={[]} pools={[]} tokensStatus="ok" poolsStatus="ok" />,
    );
    expect(html).toContain('data-testid="explorer-tokens-empty"');
    expect(html).toContain('data-testid="explorer-pools-empty"');
    expect(html).toContain('No tokens have been created on-chain yet');
    expect(html).toContain('No AMM pools exist yet');
  });

  it('renders a token row with logo, symbol, short asset_id, decimals/supply and badges', () => {
    const html = renderToStaticMarkup(<TokensPoolsPanel {...base} />);
    expect(html).toContain(`data-testid="explorer-token-${ASSET}"`);
    expect(html).toContain('data-testid="explorer-token-logo"');
    expect(html).toContain(`src="/v1/tokens/${ASSET}/icon"`);
    expect(html).toContain('LEMD');
    expect(html).toContain('0x1a2b…1a2b');
    expect(html).toContain('supply 1000');
    expect(html).toContain('max 9000');
    expect(html).toContain('dec 6');
    expect(html).toContain('UNVERIFIED');
    expect(html).toContain('mintable');
    expect(html).toContain('freezable');
  });

  it('renders TESTNET DEMO, fixed-supply and locked badges for official/finalized tokens', () => {
    const html = renderToStaticMarkup(
      <TokensPoolsPanel
        {...base}
        tokens={[
          token({
            asset_id: ASSET2,
            symbol: 'tUSDT',
            official_testnet: true,
            unverified: false,
            mint_authority_pkh: null,
            freeze_authority_pkh: null,
            metadata_locked: true,
            icon: null,
            icon_sha256: null,
          }),
        ]}
      />,
    );
    expect(html).toContain('TESTNET DEMO');
    expect(html).toContain('data-testid="explorer-token-badge-testnet"');
    expect(html).toContain('fixed supply');
    expect(html).toContain('locked');
    // No icon → deterministic local identicon fallback (zero external URL).
    expect(html).toContain('data-testid="explorer-token-identicon"');
    expect(html).not.toMatch(/src="https?:/);
  });

  it('renders a pool row with reserves, LP supply, spot ratio and TESTNET LIQUIDITY badge', () => {
    const html = renderToStaticMarkup(<TokensPoolsPanel {...base} />);
    expect(html).toContain(`data-testid="explorer-pool-${PAIR}"`);
    expect(html).toContain('LEC / tUSDT');
    expect(html).toContain('data-testid="explorer-pool-testnet-badge"');
    expect(html).toContain('TESTNET LIQUIDITY');
    expect(html).toContain('30');
    expect(html).toContain('16431666');
    expect(html).toContain(PAIR);
  });

  it('renders FA labels', () => {
    const html = renderToStaticMarkup(<TokensPoolsPanel {...base} lang="fa" />);
    expect(html).toContain('توکن‌ها');
    expect(html).toContain('استخرهای AMM');
    expect(html).toContain('به‌روزرسانی');
  });

  it('renders ErrorCard code when either fetch fails and never invents rows', () => {
    const html = renderToStaticMarkup(
      <TokensPoolsPanel
        {...base}
        tokens={[]}
        tokensError="E-0404"
        tokensStatus="error"
        pools={[]}
        poolsError="E-0404"
        poolsStatus="error"
      />,
    );
    expect(html).toContain('E-0404');
    expect(html).not.toContain('data-testid="explorer-token-');
    expect(html).toContain('explorer-tokens-card');
  });
});
