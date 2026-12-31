/**
 * Phase 10 Wave 2B — wallet token UI: Create Token validation, Token Gallery
 * (logo + local identicon fallback), Owner Dashboard, AMM Swap preview,
 * Add/Remove Liquidity, FA RTL copy.
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  formatTokenAmount,
  parseTokenAmount,
  type PoolView,
  type TokenBalancesResponse,
  type TokenView,
} from '@lec/core';
import {
  buildOwnerActionTx,
  CreateTokenCard,
  EMPTY_CREATE_TOKEN_FORM,
  LiquidityCard,
  OwnerDashboardCard,
  SwapCard,
  TokenGalleryCard,
  TokenIdenticon,
  TokenLogo,
  TokensScreen,
  computeSwapPreview,
  processIconFile,
  selectUtxosForNet,
  validateCreateTokenForm,
} from '../src/tokens-screens';

const ASSET = '1a2b'.repeat(16);
const ASSET2 = '9f0e'.repeat(16);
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
  icon: {
    sha256: '77'.repeat(32),
    mime: 'image/png',
    width: 64,
    height: 64,
    byte_len: 100,
    url: `/v1/tokens/${ASSET}/icon`,
  },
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

const pool = (over: Partial<PoolView> = {}): PoolView => ({
  pair_id: 'ef'.repeat(32),
  asset_a: {
    asset_id: '00'.repeat(32),
    symbol: 'LEC',
    name: 'Lemonz Chain',
    decimals: 8,
    native: true,
    official_testnet: false,
    unverified: false,
    icon_url: null,
  },
  asset_b: {
    asset_id: ASSET,
    symbol: 'tUSDT',
    name: 'Test USDT',
    decimals: 6,
    native: false,
    official_testnet: true,
    unverified: false,
    icon_url: `/v1/tokens/${ASSET}/icon`,
  },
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
  labels: ['TESTNET LIQUIDITY', 'TESTNET ONLY — not real USD/ETH/BTC'],
  ...over,
});

const balances: TokenBalancesResponse = {
  ok: true,
  account_id: ACCT,
  balances: [
    {
      asset_id: ASSET,
      asset_id_short: '0x1a2b…1a2b',
      symbol: 'LEMD',
      name: 'Lemonz Demo',
      decimals: 6,
      balance: '123456789',
      frozen: false,
      updated_height: 12,
      official_testnet: false,
      unverified: true,
      icon: { sha256: '77'.repeat(32), mime: 'image/png', width: 64, height: 64, byte_len: 100, url: `/v1/tokens/${ASSET}/icon` },
    },
    {
      asset_id: ASSET2,
      asset_id_short: '0x9f0e…9f0e',
      symbol: 'tUSDT',
      name: 'Test USDT',
      decimals: 6,
      balance: '5000000',
      frozen: true,
      updated_height: 12,
      official_testnet: true,
      unverified: false,
      icon: null,
    },
  ],
};

const dummyTransport = {
  fetch: async () => new Response('{}'),
  trustState: 'live',
} as unknown as Parameters<typeof TokensScreen>[0]['transport'];

const dummyKeypair = {
  publicKey: new Uint8Array(32).fill(0x22),
  accountId: new Uint8Array(20).fill(0xab),
  accountIdHex: ACCT,
  privateKey: {} as CryptoKey,
};

describe('Wave 10 — Create Token validation (pure)', () => {
  const good = {
    ...EMPTY_CREATE_TOKEN_FORM,
    name: 'Lemonz Demo',
    symbol: 'LEMD',
    decimals: '6',
    initialSupply: '1000000000',
    maxSupply: '9000000000',
    description: 'Test token — not a real asset',
    metadataMutable: true,
    freezable: true,
  };

  it('accepts a valid form with 5 LEC fee and correct flags', () => {
    const r = validateCreateTokenForm(good);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.symbol).toBe('LEMD');
    expect(r.value.decimals).toBe(6);
    expect(r.value.creationFeeLem).toBe(500_000_000n);
    expect(r.value.flags).toBe(1 | 8);
  });

  it('rejects lowercase/too-short symbols and reserved symbols', () => {
    expect(validateCreateTokenForm({ ...good, symbol: 'lemd' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, symbol: 'L' }).ok).toBe(false);
    const reserved = validateCreateTokenForm({ ...good, symbol: 'LEC' });
    expect(reserved.ok).toBe(false);
    if (!reserved.ok) expect(reserved.message).toContain('reserved');
  });

  it('rejects decimals outside 0..9 and non-integer values', () => {
    expect(validateCreateTokenForm({ ...good, decimals: '10' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, decimals: '-1' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, decimals: '1.5' }).ok).toBe(false);
  });

  it('rejects initial > max, zero supply and oversize supply', () => {
    expect(validateCreateTokenForm({ ...good, initialSupply: '9000000001' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, initialSupply: '0' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, maxSupply: '9000000000000001' }).ok).toBe(false);
  });

  it('rejects empty/control name and control characters in description', () => {
    expect(validateCreateTokenForm({ ...good, name: '   ' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, name: 'bad\u202E' }).ok).toBe(false);
    expect(validateCreateTokenForm({ ...good, description: 'bad\u0007' }).ok).toBe(false);
  });
});

describe('Wave 10 — Token logo + deterministic local identicon fallback', () => {
  it('renders the same identicon for the same asset_id and a different one otherwise (zero external URLs)', () => {
    const a = renderToStaticMarkup(<TokenIdenticon assetId={ASSET} />);
    const b = renderToStaticMarkup(<TokenIdenticon assetId={ASSET} />);
    const c = renderToStaticMarkup(<TokenIdenticon assetId={ASSET2} />);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(a).toContain('<svg');
    expect(a).toContain('data-testid="token-identicon"');
    expect(a).not.toContain('http');
  });

  it('uses the same-origin icon URL when present and the identicon when absent', () => {
    const withIcon = renderToStaticMarkup(<TokenLogo assetId={ASSET} iconUrl={`/v1/tokens/${ASSET}/icon`} />);
    expect(withIcon).toContain('<img');
    expect(withIcon).toContain(`src="/v1/tokens/${ASSET}/icon"`);
    expect(withIcon).not.toContain('http');
    const without = renderToStaticMarkup(<TokenLogo assetId={ASSET} iconUrl={null} />);
    expect(without).toContain('data-testid="token-identicon"');
    expect(without).not.toContain('<img');
  });
});

describe('Wave 10 — Token Gallery', () => {
  it('shows an honest empty state when no tokens are held', () => {
    const html = renderToStaticMarkup(
      <TokenGalleryCard lang="en" balances={{ ok: true, account_id: ACCT, balances: [] }} loading={false} error={null} onRefresh={() => {}} />,
    );
    expect(html).toContain('data-testid="token-gallery-empty"');
  });

  it('renders symbol, real logo, short asset_id, exact balance and anti-spoof badges', () => {
    const html = renderToStaticMarkup(
      <TokenGalleryCard lang="en" balances={balances} loading={false} error={null} onRefresh={() => {}} />,
    );
    expect(html).toContain('LEMD');
    expect(html).toContain(`/v1/tokens/${ASSET}/icon`);
    expect(html).toContain('0x1a2b…1a2b');
    expect(html).toContain('123.456789');
    expect(html).toContain('123456789 base');
    expect(html).toContain('UNVERIFIED');
    expect(html).toContain('TESTNET DEMO');
    expect(html).toContain('FROZEN');
    // Second balance has no icon → deterministic local identicon, never an external URL.
    expect(html).toContain('data-testid="token-identicon"');
    expect(html).not.toMatch(/src="https?:/);
  });
});

describe('Wave 10 — TokensScreen tabs & notices (EN + FA RTL)', () => {
  it('renders all four tabs and the Public/Transparent notice (EN)', () => {
    const html = renderToStaticMarkup(
      <TokensScreen lang="en" transport={dummyTransport} publicKeypair={null} publicAccount={null} liveNode={null} initialSubTab="gallery" />,
    );
    for (const id of ['tokens-tab-gallery', 'tokens-tab-create', 'tokens-tab-owner', 'tokens-tab-swap']) {
      expect(html).toContain(`data-testid="${id}"`);
    }
    // Phase 12B O-1 — <Banner data-testid> now forwards the attribute to the DOM.
    expect(html).toContain('data-testid="tokens-public-notice"');
    expect(html).toContain('Public/Transparent');
    expect(html).toContain('not shielded');
  });

  it('renders Persian RTL labels (FA)', () => {
    const html = renderToStaticMarkup(
      <TokensScreen lang="fa" transport={dummyTransport} publicKeypair={null} publicAccount={null} liveNode={null} initialSubTab="create" />,
    );
    expect(html).toContain('گالری');
    expect(html).toContain('ساخت توکن');
    expect(html).toContain('توکن‌های من');
    expect(html).toContain('مبادله');
    expect(html).toContain('عمومی');
  });

  it('Create Token card shows fee preview, immutable-decimals warning, icon accept and public notice', () => {
    const html = renderToStaticMarkup(
      <CreateTokenCard lang="en" transport={dummyTransport} publicKeypair={null} utxos={[]} genesisHash={null} chainId={null} onDone={() => {}} />,
    );
    expect(html).toContain('data-testid="create-token-fee-preview"');
    expect(html).toContain('5 LEC');
    expect(html).toContain('immutable after create');
    expect(html).toContain('accept="image/png,image/webp"');
    expect(html).toContain('Public — not private');
    expect(html).toContain('Mintable');
    expect(html).toContain('Freezable');
    expect(html).toContain('Immutable metadata');
  });

  it('Owner Dashboard lists every owner action and the irreversible warning text (via action list)', () => {
    const html = renderToStaticMarkup(
      <OwnerDashboardCard lang="en" transport={dummyTransport} publicKeypair={dummyKeypair} tokens={[token()]} allTokens={[token()]} loading={false} error={null} onRefresh={() => {}} />,
    );
    for (const op of ['Mint', 'Burn', 'Freeze', 'Unfreeze', 'Update metadata', 'Lock metadata', 'Transfer ownership', 'Renounce mint authority']) {
      expect(html).toContain(op);
    }
    expect(html).toContain('data-testid="owner-action-submit"');
    expect(html).toContain('irreversible');
    expect(html).toContain('data-testid="owner-token-select"');
  });

  it('Owner Dashboard shows honest empty state for non-owners', () => {
    const html = renderToStaticMarkup(
      <OwnerDashboardCard lang="en" transport={dummyTransport} publicKeypair={dummyKeypair} tokens={[]} allTokens={[]} loading={false} error={null} onRefresh={() => {}} />,
    );
    expect(html).toContain('data-testid="owner-empty"');
  });
});

describe('Wave 10 — AMM Swap preview + card', () => {
  it('computes exact BigInt Estimated Out / Price Impact / Min Received', () => {
    const p = pool();
    const prev = computeSwapPreview(p, 0, 100_000_000n, 50);
    expect(prev).not.toBeNull();
    // 1 LEC in against 30 LEC / 900 tUSDT reserves with 30 bps fee.
    expect(prev!.out).toBe((100_000_000n * 997n * 90_000_000_000n) / (3_000_000_000n * 1000n + 100_000_000n * 997n));
    expect(prev!.impactBps).toBeGreaterThan(0);
    expect(prev!.minReceived).toBe((prev!.out * 9950n) / 10000n);
    expect(computeSwapPreview(p, 0, 0n, 50)).toBeNull();
  });

  it('higher slippage lowers Min Received (0.5% / 1% / 3%)', () => {
    const p = pool();
    const a = computeSwapPreview(p, 0, 10_000_000n, 50)!;
    const b = computeSwapPreview(p, 0, 10_000_000n, 100)!;
    const c = computeSwapPreview(p, 0, 10_000_000n, 300)!;
    expect(a.minReceived).toBeGreaterThan(b.minReceived);
    expect(b.minReceived).toBeGreaterThan(c.minReceived);
    expect(a.out).toBe(b.out);
  });

  it('Swap card renders the exact honest privacy notice, slippage options, pool selector and deadline', () => {
    const html = renderToStaticMarkup(
      <SwapCard
        lang="en"
        transport={dummyTransport}
        publicKeypair={dummyKeypair}
        utxos={[]}
        pools={[pool()]}
        poolsError={null}
        tipHeight={100}
        genesisHash={'11'.repeat(32)}
        chainId={'lec-cloud-1'}
        loading={false}
        onRefresh={() => {}}
        onDone={() => {}}
      />,
    );
    expect(html).toContain('In v1, token &amp; AMM swaps are Public/Transparent');
    expect(html).toContain('not shielded');
    expect(html).toContain('data-testid="swap-honest-notice"');
    expect(html).toContain('data-testid="swap-slippage-50"');
    expect(html).toContain('data-testid="swap-slippage-100"');
    expect(html).toContain('data-testid="swap-slippage-300"');
    expect(html).toContain('0.5%');
    expect(html).toContain('1%');
    expect(html).toContain('3%');
    expect(html).toContain('data-testid="swap-pool"');
    expect(html).toContain('data-testid="swap-deadline"');
    expect(html).toContain('TESTNET');
  });

  it('Swap card shows honest empty state when there are no pools', () => {
    const html = renderToStaticMarkup(
      <SwapCard
        lang="en"
        transport={dummyTransport}
        publicKeypair={dummyKeypair}
        utxos={[]}
        pools={[]}
        poolsError={null}
        tipHeight={100}
        genesisHash={null}
        chainId={null}
        loading={false}
        onRefresh={() => {}}
        onDone={() => {}}
      />,
    );
    expect(html).toContain('data-testid="swap-empty"');
  });

  it('Liquidity card renders Add/Remove panels, LP lock notice and slippage options', () => {
    const html = renderToStaticMarkup(
      <LiquidityCard
        lang="en"
        transport={dummyTransport}
        publicKeypair={dummyKeypair}
        utxos={[]}
        pools={[pool()]}
        allTokens={[token()]}
        tipHeight={100}
        genesisHash={'11'.repeat(32)}
        chainId={'lec-cloud-1'}
        onDone={() => {}}
      />,
    );
    expect(html).toContain('data-testid="liquidity-mode-add"');
    expect(html).toContain('data-testid="liquidity-mode-remove"');
    expect(html).toContain('Add / Remove Liquidity (LP)');
    expect(html).toContain('first 1,000 LP locked forever');
    expect(html).toContain('data-testid="liquidity-slippage"');
  });
});

describe('Wave 10 — Owner Dashboard action payloads', () => {
  const base = {
    selected: token(),
    publicKeypair: dummyKeypair as Parameters<typeof buildOwnerActionTx>[0]['publicKeypair'],
    amount: 5_000n,
    target: ACCT,
    newName: 'Renamed',
    newDesc: 'new description',
    newOwnerPk: '66'.repeat(32),
    chainId: 'lec-cloud-1',
    genesisHash: '11'.repeat(32),
    nonce: 42n,
  };
  it.each([
    ['mint', 2],
    ['burn', 3],
    ['freeze', 5],
    ['unfreeze', 6],
    ['metadata', 7],
    ['lock', 8],
    ['ownership', 9],
    ['renounce', 10],
  ] as const)('builds the %s action with op=%i and signed envelope fields', (action, op) => {
    const tx = buildOwnerActionTx({ ...base, action });
    expect(tx.op).toBe(op);
    expect(tx.nonce).toBe(42n);
    expect(tx.signerPk).toEqual(dummyKeypair.publicKey);
    expect(tx.assetId).toHaveLength(32);
    expect(tx.assetId![0]).toBe(0x1a);
    expect(tx.assetId![1]).toBe(0x2b);
    expect(tx.networkId).toBe(0x54);
    expect(tx.expiryHeight).toBe(0n);
  });

  it('renounce_authority always uses scope 1 (mint authority)', () => {
    const tx = buildOwnerActionTx({ ...base, action: 'renounce' });
    expect(tx.scope).toBe(1);
  });

  it('update_metadata carries the new name/description and current icon ref', () => {
    const tx = buildOwnerActionTx({ ...base, action: 'metadata' });
    expect(tx.name).toBe('Renamed');
    expect(tx.description).toBe('new description');
    expect(tx.iconMimeCode).toBe(1);
    expect(tx.iconSha256).toEqual(new Uint8Array(32).fill(0x77));
  });

  it('mint/freeze target the 20-byte account and ownership the 32-byte new owner key', () => {
    const mint = buildOwnerActionTx({ ...base, action: 'mint' });
    expect(mint.toAccount).toEqual(new Uint8Array(20).fill(0xab));
    expect(mint.amount).toBe(5_000n);
    const freeze = buildOwnerActionTx({ ...base, action: 'freeze' });
    expect(freeze.targetAccount).toEqual(new Uint8Array(20).fill(0xab));
    const own = buildOwnerActionTx({ ...base, action: 'ownership' });
    expect(own.newOwnerPk).toEqual(new Uint8Array(32).fill(0x66));
  });
});

describe('Wave 10 — exact token amount helpers + UTXO selection', () => {
  it('formats and parses exact BigInt base units without floats', () => {
    expect(formatTokenAmount('123456789', 6)).toBe('123.456789');
    expect(formatTokenAmount('1000000', 6)).toBe('1');
    expect(formatTokenAmount('42', 0)).toBe('42');
    expect(parseTokenAmount('123.456789', 6)).toBe(123_456_789n);
    expect(parseTokenAmount('1.1234567', 6)).toBeNull();
    expect(parseTokenAmount('abc', 6)).toBeNull();
  });

  it('selectUtxosForNet picks largest-first and returns exact change', () => {
    const utxos = [
      { txid: '11'.repeat(32), vout: 0, valueLem: 300_000_000n },
      { txid: '22'.repeat(32), vout: 0, valueLem: 500_000_000n },
      { txid: '33'.repeat(32), vout: 0, valueLem: 200_000_000n },
    ];
    const sel = selectUtxosForNet(utxos, 500_000_000n);
    expect(sel.ok).toBe(true);
    if (!sel.ok) return;
    expect(sel.inSum).toBe(500_000_000n);
    expect(sel.change).toBe(0n);
    expect(sel.inputs).toHaveLength(1);
    expect(sel.inputs[0]!.prevTxid).toEqual(new Uint8Array(32).fill(0x22));

    const sel2 = selectUtxosForNet(utxos, 600_000_000n);
    expect(sel2.ok).toBe(true);
    if (!sel2.ok) return;
    expect(sel2.inSum).toBe(800_000_000n);
    expect(sel2.change).toBe(200_000_000n);
    expect(selectUtxosForNet(utxos, 2_000_000_000n).ok).toBe(false);
  });

  it('processIconFile rejects SVG/JPEG files and accepts a real PNG (fallback when canvas absent)', async () => {
    const svg = new File(['<svg xmlns="http://www.w3.org/2000/svg"/>'], 'x.svg', { type: 'image/svg+xml' });
    await expect(processIconFile(svg)).rejects.toThrow();
    const jpeg = new File([new Uint8Array([0xff, 0xd8, 0xff, 0xe0])], 'x.jpg', { type: 'image/jpeg' });
    await expect(processIconFile(jpeg)).rejects.toThrow();
    const pngBytes = new Uint8Array(
      [
        '89504e470d0a1a0a', '0000000d49484452', '00000010000000100806000000', '00000000',
        '0000000049454e44', '00000000',
      ]
        .join('')
        .match(/../g)!
        .map((h) => parseInt(h, 16)),
    );
    const png = new File([pngBytes as unknown as BlobPart], 'x.png', { type: 'image/png' });
    const out = await processIconFile(png);
    expect(out.mime).toBe('image/png');
    expect(out.width).toBe(16);
    expect(out.height).toBe(16);
  });
});
