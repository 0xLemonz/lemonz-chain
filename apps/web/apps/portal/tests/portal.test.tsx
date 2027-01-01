import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { TipResponse } from '@lec/core';
import {
  computeDexQuote,
  dexReducer,
  initialDexState,
  previewIntent,
  type DexAction,
  type DexQuote,
} from '../src/dex';
import {
  DOWNLOADS,
  DexPanel,
  DownloadsSection,
  HeroSection,
  MASP_V3_PINS,
  ParametersSection,
  PortalStatusCard,
  type DexForm,
} from '../src/screens';

const noop = () => {};

const baseInput = {
  pair: 'LEC/BTC' as const,
  side: 'sell_lec' as const,
  amountInLem: 100_000_000n,
  midPriceScaled: 2_500_000n,
  solverFeeBps: 25,
  slippageBps: 50,
  tipHeight: 1234,
  expiryBlocks: 40,
};

describe('Shielded Swap quote math', () => {
  it('computes gross, solver fee, expected and min_out for sell_lec', () => {
    const r = computeDexQuote(baseInput);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.quote.grossOut).toBe(2_500_000n);
    expect(r.quote.solverFee).toBe(6_250n);
    expect(r.quote.expectedOut).toBe(2_493_750n);
    expect(r.quote.minOut).toBe(2_481_281n);
    expect(r.quote.expiryHeight).toBe(1274);
    expect(r.quote.refundHeight).toBe(2714);
  });
  it('supports buy_lec (asset in → LEC out)', () => {
    const r = computeDexQuote({
      ...baseInput,
      side: 'buy_lec',
      amountInLem: undefined,
      amountInAsset: 2_500_000n,
    });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.quote.grossOut).toBe(100_000_000n);
    expect(r.quote.solverFee).toBe(250_000n);
    expect(r.quote.expectedOut).toBe(99_750_000n);
    expect(r.quote.amountInLem).toBe(0n);
  });
  it('rejects missing tip, bad expiry, bad slippage, zero amount', () => {
    expect(computeDexQuote({ ...baseInput, tipHeight: 0 })).toMatchObject({ ok: false, code: 'E-0404' });
    expect(computeDexQuote({ ...baseInput, expiryBlocks: 5 })).toMatchObject({ ok: false, code: 'E-0106' });
    expect(computeDexQuote({ ...baseInput, expiryBlocks: 500 })).toMatchObject({ ok: false, code: 'E-0106' });
    expect(computeDexQuote({ ...baseInput, amountInLem: 0n })).toMatchObject({ ok: false, code: 'E-0106' });
    expect(computeDexQuote({ ...baseInput, solverFeeBps: 2000 })).toMatchObject({ ok: false, code: 'E-0106' });
    expect(computeDexQuote({ ...baseInput, slippageBps: 6000 })).toMatchObject({ ok: false, code: 'E-0106' });
    expect(computeDexQuote({ ...baseInput, midPriceScaled: 0n })).toMatchObject({ ok: false });
  });
});

describe('EncryptedMempool / Shielded Intents state machine', () => {
  const quote = (computeDexQuote(baseInput) as { ok: true; quote: DexQuote }).quote;
  const intent = previewIntent(quote, '0123456789abcdef0123456789abcdef');
  it('walks quote → intent → commit → reveal → settled', () => {
    let s = initialDexState;
    s = dexReducer(s, { type: 'quote', quote });
    expect(s.phase).toBe('quoted');
    s = dexReducer(s, { type: 'create_intent', intent });
    expect(s.phase).toBe('intent_created');
    expect(s.intent?.intentId).toBe(intent.intentId);
    s = dexReducer(s, { type: 'commit', batchId: 20 });
    expect(s.phase).toBe('committed');
    expect(s.batchId).toBe(20);
    s = dexReducer(s, { type: 'reveal' });
    expect(s.phase).toBe('revealed');
    s = dexReducer(s, { type: 'settle' });
    expect(s.phase).toBe('settled');
  });
  it('supports refund before settlement and guards invalid transitions', () => {
    let s = initialDexState;
    s = dexReducer(s, { type: 'quote', quote });
    s = dexReducer(s, { type: 'create_intent', intent });
    s = dexReducer(s, { type: 'refund' });
    expect(s.phase).toBe('refunded');
    // Invalid transitions set E-0106 and do not change phase.
    const bad: DexAction = { type: 'reveal' };
    const r = dexReducer(initialDexState, bad);
    expect(r.errorCode).toBe('E-0106');
    expect(r.phase).toBe('idle');
    const fail = dexReducer(s, { type: 'fail', code: 'E-0404' });
    expect(fail.phase).toBe('failed');
    expect(fail.errorCode).toBe('E-0404');
    expect(dexReducer(fail, { type: 'reset' })).toEqual(initialDexState);
  });
  it('previewIntent is deterministic and carries expiry/refund', () => {
    const a = previewIntent(quote, '0123456789abcdef0123456789abcdef');
    const b = previewIntent(quote, '0123456789abcdef0123456789abcdef');
    expect(a).toEqual(b);
    expect(a.intentId).toHaveLength(16);
    expect(a.minOut).toBe('2481281');
    expect(a.expiryHeight).toBe(1274);
    expect(a.refundHeight).toBe(2714);
  });
});

describe('Portal sections', () => {
  it('hero shows consensus highlights and calls to action', () => {
    const html = renderToStaticMarkup(<HeroSection lang="en" onOpenDex={noop} />);
    expect(html).toContain('data-testid="hero"');
    expect(html).toContain('Lemonz Chain (LEC)');
    expect(html).toContain('60s');
    expect(html).toContain('64/43');
    expect(html).toContain('16 KB');
    expect(html).toContain('160,000 lem');
    expect(html).toContain('data-testid="open-wallet"');
    expect(html).toContain('data-testid="open-dex"');
  });
  it('downloads shows the published v0.1.0-testnet release assets with real direct links, sizes, SHA-256 prefixes and GPG fingerprint', () => {
    expect(DOWNLOADS.map((d) => d.platform)).toEqual(['android', 'linux', 'windows']);
    const html = renderToStaticMarkup(<DownloadsSection lang="en" />);
    // Honest single-party testnet badge near the download area.
    expect(html).toContain('data-testid="downloads-testnet-badge"');
    expect(html).toContain('Testnet — single-party setup');
    expect(html).toContain('do not use real funds');
    // Published release banner (replaces the old pending card).
    expect(html).toContain('data-testid="downloads-published"');
    expect(html).not.toContain('data-testid="downloads-not-published"');
    expect(html).toContain('data-testid="downloads-release-tag"');
    expect(html).toContain('v0.1.0-testnet');
    // Phase 24C — honest APK version note (v1.0.0 inside the v0.1.0-testnet release).
    expect(html).toContain('data-testid="downloads-apk-version-note"');
    expect(html).toContain('v1.0.0');
    expect(html).toContain('v1+v2+v3');
    expect(html).toContain('SHA256SUMS.txt.asc');
    expect(html).toContain('https://github.com/0xLemonz/lemonz-chain/releases/tag/v0.1.0-testnet');
    expect(html).toContain('34B4 2791 6F5A C155 AB1B 134C E33D 89AB D59A 5368');
    expect(html).toContain('E33D89ABD59A5368');
    // Direct GitHub Release download links for all 16 published assets (never relative /downloads/ links).
    for (const f of [
      'lemonz-cloud-miner-android-v1.0.0-testnet-signed.apk',
      'lemonz-cloud-miner-android-v1.0.0-testnet-signed.STATUS.txt',
      'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz',
      'lemonz-chain-linux-x86_64-v0.1.0-testnet.tar.gz.asc',
      'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip',
      'lemonz-chain-windows-x86_64-v0.1.0-testnet.zip.asc',
      'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip',
      'lemonz-wallet-pwa-v0.1.0-shielded-only-web-dist.zip.asc',
      'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip',
      'lemonz-explorer-v0.1.0-shielded-only-web-dist.zip.asc',
      'lemonz-portal-v0.1.0-shielded-only-web-dist.zip',
      'lemonz-portal-v0.1.0-shielded-only-web-dist.zip.asc',
      'SHA256SUMS.txt',
      'SHA256SUMS.txt.asc',
      'LEMONZ-TESTNET-GPG-PUBKEY.asc',
      'LIVE-SPKI-PINS.txt',
    ]) {
      expect(html).toContain(
        `href="https://github.com/0xLemonz/lemonz-chain/releases/download/v0.1.0-testnet/${f}"`,
      );
    }
    expect(html).not.toContain('href="/downloads/');
    // Per-platform cards, badges, exact sizes and SHA-256 prefixes.
    expect(html).toContain('data-testid="download-android"');
    expect(html).toContain('data-testid="download-linux"');
    expect(html).toContain('data-testid="download-windows"');
    expect(html).toContain('lemonzd');
    expect(html).toContain('lemonz-miner');
    expect(html).toContain('Lemonz Cloud Miner 1.0.0');
    expect(html).toContain('62.8 MB');
    expect(html).toContain('2.6 MB');
    expect(html).toContain('2.4 MB');
    expect(html).toContain('Self-signed testnet key');
    expect(html).toContain('GPG only · no Authenticode yet');
    expect(html).toContain('6850157805f0');
    expect(html).toContain('a4daff13fab0');
    expect(html).toContain('Built from commit 4e60fc9');
    expect(html).toContain('6b1edac5');
    expect(html).toContain('abc5104eefd2');
    expect(html).toContain('77a8a1c7d5dd');
    expect(html).toContain('data-testid="download-badge-android"');
    expect(html).toContain('data-testid="download-sig-linux"');
    expect(html).toContain('data-testid="download-sig-windows"');
    // Web bundles + verification files blocks.
    expect(html).toContain('data-testid="downloads-web-bundles"');
    expect(html).toContain('data-testid="download-web-wallet"');
    expect(html).toContain('data-testid="download-web-explorer"');
    expect(html).toContain('data-testid="download-web-portal"');
    expect(html).toContain('22.0 MB');
    expect(html).toContain('7330f4e34d9a');
    expect(html).toContain('d35e482dae97');
    // The Portal's own zip cannot embed its own hash (hash cycle): it points to SHA256SUMS.txt.
    expect(html).toContain('data-testid="download-web-sha-note-portal"');
    expect(html).toContain('SHA-256 listed in signed SHA256SUMS.txt');
    expect(html).toContain('Built from commit 4e60fc9');
    expect(html).toContain('data-testid="downloads-verification"');
    expect(html).toContain('data-testid="verify-file-gpg-pubkey"');
    expect(html).toContain('data-testid="verify-file-spki-pins"');
    // Verification checklist (GPG + SHA-256 only — honest about no Sigstore/SLSA yet).
    expect(html).toContain('data-testid="verify-checklist"');
    expect(html).toContain('SHA-256');
    expect(html).toContain('Ed25519');
    expect(html).toContain('Sigstore/SLSA');
    expect(html).toContain('no hashing/PoW solver');
    expect(html).toContain('sha256sum -c SHA256SUMS.txt');
    expect(html).toContain('gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt');
    expect(html).toContain('lists all 9 release files');
    expect(html).not.toContain('BOOTSTRAP_SPKI_PINS is still pending');
    expect(html).toContain('BuildConfig.BOOTSTRAP_SPKI_PINS');
    expect(html).toContain('6850157805f0');
    const faDownloads = renderToStaticMarkup(<DownloadsSection lang="fa" />);
    expect(faDownloads).toContain('data-testid="downloads-testnet-badge"');
    expect(faDownloads).toContain('Testnet — single-party setup');
    expect(faDownloads).toContain('data-testid="downloads-published"');
    expect(faDownloads).toContain('v0.1.0-testnet');
  });
  it('parameters table lists consensus constants', () => {
    const html = renderToStaticMarkup(<ParametersSection lang="en" />);
    expect(html).toContain('data-testid="parameters-section"');
    expect(html).toContain('60 s');
    expect(html).toContain('64 / 43 votes');
    expect(html).toContain('2,500 LEC');
    expect(html).toContain('16,384 B (k=13)');
    expect(html).toContain('32,768 B (k=15)');
    expect(html).toContain('160,000 lem');
    expect(html).toContain('1,440 blocks / 24 h');
    expect(html).toContain('5 LEC');
    expect(html).toContain('0.25 LEC / block');
    // <480px: stacked card list instead of a scrollable table (locked breakpoint rule).
    expect(html).toContain('hidden overflow-x-auto sm:block');
    expect(html).toContain('divide-y divide-borderSubtle/60 sm:hidden');
    // Phase 14F (O-2): subtitle names MASP v3 and the card shows the pinned v3 hashes/domains.
    expect(html).toContain('Consensus v1 &amp; MASP v3 parameters');
    expect(html).not.toContain('Consensus v1 constants');
    expect(html).toContain('circuit_version_v3: 3');
    expect(html).toContain('5505027 / 5505028');
    expect(html).toContain('vk2_v3_sha256');
    expect(html).toContain('vk_mint_v3_sha256');
    expect(html).toContain('gate_v3_wasm_sha256');
    expect(html).toContain(MASP_V3_PINS.vk2V3Sha256);
    expect(html).toContain(MASP_V3_PINS.vkMintV3Sha256);
    expect(html).toContain(MASP_V3_PINS.gateV3WasmSha256);
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
  });
  it('G-4: parameters card honestly states coinbase rewards are not enforced on the current testnet', () => {
    const en = renderToStaticMarkup(<ParametersSection lang="en" />);
    expect(en).toContain('data-testid="parameters-reward-honesty"');
    expect(en).toContain('not yet enforced on-chain');
    expect(en).toContain('non-paying');
    expect(en).toContain('mainnet design parameters');
    expect(en).toContain('testnet faucet');
    const fa = renderToStaticMarkup(<ParametersSection lang="fa" />);
    expect(fa).toContain('data-testid="parameters-reward-honesty"');
    expect(fa).toContain('پارامترهای طراحی مین‌نت');
    expect(fa).toContain('فعال نیست');
  });
  it('G-6: Android requirements do not claim a foreground service and state mining runs only on Cloudflare Workers', () => {
    const android = DOWNLOADS.find((d) => d.platform === 'android');
    expect(android).toBeDefined();
    expect(android!.requirements).not.toContain('foreground service');
    expect(android!.requirements).toContain('no Android services');
    expect(android!.requirements).toContain('Cloudflare Workers');
    expect(android!.requirements).toContain('no hashing/solver in app');
    const html = renderToStaticMarkup(<DownloadsSection lang="en" />);
    expect(html).not.toContain('foreground service');
    expect(html).toContain('Cloudflare Workers');
    const faHtml = renderToStaticMarkup(<DownloadsSection lang="fa" />);
    expect(faHtml).not.toContain('foreground service');
  });
});

describe('DexPanel', () => {
  const quote = (computeDexQuote(baseInput) as { ok: true; quote: DexQuote }).quote;
  const intent = previewIntent(quote, '0123456789abcdef0123456789abcdef');
  const form: DexForm = {
    pair: 'LEC/BTC',
    side: 'sell_lec',
    amount: '100000000',
    expiryBlocks: '40',
    slippageBps: '50',
    midPriceScaled: '2500000',
  };
  function renderPanel(overrides: Partial<Parameters<typeof DexPanel>[0]> = {}) {
    return renderToStaticMarkup(
      <DexPanel
        lang="en"
        form={form}
        onForm={noop}
        onQuote={noop}
        onIntent={noop}
        onCommit={noop}
        onReveal={noop}
        onSettle={noop}
        onRefund={noop}
        onReset={noop}
        state={initialDexState}
        errorCode={null}
        errorMessage={null}
        quotePreview={null}
        {...overrides}
      />,
    );
  }
  it('renders the four-step flow, leakage notice and disabled actions in idle', () => {
    const html = renderPanel();
    expect(html).toContain('data-testid="dex-panel"');
    expect(html).toContain('data-testid="dex-step-commit"');
    expect(html).toContain('data-testid="dex-step-order_commit"');
    expect(html).toContain('data-testid="dex-step-batch_reveal"');
    expect(html).toContain('data-testid="dex-step-settlement"');
    expect(html).toContain('EncryptedMempool');
    expect(html).toContain('No privacy-in-flight claim');
    expect(html).toContain('Lemonz never holds your keys');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="dex-create-intent"/);
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="dex-commit"/);
  });
  it('shows quote preview and intent with active phase', () => {
    let s = dexReducer(initialDexState, { type: 'quote', quote });
    s = dexReducer(s, { type: 'create_intent', intent });
    s = dexReducer(s, { type: 'commit', batchId: 20 });
    const html = renderPanel({
      state: s,
      quotePreview: {
        expectedOut: quote.expectedOut.toString(),
        minOut: quote.minOut.toString(),
        solverFee: quote.solverFee.toString(),
        expiryHeight: quote.expiryHeight,
        refundHeight: quote.refundHeight,
      },
    });
    expect(html).toContain('data-testid="dex-quote"');
    expect(html).toContain('2493750');
    expect(html).toContain('2481281');
    expect(html).toContain('data-testid="dex-intent"');
    expect(html).toContain(intent.intentId);
    expect(html).toContain('data-testid="dex-phase"');
    expect(html).toContain('committed');
    expect(html).toContain('data-step-state="done"');
    expect(html).toContain('data-step-state="active"');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="dex-reveal"/);
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="dex-settle"/);
  });
  it('shows quote errors and settled banner', () => {
    const err = renderPanel({ errorCode: 'E-0404' });
    expect(err).toContain('data-code="E-0404"');
    let s = dexReducer(initialDexState, { type: 'quote', quote });
    s = dexReducer(s, { type: 'create_intent', intent });
    s = dexReducer(s, { type: 'commit', batchId: 20 });
    s = dexReducer(s, { type: 'reveal' });
    s = dexReducer(s, { type: 'settle' });
    const settled = renderPanel({ state: s });
    expect(settled).toContain('Settlement recorded');
    expect(settled).toContain('became public at batch reveal');
  });
  it('Phase 16D: is unmistakably labeled as an interactive client-side preview + Batch Size = 1 caveat (EN + FA)', () => {
    const en = renderPanel();
    expect(en).toContain('data-testid="dex-preview-banner"');
    expect(en).toContain('Interactive Preview — client-side simulation only, not submitted to the live chain yet');
    expect(en).toContain('data-testid="dex-batch-size-note"');
    expect(en).toContain('Batch Size = 1');
    expect(en).toContain('no transaction, wallet signature or submission to the EncryptedMempool/chain happens');
    // The old unconditional live-submission claim must be gone.
    expect(en).not.toContain('The portal never holds keys or funds: Lemonz Wallet signs the intent');
    const fa = renderPanel({ lang: 'fa' });
    expect(fa).toContain('data-testid="dex-preview-banner"');
    expect(fa).toContain('پیش‌نمایش تعاملی — فقط شبیه‌سازی سمت کلاینت؛ هنوز چیزی به زنجیرهٔ زنده ارسال نمی‌شود');
    expect(fa).toContain('data-testid="dex-batch-size-note"');
    expect(fa).toContain('Batch Size = 1');
  });
});

describe('PortalStatusCard', () => {
  const tip: TipResponse = {
    height: 1234,
    hash: 'ab'.repeat(32),
    prev_hash: 'cd'.repeat(32),
    timestamp: 1_767_000_000,
    epoch: 20,
    finality_state: 'FINALIZED_QC',
    finalized_epoch: 19,
    finalized_height: 1199,
    note_tree_size: 10,
    nullifier_tree_size: 4,
    note_root: 'aa'.repeat(32),
    nullifier_root: 'bb'.repeat(32),
    value_pools_root: 'cc'.repeat(32),
    turnstile_root: 'dd'.repeat(32),
    validator_set_root: 'ee'.repeat(32),
    fee_step: 2,
    marginal_fee_lem: 160_000,
  };
  it('shows fail-closed error when blocked and live tip values when connected', () => {
    const blocked = renderToStaticMarkup(
      <PortalStatusCard lang="en" trustState="blocked" tip={null} status="error" errorCode="E-0501" onRetry={noop} />,
    );
    expect(blocked).toContain('data-testid="status-card"');
    expect(blocked).toContain('data-code="E-0501"');
    expect(blocked).toContain('No protected route');
    const ok = renderToStaticMarkup(
      <PortalStatusCard lang="en" trustState="local" tip={tip} status="ok" errorCode={null} onRetry={noop} />,
    );
    expect(ok).toContain('1234');
    expect(ok).toContain('1199');
    expect(ok).toContain('160000 lem');
    expect(ok).toContain('Local node');
  });
});
