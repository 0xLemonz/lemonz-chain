import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  bech32mDecode,
  bech32mEncode,
  checkAddressPoisoning,
  evaluateSend,
  initWasmFromBytes,
  loadWasm,
  parseVaultInfo,
  validateDestination,
  type SendEvaluation,
  type VaultInfo,
} from '@lec/core';
import {
  HomeScreen,
  LegacyHalo2SyncDetails,
  OnboardingScreen,
  ReceiveScreen,
  ShieldedSendCard,
  VaultScreen,
  buildHomeBalanceTiles,
  type ShieldedFlowProps,
  type ShieldedNoteView,
} from '../src/screens';
import { initialOnboarding, onboardingReducer } from '@lec/core';

let zu = '';
let tu = '';
let lookalike = '';
let wasm: Awaited<ReturnType<typeof loadWasm>>;

beforeAll(async () => {
  const bytes = readFileSync(
    fileURLToPath(new URL('../../../packages/core/src/wasm/pkg/lec_wasm_bg.wasm', import.meta.url)),
  );
  wasm = await initWasmFromBytes(new Uint8Array(bytes));
  const d = JSON.parse(wasm.derive_keys_json('22'.repeat(32), 0, 0x4c, 0));
  zu = d.zu;
  tu = d.tu;
  const dec = bech32mDecode(zu);
  if ('error' in dec) throw new Error('decode');
  const m = new Uint8Array(dec.payload);
  m[70] = m[70]! ^ 0x01;
  lookalike = bech32mEncode('zu', m);
});

const noop = () => {};

describe('wallet onboarding (1-tap + deferred backup)', () => {
  it('renders welcome and creating states with 1-tap create button', () => {
    const html = renderToStaticMarkup(
      <OnboardingScreen
        lang="en"
        state={initialOnboarding}
        onStart={noop}
        onDeferBackup={noop}
        onGoToBackup={noop}
        onPhraseSaved={noop}
        onReset={noop}
      />,
    );
    expect(html).toContain('data-testid="onboarding-welcome"');
    expect(html).toContain('Create wallet (1 tap)');
    expect(html).toContain('Viewing access can never be revoked');
    const creating = renderToStaticMarkup(
      <OnboardingScreen
        lang="en"
        state={onboardingReducer(initialOnboarding, { type: 'create-start' })}
        onStart={noop}
        onDeferBackup={noop}
        onGoToBackup={noop}
        onPhraseSaved={noop}
        onReset={noop}
      />,
    );
    expect(creating).toContain('Creating…');
    expect(creating).toMatch(/<button[^>]*disabled=""[^>]*data-testid="create-wallet"/);
  });
  it('shows ready state with deferred-backup warning and backup CTA', () => {
    let s = onboardingReducer(initialOnboarding, { type: 'create-start' });
    s = onboardingReducer(s, { type: 'create-ready', recoveryPhrase: 'x', accountPath: "m/32'/19525'/0'/0'" });
    s = onboardingReducer(s, { type: 'defer-backup' });
    const html = renderToStaticMarkup(
      <OnboardingScreen lang="fa" state={s} onStart={noop} onDeferBackup={noop} onGoToBackup={noop} onPhraseSaved={noop} onReset={noop} />,
    );
    expect(html).toContain('data-testid="onboarding-ready"');
    expect(html).toContain('پشتیبان‌گیری به تعویق افتاد');
    expect(html).toContain('19525');
    expect(html).toContain('data-testid="go-backup"');
  });
});

type HomeShielded = {
  synced: boolean;
  confirmedLem: bigint;
  pendingLem: bigint;
  confirmedCount: number;
  pendingCount: number;
  legacyConfirmedCount?: number;
  legacyConfirmedLem?: bigint;
};

const LEC = 100_000_000n;
const syncedTen: HomeShielded = { synced: true, confirmedLem: 10n * LEC, pendingLem: 0n, confirmedCount: 1, pendingCount: 0 };
const notSynced: HomeShielded = { synced: false, confirmedLem: 0n, pendingLem: 0n, confirmedCount: 0, pendingCount: 0 };
const emptyGrafting = { size: 0, completeSubtrees: 0, grafted: 0, verified: 0 };

function tileValue(html: string, id: string): string {
  const m = new RegExp(`data-testid="${id}-value"[^>]*>([^<]*)<`).exec(html);
  return m ? (m[1] ?? '') : '';
}
function tileChip(html: string, id: string): string {
  const m = new RegExp(`data-testid="${id}-chip"[^>]*>([^<]*)<`).exec(html);
  return m ? (m[1] ?? '') : '';
}
function tileSubtitle(html: string, id: string): string {
  const m = new RegExp(`data-testid="${id}-subtitle"[^>]*>([^<]*)<`).exec(html);
  return m ? (m[1] ?? '') : '';
}

describe('wallet home — Shielded-Only unified Private LEC / Pending / Notes / Legacy v1 tiles (zero Public)', () => {
  it('renders the single Private LEC balance with spendable / pending / notes breakdown and no Public tile', () => {
    const html = renderToStaticMarkup(<HomeScreen lang="en" shielded={syncedTen} />);
    expect(html).toContain('data-testid="home-screen"');
    expect(tileValue(html, 'balance-private')).toBe('10');
    expect(tileValue(html, 'balance-pending')).toBe('0');
    expect(tileValue(html, 'balance-notes')).toBe('1');
    expect(tileValue(html, 'balance-legacy')).toBe('0');
    expect(tileSubtitle(html, 'balance-private')).toBe('Spendable 10 · Pending 0 · 1 note');
    expect(tileSubtitle(html, 'balance-pending')).toBe('no pending notes');
    expect(tileSubtitle(html, 'balance-notes')).toBe('1 confirmed · 0 pending');
    expect(tileSubtitle(html, 'balance-legacy')).toBe('No legacy notes left');
    expect(html).not.toContain('data-testid="balance-total"');
    expect(html).not.toContain('data-testid="balance-public"');
    expect(html).not.toContain('tut…');
    expect(html).toContain('One private LEC coin');
    expect(html).toContain('data-testid="masp-assets-card"');
    expect(html).toContain('No private tokens yet');
    expect(html).not.toContain('E-0404');
    expect(html).not.toContain('E-0403');
    expect(html).not.toContain('Scan not complete yet');
  });

  it('shows pending notes and legacy v1 notes exactly (BigInt, no float drift)', () => {
    const shielded: HomeShielded = {
      synced: true,
      confirmedLem: 10n * LEC + 5n,
      pendingLem: 10n * LEC + 3n,
      confirmedCount: 2,
      pendingCount: 1,
      legacyConfirmedCount: 1,
      legacyConfirmedLem: 2n * LEC,
    };
    const html = renderToStaticMarkup(<HomeScreen lang="en" shielded={shielded} />);
    expect(tileValue(html, 'balance-private')).toBe('10.00000005');
    expect(tileValue(html, 'balance-pending')).toBe('10.00000003');
    expect(tileChip(html, 'balance-private')).toBe('waiting for block');
    expect(tileChip(html, 'balance-pending')).toBe('waiting for block');
    expect(tileSubtitle(html, 'balance-private')).toBe('Spendable 10.00000005 · Pending 10.00000003 · 2 notes');
    expect(tileSubtitle(html, 'balance-pending')).toBe('1 note waiting for a block');
    expect(tileValue(html, 'balance-legacy')).toBe('2');
    expect(tileChip(html, 'balance-legacy')).toBe('spendable');
    expect(tileSubtitle(html, 'balance-legacy')).toBe('1 legacy note — auto-upgraded to v3 on your next send');
  });

  it('shows “—” when not synced yet — never an invented zero, never E-0404', () => {
    const html = renderToStaticMarkup(<HomeScreen lang="en" shielded={notSynced} />);
    for (const id of ['balance-private', 'balance-pending', 'balance-notes', 'balance-legacy']) {
      expect(tileValue(html, id)).toBe('—');
      expect(html).toContain(`data-testid="${id}" data-known="false"`);
    }
    expect(tileChip(html, 'balance-private')).toBe('Not synced yet');
    expect(tileChip(html, 'balance-pending')).toBe('');
    expect(html).not.toContain('E-0404');
    expect(html).not.toContain('0 LEC');
    expect(html).toContain('data-testid="masp-assets-card"');
  });

  it('lists private MASP v3 assets aggregated from shielded token notes (LEC excluded)', () => {
    const assetId = 'cd'.repeat(32);
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        shielded={syncedTen}
        assets={[{ assetIdHex: assetId, symbol: 'TOK', decimals: 8, spendable: 1_500_000_000n, pending: 0n, noteCount: 3 }]}
      />,
    );
    expect(html).toContain('data-testid="masp-assets-list"');
    expect(html).toContain('data-testid="masp-asset-row"');
    expect(html).toContain('TOK');
    expect(html).toContain('15');
    expect(html).toContain('3 private notes');
    expect(html).not.toContain('masp-assets-empty');
  });

  it('renders crisp Persian RTL labels for the four Shielded-Only tiles', () => {
    const html = renderToStaticMarkup(<HomeScreen lang="fa" shielded={syncedTen} />);
    expect(html).toContain('LEC خصوصی');
    expect(html).toContain('در انتظار');
    expect(html).toContain('یادداشت‌ها');
    expect(html).toContain('میراث v1');
    expect(html).not.toContain('پابلیک');
    expect(html).not.toContain('tut…');
    expect(tileValue(html, 'balance-private')).toBe('10');
    expect(tileSubtitle(html, 'balance-pending')).toBe('یادداشت در انتظاری نیست');
    expect(tileSubtitle(html, 'balance-private')).toBe('قابل‌خرج 10 · در انتظار 0 · 1 یادداشت');
  });

  it('buildHomeBalanceTiles stays pure and honest when not synced yet', () => {
    const tiles = buildHomeBalanceTiles('en', { synced: true, confirmedLem: 10n * LEC, pendingLem: 10n * LEC, confirmedCount: 1, pendingCount: 1 });
    expect(tiles.map((t) => t.testId)).toEqual(['balance-private', 'balance-pending', 'balance-notes', 'balance-legacy']);
    expect(tiles[0]!.value).toBe('10');
    expect(tiles[1]!.value).toBe('10');
    const un = buildHomeBalanceTiles('en', notSynced);
    for (const t of un) {
      expect(t.value).toBe('—');
      expect(t.known).toBe(false);
    }
  });
});

describe('wallet home — collapsed legacy Halo2 sync inspector at the bottom', () => {
  it('renders a collapsed-by-default <details> with the legacy sync card inside (EN)', () => {
    const html = renderToStaticMarkup(
      <LegacyHalo2SyncDetails
        lang="en"
        progress={null}
        grafting={emptyGrafting}
        trustState="ohttp"
        syncing={false}
        syncErrorCode={null}
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toMatch(/^<details[^>]*data-testid="legacy-halo2-sync-details"/);
    expect(html).not.toMatch(/<details[^>]*\bopen\b/);
    expect(html).toContain('Advanced — legacy Halo2 sync inspector');
    expect(html).toContain('data-testid="sync-card"');
    expect(html).toContain('data-testid="grafting-status"');
    expect(html).toContain('VERIFY_EVERY = 16');
    expect(html).toContain('data-testid="sync-button"');
    expect(html).toContain('Sync has not started yet.');
  });

  it('keeps the honest blocked state and real errors reachable inside the drawer', () => {
    const html = renderToStaticMarkup(
      <LegacyHalo2SyncDetails
        lang="en"
        progress={{ height: 120, target_height: 1000, blocks_left: 880, pct: 12, eta_seconds: 52800, show_blocks_only: false }}
        grafting={{ size: 65536, completeSubtrees: 4, grafted: 4, verified: 1 }}
        kickingIdle
        trustState="blocked"
        syncing={false}
        syncErrorCode="E-0404"
        lastHeight={120}
        anchorNote="Spend-before-Sync anchor: block 119 · valid for 86400 s"
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('data-testid="sync-progress"');
    expect(html).toContain('12%');
    expect(html).toContain('880 blocks left');
    expect(html).toContain('data-code="E-0404"');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="sync-button"/);
    expect(html).toContain('never falls back to clearnet');
    expect(html).toContain('Spend-before-Sync anchor');
    expect(html).toContain('Legacy Halo2 sync has not run yet');
  });

  it('renders the Persian drawer label', () => {
    const html = renderToStaticMarkup(
      <LegacyHalo2SyncDetails
        lang="fa"
        progress={null}
        grafting={emptyGrafting}
        trustState="local"
        syncing={false}
        syncErrorCode={null}
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('پیشرفته — بازبینی سینک قدیمی Halo2');
  });
});

describe('wallet receive — one-time zuot1… address primary, SHIELDED owner_pk second, legacy Halo2 collapsed (zero public)', () => {
  const OWNER_PK = 'ab'.repeat(32);
  const renderReceive = (overrides: Partial<Parameters<typeof ReceiveScreen>[0]> = {}) =>
    renderToStaticMarkup(
      <ReceiveScreen
        lang="en"
        shieldedOwnerPkHex={OWNER_PK}
        addresses={[zu]}
        activeIndex={0}
        onActiveIndex={noop}
        onNewAddress={noop}
        amountText="1.25"
        onAmountText={noop}
        memoText="invoice #7"
        onMemoText={noop}
        messageText="for lunch"
        onMessageText={noop}
        builtUri={`lemonz:${zu}?amount=1.25`}
        onBuildUri={noop}
        uriError={null}
        oneTimeAddresses={[]}
        onNewOneTimeAddress={noop}
        oneTimeBusy={false}
        oneTimeMessage={null}
        networkId={0x4c}
        {...overrides}
      />,
    );

  it('shows the one-time Made zuot1… card BEFORE the shielded owner_pk card, and NO public tut… card at all', () => {
    const html = renderReceive();
    expect(html).toContain('data-testid="receive-screen"');
    expect(html).toContain('data-testid="receive-onetime-card"');
    expect(html).toContain('data-testid="receive-static-address-block"');
    expect(html).toContain('data-testid="receive-shielded-card"');
    expect(html).toContain('data-testid="receive-shielded-key"');
    expect(html).toContain(OWNER_PK);
    expect(html).toContain('Copy Shielded Key');
    expect(html).toContain('Private — shielded');
    expect(html).toContain('Shielded receiving key — MASP v3 (LEC)');
    // Zero public card / address anywhere.
    expect(html).not.toContain('data-testid="receive-public-card"');
    expect(html).not.toContain('data-testid="receive-public-address"');
    expect(html).not.toContain('Copy Public Address');
    expect(html).not.toContain('Public — not private');
    expect(html).not.toContain('tut1');
    const iOneTime = html.indexOf('data-testid="receive-onetime-card"');
    const iShielded = html.indexOf('data-testid="receive-shielded-card"');
    const iLegacy = html.indexOf('data-testid="legacy-halo2-receive-details"');
    expect(iOneTime).toBeGreaterThan(-1);
    expect(iShielded).toBeGreaterThan(iOneTime);
    expect(iLegacy).toBeGreaterThan(iShielded);
  });

  it('collapses the legacy Halo2 zut… address + ZIP-321 builder into a closed <details> drawer', () => {
    const html = renderReceive();
    const legacyStart = html.indexOf('data-testid="legacy-halo2-receive-details"');
    const detailsTag = html.slice(html.lastIndexOf('<details', legacyStart), legacyStart + 1);
    expect(detailsTag).not.toMatch(/\bopen\b/);
    expect(html).toContain('Advanced — legacy Halo2 zut… address');
    const legacyHtml = html.slice(legacyStart);
    expect(legacyHtml).toContain('data-testid="receive-address"');
    expect(legacyHtml).toContain(zu);
    expect(legacyHtml).toContain('data-testid="new-address"');
    expect(legacyHtml).toContain('data-testid="built-uri"');
    expect(legacyHtml).toContain(`lemonz:${zu}?amount=1.25`);
    expect(legacyHtml).toContain('viewing key sees all of these addresses');
  });

  it('shows honest “deriving…” placeholders while the key / one-time address are not ready yet', () => {
    const html = renderReceive({ shieldedOwnerPkHex: null });
    expect(html).toContain('data-testid="receive-shielded-key-missing"');
    expect(html).toContain('data-testid="receive-onetime-empty"');
    expect(html).not.toContain('data-testid="receive-shielded-key"');
    expect(html).toContain('No one-time address yet — press “New one-time address”.');
  });

  it('renders Persian RTL labels and keeps the legacy URI error code inside the drawer', () => {
    const html = renderReceive({ lang: 'fa', uriError: 'E-0106', builtUri: null });
    expect(html).toContain('آدرس یک‌بارمصرف — Stealth (zuot1…)');
    expect(html).toContain('کلید دریافتی محرمانه — MASP v3 (LEC)');
    expect(html).toContain('پیشرفته — آدرس قدیمی Halo2 (zut…)');
    expect(html).toContain('data-code="E-0106"');
    expect(html).toContain('محرمانه — پرایوت');
    expect(html).toContain('کپی کلید محرمانه');
    expect(html).not.toContain('دریافت عمومی');
  });
});

describe('wallet send — Shielded Transfer (LECS3 / MASP v3): validation, asset selector, legacy notes, progress & result', () => {
  const RECIPIENT = '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07';
  const mkFlow = (over: Partial<ShieldedFlowProps> = {}): ShieldedFlowProps => ({
    ownerPkHex: 'ab'.repeat(32),
    notes: [],
    spendableLem: 10n * LEC,
    faucetState: { phase: 'idle' },
    recipient: RECIPIENT,
    onRecipient: noop,
    amountText: '2.5',
    onAmountText: noop,
    sendState: { phase: 'idle' },
    onSend: noop,
    onCancelSend: noop,
    onDismissSend: noop,
    ...over,
  });
  const note = (over: Partial<ShieldedNoteView> = {}): ShieldedNoteView => ({
    cm_hex: '11'.repeat(32),
    value_lem: '1000000000',
    leaf_index: 0,
    height: 5,
    status: 'confirmed',
    ...over,
  });

  it('renders the Shielded-Only LECS3 card: recipient error, amount error, and disables send', () => {
    const bad = renderToStaticMarkup(<ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ recipient: 'tut1qxyz', amountText: 'abc' })} />);
    expect(bad).toContain('data-testid="shielded-send-section"');
    expect(bad).toContain('Send Shielded (LECS3 / MASP v3)');
    expect(bad).toContain('Sender, receiver, amount &amp; asset type stay hidden');
    expect(bad).toContain('data-testid="shielded-send-recipient-error"');
    expect(bad).toContain('Recipient must be a zuot1…/zu2… address or a canonical owner_pk (64 hex chars).');
    expect(bad).toContain('data-testid="shielded-send-amount-error"');
    expect(bad).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
    const ok = renderToStaticMarkup(<ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ notes: [note()] })} />);
    expect(ok).not.toContain('data-testid="shielded-send-recipient-error"');
    expect(ok).not.toContain('data-testid="shielded-send-amount-error"');
    expect(ok).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
    expect(ok).toContain('Send Shielded (LECS3)');
    expect(ok).toContain('Fee 0');
  });

  it('flags an insufficient balance and the zero-notes state honestly', () => {
    const over = renderToStaticMarkup(<ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ notes: [note()], amountText: '25' })} />);
    expect(over).toContain('data-testid="shielded-send-insufficient"');
    expect(over).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
    const none = renderToStaticMarkup(<ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ notes: [], spendableLem: 0n })} />);
    expect(none).toContain('data-testid="shielded-send-no-notes"');
    expect(none).toContain('No confirmed shielded note yet — claim the voucher faucet (10 LEC), then Sync shielded leaves after a block.');
  });

  it('offers the asset selector with private MASP v3 token assets (LEC + token)', () => {
    const assetId = 'cd'.repeat(32);
    const html = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({
          notes: [note()],
          assets: [
            { assetIdHex: '0'.repeat(64), symbol: 'LEC', decimals: 8, spendable: 10n * LEC, noteCount: 1 },
            { assetIdHex: assetId, symbol: 'TOK', decimals: 8, spendable: 5n * LEC, noteCount: 1 },
          ],
        })}
      />,
    );
    expect(html).toContain('data-testid="shielded-send-asset"');
    expect(html).toContain('LEC');
    expect(html).toContain('TOK');
    expect(html).toContain('Amount (LEC)');
  });

  it('renders busy stages (download bytes / prove / submit LECS3) with Cancel', () => {
    const proving = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({ notes: [note()], sendState: { phase: 'proving_groth16', elapsedMs: 4200 }, sendBusy: true })}
      />,
    );
    expect(proving).toContain('data-testid="shielded-send-progress"');
    expect(proving).toContain('data-stage="proving_groth16"');
    expect(proving).toContain('data-testid="shielded-send-cancel"');
    const submitting = renderToStaticMarkup(
      <ShieldedSendCard lang="en" blocked={false} flow={mkFlow({ notes: [note()], sendState: { phase: 'submitting_lecs3', elapsedMs: 5000 }, sendBusy: true })} />,
    );
    expect(submitting).toContain('data-stage="submitting_lecs3"');
    expect(submitting).toContain('Submitting LECS3 bundle to /v1/submit');
  });

  it('renders the done result (txid, 420 B LECS3, change, recipient package) and error states', () => {
    const done = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({
          notes: [note()],
          sendState: {
            phase: 'done',
            elapsedMs: 21000,
            txid: 'ef'.repeat(32),
            bundleBytes: 420,
            changeLem: '750000000',
            recipientPackage: { cm_hex: '44'.repeat(32), value_lem: '250000000', rho_hex: '55'.repeat(32), rcm_hex: '66'.repeat(32), owner_pk_hex: RECIPIENT },
          },
        })}
      />,
    );
    expect(done).toContain('data-testid="shielded-send-result"');
    expect(done).toContain('LECS3 bundle accepted into the shielded mempool');
    expect(done).toContain('ef'.repeat(32));
    expect(done).toContain('420 B LECS3');
    expect(done).toContain('7.5 LEC');
    expect(done).toContain('data-testid="shielded-send-recipient-package"');
    const err = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={mkFlow({ notes: [note()], sendState: { phase: 'error', elapsedMs: 10, errorCode: 'E-1103', errorMessage: 'bad witness' } })}
      />,
    );
    expect(err).toContain('data-testid="shielded-send-error"');
    expect(err).toContain('E-1103');
  });

  it('renders Persian RTL labels for the Shielded send card', () => {
    const html = renderToStaticMarkup(<ShieldedSendCard lang="fa" blocked={false} flow={mkFlow({ notes: [note()] })} />);
    expect(html).toContain('ارسال محرمانه (LECS3 / MASP v3)');
    expect(html).toContain('فرستنده، گیرنده، مبلغ و نوع دارایی پنهان است');
    expect(html).toContain('ارسال محرمانه (LECS3)');
    expect(html).toContain('دارایی');
    expect(html).toContain('گیرنده — آدرس zuot1…/zu2… یا کلید owner_pk');
  });
});

describe('wallet vault (WebAuthn PRF / password / recovery, viewing-key warning)', () => {
  const incomplete: VaultInfo = {
    wraps: ['password'],
    policyOk: false,
    policyCode: 'E-0702',
    hasRecovery: false,
    unlocked: true,
    vaultId: 'aa'.repeat(32),
    createdAt: 1,
  };
  const complete: VaultInfo = {
    wraps: ['password', 'recovery', 'webauthn-prf'],
    policyOk: true,
    policyCode: null,
    hasRecovery: true,
    unlocked: false,
    vaultId: 'bb'.repeat(32),
    createdAt: 1,
  };
  function renderVault(info: VaultInfo, overrides: Partial<Parameters<typeof VaultScreen>[0]> = {}) {
    return renderToStaticMarkup(
      <VaultScreen
        lang="en"
        info={info}
        password=""
        onPassword={noop}
        onUnlockPassword={noop}
        recovery=""
        onRecovery={noop}
        onUnlockRecovery={noop}
        prfSupported={false}
        onUnlockPrf={noop}
        newPassword=""
        onNewPassword={noop}
        onSetPassword={noop}
        newRecoveryPhrase=""
        onGenerateRecovery={noop}
        backupRevealed={false}
        onRevealBackup={noop}
        onMarkBackupSaved={noop}
        onEnablePrf={noop}
        onLock={noop}
        vaultErrorCode={null}
        viewKeyAck={{ warningRead: false, confirmChecked: false, typedWord: '' }}
        onViewKeyAck={noop}
        viewKeyDialogOpen={false}
        onOpenViewKeyDialog={noop}
        onCloseViewKeyDialog={noop}
        onConfirmViewKey={noop}
        viewKeyRevealed={false}
        {...overrides}
      />,
    );
  }
  it('warns when policy is incomplete (deferred backup) and lists wraps', () => {
    const html = renderVault(incomplete);
    expect(html).toContain('Vault policy incomplete (E-0702)');
    expect(html).toContain('password ✓');
    expect(html).toContain('Set password (Argon2id wrap)');
    expect(html).toContain('data-testid="generate-recovery"');
    expect(html).toContain('data-testid="vault-lock"');
    expect(html).toContain('PRF not supported (E-0703)');
    // Wave 6 P2: the PRF button stays clickable so the Vault can answer E-0703 immediately
    // (probePrfSupport) instead of failing silently after a wait.
    expect(html).toMatch(/<button[^>]*data-testid="enable-prf"/);
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="enable-prf"/);
  });
  it('shows unlock factors when locked and policy satisfied', () => {
    const html = renderVault(complete, { prfSupported: true });
    expect(html).toContain('Multi-factor policy satisfied.');
    expect(html).toContain('data-testid="unlock-password"');
    expect(html).toContain('data-testid="unlock-recovery"');
    expect(html).toContain('Unlock with WebAuthn PRF');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="unlock-prf"/);
    expect(html).toContain('webauthn-prf ✓');
    const noPrf = renderVault(complete, { prfSupported: false });
    expect(noPrf).toMatch(/<button[^>]*data-testid="unlock-prf"/);
    expect(noPrf).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="unlock-prf"/);
  });
  it('reveals recovery phrase only after explicit action, and gates viewing-key export', () => {
    const hidden = renderVault(incomplete, { newRecoveryPhrase: 'alpha beta gamma', backupRevealed: false });
    expect(hidden).toContain('data-testid="reveal-backup"');
    expect(hidden).not.toContain('data-testid="recovery-phrase"');
    const revealed = renderVault(incomplete, { newRecoveryPhrase: 'alpha beta gamma', backupRevealed: true });
    expect(revealed).toContain('data-testid="recovery-phrase"');
    expect(revealed).toContain('alpha beta gamma');

    const warningClosed = renderVault(complete, { viewKeyDialogOpen: false });
    expect(warningClosed).not.toContain('data-testid="viewing-key-warning"');
    const warningOpen = renderVault(complete, {
      viewKeyDialogOpen: true,
      viewKeyAck: { warningRead: false, confirmChecked: false, typedWord: '' },
    });
    expect(warningOpen).toContain('data-testid="viewing-key-warning"');
    expect(warningOpen).toContain('Viewing access cannot be revoked');
    expect(warningOpen).toMatch(/<button[^>]*disabled=""[^>]*data-testid="viewkey-confirm"/);
    const warningReady = renderVault(complete, {
      viewKeyDialogOpen: true,
      viewKeyAck: { warningRead: true, confirmChecked: true, typedWord: 'REVOKE-NOTHING' },
    });
    expect(warningReady).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="viewkey-confirm"/);
    const exported = renderVault(complete, { viewKeyRevealed: true });
    expect(exported).toContain('Viewing-key export happens locally only');
  });
  it('parseVaultInfo parses WASM info_json shape', () => {
    const info = parseVaultInfo(JSON.stringify({ ok: true, wraps: ['password', 'recovery'], policy_ok: true, policy_code: null, has_recovery: true, unlocked: false, vault_id: 'ab', created_at: 5 }));
    expect(info.wraps).toEqual(['password', 'recovery']);
    expect(info.policyOk).toBe(true);
    expect(info.policyCode).toBeNull();
  });
  it('address poisoning helper sanity (same lookalike)', () => {
    expect(checkAddressPoisoning(lookalike, [zu])).not.toBeNull();
    expect(checkAddressPoisoning(zu, [zu])).toBeNull();
  });
});

describe('default network for newly created 1-tap wallets (Live Testnet → faucet out-of-the-box)', () => {
  it('DEFAULT_WALLET_NETWORK_ID is testnet 0x54 and WASM-derived keys yield zut…/tut… addresses', async () => {
    const { DEFAULT_WALLET_NETWORK_ID } = await import('../src/network');
    expect(DEFAULT_WALLET_NETWORK_ID).toBe(0x54);
    const d = JSON.parse(wasm.derive_keys_json('44'.repeat(32), 0, DEFAULT_WALLET_NETWORK_ID, 0)) as { zu: string; tu: string };
    expect(d.zu.startsWith('zut1')).toBe(true);
    expect(d.tu.startsWith('tut1')).toBe(true);
    expect(d.tu.length).toBe(46);
    expect(validateDestination(d.tu, DEFAULT_WALLET_NETWORK_ID).ok).toBe(true);
    // Compact claim body stays far under the wallet proxy's 1 KiB actual-byte cap.
    expect(new TextEncoder().encode(JSON.stringify({ address: d.tu })).length).toBeLessThan(1024);
  });
});
