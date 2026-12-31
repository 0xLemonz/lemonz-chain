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
  SendScreen,
  VaultScreen,
  buildHomeBalanceTiles,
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

type HomeShielded = { synced: boolean; confirmedLem: bigint; pendingLem: bigint; confirmedCount: number; pendingCount: number };
type HomePublic = { loaded: boolean; confirmedLem: bigint | null; pendingInLem: bigint | null; error: string | null };

const LEC = 100_000_000n;
const syncedTen: HomeShielded = { synced: true, confirmedLem: 10n * LEC, pendingLem: 0n, confirmedCount: 1, pendingCount: 0 };
const notSynced: HomeShielded = { synced: false, confirmedLem: 0n, pendingLem: 0n, confirmedCount: 0, pendingCount: 0 };
const publicWith = (confirmedLem: bigint | null, pendingInLem: bigint | null = 0n, loaded = true): HomePublic => ({
  loaded,
  confirmedLem,
  pendingInLem,
  error: null,
});
const publicMissing: HomePublic = { loaded: false, confirmedLem: null, pendingInLem: null, error: null };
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

describe('wallet home — real Total / Private (Shielded BN254) / Public (tut…) / Pending tiles', () => {
  it('renders real live numbers with BigInt sums: 10 LEC private + 2.5 LEC public = 12.5 LEC total', () => {
    const shielded: HomeShielded = { synced: true, confirmedLem: 10n * LEC, pendingLem: 0n, confirmedCount: 1, pendingCount: 0 };
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        shielded={shielded}
        publicBalance={publicWith(25n * LEC / 10n, 0n)}
      />,
    );
    expect(html).toContain('data-testid="home-screen"');
    expect(tileValue(html, 'balance-total')).toBe('12.5');
    expect(tileValue(html, 'balance-private')).toBe('10');
    expect(tileValue(html, 'balance-public')).toBe('2.5');
    expect(tileValue(html, 'balance-pending')).toBe('0');
    expect(tileSubtitle(html, 'balance-total')).toBe('Private 10 · Public 2.5');
    expect(tileSubtitle(html, 'balance-private')).toBe('1 confirmed note');
    expect(tileSubtitle(html, 'balance-public')).toBe('confirmed · transparent (not private)');
    expect(tileSubtitle(html, 'balance-pending')).toBe('no pending txs');
    // Real shielded state never shows legacy Halo2 error codes on the Home tiles.
    expect(html).not.toContain('E-0404');
    expect(html).not.toContain('E-0403');
    expect(html).not.toContain('Scan not complete yet');
  });

  it('adds pending (private + public incoming) in BigInt with an exact breakdown subtitle', () => {
    const shielded: HomeShielded = { synced: true, confirmedLem: 10n * LEC, pendingLem: 10n * LEC, confirmedCount: 1, pendingCount: 1 };
    const html = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={shielded} publicBalance={publicWith(2n * LEC + 5n, 1n * LEC + 3n)} />,
    );
    // Total = 10 + 2.00000005 = 12.00000005 (no float drift); pending = 10 + 1.00000003 = 11.00000003
    expect(tileValue(html, 'balance-total')).toBe('12.00000005');
    expect(tileChip(html, 'balance-total')).toBe('');
    expect(tileSubtitle(html, 'balance-total')).toBe('+ 11.00000003 LEC pending');
    expect(tileValue(html, 'balance-private')).toBe('10');
    expect(tileChip(html, 'balance-private')).toBe('waiting for block');
    expect(tileSubtitle(html, 'balance-private')).toBe('10 LEC pending · 1 note');
    expect(tileValue(html, 'balance-public')).toBe('2.00000005');
    expect(tileChip(html, 'balance-public')).toBe('pending in');
    expect(tileSubtitle(html, 'balance-public')).toBe('+ 1.00000003 LEC pending incoming');
    expect(tileValue(html, 'balance-pending')).toBe('11.00000003');
    expect(tileSubtitle(html, 'balance-pending')).toBe('Private 10 · Public 1.00000003');
  });

  it('shows “—” for genuinely unknown sides — never an invented zero, never E-0404', () => {
    const html = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={notSynced} publicBalance={publicMissing} />,
    );
    for (const id of ['balance-total', 'balance-private', 'balance-public', 'balance-pending']) {
      expect(tileValue(html, id)).toBe('—');
      expect(html).toContain(`data-testid="${id}" data-known="false"`);
    }
    expect(tileChip(html, 'balance-total')).toBe('Not synced yet');
    expect(tileChip(html, 'balance-private')).toBe('Not synced yet');
    expect(tileChip(html, 'balance-public')).toBe('Not loaded');
    expect(tileChip(html, 'balance-pending')).toBe('Not synced yet');
    expect(html).not.toContain('E-0404');
    expect(html).not.toContain('0 LEC');
    expect(tileSubtitle(html, 'balance-total')).toBe('Waiting for both balances to load');
  });

  it('shows a real 0 LEC when synced and empty, and partial when only one side is loaded', () => {
    const zero = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={notSynced} publicBalance={publicWith(0n, 0n)} />,
    );
    expect(tileValue(zero, 'balance-private')).toBe('—');
    expect(tileValue(zero, 'balance-public')).toBe('0');
    expect(tileValue(zero, 'balance-total')).toBe('—');
    expect(tileChip(zero, 'balance-total')).toBe('Partial');
    expect(tileSubtitle(zero, 'balance-total')).toBe('Public 0 LEC · Private not synced yet');

    const emptySynced = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={notSynced} publicBalance={publicMissing} />,
    );
    expect(tileValue(emptySynced, 'balance-private')).toBe('—');

    const allZero = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={{ synced: true, confirmedLem: 0n, pendingLem: 0n, confirmedCount: 0, pendingCount: 0 }} publicBalance={publicWith(0n, 0n)} />,
    );
    expect(tileValue(allZero, 'balance-total')).toBe('0');
    expect(tileValue(allZero, 'balance-private')).toBe('0');
    expect(tileValue(allZero, 'balance-public')).toBe('0');
    expect(tileValue(allZero, 'balance-pending')).toBe('0');
    expect(tileSubtitle(allZero, 'balance-private')).toBe('No confirmed shielded notes');
    expect(tileSubtitle(allZero, 'balance-pending')).toBe('no pending txs');
  });

  it('renders crisp Persian RTL labels for the four tiles', () => {
    const html = renderToStaticMarkup(
      <HomeScreen lang="fa" shielded={syncedTen} publicBalance={publicWith(25n * LEC / 10n, 0n)} />,
    );
    expect(html).toContain('جمع کل');
    expect(html).toContain('پرایوت — Shielded');
    expect(html).toContain('پابلیک — tut…');
    expect(html).toContain('در انتظار');
    expect(tileValue(html, 'balance-total')).toBe('12.5');
    expect(tileSubtitle(html, 'balance-total')).toBe('پرایوت 10 · پابلیک 2.5');
    expect(tileSubtitle(html, 'balance-pending')).toBe('تراکنش در انتظاری نیست');
  });

  it('buildHomeBalanceTiles stays pure and honest when only shielded is synced', () => {
    const tiles = buildHomeBalanceTiles('en', { synced: true, confirmedLem: 10n * LEC, pendingLem: 10n * LEC, confirmedCount: 1, pendingCount: 1 }, publicMissing);
    expect(tiles.map((t) => t.testId)).toEqual(['balance-total', 'balance-private', 'balance-public', 'balance-pending']);
    expect(tiles[0]!.value).toBe('—');
    expect(tiles[0]!.chip).toBe('Partial');
    expect(tiles[0]!.subtitle).toBe('Private 10 LEC · Public not loaded yet');
    expect(tiles[1]!.value).toBe('10');
    expect(tiles[2]!.value).toBe('—');
    expect(tiles[3]!.value).toBe('—');
    expect(tiles[3]!.subtitle).toBe('Private 10 LEC · Public not loaded yet');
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

describe('wallet receive — real Shielded key first, real Public address second, legacy Halo2 collapsed', () => {
  const OWNER_PK = 'ab'.repeat(32);
  const renderReceive = (overrides: Partial<Parameters<typeof ReceiveScreen>[0]> = {}) =>
    renderToStaticMarkup(
      <ReceiveScreen
        lang="en"
        shieldedOwnerPkHex={OWNER_PK}
        publicAddress={tu}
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
        {...overrides}
      />,
    );

  it('puts the real Shielded BN254 owner_pk (Copy Shielded Key) FIRST and the real Public tut… address SECOND', () => {
    const html = renderReceive();
    expect(html).toContain('data-testid="receive-screen"');
    // 1) Real shielded receiving key (owner_pk, 64 hex) + visible Copy Shielded Key button.
    expect(html).toContain('data-testid="receive-shielded-card"');
    expect(html).toContain('data-testid="receive-shielded-key"');
    expect(html).toContain(OWNER_PK);
    expect(html).toContain('data-testid="receive-shielded-key-copy"');
    expect(html).toContain('data-testid="receive-shielded-copy-button"');
    expect(html).toContain('Copy Shielded Key');
    expect(html).toContain('Private — shielded');
    expect(html).toContain(
      'Share this 64-hex key with anyone sending you a private LECS1 payment on testnet — never share your seed phrase or nk.',
    );
    // 2) Real public LEC receiving address (tut…) + Public — not private badge.
    expect(html).toContain('data-testid="receive-public-card"');
    expect(html).toContain('data-testid="receive-public-address"');
    expect(html).toContain(tu);
    expect(html).toContain('data-testid="receive-public-copy-button"');
    expect(html).toContain('Copy Public Address');
    expect(html).toContain('Public — not private');
    expect(html).toContain('public-badge');
    // Ordering: shielded key → public address → collapsed legacy Halo2 drawer.
    const iShielded = html.indexOf('data-testid="receive-shielded-card"');
    const iPublic = html.indexOf('data-testid="receive-public-card"');
    const iLegacy = html.indexOf('data-testid="legacy-halo2-receive-details"');
    expect(iShielded).toBeGreaterThan(-1);
    expect(iPublic).toBeGreaterThan(iShielded);
    expect(iLegacy).toBeGreaterThan(iPublic);
  });

  it('collapses the legacy 2,711-char Halo2 zut… address + ZIP-321 builder into a closed <details> drawer', () => {
    const html = renderReceive();
    const legacyStart = html.indexOf('data-testid="legacy-halo2-receive-details"');
    const detailsTag = html.slice(html.lastIndexOf('<details', legacyStart), legacyStart + 1);
    expect(detailsTag).not.toMatch(/\bopen\b/);
    expect(html).toContain('Advanced — legacy Halo2 zut… address');
    // Legacy content stays reachable inside the drawer (so nobody hits it by accident).
    const legacyHtml = html.slice(legacyStart);
    expect(legacyHtml).toContain('data-testid="receive-address"');
    expect(legacyHtml).toContain(zu);
    expect(legacyHtml).toContain('data-testid="new-address"');
    expect(legacyHtml).toContain('data-testid="built-uri"');
    expect(legacyHtml).toContain(`lemonz:${zu}?amount=1.25`);
    expect(legacyHtml).toContain('viewing key sees all of these addresses');
  });

  it('shows honest “deriving…” placeholders while the keys are not derived yet', () => {
    const html = renderReceive({ shieldedOwnerPkHex: null, publicAddress: '' });
    expect(html).toContain('data-testid="receive-shielded-key-missing"');
    expect(html).toContain('data-testid="receive-public-address-missing"');
    expect(html).not.toContain('data-testid="receive-shielded-key"');
    expect(html).not.toContain('data-testid="receive-public-address"');
  });

  it('renders Persian RTL labels and keeps the legacy URI error code inside the drawer', () => {
    const html = renderReceive({ lang: 'fa', uriError: 'E-0106', builtUri: null });
    expect(html).toContain('دریافت محرمانه — Shielded BN254 (LECS1)');
    expect(html).toContain('دریافت عمومی — LEC پابلیک (tut…)');
    expect(html).toContain('پیشرفته — آدرس قدیمی Halo2 (zut…)');
    expect(html).toContain('data-code="E-0106"');
    expect(html).toContain('محرمانه — پرایوت');
    expect(html).toContain('کپی کلید محرمانه');
  });
});

describe('wallet send (validation, poisoning red diff, privacy sheet)', () => {
  function makeEval(address: string, amount: string, history: string[], transport: 'ohttp' | 'blocked' = 'ohttp'): SendEvaluation {
    return evaluateSend({
      input: { address, amountText: amount, memoText: '', addressReused: false },
      networkId: 0x4c,
      history,
      transport,
    });
  }
  function renderSend(ev: SendEvaluation, overrides: Partial<Parameters<typeof SendScreen>[0]> = {}) {
    return renderToStaticMarkup(
      <SendScreen
        lang="en"
        address={ev.destination.ok ? ev.destination.canonical : 'bad-address'}
        onAddress={noop}
        amountText="1.25"
        onAmountText={noop}
        memoText=""
        onMemoText={noop}
        evaluation={ev}
        history={[zu]}
        onReview={noop}
        privacyOpen={false}
        accepted={[]}
        onToggleConsent={noop}
        onClosePrivacy={noop}
        onProceed={noop}
        sendErrorCode={null}
        sendResult={null}
        transportState="ohttp"
        onClearResult={noop}
        {...overrides}
      />,
    );
  }
  it('shows actionable address error and disables review', () => {
    const ev = makeEval('bad-address', '1', [zu]);
    const html = renderSend(ev);
    expect(html).toContain('role="alert"');
    expect(html).toContain('Not a Lemonz address');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="review-send"/);
  });
  it('labels transparent tu… recipient as public and disables memo', () => {
    const ev = makeEval(tu, '1.25', [zu]);
    const html = renderSend(ev);
    expect(html).toContain('data-testid="dest-kind"');
    expect(html).toContain('Transparent (tu…) — public');
    expect(html).toContain('Memo is not allowed on a transparent');
    expect(html).toMatch(/<input[^>]*disabled=""[^>]*data-testid="send-memo"/);
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="review-send"/);
  });
  it('renders Address Poisoning side-by-side red diff for a valid lookalike', () => {
    const ev = makeEval(lookalike, '1.25', [zu]);
    expect(ev.poisoning).not.toBeNull();
    const html = renderSend(ev);
    expect(html).toContain('data-testid="address-diff"');
    expect(html).toContain('Address Poisoning');
    expect(html).toContain('data-testid="diff-candidate"');
    expect(html).toContain('data-testid="diff-previous"');
    expect(html).toContain('bg-danger/25');
  });
  it('opens the two-column Privacy Implications Sheet with consent gating', () => {
    const ev = makeEval(tu, '1.25', [zu]);
    const html = renderSend(ev, { privacyOpen: true, accepted: [] });
    expect(html).toContain('data-testid="privacy-sheet"');
    expect(html).toContain('PI-UNSHIELDED');
    expect(html).toContain('PI-POOL-CROSS');
    expect(html).toContain('Becomes public');
    expect(html).toContain('Stays private');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="privacy-proceed"/);
    const accepted = renderSend(ev, { privacyOpen: true, accepted: ['PI-UNSHIELDED', 'PI-POOL-CROSS'] });
    expect(accepted).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="privacy-proceed"/);
  });
  it('shows fail-closed error when sending with no protected route, and success summary', () => {
    const ev = makeEval(zu, '1.25', [zu]);
    const blockedHtml = renderSend(ev, { sendErrorCode: 'E-0501', transportState: 'blocked' });
    expect(blockedHtml).toContain('data-code="E-0501"');
    expect(blockedHtml).toContain('Fail-Closed');
    const okHtml = renderSend(ev, {
      sendResult: { txid: 'ab'.repeat(32), feeLem: '160000', changeLem: '125000000', proofBytes: 44_000 },
    });
    expect(okHtml).toContain('data-testid="send-result"');
    expect(okHtml).toContain('k = 13');
    expect(okHtml).toContain('160000');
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
