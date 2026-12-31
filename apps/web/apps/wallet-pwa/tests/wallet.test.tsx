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
  OnboardingScreen,
  ReceiveScreen,
  SendScreen,
  VaultScreen,
  type BalanceView,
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

const unknownAll: BalanceView = {
  spendable: { unknown: 'E-0404' },
  pending: { unknown: 'E-0404' },
  incomplete: { unknown: 'E-0404' },
  restricted: { unknown: 'E-0404' },
  scanComplete: false,
  noteCount: 0,
};

const knownBalance: BalanceView = {
  spendable: { known: 125_000_000 },
  pending: { known: 0 },
  incomplete: { unknown: 'E-0403' },
  restricted: { known: 5_000 },
  scanComplete: true,
  noteCount: 3,
};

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

describe('wallet home (4-state Observed balance, sync, grafting)', () => {
  it('shows — with E-0404 (never 0) when blocked and scan incomplete', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        balance={unknownAll}
        progress={null}
        grafting={{ size: 0, completeSubtrees: 0, grafted: 0, verified: 0 }}
        trustState="blocked"
        syncing={false}
        syncErrorCode={null}
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('data-testid="balance-spendable"');
    expect(html).toContain('data-testid="balance-pending"');
    expect(html).toContain('data-testid="balance-incomplete"');
    expect(html).toContain('data-testid="balance-restricted"');
    expect((html.match(/data-testid="observed-unknown"/g) ?? []).length).toBe(4);
    expect(html).toContain('E-0404');
    expect(html).toContain('Fail-Closed');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="sync-button"/);
    expect(html).toContain('never falls back to clearnet');
  });
  it('shows known balances, progress and grafting status when syncing over OHTTP', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        balance={knownBalance}
        progress={{ height: 120, target_height: 1000, blocks_left: 880, pct: 12, eta_seconds: 52800, show_blocks_only: false }}
        grafting={{ size: 65536, completeSubtrees: 4, grafted: 4, verified: 1 }}
        trustState="ohttp"
        syncing={false}
        syncErrorCode={null}
        lastHeight={120}
        anchorNote="Spend-before-Sync anchor: block 119 · valid for 86400 s"
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('1.25');
    expect(html).toContain('0.00005');
    expect(html).toContain('E-0403');
    expect(html).toContain('data-testid="sync-progress"');
    expect(html).toContain('12%');
    expect(html).toContain('880 blocks left');
    expect(html).toContain('ETA ≈ 880 min');
    expect(html).toContain('data-testid="grafting-status"');
    expect(html).toContain('VERIFY_EVERY = 16');
    expect(html).toContain('Spend-before-Sync anchor');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="sync-button"/);
    expect(html).toContain('Remote protected server (OHTTP)');
  });
  it('brand-new wallet before Sync now: honest idle grafting state, no false E-0402', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        balance={unknownAll}
        progress={null}
        grafting={{ size: 0, completeSubtrees: 0, grafted: 0, verified: 0 }}
        kickingIdle
        trustState="local"
        syncing={false}
        syncErrorCode={null}
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('Sync has not started yet.');
    expect(html).toContain('data-state="idle"');
    expect(html).not.toContain('E-0402');
    expect(html).not.toContain('0/0');
  });
  it('surfaces sync errors with an actionable code', () => {
    const html = renderToStaticMarkup(
      <HomeScreen
        lang="en"
        balance={unknownAll}
        progress={null}
        grafting={{ size: 0, completeSubtrees: 0, grafted: 0, verified: 0 }}
        trustState="local"
        syncing={false}
        syncErrorCode="E-0402"
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('data-code="E-0402"');
    expect(html).toContain('Subtree grafting verification failed');
  });
});

describe('wallet receive (zu address + ZIP-321 builder)', () => {
  it('renders bdi address, fresh-address control and built URI', () => {
    const html = renderToStaticMarkup(
      <ReceiveScreen
        lang="en"
        addresses={[zu, tu]}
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
      />,
    );
    expect(html).toContain('data-testid="receive-screen"');
    expect(html).toContain('data-testid="receive-address"');
    expect(html).toContain('<bdi dir="ltr"');
    expect(html).toContain(zu);
    expect(html).toContain('data-testid="new-address"');
    expect(html).toContain('data-testid="built-uri"');
    expect(html).toContain(`lemonz:${zu}?amount=1.25`);
    expect(html).toContain('viewing key sees all of these addresses');
  });
  it('shows URI error code', () => {
    const html = renderToStaticMarkup(
      <ReceiveScreen
        lang="fa"
        addresses={[zu]}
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
        uriError="E-0106"
      />,
    );
    expect(html).toContain('data-code="E-0106"');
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
