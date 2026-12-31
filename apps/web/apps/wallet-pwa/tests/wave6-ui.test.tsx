// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  initialOnboarding,
  type OnboardingState,
  type SendEvaluation,
  type VaultInfo,
} from '@lec/core';
import {
  HomeScreen,
  LegacyHalo2SyncDetails,
  OnboardingScreen,
  SendScreen,
  UnlockWalletScreen,
  VaultScreen,
} from '../src/screens';
import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};

let mounted: Root | null = null;
let container: HTMLDivElement | null = null;

function mount(node: ReactElement): HTMLDivElement {
  container = document.createElement('div');
  document.body.appendChild(container);
  mounted = createRoot(container);
  act(() => {
    mounted!.render(node);
  });
  return container;
}

afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
});

function click(el: Element | null): void {
  expect(el).not.toBeNull();
  act(() => {
    (el as HTMLElement).click();
  });
}

function setTextareaValue(el: HTMLTextAreaElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')!.set!;
  act(() => {
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

const emptyGrafting = { size: 0, completeSubtrees: 0, grafted: 0, verified: 0 };
const unSyncedShielded = { synced: false, confirmedLem: 0n, pendingLem: 0n, confirmedCount: 0, pendingCount: 0 };
const unLoadedPublic = { loaded: false, confirmedLem: null, pendingInLem: null, error: null };

describe('Wave 6 — Home shows neutral idle shielded/public tiles before the first sync', () => {
  it('shows a neutral idle state (— Not synced yet) instead of red E-0404 before any network error', () => {
    const html = renderToStaticMarkup(
      <HomeScreen lang="en" shielded={unSyncedShielded} publicBalance={unLoadedPublic} />,
    );
    expect(html).toContain('data-testid="home-screen"');
    expect(html).toContain('Not synced yet');
    expect(html).toContain('data-testid="balance-total" data-known="false"');
    expect(html).toContain('data-testid="balance-private" data-known="false"');
    expect(html).toContain('data-testid="balance-public" data-known="false"');
    expect(html).toContain('data-testid="balance-pending" data-known="false"');
    expect(html).not.toContain('E-0404');
    expect(html).not.toContain('E-0403');
    expect(html).not.toContain('Private sync');
    expect(html).not.toContain('grafting-status');
  });

  it('keeps a real E-0404 only inside the collapsed legacy Halo2 drawer (never on the top tiles)', () => {
    const html = renderToStaticMarkup(
      <LegacyHalo2SyncDetails
        lang="en"
        progress={null}
        grafting={emptyGrafting}
        kickingIdle={false}
        trustState="live"
        syncing={false}
        syncErrorCode="E-0404"
        lastHeight={null}
        anchorNote={null}
        onSync={noop}
        onRetryTransport={noop}
      />,
    );
    expect(html).toContain('E-0404');
    expect(html).toMatch(/^<details[^>]*data-testid="legacy-halo2-sync-details"/);
    expect(html).not.toMatch(/<details[^>]*\bopen\b/);
  });
});

describe('Wave 6 — restore from 24 words on the landing screen', () => {
  it('opens the restore panel with a single-paste textarea (autocorrect/capitalize/spellcheck off) and calls onRestore', () => {
    let restored: string | null = null;
    const c = mount(
      <OnboardingScreen
        lang="en"
        state={initialOnboarding}
        onStart={noop}
        onRestore={(p) => {
          restored = p;
        }}
        onDeferBackup={noop}
        onGoToBackup={noop}
        onPhraseSaved={noop}
        onReset={noop}
      />,
    );
    expect(c.querySelector('[data-testid="create-wallet"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="restore-wallet"]')?.textContent).toContain('Restore from 24 words');
    expect(c.querySelector('[data-testid="restore-phrase-input"]')).toBeNull();

    click(c.querySelector('[data-testid="restore-wallet"]'));
    const ta = c.querySelector('[data-testid="restore-phrase-input"]') as HTMLTextAreaElement;
    expect(ta).not.toBeNull();
    expect(ta.getAttribute('autocomplete')).toBe('off');
    expect(ta.getAttribute('autocorrect')).toBe('off');
    expect(ta.getAttribute('autocapitalize')).toBe('off');
    expect(ta.getAttribute('spellcheck')).toBe('false');

    const words = Array.from({ length: 24 }, (_, i) => `word${i}`).join(' ');
    setTextareaValue(ta, `  ${words.toUpperCase()}  `);
    click(c.querySelector('[data-testid="restore-confirm"]'));
    expect(restored).toBeTruthy();
    expect(restored!.trim().split(/\s+/).length).toBe(24);
  });

  it('shows a clear E-0904 error for an invalid phrase (OnboardingState errorCode)', () => {
    const bad: OnboardingState = { ...initialOnboarding, errorCode: 'E-0904' };
    const html = renderToStaticMarkup(
      <OnboardingScreen lang="en" state={bad} onStart={noop} onRestore={noop} onDeferBackup={noop} onGoToBackup={noop} onPhraseSaved={noop} onReset={noop} />,
    );
    expect(html).toContain('data-code="E-0904"');
    expect(html).toContain('Recovery phrase is invalid');
  });
});

describe('Wave 6 — Unlock wallet screen after reload (encrypted IndexedDB vault)', () => {
  it('unlocks with a passphrase and requires explicit confirmation before Reset deletes the record', () => {
    let unlockedWith: string | null = null;
    let reset = false;
    const c = mount(
      <UnlockWalletScreen
        lang="en"
        password=""
        onPassword={noop}
        onUnlock={(p) => {
          unlockedWith = p;
        }}
        errorCode={null}
        onResetConfirmed={() => {
          reset = true;
        }}
      />,
    );
    expect(c.querySelector('[data-testid="unlock-wallet"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="unlock-wallet-password"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="reset-wallet-confirm"]')).toBeNull();

    // Reset needs two explicit steps — first click only opens the confirmation panel.
    click(c.querySelector('[data-testid="reset-wallet-button"]'));
    expect(reset).toBe(false);
    expect(c.querySelector('[data-testid="reset-wallet-confirm-panel"]')).not.toBeNull();
    click(c.querySelector('[data-testid="reset-wallet-cancel"]'));
    expect(c.querySelector('[data-testid="reset-wallet-confirm-panel"]')).toBeNull();
    click(c.querySelector('[data-testid="reset-wallet-button"]'));
    click(c.querySelector('[data-testid="reset-wallet-confirm"]'));
    expect(reset).toBe(true);

    // Wrong passphrase error is shown locally (E-0701).
    const errHtml = renderToStaticMarkup(
      <UnlockWalletScreen lang="en" password="nope" onPassword={noop} onUnlock={noop} errorCode="E-0701" onResetConfirmed={noop} />,
    );
    expect(errHtml).toContain('data-code="E-0701"');
    expect(unlockedWith).toBeNull();
  });
});

describe('Wave 6 — P2 send with zero notes + persisted vault note + locked nav', () => {
  it('Send with zero spendable notes shows a clear friendly message', () => {
    const evaluation: SendEvaluation = {
      destination: { ok: false, message: 'Destination address is required.' } as unknown as SendEvaluation['destination'],
      amountLem: null,
      amountError: false,
      memoAllowed: false,
      poisoning: null,
      implications: [],
      canReview: false,
    };
    const html = renderToStaticMarkup(
      <SendScreen
        lang="en"
        address=""
        onAddress={noop}
        amountText=""
        onAmountText={noop}
        memoText=""
        onMemoText={noop}
        evaluation={evaluation}
        history={[]}
        onReview={noop}
        privacyOpen={false}
        accepted={[]}
        onToggleConsent={noop}
        onClosePrivacy={noop}
        onProceed={noop}
        sendErrorCode={null}
        sendResult={null}
        transportState="live"
        onClearResult={noop}
        noSpendableNotes
      />,
    );
    expect(html).toContain('data-testid="send-no-notes"');
    expect(html).toContain('No spendable shielded notes yet — sync or get testnet LEC first.');
  });

  it('Vault shows the encrypted-persistence confirmation only when persisted', () => {
    const info: VaultInfo = {
      wraps: ['password', 'recovery'],
      policyOk: true,
      policyCode: null,
      hasRecovery: true,
      unlocked: true,
      vaultId: 'aa'.repeat(16),
      createdAt: 1,
    };
    const baseProps = {
      lang: 'en' as const,
      info,
      password: '',
      onPassword: noop,
      onUnlockPassword: noop,
      recovery: '',
      onRecovery: noop,
      onUnlockRecovery: noop,
      prfSupported: false,
      onUnlockPrf: noop,
      newPassword: '',
      onNewPassword: noop,
      onSetPassword: noop,
      newRecoveryPhrase: '',
      onGenerateRecovery: noop,
      backupRevealed: false,
      onRevealBackup: noop,
      onMarkBackupSaved: noop,
      onEnablePrf: noop,
      onLock: noop,
      vaultErrorCode: null,
      viewKeyAck: { warningRead: false, confirmChecked: false, typedWord: '' },
      onViewKeyAck: noop,
      viewKeyDialogOpen: false,
      onOpenViewKeyDialog: noop,
      onCloseViewKeyDialog: noop,
      onConfirmViewKey: noop,
      viewKeyRevealed: false,
    };
    expect(renderToStaticMarkup(<VaultScreen {...baseProps} />)).not.toContain('data-testid="vault-persisted"');
    const persisted = renderToStaticMarkup(<VaultScreen {...baseProps} persisted />);
    expect(persisted).toContain('data-testid="vault-persisted"');
    expect(persisted).toContain('Encrypted vault saved on this device');
  });

  it('P1-7: before a wallet exists, Receive/Send/Vault/Network are disabled with a hint while Home is active', () => {
    const html = renderToStaticMarkup(<WalletApp />);
    expect(html).toContain('data-testid="onboarding-welcome"');
    // Home stays the active page.
    expect(html).toMatch(/<button[^>]*data-key="home"[^>]*aria-current="page"/);
    // Locked tabs are disabled + aria-disabled + title hint and never aria-current.
    for (const key of ['receive', 'send', 'vault', 'settings']) {
      const re = new RegExp(`<button[^>]*data-key="${key}"[^>]*>`);
      const tag = html.match(re)?.[0] ?? '';
      expect(tag, key).toContain('disabled=""');
      expect(tag, key).toContain('aria-disabled="true"');
      expect(tag, key).toContain('Create or import a wallet first');
      expect(tag, key).not.toContain('aria-current="page"');
    }
  });
});
