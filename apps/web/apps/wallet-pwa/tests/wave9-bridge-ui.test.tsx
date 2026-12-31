/**
 * Phase 9 Wave 2B — `BridgeCard` component tests (SH-42): two directional tabs,
 * pre-sign preview math, honest on-chain-visible notice + timing warning, locked
 * `Unshield` tab (zero fake preview/action), EN + FA RTL copy, responsive tab layout.
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { Lect1AmountParse, Lect1PlanResult } from '@lec/core';
import { BridgeCard, type BridgeCardProps } from '../src/screens';
import { createShieldNote, shieldedNoteCounts, shieldedPendingLem } from '../src/shielded-witness';
import { frToLeHex, hashCm } from '../src/shielded-poseidon';
import { noteCommitmentHex } from '../src/shielded-keys';
import { buildUnshieldPreview } from '../src/shielded-address';

const noop = () => {};
const amount: Lect1AmountParse = { ok: true, lem: 420_000_000n };
const plan: Lect1PlanResult = {
  ok: true,
  selected: [{ txid: 'ab'.repeat(32), vout: 0, valueLem: 1_000_000_000n }],
  totalInLem: 1_000_000_000n,
  changeLem: 580_000_000n,
  feeLem: 0n,
};

const base: BridgeCardProps = {
  lang: 'en',
  tab: 'shield',
  onTab: noop,
  amountText: '4.2',
  onAmountText: noop,
  amountCheck: amount,
  plan,
  spendableCount: 1,
  spendableLem: 1_000_000_000n,
  publicConfirmedLem: 1_000_000_000n,
  shieldedConfirmedLem: 0n,
  shieldedSynced: true,
  publicAddress: 'tut1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
  ownerPkHex: 'cd'.repeat(32),
  busy: false,
  status: { phase: 'idle' },
  blocked: false,
  networkId: 0x54,
  explorerBase: 'https://lemonz-explorer-6zt.pages.dev',
  onConfirm: noop,
  onSyncLeaves: noop,
  onRebroadcast: noop,
  onClearStatus: noop,
  // Phase 9B Wave 2C — Unshield tab props (unlocked with circuit v2).
  notes: [],
  unshieldNoteCm: null,
  onUnshieldNote: noop,
  unshieldRecipient: '',
  onUnshieldRecipient: noop,
  unshieldAmount: '',
  onUnshieldAmount: noop,
  unshieldPreview: buildUnshieldPreview({ amountLem: null, recipient: null, deadlineHeight: 0n }),
  unshieldStatus: { phase: 'idle' },
  unshieldBusy: false,
  onUnshield: noop,
  onUpgradeLegacy: noop,
  upgradeBusy: false,
  upgradeStatus: null,
};

describe('Phase 9 Wave 2B — BridgeCard (EN): active Shield tab preview + honest notices (SH-42)', () => {
  it('renders both directional tabs (Shield active), the pre-sign preview math and the honest visible/warning lines', () => {
    const html = renderToStaticMarkup(<BridgeCard {...base} />);
    expect(html).toContain('data-testid="bridge-card"');
    expect(html).toContain('data-testid="bridge-tab-shield"');
    expect(html).toContain('data-testid="bridge-tab-unshield"');
    // Shield tab is the active (aria-selected) one; Unshield is inactive.
    expect(html).toMatch(/aria-selected="true"[^>]*data-testid="bridge-tab-shield"/);
    expect(html).toMatch(/aria-selected="false"[^>]*data-testid="bridge-tab-unshield"/);
    expect(html).toContain('Shield (Public → Private)');
    expect(html).toContain('Unshield (Private → Public)');
    // Two-tab control + form grids are responsive (single column on 390px, no fixed-width overflow).
    const tabsBefore = html.split('data-testid="bridge-tabs"')[0]?.slice(-300) ?? '';
    expect(tabsBefore).toContain('role="tablist"');
    expect(tabsBefore).toContain('grid-cols-1');
    expect(tabsBefore).toContain('sm:grid-cols-2');
    expect(html).toContain('break-words');
    // From / To line.
    expect(html).toContain('From: Public (tut…)');
    expect(html).toContain('To: Private (Shielded BN254)');
    expect(html).toContain(base.publicAddress);
    // Preview: input 10 LEC, shield 4.2 after fee 0, change 5.8, both balances before → after.
    const preview = html.split('data-testid="bridge-preview"')[1] ?? '';
    expect(preview).toContain('data-testid="bridge-output-after-fee"');
    expect(preview).toContain('4.2 LEC');
    expect(preview).toContain('5.8 LEC');
    expect(preview).toContain('0 LEC');
    expect(preview).toContain('10 LEC');
    const pubAfter = html.split('data-testid="bridge-public-after"')[1] ?? '';
    expect(pubAfter.replace(/\s+/g, ' ')).toContain('10 → 5.8');
    const privAfter = html.split('data-testid="bridge-private-after"')[1] ?? '';
    expect(privAfter.replace(/\s+/g, ' ')).toContain('0 → 0');
    expect(privAfter).toContain('+4.2');
    expect(privAfter.replace(/\s+/g, ' ')).toContain('4.2');
    // Honest on-chain-visible line + timing-correlation warning.
    expect(html).toContain(
      'On-chain visible: amount + tut… address. Your shielded owner_pk stays hidden — wait and vary amounts between Shield and Unshield to reduce timing link.',
    );
    expect(html).toContain('This deposit is public: your tut… address, the amount and the time are visible on-chain.');
    // Confirm button is enabled for a valid amount.
    expect(html).not.toMatch(/<button[^>]*\sdisabled(?:=""|\s|>)[^>]*data-testid="bridge-confirm"/);
    expect(html).toContain('data-testid="bridge-confirm"');
    // No /v1/tx/ lookup anywhere.
    expect(html).not.toContain('/v1/tx/');
  });

  it('renders reconciliation / error states honestly (pending_shield · reconcile, E-0702, queued)', () => {
    const reconcile = renderToStaticMarkup(
      <BridgeCard {...base} status={{ phase: 'reconcile', txid: 'aa'.repeat(32), cmHex: 'bb'.repeat(32), errorCode: 'E-0404', errorMessage: 'Failed to fetch' }} />,
    );
    expect(reconcile).toContain('data-testid="bridge-reconcile"');
    expect(reconcile).toContain('pending_shield · reconcile');
    expect(reconcile).toContain('NO auto-retry');
    expect(reconcile).toContain('data-testid="bridge-rebroadcast"');
    expect(reconcile).toContain('Broadcast again (same cm)');
    expect(reconcile).not.toContain('data-testid="bridge-error"');

    const err = renderToStaticMarkup(
      <BridgeCard {...base} status={{ phase: 'error', errorCode: 'E-0702', errorMessage: 'set a vault password first' }} />,
    );
    expect(err).toContain('data-testid="bridge-error"');
    expect(err).toContain('E-0702');
    expect(err).toContain('Shield failed:');

    const queued = renderToStaticMarkup(
      <BridgeCard {...base} status={{ phase: 'queued', txid: 'aa'.repeat(32), cmHex: 'bb'.repeat(32), blockHeight: null }} />,
    );
    expect(queued).toContain('data-testid="bridge-result"');
    expect(queued).toContain('pending_shield');

    const confirmed = renderToStaticMarkup(
      <BridgeCard {...base} status={{ phase: 'queued', txid: 'aa'.repeat(32), cmHex: 'bb'.repeat(32) }} noteConfirmed={{ leafIndex: 3, height: 12 }} />,
    );
    expect(confirmed).toContain('data-testid="bridge-confirmed"');
    expect(confirmed).toContain('leaf_index');
    expect(confirmed).toContain('12');
    expect(confirmed).not.toContain('data-testid="bridge-result"');
  });
});

describe('Phase 9B Wave 2C — BridgeCard (Unshield tab unlocked with Circuit v2): honest v2 panel, no notes ⇒ clear empty state', () => {
  it('EN: shows the ShieldedActionCircuit v2 LECS2 notice, the v2 badge and a clear no-notes message (no fake preview)', () => {
    const html = renderToStaticMarkup(<BridgeCard {...base} tab="unshield" />);
    expect(html).toContain('data-testid="bridge-unshield-panel"');
    expect(html).toContain('data-testid="bridge-unshield-v2-badge"');
    expect(html).toContain('Unshield (Private → Public) — secure with circuit v2');
    expect(html).toContain('LECS2 bundle (484 B) with ext_data_hash bound inside the proof');
    expect(html).toContain('data-testid="unshield-no-notes"');
    // No note selected ⇒ no form / no fake preview / no confirm button.
    expect(html).not.toContain('data-testid="unshield-preview"');
    expect(html).not.toContain('data-testid="unshield-amount"');
    expect(html).not.toContain('data-testid="unshield-confirm"');
    expect(html).not.toContain('data-testid="bridge-unshield-locked"');
  });

  it('FA: renders the Persian v2 Unshield notice + tab badge (RTL copy)', () => {
    const html = renderToStaticMarkup(<BridgeCard {...base} tab="unshield" lang="fa" />);
    expect(html).toContain('data-testid="bridge-unshield-panel"');
    expect(html).toContain('Unshield (پرایوت → پابلیک) — امن با مدار v2');
    expect(html).toContain('باندل LECS2 (۴۸۴ بایت) و ext_data_hash داخل پروف');
    expect(html).toContain('v2');
    expect(html).toContain('data-testid="bridge-tab-shield"');
    expect(html).toContain('Shield (پابلیک → پرایوت)');
    expect(html).toContain('Unshield (پرایوت → پابلیک)');
  });
});

describe('Phase 9 Wave 2B — BridgeCard (FA RTL): Persian preview copy + dir="ltr" around numbers', () => {
  it('renders the Persian honest notice, warning and preview with bdi dir="ltr" numbers', () => {
    const html = renderToStaticMarkup(<BridgeCard {...base} lang="fa" />);
    expect(html).toContain('پل Bridge: پابلیک → پرایوت');
    expect(html).toContain('از: پابلیک (tut…)');
    expect(html).toContain('به: پرایوت (Shielded BN254)');
    expect(html).toContain('قابل‌مشاهده روی زنجیره: مبلغ + آدرس tut….');
    expect(html).toContain('owner_pk محرمانهٔ شما پنهان می‌ماند');
    expect(html).toContain('این واریز عمومی است: آدرس tut…، مبلغ و زمان آن روی زنجیره دیده می‌شود.');
    expect(html).toContain('پیش‌نمایش پیش از امضا');
    expect(html).toContain('Shield کن (پابلیک → پرایوت)');
    // Numbers stay LTR inside Persian text.
    const pubAfter = html.split('data-testid="bridge-public-after"')[1] ?? '';
    expect(pubAfter).toContain('dir="ltr"');
    expect(pubAfter.replace(/\s+/g, ' ')).toContain('10 → 5.8');
    // Wrap-safe labels for mobile.
    expect(html).toContain('break-words');
    expect(html).not.toContain('/v1/tx/');
  });
});

describe('Phase 9 Wave 2B — pending_shield note helpers (createShieldNote / counts / pending lem)', () => {
  it('createShieldNote derives a fresh canonical note with status pending_shield + source shield', () => {
    const ownerPkHex = frToLeHex(hashCm(7n, 8n, 9n, 10n));
    const note = createShieldNote({ ownerPkHex, valueLem: 420_000_000n });
    expect(note.status).toBe('pending_shield');
    expect(note.source).toBe('shield');
    expect(note.value_lem).toBe('420000000');
    expect(note.leaf_index).toBeNull();
    expect(note.height).toBeNull();
    expect(note.cm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(note.cm_hex).toBe(noteCommitmentHex(420_000_000n, ownerPkHex, note.rho_hex, note.rcm_hex));
    // Fresh note on every call (CSPRNG rho/rcm).
    const note2 = createShieldNote({ ownerPkHex, valueLem: 420_000_000n });
    expect(note2.cm_hex).not.toBe(note.cm_hex);
    expect(() => createShieldNote({ ownerPkHex, valueLem: 0n })).toThrow();
  });

  it('counts pending_shield seamlessly alongside pending in counts + pending lem', () => {
    const ownerPkHex = frToLeHex(hashCm(7n, 8n, 9n, 10n));
    const pendingShield = createShieldNote({ ownerPkHex, valueLem: 420_000_000n });
    const mintedPending = createShieldNote({ ownerPkHex, valueLem: 100_000_000n });
    const pendingMint = { ...mintedPending, status: 'pending' as const, source: undefined };
    const notes = [pendingShield, pendingMint];
    expect(shieldedPendingLem(notes)).toBe(520_000_000n);
    const counts = shieldedNoteCounts(notes);
    expect(counts.pending).toBe(2);
    expect(counts.confirmed).toBe(0);
    expect(counts.spent).toBe(0);
  });
});
