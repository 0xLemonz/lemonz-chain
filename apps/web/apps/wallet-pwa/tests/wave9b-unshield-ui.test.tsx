/**
 * Phase 9B Wave 2C — UI tests for the unlocked `Unshield (z→t)` tab, the calm
 * `v1 Legacy` guard + Upgrade, the pre-sign `ext_data_hash` summary, the
 * `<bdi dir="ltr">` wrapping on every address/hash, and the EN + FA RTL copy.
 *
 * Also covers: the `v1 Legacy` / `v2` note chips in `ShieldedPoolCard`, the
 * Receive `One-Time Address (zuot1…)` section, and the wallet-side
 * `shielded-address` helpers.
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  computeExtDataHashV2,
  diversifiedPkHex,
  encodePublicAddress,
  type OneTimeAddressRecord,
  type ShieldedNoteRecord,
} from '@lec/core';
import { BridgeCard, ReceiveScreen, ShieldedPoolCard, type BridgeCardProps, type ShieldedFlowProps } from '../src/screens';
import {
  buildUnshieldPreview,
  defaultUnshieldDeadline,
  formatDeadlineHeight,
  generateNewOneTimeAddress,
  markOwnerOneTimeUsed,
  staticShieldedAddress,
  oneTimeAddressString,
  verifyOneTimeRecordDerivation,
  decodeShieldedDestination,
  decodeUnshieldRecipient,
} from '../src/shielded-address';
import { frToLeHex } from '../src/shielded-poseidon';

const noop = () => {};
const OWNER = 'ab'.repeat(32);
const NET = 0x54;
const ACCOUNT_ID = new Uint8Array(20).fill(0x1c);
const TUT = encodePublicAddress(ACCOUNT_ID, NET);
const D_HEX = '0102030405060708090a0b';

function makeNote(overrides: Partial<ShieldedNoteRecord> = {}): ShieldedNoteRecord {
  return {
    cm_hex: '11'.repeat(32),
    value_lem: '1000000000',
    rho_hex: '22'.repeat(32),
    rcm_hex: '33'.repeat(32),
    owner_pk_hex: OWNER,
    leaf_index: 0,
    height: 5,
    status: 'confirmed',
    ...overrides,
  };
}

const v2Note = makeNote({ cm_hex: 'aa'.repeat(32), note_version: 2 });
const v1Note = makeNote({ cm_hex: 'bb'.repeat(32) }); // absent note_version ⇒ v1 Legacy

function makePreview(amountLem: bigint | null, recipient: string, deadlineHeight: bigint) {
  const check = recipient.trim() ? decodeUnshieldRecipient(recipient, NET) : null;
  return buildUnshieldPreview({
    amountLem,
    recipient: check && check.ok ? { ok: true, pkh32Hex: check.pkh32Hex } : null,
    deadlineHeight,
  });
}

function makeUnshieldProps(overrides: Partial<BridgeCardProps> = {}): BridgeCardProps {
  const recipient = TUT;
  const amountLem = 700_000_000n;
  return {
    lang: 'en',
    tab: 'unshield',
    onTab: noop,
    amountText: '',
    onAmountText: noop,
    amountCheck: null,
    plan: null,
    spendableCount: 0,
    spendableLem: 0n,
    publicConfirmedLem: null,
    shieldedConfirmedLem: 1_000_000_000n,
    shieldedSynced: true,
    publicAddress: TUT,
    ownerPkHex: OWNER,
    busy: false,
    status: { phase: 'idle' },
    blocked: false,
    networkId: NET,
    explorerBase: 'https://lemonz-explorer-6zt.pages.dev',
    onConfirm: noop,
    onSyncLeaves: noop,
    onRebroadcast: noop,
    onClearStatus: noop,
    notes: [v2Note],
    unshieldNoteCm: v2Note.cm_hex,
    onUnshieldNote: noop,
    unshieldRecipient: recipient,
    onUnshieldRecipient: noop,
    unshieldAmount: '7',
    onUnshieldAmount: noop,
    unshieldPreview: makePreview(amountLem, recipient, 1234n),
    unshieldStatus: { phase: 'idle' },
    unshieldBusy: false,
    onUnshield: noop,
    onUpgradeLegacy: noop,
    upgradeBusy: false,
    upgradeStatus: null,
    ...overrides,
  };
}

describe('Phase 9B Wave 2C — BridgeCard Unshield tab (EN): pre-sign ext_data_hash summary + linkability warning', () => {
  it('shows every ext_data_hash-bound field, payout, short ext hash in <bdi dir="ltr"> and the one-line linkability warning', () => {
    const props = makeUnshieldProps();
    const html = renderToStaticMarkup(<BridgeCard {...props} />);
    expect(html).toContain('data-testid="bridge-unshield-panel"');
    expect(html).toContain('data-testid="unshield-note-picker"');
    expect(html).toContain('data-testid="unshield-note-v2-chip"');
    // Pre-sign summary with EVERY ext_data_hash-bound field.
    const preview = html.split('data-testid="unshield-preview"')[1] ?? '';
    expect(preview).toContain('Pre-sign summary');
    expect(preview).toContain('Recipient (tut…)');
    expect(preview).toContain(TUT);
    expect(preview).toContain('Amount (LEC)');
    expect(preview).toContain('7 LEC');
    expect(preview).toContain('Fee (0 LEC testnet)');
    expect(preview).toContain('0 LEC');
    expect(preview).toContain('deadline_height');
    expect(preview).toContain('1234');
    expect(preview).toContain('You receive (amount − fee)');
    expect(preview).toContain('ext_data_hash');
    // Short hash equals the first 16 hex of the canonical ext_data_hash, in <bdi dir="ltr">.
    const expectedHash = computeExtDataHashV2({
      actionKind: 1,
      recipientPkh32: (() => {
        const p = new Uint8Array(32);
        p.set(ACCOUNT_ID, 0);
        return p;
      })(),
      unshieldAmountLem: 700_000_000n,
      feeLem: 0n,
      deadlineHeight: 1234n,
    });
    expect(props.unshieldPreview.extDataHashFr).toBe(expectedHash);
    const shortHex = `0x${props.unshieldPreview.extDataHashHex.slice(0, 16)}…`;
    expect(preview).toContain(`<bdi dir="ltr">${shortHex}</bdi>`);
    // On-chain visible line + exact linkability warning.
    expect(preview).toContain('data-testid="unshield-visible-line"');
    expect(preview).toContain('On-chain visible: amount (7 LEC) + tut… recipient + the note nullifier.');
    expect(preview).toContain('data-testid="unshield-linkability-warning"');
    expect(preview).toContain(
      'Unshield reveals the amount and recipient; wait between Shield and Unshield and vary amounts to reduce linking.',
    );
    // Every bound field value wrapped in <bdi dir="ltr">.
    expect(html).toContain(`<bdi dir="ltr">${TUT}</bdi>`);
    expect(html).toMatch(/data-testid="unshield-preview-amount"[^>]*>.*<bdi dir="ltr"[^>]*>7 LEC<\/bdi>/s);
    expect(html).toMatch(/data-testid="unshield-preview-deadline"[^>]*>.*<bdi dir="ltr"[^>]*>1234<\/bdi>/s);
    // Confirm enabled for a valid v2 note + recipient + amount.
    expect(html).not.toMatch(/<button[^>]*\sdisabled(?:=""|\s|>)[^>]*data-testid="unshield-confirm"/);
    expect(html).toContain('data-testid="unshield-confirm"');
  });

  it('FA RTL: Persian labels + warning + bdi dir="ltr" values', () => {
    const html = renderToStaticMarkup(<BridgeCard {...makeUnshieldProps({ lang: 'fa' })} />);
    expect(html).toContain('Unshield (پرایوت → پابلیک) — امن با مدار v2');
    expect(html).toContain('پیش‌نمایش پیش از امضا');
    expect(html).toContain('گیرندهٔ (tut…)');
    expect(html).toContain('مبلغ (LEC)');
    expect(html).toContain('کارمزد (۰ LEC تست‌نت)');
    expect(html).toContain('ارتفاع ددلاین (deadline_height)');
    expect(html).toContain('دریافت می‌کنی (مبلغ − کارمزد)');
    expect(html).toContain('آنشیلد مبلغ و گیرنده را آشکار می‌کند؛ بین Shield و Unshield فاصله بینداز و مبلغ‌ها را متفاوت بگیر تا پیوند کمتر شود.');
    expect(html).toContain('آنشیلد کن (پرایوت → پابلیک)');
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('break-words');
  });

  it('deadline 0 renders as "none" (no deadline)', () => {
    const props = makeUnshieldProps({ unshieldPreview: makePreview(700_000_000n, TUT, 0n) });
    const html = renderToStaticMarkup(<BridgeCard {...props} />);
    expect(html).toMatch(/data-testid="unshield-preview-deadline"[^>]*>.*<bdi dir="ltr"[^>]*>none<\/bdi>/s);
    expect(formatDeadlineHeight(0n)).toBe('none');
    expect(formatDeadlineHeight(1234n)).toBe('1234');
  });
});

describe('Phase 9B Wave 2C — v1 Legacy guard: calm explanation + Upgrade (no error toast, no downgrade, no Unshield)', () => {
  it('selecting a v1 Legacy note shows the calm panel + Upgrade button and NO unshield form/preview/error', () => {
    const props = makeUnshieldProps({
      notes: [v1Note, v2Note],
      unshieldNoteCm: v1Note.cm_hex,
      unshieldPreview: makePreview(700_000_000n, TUT, 1234n),
    });
    const html = renderToStaticMarkup(<BridgeCard {...props} />);
    expect(html).toContain('data-testid="unshield-legacy-panel"');
    expect(html).toContain('data-testid="unshield-note-legacy-chip"');
    expect(html).toContain('v1 Legacy');
    expect(html).toContain(
      'This note was created on ShieldedActionCircuit v1 (v1 Legacy). Secure Unshield requires a v2 note. You can upgrade it privately: one v2 self-transfer makes it a v2 note — your funds stay yours.',
    );
    const upgradeBtn = html.match(/<button[^>]*data-testid="unshield-upgrade-legacy"[^>]*>([\s\S]*?)<\/button>/);
    expect(upgradeBtn).not.toBeNull();
    expect(upgradeBtn![0]).toContain('Upgrade to v2 (private self-transfer)');
    expect(upgradeBtn![1]).toContain('Upgrade to v2 (private self-transfer)');
    const openTag = upgradeBtn![0].slice(0, upgradeBtn![0].indexOf('>') + 1);
    expect(openTag).not.toMatch(/\sdisabled(?=\s|>|=)/);
    // Zero cryptic error, zero downgrade prompt, zero Unshield form.
    expect(html).not.toContain('data-testid="unshield-error"');
    expect(html).not.toContain('data-testid="unshield-amount"');
    expect(html).not.toContain('data-testid="unshield-preview"');
    expect(html).not.toContain('data-testid="unshield-confirm"');
    expect(html.toLowerCase()).not.toContain('downgrade');
    // v2 note is still selectable in the picker.
    expect(html).toContain('data-testid="unshield-note-v2-chip"');
  });

  it('FA: Persian calm explanation + Upgrade label', () => {
    const html = renderToStaticMarkup(
      <BridgeCard {...makeUnshieldProps({ lang: 'fa', notes: [v1Note], unshieldNoteCm: v1Note.cm_hex })} />,
    );
    expect(html).toContain('data-testid="unshield-legacy-panel"');
    expect(html).toContain(
      'این یادداشت روی مدار v1 ساخته شده (v1 Legacy). آنشیلد امن به یادداشت v2 نیاز دارد. می‌توانی خصوصی ارتقایش بدهی: یک self-transfer v2 آن را یادداشت v2 می‌کند — پول از آنِ تو می‌ماند.',
    );
    expect(html).toContain('ارتقا به v2 (self-transfer خصوصی)');
    expect(html).toContain('v1 Legacy');
  });
});

describe('Phase 9B Wave 2C — Unshield validation states (recipient / amount / too high)', () => {
  it('disables confirm and explains invalid recipient, invalid amount and amount ≥ note value', () => {
    const badRecipient = renderToStaticMarkup(
      <BridgeCard
        {...makeUnshieldProps({
          unshieldRecipient: 'zz',
          unshieldPreview: makePreview(700_000_000n, 'zz', 1234n),
        })}
      />,
    );
    expect(badRecipient).toContain('data-testid="unshield-recipient-error"');
    expect(badRecipient).toMatch(/<button[^>]*\sdisabled[^>]*data-testid="unshield-confirm"/);

    const badAmount = renderToStaticMarkup(
      <BridgeCard
        {...makeUnshieldProps({
          unshieldAmount: 'abc',
          unshieldPreview: makePreview(null, TUT, 1234n),
        })}
      />,
    );
    expect(badAmount).toContain('data-testid="unshield-amount-error"');
    expect(badAmount).toMatch(/<button[^>]*\sdisabled[^>]*data-testid="unshield-confirm"/);

    const tooHigh = renderToStaticMarkup(
      <BridgeCard
        {...makeUnshieldProps({ unshieldAmount: '10' })}
      />,
    );
    // 10 LEC == note value → change would be 0 → refused (must be < note value)
    expect(tooHigh).toContain('data-testid="unshield-amount-too-high"');
    expect(tooHigh).toMatch(/<button[^>]*\sdisabled[^>]*data-testid="unshield-confirm"/);
    expect(tooHigh).not.toContain('data-testid="unshield-preview"');
  });

  it('renders queued / confirmed / error statuses honestly (txid, error code, no fake success)', () => {
    const queued = renderToStaticMarkup(
      <BridgeCard
        {...makeUnshieldProps({ unshieldStatus: { phase: 'queued', txid: 'cd'.repeat(32), changeCmHex: 'aa'.repeat(32) } })}
      />,
    );
    expect(queued).toContain('data-testid="unshield-result"');
    expect(queued).toContain('cd'.repeat(32));
    expect(queued).toContain('change note pending v2');

    const confirmed = renderToStaticMarkup(
      <BridgeCard {...makeUnshieldProps({ unshieldStatus: { phase: 'confirmed', txid: 'cd'.repeat(32) } })} />,
    );
    expect(confirmed).toContain('data-testid="unshield-confirmed"');

    const err = renderToStaticMarkup(
      <BridgeCard
        {...makeUnshieldProps({ unshieldStatus: { phase: 'error', errorCode: 'E-1103', errorMessage: 'EXT_DATA_MISMATCH' } })}
      />,
    );
    expect(err).toContain('data-testid="unshield-error"');
    expect(err).toContain('E-1103');
    expect(err).toContain('EXT_DATA_MISMATCH');

    const reconcile = renderToStaticMarkup(
      <BridgeCard {...makeUnshieldProps({ unshieldStatus: { phase: 'reconcile', errorCode: 'E-0404' } })} />,
    );
    expect(reconcile).toContain('data-testid="unshield-reconcile"');
    expect(reconcile).toContain('NO auto-retry');
  });
});

describe('Phase 9B Wave 2C — ShieldedPoolCard notes: calm `v1 Legacy` vs `v2` chip', () => {
  const ROOT = 'ab'.repeat(32);
  const baseProps = {
    lang: 'en' as const,
    status: {
      ok: true,
      height: 12,
      shielded_note_tree_size: 2,
      shielded_note_root: ROOT,
      shielded_tx_count: 1,
      shielded_block_count: 1,
      shielded_pending_count: 0,
      shielded_valid_anchor_count: 2,
      shielded_nullifier_count: 0,
      shielded_circuit_version: 1,
      shielded_domain_id: 5_505_025,
    },
    statusError: null,
    params: { ok: true, shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)', shielded_wire_magic: 'LECS1' },
    paramsError: null,
    blocked: false,
    onRefresh: noop,
    onSubmit: noop,
    submitState: { phase: 'idle' as const },
  };
  const flow: ShieldedFlowProps = {
    ownerPkHex: OWNER,
    notes: [
      { cm_hex: 'aa'.repeat(32), value_lem: '500000000', status: 'confirmed', leaf_index: 0, height: 5, note_version: 2 },
      { cm_hex: 'bb'.repeat(32), value_lem: '1000000000', status: 'confirmed', leaf_index: 1, height: 5 },
    ],
    spendableLem: 1_500_000_000n,
    faucetState: { phase: 'idle' },
    recipient: '',
    onRecipient: noop,
    amountText: '',
    onAmountText: noop,
    sendState: { phase: 'idle' },
    onSend: noop,
    onCancelSend: noop,
    onRequestFaucet: noop,
    onSync: noop,
    onDismissSend: noop,
    onImportNote: noop,
    onImportText: noop,
    importText: '',
    importMessage: null,
  };

  it('renders a calm `v1 Legacy` chip on pre-v2 notes and `v2` on v2 notes (never danger/red)', () => {
    const html = renderToStaticMarkup(<ShieldedPoolCard {...baseProps} flow={flow} />);
    expect(html).toContain('data-testid="shielded-note-version-chip"');
    expect(html).toContain('data-version="1"');
    expect(html).toContain('data-version="2"');
    expect(html).toContain('v1 Legacy');
    // Calm styling: neutral surface/border classes, no danger/warning on the chip.
    const chip = html.split('data-testid="shielded-note-version-chip"')[1]?.slice(0, 300) ?? '';
    expect(chip).toContain('bg-surface2');
    expect(chip).not.toContain('text-danger');
    expect(chip).not.toContain('border-danger');
  });
});

describe('Phase 9B Wave 2C — ReceiveScreen One-Time Address (zuot1…) section: EN + FA RTL + bdi', () => {
  const OWNER_PK = '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07';
  const pkD = diversifiedPkHex('07' + '00'.repeat(31), D_HEX);
  const pkD2 = diversifiedPkHex('07' + '00'.repeat(31), '0a0b0c0d0e0f1011121314');
  const records: OneTimeAddressRecord[] = [
    { index: 0, d_hex: D_HEX, owner_pk_hex: pkD, status: 'used', created_at: 100, used_at: 200, use_count: 1 },
    {
      index: 1,
      d_hex: '0a0b0c0d0e0f1011121314',
      owner_pk_hex: pkD2,
      status: 'fresh',
      created_at: 300,
    },
  ];

  const renderReceive = (overrides: Partial<Parameters<typeof ReceiveScreen>[0]> = {}) =>
    renderToStaticMarkup(
      <ReceiveScreen
        lang="en"
        shieldedOwnerPkHex={OWNER_PK}
        publicAddress={TUT}
        addresses={['zut1legacy']}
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
        uriError={null}
        oneTimeAddresses={records}
        onNewOneTimeAddress={noop}
        oneTimeBusy={false}
        oneTimeMessage={null}
        networkId={NET}
        {...overrides}
      />,
    );

  it('EN: shows the Static / Primary zu2… address AND the active one-time zuot1… address + "New one-time address" button + prior-address note', () => {
    const html = renderReceive();
    expect(html).toContain('data-testid="receive-onetime-card"');
    // Static / Primary (zu21…)
    const expectedStatic = staticShieldedAddress(OWNER_PK, NET)!;
    expect(expectedStatic.startsWith('zu21')).toBe(true);
    expect(html).toContain('Static / Primary address (zu2…)');
    expect(html).toContain(expectedStatic);
    // One-time (zuot1…) active + button + prior note exactly as briefed.
    expect(html).toContain('data-testid="receive-onetime-active"');
    const activeAddr = oneTimeAddressString(records[1]!, NET);
    expect(activeAddr.startsWith('zuot1')).toBe(true);
    expect(html).toContain(activeAddr);
    expect(html).toContain('data-testid="receive-onetime-new-button"');
    expect(html).toContain('New one-time address');
    expect(html).toContain('data-testid="receive-onetime-prior-note"');
    expect(html).toContain('Previous addresses still receive funds, but reusing them lowers privacy.');
    // Every address wrapped in <bdi dir="ltr">.
    expect(html).toContain(`<bdi dir="ltr" data-testid="receive-onetime-address"`);
    expect(html).toContain(`<bdi dir="ltr" data-testid="receive-static-address"`);
    // List: both statuses present (Active / Used) + reuse warning on the used row.
    expect(html).toContain('data-testid="receive-onetime-list"');
    expect(html).toContain('data-testid="receive-onetime-row"');
    expect(html).toContain('Active');
    expect(html).toContain('Used');
    expect(html).toContain('data-testid="receive-onetime-reuse-warning"');
    expect(html).toContain(
      'This one-time address was already used — funds are safe and spendable, but they are linkable to the previous payment. Share your fresh one-time address instead.',
    );
  });

  it('FA RTL: «آدرس یک‌بارمصرف جدید» button + Persian prior note + status chips + bdi dir=ltr', () => {
    const html = renderReceive({ lang: 'fa' });
    expect(html).toContain('آدرس یک‌بارمصرف جدید');
    expect(html).toContain('آدرس یک‌بارمصرف — Stealth (zuot1…)');
    expect(html).toContain('آدرس ثابت / اصلی (zu2…)');
    expect(html).toContain('آدرس‌های قبلی هنوز پول دریافت می‌کنند، ولی استفادهٔ دوباره از آن‌ها حریم خصوصی را کم می‌کند.');
    expect(html).toContain('فعال');
    expect(html).toContain('استفاده‌شده');
    expect(html).toContain('این آدرس یک‌بارمصرف قبلاً استفاده شده');
    expect(html).toContain('dir="ltr"');
  });

  it('shows a clear empty state when no one-time address exists yet', () => {
    const html = renderReceive({ oneTimeAddresses: [] });
    expect(html).toContain('data-testid="receive-onetime-empty"');
    expect(html).toContain('data-testid="receive-onetime-new-button"');
    expect(html).not.toContain('data-testid="receive-onetime-address"');
  });
});

describe('Phase 9B Wave 2C — wallet-side stealth helpers (pure local, zero network)', () => {
  it('generates a fresh record (index/d_hex/pk_d), verifies derivation, marks used + reuse', () => {
    const nkHex = frToLeHex(7n);
    let seq = 0;
    const rb = () => {
      seq += 1;
      return Uint8Array.from([seq, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9]);
    };
    const gen = generateNewOneTimeAddress({ nkHex, networkId: NET, otAddresses: [], otNextIndex: 0, nowSec: 10, randomBytes: rb });
    expect(gen.record.status).toBe('fresh');
    expect(gen.record.index).toBe(0);
    expect(gen.otNextIndex).toBe(1);
    expect(gen.record.owner_pk_hex).toBe(diversifiedPkHex(nkHex, gen.record.d_hex));
    expect(gen.address.startsWith('zuot1')).toBe(true);
    expect(verifyOneTimeRecordDerivation(nkHex, gen.record)).toBe(true);
    expect(verifyOneTimeRecordDerivation(frToLeHex(8n), gen.record)).toBe(false);

    const marked = markOwnerOneTimeUsed(gen.otAddresses, gen.record.owner_pk_hex, 'ab'.repeat(32), 20);
    expect(marked.changed).toBe(true);
    expect(marked.wasReuse).toBe(false);
    expect(marked.matched).toMatchObject({ status: 'used', use_count: 1 });
    const reused = markOwnerOneTimeUsed(marked.otAddresses, gen.record.owner_pk_hex, 'cd'.repeat(32), 30);
    expect(reused.wasReuse).toBe(true);
    expect(reused.matched!.use_count).toBe(2);
  });

  it('buildUnshieldPreview binds recipient, amount, fee, deadline into one deterministic ext_data_hash', () => {
    const dec = decodeUnshieldRecipient(TUT, NET);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    const a = buildUnshieldPreview({
      amountLem: 700_000_000n,
      recipient: { ok: true, pkh32Hex: dec.pkh32Hex },
      deadlineHeight: 1234n,
    });
    expect(a.ok).toBe(true);
    expect(a.feeLem).toBe(0n);
    expect(a.payoutLem).toBe(700_000_000n);
    expect(a.actionKind).toBe(1);
    const b = buildUnshieldPreview({
      amountLem: 700_000_000n,
      recipient: { ok: true, pkh32Hex: dec.pkh32Hex },
      deadlineHeight: 1235n,
    });
    expect(a.extDataHashHex).not.toBe(b.extDataHashHex); // deadline participates
    const c = buildUnshieldPreview({
      amountLem: 700_000_001n,
      recipient: { ok: true, pkh32Hex: dec.pkh32Hex },
      deadlineHeight: 1234n,
    });
    expect(c.extDataHashHex).not.toBe(a.extDataHashHex); // amount participates
    // Invalid recipient / zero amount → not ok.
    expect(buildUnshieldPreview({ amountLem: null, recipient: null, deadlineHeight: 0n }).ok).toBe(false);
    expect(defaultUnshieldDeadline(null)).toBe(0n);
    expect(defaultUnshieldDeadline(100)).toBe(820n);
  });

  it('decodeShieldedDestination accepts zuot1… (one_time) and rejects invalid input', () => {
    const pkD = diversifiedPkHex(frToLeHex(7n), D_HEX);
    const addr = oneTimeAddressString({ d_hex: D_HEX, owner_pk_hex: pkD }, NET);
    const ok = decodeShieldedDestination(addr, NET);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.kind).toBe('one_time');
      expect(ok.ownerPkHex).toBe(pkD);
    }
    expect(decodeShieldedDestination('not-an-address', NET).ok).toBe(false);
  });
});
