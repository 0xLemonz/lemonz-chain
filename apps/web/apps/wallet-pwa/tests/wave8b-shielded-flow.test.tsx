// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ShieldedParamsResponse, ShieldedStatusResponse } from '@lec/core';
import { ShieldedPoolCard, type ShieldedFlowProps, type ShieldedSendUiState } from '../src/screens';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};
const ROOT = 'ab'.repeat(32);
const OWNER = '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07';
const RECIPIENT = 'de6e2d314d2fd57153110412f5f2745f2fed94c04a29bbe5a18aac4be567db0d';
const CM_A = 'b2affc12201b3c793029bf107f1b19824db4d7a166f1b53d63d896b7f610b31a';
const CM_B = 'aa'.repeat(32);

const status: ShieldedStatusResponse = {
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
  shielded_last_height: 11,
};

const params: ShieldedParamsResponse = {
  ok: true,
  shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
  shielded_wire_magic: 'LECS1',
  shielded_wire_version: 1,
  vk2_shielded_sha256: '7f'.repeat(32),
};

const baseProps = {
  lang: 'en' as const,
  status,
  statusError: null,
  params,
  paramsError: null,
  blocked: false,
  onRefresh: noop,
  onSubmit: noop,
  submitState: { phase: 'idle' as const },
};

function makeFlow(overrides: Partial<ShieldedFlowProps> = {}): ShieldedFlowProps {
  return {
    ownerPkHex: OWNER,
    notes: [
      { cm_hex: CM_A, value_lem: '1000000000', status: 'confirmed', leaf_index: 0, height: 9 },
      { cm_hex: CM_B, value_lem: '1000000000', status: 'pending', leaf_index: null, height: null },
    ],
    spendableLem: 1_000_000_000n,
    faucetState: { phase: 'idle' },
    recipient: RECIPIENT,
    onRecipient: noop,
    amountText: '2.5',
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
    ...overrides,
  };
}

describe('Phase 8B Wave 7C-4 — ShieldedPoolCard: real shielded wallet + Send Shielded (LECS1) UI', () => {
  it('shows owner_pk with copy, spendable balance in LEC, note statuses, faucet button and honest labels', () => {
    const html = renderToStaticMarkup(<ShieldedPoolCard {...baseProps} flow={makeFlow()} />);
    expect(html).toContain('data-testid="shielded-wallet-flow"');
    expect(html).toContain('data-testid="shielded-owner-pk"');
    expect(html).toContain(OWNER.slice(0, 12));
    expect(html).toContain('data-testid="shielded-owner-pk-copy"');
    expect(html).toContain('data-testid="shielded-spendable-balance"');
    expect(html).toContain('10 LEC');
    expect(html).toContain('data-testid="shielded-notes-list"');
    const rows = html.split('data-testid="shielded-note-row"').length - 1;
    expect(rows).toBe(2);
    expect(html).toContain('data-status="confirmed"');
    expect(html).toContain('confirmed · leaf #0');
    expect(html).toContain('pending — waiting for a block');
    expect(html).toContain('Request Shielded 10 LEC (Faucet)');
    expect(html).toContain('Public Mint → Private Spend (testnet only)');
    // Both honest badges stay visible.
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('v1 explicit value_balance');
    // Raw drawer still present.
    expect(html).toContain('data-testid="shielded-raw-drawer"');
    // Switch form: valid recipient + amount ≤ spendable → enabled.
    expect(html).toMatch(/<button[^>]*data-testid="shielded-send-button"/);
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);
  });

  it('disables Send Shielded for an invalid recipient, an over-balance amount, or no confirmed notes', () => {
    const badRecipient = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ recipient: 'zz', amountText: '1' })} />,
    );
    expect(badRecipient).toContain('data-testid="shielded-send-recipient-error"');
    expect(badRecipient).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);

    const tooMuch = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ amountText: '25' })} />,
    );
    expect(tooMuch).toContain('data-testid="shielded-send-insufficient"');
    expect(tooMuch).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);

    const badAmount = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ amountText: '1.123456789' })} />,
    );
    expect(badAmount).toContain('data-testid="shielded-send-amount-error"');

    const noNotes = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ notes: [], spendableLem: 0n })} />,
    );
    expect(noNotes).toContain('data-testid="shielded-send-no-notes"');
    expect(noNotes).toMatch(/<button[^>]*disabled=""[^>]*data-testid="shielded-send-button"/);

    // Zero-value / zero recipient key is rejected too (recipientFr > 0n).
    const zeroRecipient = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ recipient: '00'.repeat(32) })} />,
    );
    expect(zeroRecipient).toContain('data-testid="shielded-send-recipient-error"');
  });

  it('renders the 4 real send stages with live elapsed timer, download bytes/total and a Cancel button', () => {
    const downloading: ShieldedSendUiState = {
      phase: 'downloading_pk',
      elapsedMs: 4200,
      progress: { loaded: 1_048_576, total: 7_496_816, source: 'network' },
    };
    const html = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ sendState: downloading, sendBusy: true })} />,
    );
    expect(html).toContain('data-testid="shielded-send-progress"');
    expect(html).toContain('data-stage="downloading_pk"');
    expect(html).toContain('data-testid="shielded-send-elapsed"');
    expect(html).toContain('4.2s');
    expect(html).toContain('1048576 / 7496816 B');
    expect(html).toContain('Preparing proving key (pk2)');
    expect(html).toContain('data-testid="shielded-send-cancel"');
    expect(html).toContain('Cancel');

    const cached = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({
          sendState: { phase: 'downloading_pk', elapsedMs: 80, progress: { source: 'cache' } },
          sendBusy: true,
        })}
      />,
    );
    expect(cached).toContain('proving key loaded from local cache (integrity verified)');

    const proving = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ sendState: { phase: 'proving_groth16', elapsedMs: 12300 }, sendBusy: true })} />,
    );
    expect(proving).toContain('data-stage="proving_groth16"');
    expect(proving).toContain('Proving Groth16 (BN254)');
    expect(proving).toContain('12.3s');
    expect(proving).toContain('terminate');
    expect(proving).toContain('data-testid="shielded-send-cancel"');

    const preparing = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ sendState: { phase: 'preparing_witness', elapsedMs: 150 }, sendBusy: true })} />,
    );
    expect(preparing).toContain('Preparing witness (LECW1)');

    const submitting = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ sendState: { phase: 'submitting_lecs1', elapsedMs: 20000 }, sendBusy: true })} />,
    );
    expect(submitting).toContain('data-stage="submitting_lecs1"');
    expect(submitting).toContain('Submitting LECS1 bundle to /v1/submit');
  });

  it('renders the real done payload (txid, 404 B bundle, change, recipient package JSON) and error/cancelled states', () => {
    const done = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({
          sendState: {
            phase: 'done',
            elapsedMs: 23100,
            txid: 'ef'.repeat(32),
            bundleBytes: 404,
            changeLem: '750000000',
            recipientPackage: {
              cm_hex: CM_A,
              value_lem: '250000000',
              rho_hex: '05' + '00'.repeat(31),
              rcm_hex: '06' + '00'.repeat(31),
              owner_pk_hex: RECIPIENT,
            },
          },
        })}
      />,
    );
    expect(done).toContain('data-testid="shielded-send-result"');
    expect(done).toContain('LECS1 bundle accepted into the shielded mempool');
    expect(done).toContain('ef'.repeat(32));
    expect(done).toContain('404 B LECS1');
    expect(done).toContain('7.5 LEC');
    expect(done).toContain('data-testid="shielded-send-recipient-package"');
    expect(done).toContain('data-testid="shielded-send-recipient-package-json"');
    expect(done).toContain(RECIPIENT);
    expect(done).toContain('23.1s');

    const err = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({ sendState: { phase: 'error', errorCode: 'E-1109', errorMessage: 'PK_PIN_MISMATCH: bad' } })}
      />,
    );
    expect(err).toContain('data-testid="shielded-send-error"');
    expect(err).toContain('E-1109');
    expect(err).toContain('PK_PIN_MISMATCH');

    const cancelled = renderToStaticMarkup(
      <ShieldedPoolCard {...baseProps} flow={makeFlow({ sendState: { phase: 'cancelled', elapsedMs: 900 } })} />,
    );
    expect(cancelled).toContain('data-testid="shielded-send-cancelled"');
    expect(cancelled).toContain('WASM memory freed');
  });

  it('renders faucet pending/ok and error states + import note message', () => {
    const ok = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({
          faucetState: {
            phase: 'ok',
            label: 'Public Mint → Private Spend (testnet only)',
            cm_hex: CM_A,
            value_lem: '1000000000',
            mint_id: 7,
            nonce: '3',
          },
        })}
      />,
    );
    expect(ok).toContain('data-testid="shielded-faucet-result"');
    expect(ok).toContain('Pending note — waiting for a block');
    expect(ok).toContain(CM_A);
    expect(ok).toContain('Public Mint → Private Spend (testnet only)');
    expect(ok).toContain('10 LEC');
    expect(ok).toContain('mint #7');

    const err = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({ faucetState: { phase: 'error', errorCode: 'E-1104', errorMessage: 'DUPLICATE_MINT' } })}
      />,
    );
    expect(err).toContain('data-testid="shielded-faucet-error"');
    expect(err).toContain('E-1104');
    expect(err).toContain('DUPLICATE_MINT');

    const importing = renderToStaticMarkup(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({
          importText: '{"cm_hex":"aa"}',
          importMessage: { ok: false, code: 'E-1103', message: 'cm does not match' },
        })}
      />,
    );
    expect(importing).toContain('data-testid="shielded-import-drawer"');
    expect(importing).toContain('data-testid="shielded-import-message"');
    expect(importing).toContain('cm does not match');
  });

  it('renders Persian RTL labels for the real flow', () => {
    const html = renderToStaticMarkup(<ShieldedPoolCard {...baseProps} lang="fa" flow={makeFlow()} />);
    expect(html).toContain('کیف پول محرمانه');
    expect(html).toContain('ارسال محرمانه (LECS1)');
    expect(html).toContain('درخواست ۱۰ LEC محرمانه (Faucet)');
    expect(html).toContain('Public Mint → Private Spend (testnet only)');
    expect(html).toContain('10 LEC');
  });
});

let mounted: Root | null = null;
let container: HTMLDivElement | null = null;
function mount(node: React.ReactElement): HTMLDivElement {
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

function setNativeValue(el: HTMLInputElement, value: string) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  setter?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

describe('Phase 8B Wave 7C-4 — ShieldedPoolCard interactions call the real handlers', () => {
  it('wires faucet, sync, send, cancel and input change handlers', () => {
    const calls: string[] = [];
    const flow = makeFlow({
      onRequestFaucet: () => calls.push('faucet'),
      onSync: () => calls.push('sync'),
      onSend: () => calls.push('send'),
      onCancelSend: () => calls.push('cancel'),
      onRecipient: (v) => calls.push(`recipient:${v}`),
      onAmountText: (v) => calls.push(`amount:${v}`),
      sendState: { phase: 'proving_groth16', elapsedMs: 1000 },
      sendBusy: true,
    });
    const c = mount(<ShieldedPoolCard {...baseProps} flow={flow} />);
    act(() => (c.querySelector('[data-testid="shielded-faucet-button"]') as HTMLButtonElement).click());
    act(() => (c.querySelector('[data-testid="shielded-sync-button"]') as HTMLButtonElement).click());
    act(() => (c.querySelector('[data-testid="shielded-send-cancel"]') as HTMLButtonElement).click());
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-recipient"]') as HTMLInputElement, 'abcd'));
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-amount"]') as HTMLInputElement, '1.5'));
    expect(calls).toEqual(['faucet', 'sync', 'cancel', 'recipient:abcd', 'amount:1.5']);

    // Send button is disabled while busy; a non-busy card calls onSend.
    act(() => mounted!.unmount());
    mounted = null;
    container?.remove();
    const c2 = mount(
      <ShieldedPoolCard
        {...baseProps}
        flow={makeFlow({ onSend: () => calls.push('send2') })}
      />,
    );
    act(() => (c2.querySelector('[data-testid="shielded-send-button"]') as HTMLButtonElement).click());
    expect(calls).toContain('send2');
  });
});
