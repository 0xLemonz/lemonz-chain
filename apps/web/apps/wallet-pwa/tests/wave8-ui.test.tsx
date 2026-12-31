// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { act, useEffect, useState, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  IndexerClient,
  TransportController,
  decodePublicAddress,
  encodePublicAddress,
  parseLect1AmountLem,
  planLect1Transfer,
  type FaucetClaimResponse,
  type PublicAccountResponse,
} from '@lec/core';
import {
  FaucetCard,
  PublicLecCard,
  PublicSendCard,
  type PublicSendStatus,
} from '../src/screens';
import { handleProxy } from '../functions/v1/[[path]]';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const noop = () => {};
const WALLET_ORIGIN = 'https://lemonz-wallet-3kz.pages.dev';
const ACCT_HEX = '11'.repeat(20);
const ADDR = encodePublicAddress(new Uint8Array(20).fill(0x11), 0x54);
const EXPLORER = 'https://lemonz-explorer-6zt.pages.dev';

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

const account: PublicAccountResponse = {
  ok: true,
  account_id: ACCT_HEX,
  address: ADDR,
  confirmed_lem: 2_500_000_000,
  pending_in_lem: 1_000_000_000,
  pending_out_lem: 300_000_000,
  finalized_height: 4,
  height: 5,
  utxo_count: 2,
  utxos: [
    { txid: 'ab'.repeat(32), vout: 0, value_lem: 2_500_000_000, height: 5, finalized: false, spendable: true, reserved_by: null },
    { txid: 'cd'.repeat(32), vout: 1, value_lem: 200_000_000, height: 2, finalized: true, spendable: false, reserved_by: 'ee'.repeat(32) },
  ],
  incoming_pending: [{ txid: 'ff'.repeat(32), value_lem: 1_000_000_000, vout: 0 }],
};

const claim: FaucetClaimResponse = {
  ok: true,
  address: ADDR,
  amount_lem: 1_000_000_000,
  balance_lem: 1_000_000_000,
  claim_id: 3,
  cooldown_s: 600,
  next_claim_at: 1_800_000_600,
  claimed_at: 1_800_000_000,
  day_utc: '2027-01-15',
  claims_today: 1,
  max_claims_per_day: 50,
  testnet_only: true,
};

const faucetBalance = {
  ok: true as const,
  address: ADDR,
  balance_lem: 1_000_000_000,
  claim_count: 1,
  last_claim_at: 1_800_000_000,
  next_claim_at: 1_800_000_600,
  cooldown_remaining_s: 0,
  cooldown_s: 600,
  day_utc: '2027-01-15',
  claims_today: 1,
  max_claims_per_day: 50,
  testnet_only: true as const,
};

describe('Wave 2B — PublicLecCard (Public — not private, confirmed/pending/UTXO + copy address)', () => {
  it('shows the tut… address, the honest badge, confirmed balance, pending in/out and spendable UTXO count', () => {
    const html = renderToStaticMarkup(
      <PublicLecCard
        lang="en"
        address={ADDR}
        accountIdHex={ACCT_HEX}
        account={account}
        accountError={null}
        blocked={false}
        networkId={0x54}
        onRefresh={noop}
      />,
    );
    expect(html).toContain('data-testid="public-lec-card"');
    expect(html).toContain('data-testid="public-badge"');
    expect(html).toContain('Public — not private');
    expect(html).toContain('data-testid="public-address"');
    expect(html).toContain('data-testid="public-address-copy"');
    expect(html).toContain(ADDR.slice(0, 14));
    expect(html).toContain('data-testid="public-confirmed-balance"');
    expect(html).toContain('25 LEC');
    expect(html).toContain('data-testid="public-pending-in"');
    expect(html).toContain('10 LEC');
    expect(html).toContain('data-testid="public-pending-out"');
    expect(html).toContain('3 LEC');
    expect(html).toContain('data-testid="public-spendable-utxo-count"');
    expect(html).toMatch(/data-testid="public-spendable-utxo-count"[^>]*>[\s\S]*?>1</);
    expect(html).toContain('data-testid="public-utxo-list"');
    expect((html.match(/data-testid="public-utxo-row"/g) ?? []).length).toBe(2);
    expect(html).toContain('spendable');
    expect(html).toContain('reserved');
    expect(html).toContain('Phase 8B');
  });

  it('never invents a balance: null account shows — with the real error code (never 0 LEC)', () => {
    const html = renderToStaticMarkup(
      <PublicLecCard lang="en" address={ADDR} account={null} accountError="E-0404" blocked={false} onRefresh={noop} />,
    );
    expect(html).toContain('— (E-0404)');
    expect(html).toContain('data-testid="public-account-error"');
    expect(html).not.toContain('0 LEC');
  });

  it('renders in Persian RTL while keeping the fixed Public — not private badge', () => {
    const html = renderToStaticMarkup(
      <PublicLecCard lang="fa" address={ADDR} account={account} accountError={null} blocked={false} onRefresh={noop} />,
    );
    expect(html).toContain('Public — not private');
    expect(html).toContain('LEC عمومی (شفاف)');
    expect(html).toContain('25 LEC');
    expect(html).toContain('تأییدشده');
    expect(html).toContain('دریافتی در انتظار');
  });

  it('marks the path testnet-only when the wallet network is not 0x54', () => {
    const mainnetAddr = encodePublicAddress(new Uint8Array(20).fill(0x11), 0x4c);
    const html = renderToStaticMarkup(
      <PublicLecCard lang="en" address={mainnetAddr} account={null} accountError={null} blocked={false} networkId={0x4c} onRefresh={noop} />,
    );
    expect(html).toContain('data-testid="public-testnet-only"');
    expect(html).toContain('testnet-only (network 0x54)');
  });
});

describe('Wave 2B — GET /v1/public/account through the proxy updates the balance UI', () => {
  it('fetches through IndexerClient → same-origin proxy → mock edge and renders the live numbers', async () => {
    let seenUrl = '';
    const edgeFetch = (async (input: RequestInfo | URL) => {
      seenUrl = String(input);
      return new Response(JSON.stringify(account), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const rawFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), WALLET_ORIGIN);
      return handleProxy(new Request(url, init), { fetchImpl: edgeFetch });
    }) as typeof fetch;
    const transport = new TransportController({ mode: 'live' }, rawFetch, null, null);

    function Harness() {
      const [acc, setAcc] = useState<PublicAccountResponse | null>(null);
      const [err, setErr] = useState<string | null>(null);
      useEffect(() => {
        let cancelled = false;
        new IndexerClient(transport)
          .publicAccount(ADDR)
          .then((a) => {
            if (!cancelled) setAcc(a);
          })
          .catch((e: { code?: string }) => {
            if (!cancelled) setErr(e.code ?? 'E-0404');
          });
        return () => {
          cancelled = true;
        };
      }, []);
      return (
        <PublicLecCard
          lang="en"
          address={ADDR}
          accountIdHex={ACCT_HEX}
          account={acc}
          accountError={err}
          blocked={false}
          networkId={0x54}
          onRefresh={noop}
        />
      );
    }

    const c = mount(<Harness />);
    // Before fetch resolves: honest placeholder, never 0.
    expect(c.querySelector('[data-testid="public-confirmed-balance"]')?.textContent).toContain('—');
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30));
    });
    expect(seenUrl).toBe('https://lec-edge.lemonz-chain.workers.dev/v1/public/account?address=' + encodeURIComponent(ADDR));
    const confirmed = c.querySelector('[data-testid="public-confirmed-balance"]')?.textContent ?? '';
    expect(confirmed).toContain('25 LEC');
    const pendingIn = c.querySelector('[data-testid="public-pending-in"]')?.textContent ?? '';
    expect(pendingIn).toContain('10 LEC');
    const spendableCount = c.querySelector('[data-testid="public-spendable-utxo-count"]')?.textContent ?? '';
    expect(spendableCount).toContain('1');
    expect(c.querySelector('[data-testid="public-lec-card"]')?.textContent).toContain('Public — not private');
  });
});

describe('Wave 2B — FaucetCard real on-chain LECT1 mint status', () => {
  const base = {
    lang: 'en' as const,
    address: ADDR,
    balance: faucetBalance,
    balanceError: null,
    blocked: false,
    onRequest: noop,
    onRefresh: noop,
    explorerBase: EXPLORER,
  };

  it('shows mint_txid queued in mempool while the mint is pending in the public account view', () => {
    const html = renderToStaticMarkup(
      <FaucetCard
        {...base}
        state={{ phase: 'ok', claim: { ...claim, mint_txid: 'ab'.repeat(32), mint_state: 'pending' } }}
        publicAccount={{
          ...account,
          utxos: account.utxos.filter((u) => u.txid !== 'ab'.repeat(32)),
          incoming_pending: [{ txid: 'ab'.repeat(32), value_lem: 1_000_000_000, vout: 0 }],
        }}
      />,
    );
    expect(html).toContain('data-testid="faucet-mint-status"');
    expect(html).toContain('data-mint-phase="mempool"');
    expect(html).toContain('data-testid="faucet-mint-txid"');
    expect(html).toContain('ab'.repeat(32));
    expect(html).toContain('queued in mempool');
    expect(html).toContain('Public — not private');
  });

  it('shows confirmed at block H with a /block/H explorer link once the minted UTXO is in the account', () => {
    const html = renderToStaticMarkup(
      <FaucetCard
        {...base}
        state={{ phase: 'ok', claim: { ...claim, mint_txid: 'ab'.repeat(32), mint_state: 'pending' } }}
        publicAccount={{
          ...account,
          utxos: [{ txid: 'ab'.repeat(32), vout: 0, value_lem: 1_000_000_000, height: 12, finalized: true, spendable: true, reserved_by: null }],
          incoming_pending: [],
        }}
      />,
    );
    expect(html).toContain('data-mint-phase="confirmed"');
    expect(html).toContain('confirmed at block');
    expect(html).toContain('data-testid="faucet-mint-block-link"');
    expect(html).toContain(`href="${EXPLORER}/block/12"`);
    expect(html).not.toContain('/tx/');
  });

  it('reports honest non-mint states (unconfigured operator key, rejected, unsupported address)', () => {
    const unconfigured = renderToStaticMarkup(
      <FaucetCard {...base} state={{ phase: 'ok', claim: { ...claim, mint_txid: null, mint_state: 'unconfigured' } }} />,
    );
    expect(unconfigured).toContain('data-mint-phase="unconfigured"');
    expect(unconfigured).toContain('no on-chain mint');

    const rejected = renderToStaticMarkup(
      <FaucetCard
        {...base}
        state={{ phase: 'ok', claim: { ...claim, mint_txid: null, mint_state: 'rejected', mint_error: 'MINT_OPERATOR_MISMATCH' } }}
      />,
    );
    expect(rejected).toContain('data-mint-phase="rejected"');
    expect(rejected).toContain('MINT_OPERATOR_MISMATCH');

    const unsupported = renderToStaticMarkup(
      <FaucetCard {...base} state={{ phase: 'ok', claim: { ...claim, mint_txid: null, mint_state: 'unsupported_address' } }} />,
    );
    expect(unsupported).toContain('data-mint-phase="unsupported"');
  });
});

describe('Wave 2B — PublicSendCard: preview (Σin = Σout, change back to self, fee 0), status timeline, block link', () => {
  const recipientCheck = decodePublicAddress(ADDR);
  const amountCheck = parseLect1AmountLem('10');
  const spendUtxos = [{ txid: 'ab'.repeat(32), vout: 0, valueLem: 2_500_000_000n }];
  const plan = planLect1Transfer({ utxos: spendUtxos, amountLem: 1_000_000_000n });

  const base = {
    lang: 'en' as const,
    recipient: ADDR,
    onRecipient: noop,
    amountText: '10',
    onAmountText: noop,
    recipientCheck,
    amountCheck,
    plan,
    spendableCount: 1,
    spendableLem: 2_500_000_000n,
    onSend: noop,
    busy: false,
    blocked: false,
    explorerBase: EXPLORER,
    networkId: 0x54,
  };

  it('renders the balanced preview: Σin = Σout ✓, change to self, fee 0, Public — not private, Send enabled', () => {
    const html = renderToStaticMarkup(<PublicSendCard {...base} status={{ phase: 'idle' }} />);
    expect(html).toContain('data-testid="public-send-card"');
    expect(html).toContain('Public — not private');
    expect(html).toContain('data-testid="public-send-preview"');
    expect(html).toContain('Σin = Σout ✓');
    expect(html).toContain('25 LEC'); // Σin
    expect(html).toContain('10 LEC'); // recipient output
    expect(html).toContain('15 LEC'); // change back to self
    expect(html).toContain('Change back to self');
    expect(html).toContain('0 LEC');
    expect(html).toContain('testnet v1');
    expect(html).toContain('back to your own account');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="public-send-button"/);
    expect(html).not.toContain('data-testid="public-send-status"');
  });

  it('disables Send for an invalid address/amount or insufficient balance and shows the plan error', () => {
    const badAddr = renderToStaticMarkup(
      <PublicSendCard
        {...base}
        recipient="tut1bad"
        recipientCheck={{ ok: false, reason: 'address checksum failed' }}
        status={{ phase: 'idle' }}
      />,
    );
    expect(badAddr).toContain('Invalid tut… address');
    expect(badAddr).toMatch(/<button[^>]*disabled=""[^>]*data-testid="public-send-button"/);
    expect(badAddr).not.toContain('data-testid="public-send-preview"');

    const badAmount = renderToStaticMarkup(
      <PublicSendCard {...base} amountText="0" amountCheck={parseLect1AmountLem('0')} plan={null} status={{ phase: 'idle' }} />,
    );
    expect(badAmount).toContain('Amount must be greater than zero');
    expect(badAmount).toMatch(/<button[^>]*disabled=""[^>]*data-testid="public-send-button"/);

    const insufficient = renderToStaticMarkup(
      <PublicSendCard
        {...base}
        plan={{ ok: false, reason: 'insufficient' }}
        status={{ phase: 'idle' }}
      />,
    );
    expect(insufficient).toContain('data-testid="public-send-plan-error"');
    expect(insufficient).toContain('Insufficient spendable UTXOs');
    expect(insufficient).toMatch(/<button[^>]*disabled=""[^>]*data-testid="public-send-button"/);

    const blocked = renderToStaticMarkup(<PublicSendCard {...base} blocked status={{ phase: 'idle' }} />);
    expect(blocked).toMatch(/<button[^>]*disabled=""[^>]*data-testid="public-send-button"/);
    expect(blocked).toContain('Current route is blocked');
  });

  it('shows the live Broadcasting → Queued in mempool → Included at block H timeline with a direct /block/H link', () => {
    const broadcasting: PublicSendStatus = { phase: 'broadcasting', txid: '12'.repeat(32) };
    const bHtml = renderToStaticMarkup(<PublicSendCard {...base} status={broadcasting} />);
    expect(bHtml).toContain('data-stage="broadcasting"');
    expect(bHtml).toContain('Broadcasting');
    expect(bHtml).toContain('data-testid="public-send-txid"');
    expect(bHtml).toContain('12'.repeat(32));

    const queued: PublicSendStatus = { phase: 'queued', txid: '12'.repeat(32), blockHeight: null };
    const qHtml = renderToStaticMarkup(<PublicSendCard {...base} status={queued} />);
    expect(qHtml).toContain('data-stage="queued"');
    expect(qHtml).toContain('Queued in mempool');
    expect(qHtml).not.toContain('data-testid="public-send-block-link"');

    const included: PublicSendStatus = { phase: 'queued', txid: '12'.repeat(32), blockHeight: 7 };
    const iHtml = renderToStaticMarkup(<PublicSendCard {...base} status={included} />);
    expect(iHtml).toContain('data-stage="included"');
    expect(iHtml).toContain('Included at block 7');
    expect(iHtml).toContain('data-testid="public-send-block-link"');
    expect(iHtml).toContain(`href="${EXPLORER}/block/7"`);
    expect(iHtml).not.toContain('/tx/');
    expect(iHtml).not.toContain('/v1/tx/');

    const err: PublicSendStatus = { phase: 'error', errorCode: 'E-1103', errorMessage: 'PROOF_INVALID: bad sig' };
    const eHtml = renderToStaticMarkup(<PublicSendCard {...base} status={err} />);
    expect(eHtml).toContain('data-stage="error"');
    expect(eHtml).toContain('data-testid="public-send-error"');
    expect(eHtml).toContain('E-1103');
    expect(eHtml).toContain('PROOF_INVALID');
  });

  it('renders Persian RTL labels while keeping the fixed badge', () => {
    const html = renderToStaticMarkup(<PublicSendCard {...base} lang="fa" status={{ phase: 'idle' }} />);
    expect(html).toContain('Public — not private');
    expect(html).toContain('ارسال LEC عمومی (LECT1)');
    expect(html).toContain('Σin = Σout ✓');
    expect(html).toContain('باقی‌مانده به خودت');
  });
});
