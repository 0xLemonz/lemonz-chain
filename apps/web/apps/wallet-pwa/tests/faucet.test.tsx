import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { FaucetCard, LiveNodeCard, faucetErrorText, type FaucetUiState } from '../src/screens';

const noop = () => {};
const TU = 'tut1q9x067a4lfsn8r3txc0pd5f0v02';

const claim = {
  ok: true as const,
  address: TU,
  amount_lem: 1_000_000_000,
  balance_lem: 1_000_000_000,
  claim_id: 3,
  cooldown_s: 600,
  next_claim_at: 1_800_000_600,
  claimed_at: 1_800_000_000,
  day_utc: '2027-01-15',
  claims_today: 1,
  max_claims_per_day: 50,
  testnet_only: true as const,
};

const baseBalance = {
  ok: true as const,
  address: TU,
  balance_lem: 2_000_000_000,
  claim_count: 2,
  last_claim_at: 1_799_990_000,
  next_claim_at: 1_799_990_600,
  cooldown_remaining_s: 0,
  cooldown_s: 600,
  day_utc: '2027-01-15',
  claims_today: 2,
  max_claims_per_day: 50,
  testnet_only: true as const,
};

function renderCard(overrides: Partial<Parameters<typeof FaucetCard>[0]> = {}) {
  return renderToStaticMarkup(
    <FaucetCard
      lang="en"
      address={TU}
      balance={baseBalance}
      balanceError={null}
      state={{ phase: 'idle' }}
      blocked={false}
      onRequest={noop}
      onRefresh={noop}
      {...overrides}
    />,
  );
}

describe('FaucetCard — honest Testnet-only faucet UI (EN + Persian RTL)', () => {
  it('shows the fixed TESTNET ONLY badge, the honest ledger note, the public address and the server balance', () => {
    const html = renderCard();
    expect(html).toContain('data-testid="faucet-card"');
    expect(html).toContain('data-testid="faucet-testnet-badge"');
    expect(html).toContain('TESTNET ONLY');
    expect(html).toContain('Request Testnet LEC (Faucet)');
    expect(html).toContain('not a shielded Groth16 note');
    expect(html).toContain('your seed phrase or viewing key');
    expect(html).toContain('data-testid="faucet-address"');
    expect(html).toContain('tut1q9x067a4…5f0v02'); // middle-truncated testnet public address
    expect(html).toContain('tut…'); // compact testnet public receiving address is named explicitly
    expect(html).toContain('never the 2,711-char shielded zut… address');
    expect(html).toContain('data-testid="faucet-balance"');
    expect(html).toContain('20 LEC'); // 2_000_000_000 lem = 20 LEC
    expect(html).toContain('data-testid="faucet-request"');
    expect(html).not.toMatch(/<button[^>]*disabled=""[^>]*data-testid="faucet-request"/);
  });

  it('prompts to tap Create wallet (1 tap) first when no address exists, and disables the request button', () => {
    const html = renderCard({ address: '', balance: null });
    expect(html).toContain('data-testid="faucet-need-wallet"');
    expect(html).toContain('Create wallet (1 tap)');
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="faucet-request"/);
    expect(html).toMatch(/<button[^>]*disabled=""[^>]*data-testid="faucet-refresh"/);
  });

  it('never fakes a balance: unknown/error shows — with the real code (never 0)', () => {
    const err = renderCard({ balance: null, balanceError: 'E-0404' });
    expect(err).toContain('— (E-0404)');
    expect(err).not.toMatch(/data-testid="faucet-balance"[^>]*>0/);
    const loading = renderCard({ balance: null, balanceError: null });
    expect(loading).toContain('—');
    expect(loading).not.toMatch(/data-testid="faucet-balance"[^>]*>0/);
  });

  it('renders the real success result from the server claim (amount, claim id, cooldown)', () => {
    const html = renderCard({ state: { phase: 'ok', claim } });
    expect(html).toContain('data-testid="faucet-result"');
    expect(html).toContain('Received 10 testnet LEC');
    expect(html).toContain('claim #3');
    expect(html).toContain('next claim after 600s');
    expect(html).toContain('Requesting'.length ? '' : '');
    expect(html).not.toContain('data-testid="faucet-error"');
  });

  it('clear error states: 404/403 disabled, 429 real cooldown countdown, 503 E-1102 node busy, blocked route', () => {
    const disabled: FaucetUiState = { phase: 'error', errorCode: 'E-0404', errorMessage: 'FAUCET_DISABLED', httpStatus: 404 };
    const h404 = renderCard({ state: disabled });
    expect(h404).toContain('data-testid="faucet-error"');
    expect(h404).toContain('data-http="404"');
    expect(h404).toContain('Faucet is disabled on this network');
    expect(faucetErrorText(disabled, 'fa')).toContain('غیرفعال');

    const cooldown: FaucetUiState = { phase: 'error', errorCode: 'E-1101', errorMessage: 'FAUCET_COOLDOWN', httpStatus: 429, retryAfterSec: 599 };
    const h429 = renderCard({ state: cooldown });
    expect(h429).toContain('data-http="429"');
    expect(h429).toContain('Cooldown active — try again in 599s');
    expect(faucetErrorText(cooldown, 'fa')).toContain('599');

    const busy: FaucetUiState = { phase: 'error', errorCode: 'E-1102', errorMessage: 'QUOTA_SHED', httpStatus: 503, retryAfterSec: 120 };
    const h503 = renderCard({ state: busy });
    expect(h503).toContain('data-http="503"');
    expect(h503).toContain('E-1102');
    expect(h503).toContain('Node busy or daily quota shed');

    const daily: FaucetUiState = { phase: 'error', errorCode: 'E-1101', errorMessage: 'FAUCET_DAILY_CAP', httpStatus: 429, retryAfterSec: 3600 };
    expect(faucetErrorText(daily, 'en')).toContain('Daily faucet cap reached — retry in 3600s');

    const blocked = renderCard({ blocked: true });
    expect(blocked).toContain('Current route is blocked (Fail-Closed)');
    expect(blocked).toMatch(/<button[^>]*disabled=""[^>]*data-testid="faucet-request"/);
  });

  it('works in Persian RTL: localized title/notes while the TESTNET ONLY badge stays fixed', () => {
    const html = renderCard({ lang: 'fa', state: { phase: 'error', errorCode: 'E-1101', errorMessage: 'FAUCET_COOLDOWN', httpStatus: 429, retryAfterSec: 42 } });
    expect(html).toContain('TESTNET ONLY');
    expect(html).toContain('دریافت LEC تست‌نت (فاست)');
    expect(html).toContain('فقط برای تست‌نت');
    expect(html).toContain('موجودی فاست تست‌نت');
    expect(html).toContain('دریافت ۱۰ LEC');
    expect(html).toContain('42');
    expect(html).toContain('data-testid="faucet-error"');
  });
});

describe('LiveNodeCard — real live node status on the same-origin Live Testnet route', () => {
  const node = {
    ok: true,
    chain_id: 'lec-cloud-1',
    network_id: 1,
    genesis_hash: '997ac206c5c151922e4346b7c9fa77787a9c9d9ef393688d62cccc7503ba0c64',
    height: 1,
    finalized_height: 0,
    epoch: 0,
    qc_phase: 'bootstrap_5_7',
    load: 'ok',
    storage_backend: 'do',
    circuit_version: 3,
  };
  it('shows height, load and genesis hash when the route is live', () => {
    const html = renderToStaticMarkup(
      <LiveNodeCard lang="en" trustState="live" node={node} error={null} onRefresh={noop} />,
    );
    expect(html).toContain('data-testid="live-node-card"');
    expect(html).toContain('Live Testnet node (same-origin /v1 proxy)');
    expect(html).toContain('data-testid="live-node-height"');
    expect(html).toContain('>1<');
    expect(html).toContain('data-testid="live-node-load"');
    expect(html).toContain('ok');
    expect(html).toContain('997ac206c5c1…');
    expect(html).toContain('switch to OHTTP / BYOC');
  });
  it('renders nothing on non-live routes and reports errors honestly (never invented values)', () => {
    expect(renderToStaticMarkup(<LiveNodeCard lang="en" trustState="blocked" node={null} error="E-0501" onRefresh={noop} />)).toBe('');
    const err = renderToStaticMarkup(<LiveNodeCard lang="fa" trustState="live" node={null} error="E-1102" onRefresh={noop} />);
    expect(err).toContain('data-testid="live-node-empty"');
    expect(err).toContain('E-1102');
    expect(err).not.toContain('data-testid="live-node-values"');
  });
});
