import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { CloudStatusResponse, ValuePools } from '@lec/core';
import { NodeStatusCard } from '../src/cloud';
import { BlockDetailCard, ValuePoolsCard } from '../src/screens';

const noop = () => {};

const status: CloudStatusResponse = {
  ok: true,
  chain_id: 'lec-cloud-1',
  network_id: 1,
  genesis_hash: '99'.repeat(32),
  height: 42,
  finalized_height: 40,
  epoch: 0,
  qc_phase: 'bootstrap_5_7',
  finality_model: 'single-operator testnet bootstrap set (7 keys, 5/7)',
  finality_quorum: '5/7',
  validator_count: 7,
  validators: Array.from({ length: 7 }, (_, i) => ({ index: i, pubkey: (i + 1).toString(16).padStart(2, '0').repeat(32) })),
  masp_v3_enabled: true,
  shielded_only_active: true,
  shielded_only_height: 27,
  shielded_pool_supply_lem: '2500000000',
  shielded_leaf_count: 5,
  burned_public_supply_lem: '9000000000',
  load: 'ok',
  storage_backend: 'do',
  circuit_version: 3,
};

describe('Wave 2B — Explorer NodeStatusCard: honest finality_model + real public LEC pool sums', () => {
  it('shows the honest finality_model badge, quorum, validator count, finalized_height and public LEC sums', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard status={status} health={null} errorCode={null} load={{ level: 'ok' }} lang="en" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="node-finality-model"');
    expect(html).toContain('single-operator testnet bootstrap set (7 keys, 5/7)');
    expect(html).toContain('5/7');
    expect(html).toContain('validators');
    expect(html).toContain('data-testid="node-finalized"');
    expect(html).toContain('>40<');
    // Shielded-Only LEC block (zero public balance anywhere)
    expect(html).toContain('data-testid="node-shielded-only"');
    expect(html).toContain('Shielded-Only LEC');
    expect(html).not.toContain('tut…');
    expect(html).toContain('data-testid="node-masp-v3-enabled"');
    expect(html).toContain('data-testid="node-shielded-only-active"');
    expect(html).toContain('data-testid="node-shielded-only-height"');
    expect(html).toContain('>27<');
    expect(html).toContain('data-testid="node-shielded-pool-supply"');
    expect(html).toContain('25 LEC'); // 2,500,000,000 lem
    expect(html).toContain('data-testid="node-shielded-leaf-count"');
    expect(html).toContain('>5<');
    expect(html).toContain('data-testid="node-burned-public-supply"');
    expect(html).toContain('burned_public_supply_lem');
    expect(html).toContain('90 LEC'); // historical pre-cutover burned supply
    expect(html).not.toContain('/v1/tx/');
  });

  it('omits the finality_model badge and shows — when an older node has no such fields (never invented)', () => {
    const legacy: CloudStatusResponse = { ok: true, height: 1, finalized_height: 0, load: 'ok' };
    const html = renderToStaticMarkup(
      <NodeStatusCard status={legacy} health={null} errorCode={null} load={null} lang="en" />,
    );
    expect(html).not.toContain('data-testid="node-finality-model"');
    const pool = html.split('data-testid="node-shielded-pool-supply"')[1] ?? '';
    expect(pool).toContain('—');
    expect(pool).not.toContain('0 LEC');
    expect(html).toContain('Shielded-Only LEC');
  });

  it('renders the honest finality label in Persian RTL too (model text stays verbatim)', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard status={status} health={null} errorCode={null} load={null} lang="fa" />,
    );
    expect(html).toContain('data-testid="node-finality-model"');
    expect(html).toContain('single-operator testnet bootstrap set (7 keys, 5/7)');
    expect(html).toContain('Shielded-Only LEC');
  });
});

describe('Wave 2B — Explorer ValuePoolsCard: real on-chain public LEC sums', () => {
  const pools: ValuePools = {
    snapshot: { height: 1234, hash: 'ab'.repeat(32) },
    transparent_supply: '125000000',
    shielded_pool_supply: '250000000',
    lockbox_supply: '50000000',
    total_supply: '425000000',
    cumulative_issuance: '1000000000',
    cumulative_fees: '160000',
    epoch_enc_key_commitment: 'cd'.repeat(32),
    turnstile_root: 'ef'.repeat(32),
    value_pools_root: '01'.repeat(32),
    public_utxo_supply_lem: 2500000000,
    testnet_faucet_minted_lem: 1000000000,
    public_tx_count: 3,
    public_utxo_count: 2,
    height: 1234,
    epoch: 20,
  };

  it('shows public_utxo_supply, faucet_minted, public_tx_count and public_utxo_count with the honest badge', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={pools} status="ok" errorCode={null} provenance="state" lang="en" />,
    );
    expect(html).toContain('data-testid="public-onchain-pools"');
    expect(html).toContain('data-testid="public-onchain-badge"');
    expect(html).toContain('Legacy pre-cutover — retired');
    expect(html).toContain('data-testid="vp-public-supply"');
    expect(html).toContain('25 LEC');
    expect(html).toContain('data-testid="vp-faucet-minted"');
    expect(html).toContain('10 LEC');
    expect(html).toContain('data-testid="vp-public-tx-count"');
    expect(html).toContain('data-testid="vp-public-utxo-count"');
    expect(html).toContain('>3<');
    expect(html).toContain('>2<');
    expect(html).not.toContain('/v1/tx/');
  });

  it('does not render the public block when pools are unavailable (no invented zero)', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={null} status="error" errorCode="E-0404" provenance={null} onRetry={noop} />,
    );
    expect(html).not.toContain('data-testid="public-onchain-pools"');
    expect(html).not.toMatch(/0 LEC/);
  });
});

describe('Wave 2B — Explorer BlockDetailCard: public_txs rendering (count, kind, value_pools_root, honest badge)', () => {
  it('renders public mint + transfer txs cleanly with no /v1/tx/ lookups or links', () => {
    const block = {
      height: 9,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      note_root: 'cc'.repeat(32),
      value_pools_root: 'dd'.repeat(32),
      note_tree_size: 5,
      txs: [
        { txid: '66'.repeat(32), fee_lem: 0, action_slots: 2, actions: [] },
        {
          txid: '77'.repeat(32),
          wtxid: '78'.repeat(32),
          fee_lem: 0,
          action_slots: 0,
          actions: [],
          kind: 'public',
          transparent: { vin_count: 0, vout_count: 1 },
          public: {
            type: 'mint',
            in_count: 0,
            out_count: 1,
            inputs: [],
            outputs: [{ value_lem: 1_000_000_000, account_id: '11'.repeat(20) }],
          },
        },
        {
          txid: '88'.repeat(32),
          wtxid: '89'.repeat(32),
          fee_lem: 0,
          action_slots: 0,
          actions: [],
          kind: 'public',
          transparent: { vin_count: 1, vout_count: 2 },
          public: {
            type: 'public',
            in_count: 1,
            out_count: 2,
            inputs: [{ txid: '77'.repeat(32), vout: 0 }],
            outputs: [
              { value_lem: 600_000_000, account_id: '22'.repeat(20) },
              { value_lem: 400_000_000, account_id: '11'.repeat(20) },
            ],
          },
        },
      ],
    };
    const html = renderToStaticMarkup(
      <BlockDetailCard height={9} block={block} lang="en" errorCode={null} onFetchHeader={noop} />,
    );
    expect(html).toContain('data-testid="block-public-txs"');
    expect(html).toContain('data-testid="block-public-badge"');
    expect(html).toContain('Legacy pre-cutover — retired');
    expect(html).toContain('data-testid="block-public-tx-count"');
    expect(html).toContain('>2<');
    expect((html.match(/data-testid="block-public-tx-row"/g) ?? []).length).toBe(2);
    const kinds = [...html.matchAll(/data-testid="block-public-tx-kind"[^>]*>([^<]+)</g)].map((m) => m[1]);
    expect(kinds).toEqual(['mint', 'transfer']);
    expect(html).toContain('77'.repeat(32));
    expect(html).toContain('88'.repeat(32));
    expect(html).toContain('10 LEC'); // mint output
    expect(html).toContain('Σout');
    expect(html).toContain('dd'.repeat(32)); // value_pools_root
    // No raw tx lookup URL/href anywhere.
    expect(html).not.toContain('/v1/tx/');
    expect(html).not.toContain('/tx/');
    expect(html).not.toMatch(/href="[^"]*tx/);
  });

  it('keeps blocks without public txs unchanged (no public block) and works in Persian', () => {
    const block = {
      height: 2,
      hash: 'ab'.repeat(32),
      prev_hash: 'cd'.repeat(32),
      note_root: 'ef'.repeat(32),
      note_tree_size: 3,
      txs: [],
    };
    const en = renderToStaticMarkup(
      <BlockDetailCard height={2} block={block} lang="en" errorCode={null} onFetchHeader={noop} />,
    );
    expect(en).not.toContain('data-testid="block-public-txs"');
    expect(en).toContain('value_pools_root');

    const fa = renderToStaticMarkup(
      <BlockDetailCard
        height={9}
        lang="fa"
        errorCode={null}
        onFetchHeader={noop}
        block={{
          height: 9,
          hash: 'aa'.repeat(32),
          prev_hash: 'bb'.repeat(32),
          txs: [
            {
              txid: '77'.repeat(32),
              kind: 'public',
              public: { type: 'mint', in_count: 0, out_count: 1, outputs: [{ value_lem: 1_000_000_000, account_id: '11'.repeat(20) }] },
            },
          ],
        }}
      />,
    );
    expect(fa).toContain('Legacy pre-cutover — retired');
    expect(fa).toContain('تراکنش‌های تاریخی LECT1');
    expect(fa).toContain('10 LEC');
  });
});
