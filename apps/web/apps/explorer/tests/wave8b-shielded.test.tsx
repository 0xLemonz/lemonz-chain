import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { CompactPageResponse, ShieldedParamsResponse, ShieldedStatusResponse, TipResponse } from '@lec/core';
import { normalizeCompactBlockJson } from '@lec/core';
import { ShieldedPanel } from '../src/cloud';
import { BlockDetailCard, BlockFeed } from '../src/screens';

const noop = () => {};
const ROOT = 'cd'.repeat(32);

const status: ShieldedStatusResponse = {
  ok: true,
  height: 12,
  shielded_circuit_version: 1,
  shielded_domain_id: 5_505_025,
  shielded_note_tree_size: 7,
  shielded_note_root: ROOT,
  note_tree_size: 9,
  note_root: 'ef'.repeat(32),
  shielded_nullifier_count: 4,
  shielded_valid_anchor_count: 2,
  shielded_subtree_count: 0,
  shielded_tx_count: 3,
  shielded_block_count: 2,
  shielded_last_height: 11,
  shielded_pending_count: 1,
  shielded_pending_includable: 1,
  shielded_pending_nullifier_reservations: 1,
};

const params: ShieldedParamsResponse = {
  ok: true,
  shielded_circuit_version: 1,
  shielded_chain_id: 0x54,
  shielded_domain_id: 5_505_025,
  shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
  shielded_wire_magic: 'LECS1',
  shielded_wire_version: 1,
  shielded_bundle_kinds: [2, 8],
  vk2_shielded_sha256: '7f'.repeat(32),
  vk8_shielded_sha256: 'f5'.repeat(32),
  empty_root_bn254: 'ab'.repeat(32),
};

const base = {
  status,
  statusError: null,
  params,
  paramsError: null,
  lang: 'en' as const,
  onRetry: noop,
};

describe('Phase 8B Wave 5 — Explorer ShieldedPanel (live BN254 Groth16 shielded metrics)', () => {
  it('renders live shielded stats, truncated note root, vk pins, honest setup label and explanation', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} />);
    expect(html).toContain('data-testid="shielded-panel"');
    expect(html).toContain('data-testid="shielded-setup-badge"');
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('data-testid="shielded-value-model-badge"');
    expect(html).toContain('v1 explicit value_balance');
    expect(html).toContain('net transfer amount is visible on-chain in v1');
    expect(html).toContain('data-testid="shielded-status-pill"');

    const after = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 500) ?? '';
    expect(after('shielded-tree-size')).toContain('>7<');
    expect(after('shielded-nullifier-count')).toContain('>4<');
    expect(after('shielded-tx-count')).toContain('>3<');
    expect(after('shielded-block-count')).toContain('>2<');
    expect(after('shielded-pending-count')).toContain('>1<');
    expect(after('shielded-pending-includable')).toContain('>1<');
    expect(after('shielded-valid-anchor-count')).toContain('>2<');
    expect(after('shielded-circuit-version')).toContain('v1');
    expect(after('shielded-domain-id')).toContain('5505025');
    expect(after('shielded-last-height')).toContain('>11<');

    expect(html).toContain('data-testid="shielded-note-root"');
    expect(html).toContain(ROOT.slice(0, 12));
    expect(html).toContain('data-testid="shielded-note-root-copy"');
    expect(html).toContain('data-testid="shielded-vk2"');
    expect(html).toContain('data-testid="shielded-vk8"');
    expect(html).toContain('data-testid="shielded-empty-root"');
    expect(html).toContain('LECS1');
    expect(html).toContain('data-testid="shielded-explorer-note"');
    expect(html).toContain('single-party testnet setup — NOT a mainnet MPC ceremony');
    expect(html).not.toContain('/v1/tx/');
  });

  it('renders in Persian RTL with the pinned setup label verbatim', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} lang="fa" />);
    expect(html).toContain('استخر محرمانه');
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
    expect(html).toContain('v1 explicit value_balance');
    expect(html).toContain('مبلغ خالص انتقال در v1 روی زنجیره دیده می‌شود');
    expect(html).toContain('data-testid="shielded-tree-size"');
    expect(html).toContain('data-testid="shielded-note-root"');
  });

  it('is fail-closed with the real error code when /v1/shielded/status is unavailable and never invents zeros', () => {
    const html = renderToStaticMarkup(
      <ShieldedPanel {...base} status={null} statusError="E-0404" params={null} paramsError="E-0404" />,
    );
    expect(html).toContain('data-testid="shielded-fail-closed"');
    expect(html).toContain('E-0404');
    expect(html).not.toContain('data-testid="shielded-tree-size"');
    expect(html).not.toContain('data-testid="shielded-note-root"');
    // Fallback honest setup label still shows.
    expect(html).toContain('single-party testnet setup (NOT mainnet MPC ceremony)');
  });

  it('shows — (dash + E-code) for fields a legacy node does not report, never zero', () => {
    const legacy: ShieldedStatusResponse = { ok: true, height: 1 };
    const html = renderToStaticMarkup(<ShieldedPanel {...base} status={legacy} params={null} />);
    const after = (id: string) => html.split(`data-testid="${id}"`)[1]?.slice(0, 400) ?? '';
    expect(after('shielded-tree-size')).toContain('—');
    expect(after('shielded-tree-size')).not.toContain('>0<');
    expect(after('shielded-tx-count')).not.toContain('>0<');
    expect(html).not.toContain('data-testid="shielded-note-root"');
  });
});

const tip: TipResponse = {
  height: 10,
  hash: 'aa'.repeat(32),
  prev_hash: 'bb'.repeat(32),
  timestamp: 1_800_000_000,
  epoch: 0,
  finality_state: 'FINALIZED_QC',
  finalized_height: 9,
  finalized_epoch: 0,
  note_tree_size: 7,
  nullifier_tree_size: 2,
  note_root: 'cc'.repeat(32),
  nullifier_root: 'dd'.repeat(32),
  value_pools_root: 'ee'.repeat(32),
  turnstile_root: 'ff'.repeat(32),
  validator_set_root: '11'.repeat(32),
  fee_step: 0,
  marginal_fee_lem: 0,
};

describe('Phase 8B Wave 5 — Explorer per-block shielded_bundle_count / shielded_leaf_count', () => {
  const page: CompactPageResponse = {
    start: 9,
    count: 2,
    blocks: [
      {
        height: 9,
        hash: 'a1'.repeat(32),
        prev_hash: 'a0'.repeat(32),
        timestamp: 1_800_000_060,
        finality: 'FINALIZED_QC',
        shielded_bundle_count: 1,
        shielded_leaf_count: 2,
        txs: [],
      },
      {
        height: 10,
        hash: 'a2'.repeat(32),
        prev_hash: 'a1'.repeat(32),
        timestamp: 1_800_000_120,
        finality: 'POW_UNFINALIZED',
        shielded_bundle_count: 0,
        shielded_leaf_count: 0,
        txs: [],
      },
    ],
  };

  it('shows the shielded bundle/leaf counts per block in both the desktop table rows and mobile cards', () => {
    const html = renderToStaticMarkup(
      <BlockFeed page={page} tip={tip} status="ok" errorCode={null} lang="en" onSelect={noop} onRetry={noop} />,
    );
    const cells = [...html.matchAll(/data-testid="feed-shielded"[^>]*>([\s\S]*?)<\/td>/g)].map((m) =>
      (m[1] ?? '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(),
    );
    // BlockFeed renders newest first (block 10 then block 9).
    expect(cells).toEqual(['0 / 0', '1 / 2']);
    const cards = [...html.matchAll(/data-testid="feed-card-shielded"[^>]*>([\s\S]*?)<\/span>/g)].map((m) =>
      (m[1] ?? '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim(),
    );
    expect(cards).toEqual(['shielded 0 b / 0 lf', 'shielded 1 b / 2 lf']);
    expect(html).toContain('shielded (b / lf)');
  });

  it('keeps blocks without shielded fields as — (never invented zeros)', () => {
    const legacyPage: CompactPageResponse = {
      start: 1,
      count: 1,
      blocks: [
        { height: 1, hash: 'b1'.repeat(32), prev_hash: 'b0'.repeat(32), timestamp: 1, finality: 'FINALIZED_QC', txs: [] },
      ],
    };
    const html = renderToStaticMarkup(
      <BlockFeed page={legacyPage} tip={tip} status="ok" errorCode={null} lang="en" onSelect={noop} />,
    );
    expect(html).toContain('data-testid="feed-shielded"');
    expect(html).toContain('— / —');
    expect(html).toContain('— b / — lf');
  });
});

describe('Phase 8B Wave 5 — Explorer BlockDetailCard shielded counts + body_root', () => {
  it('renders shielded bundles/leaves and body_root when present on the block', () => {
    const html = renderToStaticMarkup(
      <BlockDetailCard
        height={9}
        lang="en"
        errorCode={null}
        onFetchHeader={noop}
        block={{
          height: 9,
          hash: 'aa'.repeat(32),
          prev_hash: 'bb'.repeat(32),
          note_root: 'cc'.repeat(32),
          note_tree_size: 5,
          value_pools_root: 'dd'.repeat(32),
          shielded_bundle_count: 2,
          shielded_leaf_count: 8,
          body_root: '12'.repeat(32),
          txs: [],
        }}
      />,
    );
    expect(html).toContain('data-testid="block-shielded-counts"');
    const seg = html.split('data-testid="block-shielded-counts"')[1]?.slice(0, 400) ?? '';
    expect(seg).toContain('>2<');
    expect(seg).toContain('>8<');
    expect(html).toContain('data-testid="block-body-root"');
    expect(html).toContain('12'.repeat(32));
  });

  it('omits shielded counts/body_root for blocks that do not carry them (no invented zeros)', () => {
    const html = renderToStaticMarkup(
      <BlockDetailCard
        height={2}
        lang="en"
        errorCode={null}
        onFetchHeader={noop}
        block={{ height: 2, hash: 'ab'.repeat(32), prev_hash: 'cd'.repeat(32), txs: [] }}
      />,
    );
    expect(html).not.toContain('data-testid="block-shielded-counts"');
    expect(html).not.toContain('data-testid="block-body-root"');
  });
});

describe('Phase 8B Wave 5 — @lec/core normalizeCompactBlockJson keeps shielded block fields', () => {
  it('preserves shielded_bundle_count, shielded_leaf_count, body_root and block_id from the live compact shape', () => {
    const out = normalizeCompactBlockJson({
      height: 9,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      timestamp: 1,
      finality: 'POW_UNFINALIZED',
      shielded_bundle_count: 2,
      shielded_leaf_count: 8,
      body_root: '12'.repeat(32),
      block_id: '34'.repeat(32),
      metadata: { note_root: 'cc'.repeat(32), note_tree_size: 3 },
      txs: [],
    });
    expect(out.shielded_bundle_count).toBe(2);
    expect(out.shielded_leaf_count).toBe(8);
    expect(out.body_root).toBe('12'.repeat(32));
    expect(out.block_id).toBe('34'.repeat(32));
    expect(out.note_root).toBe('cc'.repeat(32));

    const legacy = normalizeCompactBlockJson({
      height: 1,
      hash: 'aa'.repeat(32),
      prev_hash: 'bb'.repeat(32),
      timestamp: 1,
      finality: 'FINALIZED_QC',
      txs: [],
    });
    expect(legacy.shielded_bundle_count).toBeUndefined();
    expect(legacy.shielded_leaf_count).toBeUndefined();
    expect(legacy.body_root).toBeUndefined();
  });
});
