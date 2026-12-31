import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { ShieldedParamsResponse, ShieldedStatusResponse } from '@lec/core';
import { ShieldedPanel } from '../src/cloud';
import { BlockDetailCard } from '../src/screens';

const noop = () => {};
const ROOT = 'cd'.repeat(32);

describe('Phase 8B Wave 7A — F-1: Explorer BlockDetailCard hashes wrap on mobile (break-all)', () => {
  const block = {
    height: 5,
    hash: 'aa'.repeat(32),
    prev_hash: 'bb'.repeat(32),
    note_root: 'cc'.repeat(32),
    note_tree_size: 0,
    value_pools_root: 'dd'.repeat(32),
    body_root: '12'.repeat(32),
    shielded_bundle_count: 0,
    shielded_leaf_count: 0,
    txs: [],
  };

  it('adds break-all to hash, prev, note_root and value_pools_root <bdi> fields (matching body_root)', () => {
    const html = renderToStaticMarkup(
      <BlockDetailCard height={5} block={block} lang="en" errorCode={null} onFetchHeader={noop} />,
    );
    for (const hex of [block.hash, block.prev_hash, block.note_root, block.value_pools_root, block.body_root]) {
      const bdi = html.match(new RegExp(`<bdi[^>]*>${hex}</bdi>`))?.[0] ?? '';
      expect(bdi, hex).not.toBe('');
      expect(bdi, hex).toContain('break-all');
    }
    // No untruncated 64-hex <bdi> inside the card is left without break-all.
    const bdis = [...html.matchAll(/<bdi[^>]*>([0-9a-f]{64})<\/bdi>/g)];
    expect(bdis.length).toBeGreaterThanOrEqual(5);
    for (const m of bdis) expect(m[0]).toContain('break-all');
  });
});

describe('Phase 8B Wave 7A — F-2: Explorer ShieldedPanel plain — for legitimate null shielded_last_height', () => {
  const emptyStatus: ShieldedStatusResponse = {
    ok: true,
    height: 7,
    shielded_circuit_version: 1,
    shielded_domain_id: 5_505_025,
    shielded_note_tree_size: 0,
    shielded_note_root: ROOT,
    shielded_nullifier_count: 0,
    shielded_valid_anchor_count: 0,
    shielded_tx_count: 0,
    shielded_block_count: 0,
    shielded_last_height: null,
    shielded_pending_count: 0,
    shielded_pending_includable: 0,
    // Phase 8B Wave 7C-3/4 real empty-pool counters (present on the live node).
    shielded_pool_supply_lem: '0',
    shielded_mint_count: 0,
    shielded_pending_mint_count: 0,
    shielded_leaf_count: 0,
  };
  const params: ShieldedParamsResponse = {
    ok: true,
    shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
    vk2_shielded_sha256: '7f'.repeat(32),
    vk8_shielded_sha256: 'f5'.repeat(32),
    empty_root_bn254: ROOT,
  };
  const base = { statusError: null, params, paramsError: null, lang: 'en' as const, onRetry: noop };

  it('renders a plain — with NO E-0404 chip on a healthy empty pool (null is a valid answer)', () => {
    const html = renderToStaticMarkup(<ShieldedPanel {...base} status={emptyStatus} />);
    const tile = html.split('data-testid="shielded-last-height"')[1]?.split('data-testid="')[0] ?? '';
    expect(tile).toContain('—');
    expect(tile).not.toContain('E-0404');
    expect(tile).not.toContain('>0<');
    expect(html).not.toContain('E-0404');
    // Real zero counters still render as 0.
    const tree = html.split('data-testid="shielded-tree-size"')[1]?.split('data-testid="')[0] ?? '';
    expect(tree).toContain('>0<');
  });

  it('keeps UnknownDash (E-0404) ONLY for genuinely missing fields on a legacy node', () => {
    const legacy: ShieldedStatusResponse = { ok: true, height: 1 };
    const html = renderToStaticMarkup(<ShieldedPanel {...base} status={legacy} />);
    const tile = html.split('data-testid="shielded-last-height"')[1]?.split('data-testid="')[0] ?? '';
    expect(tile).toContain('—');
    expect(tile).toContain('E-0404');
    const tree = html.split('data-testid="shielded-tree-size"')[1]?.split('data-testid="')[0] ?? '';
    expect(tree).toContain('E-0404');
  });
});
