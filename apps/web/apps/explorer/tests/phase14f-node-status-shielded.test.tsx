// @vitest-environment node
/**
 * Phase 14F (F-EX-1) — Explorer `NodeStatusCard` (`/v1/status`) must feed the four
 * Shielded-Only cutover tiles from the already-fetched `/v1/shielded/status` object:
 *
 *   node-masp-v3-enabled        ← shieldedStatus.masp_v3_enabled
 *   node-shielded-only-active   ← shieldedStatus.shielded_only_active
 *   node-shielded-only-height   ← shieldedStatus.shielded_only_height (0 ⇒ `pre-cutover`)
 *   node-burned-public-supply   ← shieldedStatus.burned_public_supply_lem
 *
 * Live `/v1/status` does NOT carry those four fields — reading them from there showed
 * a false `— E-0404` on four healthy tiles. While `shieldedStatus` is still loading the
 * tiles must show a plain `—` with ZERO error chip.
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { CloudStatusResponse, ShieldedStatusResponse } from '@lec/core';
import { NodeStatusCard } from '../src/cloud';

const noop = () => {};

/** Live-shaped `/v1/status` — no masp_v3_enabled / shielded_only_* / burned_public_supply_lem. */
const liveStatus: CloudStatusResponse = {
  ok: true,
  chain_id: 'lec-cloud-1',
  network_id: 0x54,
  genesis_hash: '99'.repeat(32),
  height: 23,
  finalized_height: 23,
  epoch: 0,
  qc_phase: 'bootstrap_5_7',
  finality_model: 'single-operator testnet bootstrap set (7 keys, 5/7)',
  finality_quorum: '5/7',
  validator_count: 7,
  peers: 3,
  storage_backend: 'do',
  circuit_version: 3,
  shielded_pool_supply_lem: '3400000000',
  shielded_leaf_count: 4,
  load: 'ok',
};

/** Live-shaped `/v1/shielded/status` — the four cutover fields live HERE. */
const liveShielded: ShieldedStatusResponse = {
  ok: true,
  height: 23,
  masp_v3_enabled: true,
  shielded_only_active: false,
  shielded_only_height: 0,
  burned_public_supply_lem: '0',
  shielded_pool_supply_lem: '3400000000',
  shielded_leaf_count: 4,
};

const CUTOVER_TILES = [
  'node-masp-v3-enabled',
  'node-shielded-only-active',
  'node-shielded-only-height',
  'node-burned-public-supply',
] as const;

/** HTML chunk starting at `data-testid="{testId}"` up to the next test id. */
function tileChunk(html: string, testId: string): string {
  return html.split('data-testid="').find((part) => part.startsWith(`${testId}"`)) ?? '';
}

describe('Phase 14F (F-EX-1) — Explorer NodeStatusCard Shielded-Only tiles read /v1/shielded/status (zero false E-0404)', () => {
  it('renders all four tiles from shieldedStatus with real values and NO E-0404', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard
        status={liveStatus}
        health={null}
        shieldedStatus={liveShielded}
        errorCode={null}
        load={{ level: 'ok' }}
        lang="en"
        onRetry={noop}
      />,
    );
    const masp = tileChunk(html, 'node-masp-v3-enabled');
    const active = tileChunk(html, 'node-shielded-only-active');
    const height = tileChunk(html, 'node-shielded-only-height');
    const burned = tileChunk(html, 'node-burned-public-supply');
    // Real values from /v1/shielded/status.
    expect(masp).toContain('>true<');
    expect(active).toContain('>pre-cutover<');
    // shielded_only_height = 0 ⇒ honest `pre-cutover` label (never a bare 0).
    expect(height).toContain('>pre-cutover<');
    expect(height).not.toContain('>0<');
    expect(burned).toContain('>0 LEC<');
    // Zero E-0404 (or any E-code chip) on the four cutover tiles.
    for (const id of CUTOVER_TILES) {
      const tile = tileChunk(html, id);
      expect(tile, id).not.toContain('E-0404');
      expect(tile, id).not.toMatch(/E-\d{4}/);
    }
    // The two tiles that really live on /v1/status keep rendering from it.
    expect(tileChunk(html, 'node-shielded-pool-supply')).toContain('34 LEC');
    expect(tileChunk(html, 'node-shielded-leaf-count')).toContain('>4<');
  });

  it('renders the real shielded_only_height number and active state once the cutover is set', () => {
    const postCutover: ShieldedStatusResponse = {
      ...liveShielded,
      shielded_only_active: true,
      shielded_only_height: 21,
      burned_public_supply_lem: '9000000000',
    };
    const html = renderToStaticMarkup(
      <NodeStatusCard
        status={liveStatus}
        health={null}
        shieldedStatus={postCutover}
        errorCode={null}
        load={{ level: 'ok' }}
        lang="en"
        onRetry={noop}
      />,
    );
    expect(tileChunk(html, 'node-shielded-only-active')).toContain('>active<');
    const height = tileChunk(html, 'node-shielded-only-height');
    expect(height).toContain('>21<');
    expect(height).not.toContain('pre-cutover');
    expect(tileChunk(html, 'node-burned-public-supply')).toContain('90 LEC');
    for (const id of CUTOVER_TILES) {
      expect(tileChunk(html, id), id).not.toMatch(/E-\d{4}/);
    }
  });

  it('shows a plain — (never E-0404) while shieldedStatus is still loading (null)', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard
        status={liveStatus}
        health={null}
        shieldedStatus={null}
        errorCode={null}
        load={{ level: 'ok' }}
        lang="en"
        onRetry={noop}
      />,
    );
    for (const id of CUTOVER_TILES) {
      const tile = tileChunk(html, id);
      expect(tile, id).toContain('—');
      expect(tile, id).not.toContain('E-0404');
      expect(tile, id).not.toMatch(/E-\d{4}/);
    }
  });
});
