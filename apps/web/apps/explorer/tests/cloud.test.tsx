import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type {
  CloudBundleResponse,
  CloudHealthResponse,
  CloudPeerCard,
  CloudPeersResponse,
  CloudPowResponse,
  CloudStatusResponse,
} from '@lec/core';
import {
  BundleInspector,
  NodeStatusCard,
  PeersPanel,
  PowPanel,
  TipStrip,
  buildPowSeries,
  clampSolveDt,
  inspectBundle,
  isPinMismatch,
  lastSolveDt,
  type BundleFetchResult,
} from '../src/cloud';

const noop = () => {};

function makeBundleHex(kind: 2 | 8, memoLen: number): string {
  const total = 206 + kind * 1529 + memoLen;
  const b = new Uint8Array(total);
  b.set([0x4c, 0x45, 0x43, 0x42, 0x31], 0);
  b[5] = 2;
  b[6] = 3;
  b[8] = kind;
  for (let i = 10; i < 202; i++) b[i] = i & 0xff;
  const t = total - 4;
  b[t] = total & 0xff;
  b[t + 1] = (total >> 8) & 0xff;
  b[t + 2] = (total >> 16) & 0xff;
  b[t + 3] = (total >>> 24) & 0xff;
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('');
}

const okStatus: CloudStatusResponse = {
  ok: true,
  chain_id: 'lec-testnet',
  network_id: 0x54,
  genesis_hash: 'ab'.repeat(32),
  height: 1234,
  finalized_height: 1199,
  epoch: 20,
  qc_phase: 'bft_43_64',
  peers: 3,
  storage_backend: 'neon',
  circuit_version: 3,
  pvk_sha256: 'cd'.repeat(32),
  sync: { syncing: false, halted: false, halt_reason: null },
  quota: { read: 10, write: 2, req: 40, reset: 1798622400 },
  ts: 1798622000,
};

describe('NodeStatusCard (/v1/status + /health) — fail-closed states', () => {
  it('shows a fail-closed placeholder with the real code when /v1/status is unavailable', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard status={null} health={null} errorCode="E-0404" load={null} lang="en" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="node-status-card"');
    expect(html).toContain('data-testid="node-status-fail-closed"');
    expect(html).toContain('data-code="E-0404"');
    expect(html).not.toContain('data-testid="node-height"');
  });

  it('renders live status fields, quota thresholds and the honest CPU bench note', () => {
    const html = renderToStaticMarkup(
      <NodeStatusCard
        status={okStatus}
        health={{ ok: true, height: 1234, genesis_hash: 'ab'.repeat(32), pvk_sha256: 'cd'.repeat(32), pq_capability: { supported: true }, ts: 5 }}
        errorCode={null}
        load={{ level: 'ok', quota: { read: 10, write: 2, req: 40, reset: 9 } }}
        lang="en"
        onRetry={noop}
      />,
    );
    expect(html).toContain('data-testid="node-status-card"');
    expect(html).toContain('1234');
    expect(html).toContain('1199');
    expect(html).toContain('neon');
    expect(html).toContain('data-testid="node-genesis"');
    expect(html).toContain('data-testid="node-pvk"');
    expect(html).toContain('data-testid="cpu-bench-note"');
    expect(html).toContain('4.37 ms');
    expect(html).toContain('8.90 ms p50');
    expect(html).toContain('ok &lt; 65%');
    expect(html).not.toContain('data-testid="archive-halted-banner"');
    expect(html).not.toContain('data-testid="pin-mismatch"');
  });

  it('degraded /v1/status (ok=true, degraded=true): pill says degraded (not ok) and null QC_PHASE shows—degraded, never E-0404', () => {
    const degraded = {
      ...okStatus,
      ok: true,
      degraded: true,
      height: null,
      finalized_height: null,
      epoch: null,
      qc_phase: null,
      peers: null,
      sync: null,
      storage_backend: 'do',
      pvk_sha256: null,
    } as unknown as CloudStatusResponse;
    const html = renderToStaticMarkup(
      <NodeStatusCard status={degraded} health={null} errorCode={null} load={{ level: 'limit' }} lang="en" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="node-status-pill"');
    expect(html).toMatch(/data-testid="node-status-pill"[^>]*>.*?degraded<\/span>/);
    expect(html).toContain('data-testid="node-qc-phase"');
    expect(html).not.toContain('E-0404');
    expect(html).toContain('degraded');
    // Non-degraded live status still shows the healthy ok pill.
    const live = renderToStaticMarkup(
      <NodeStatusCard status={okStatus} health={null} errorCode={null} load={{ level: 'ok' }} lang="en" onRetry={noop} />,
    );
    expect(live).toMatch(/data-testid="node-status-pill"[^>]*>.*?ok<\/span>/);
  });

  it('ARCHIVE_CONFLICT (sync.halted) is a red banner — never shown green — with operator guide', () => {
    const halted: CloudStatusResponse = {
      ...okStatus,
      sync: { syncing: false, halted: true, halt_reason: 'ARCHIVE_CONFLICT epoch 7: digest conflict' },
    };
    const html = renderToStaticMarkup(
      <NodeStatusCard status={halted} health={null} errorCode={null} load={{ level: 'warn' }} lang="en" onRetry={noop} onOpenGuide={noop} />,
    );
    expect(html).toContain('data-testid="archive-halted-banner"');
    expect(html).toContain('ARCHIVE_CONFLICT — Pruning Halted');
    expect(html).toContain('data-testid="archive-operator-guide"');
    expect(html).toContain('HALTED');
    expect(html).toContain('border-s-danger');
  });

  it('flags genesis/pvk pin mismatch between /v1/status and /health', () => {
    expect(isPinMismatch(okStatus, { ok: true, genesis_hash: 'ff'.repeat(32) })).toBe(true);
    expect(isPinMismatch(okStatus, { ok: true, genesis_hash: 'ab'.repeat(32), pvk_sha256: 'cd'.repeat(32) })).toBe(false);
    const html = renderToStaticMarkup(
      <NodeStatusCard status={okStatus} health={{ ok: true, pvk_sha256: 'ff'.repeat(32) }} errorCode={null} load={null} lang="en" />,
    );
    expect(html).toContain('data-testid="pin-mismatch"');
  });
});

describe('PowPanel (/v1/pow) & series helpers', () => {
  const pow: CloudPowResponse = {
    ok: true,
    next_height: 101,
    expected_target: '0000000abc' + 'f'.repeat(50),
    tip_target: '0000000def',
    ts: 1000,
    window: [
      { height: 97, timestamp: 100, target: 'a' },
      { height: 98, timestamp: 160, target: 'a' },
      { height: 99, timestamp: 275, target: 'a' },
      // gap: height 100 missing
      { height: 101, timestamp: 500, target: 'a' },
    ],
  };

  it('keeps gaps as null (never interpolates) and clamps solve dt to 1..360 s', () => {
    const series = buildPowSeries(pow.window);
    expect(series.map((p) => p.dtSec)).toEqual([null, 60, 115, null]);
    expect(clampSolveDt(500)).toBe(360);
    expect(clampSolveDt(0)).toBe(1);
    expect(clampSolveDt(null)).toBeNull();
    expect(lastSolveDt(pow.window)).toBe(115);
    expect(lastSolveDt([{ height: 1, timestamp: 0, target: 'a' }, { height: 2, timestamp: 900, target: 'a' }])).toBe(360);
  });

  it('renders values, clamped last solve dt and the inline SVG chart; fail-closed on error', () => {
    const html = renderToStaticMarkup(<PowPanel pow={pow} errorCode={null} load={null} lang="en" onRetry={noop} />);
    expect(html).toContain('data-testid="pow-panel"');
    expect(html).toContain('data-testid="pow-next-height"');
    expect(html).toContain('101');
    expect(html).toContain('data-testid="pow-last-dt"');
    expect(html).toContain('115 s');
    expect(html).toContain('data-testid="pow-chart"');
    expect(html).toContain('role="img"');
    const err = renderToStaticMarkup(<PowPanel pow={null} errorCode="E-0404" load={null} lang="fa" onRetry={noop} />);
    expect(err).toContain('data-testid="pow-fail-closed"');
    expect(err).toContain('data-code="E-0404"');
  });
});

describe('PeersPanel (/v1/peers) — pin mismatch locks the peer card', () => {
  const card: CloudPeerCard = {
    node_id: 'node-a',
    url: 'https://node-a.example',
    genesis_hash: 'ab'.repeat(32),
    chain_id: 'lec-testnet',
    operator_id: 'op1',
    storage_backend: 'neon',
    capabilities: ['relay', 'verifier'],
    height: 1234,
    finalized_height: 1199,
    head_root: '00',
    checkpoint_hash: '00',
    ts: 1,
    valid_until: 9_999_999_999,
    sig: '00',
  };
  const peers: CloudPeersResponse = { cards: [card] };

  it('renders a selectable card when genesis matches and a locked Mismatch card when not', () => {
    const good = renderToStaticMarkup(
      <PeersPanel peers={peers} pins={{ genesisHash: 'ab'.repeat(32), nowSec: 100 }} errorCode={null} lang="en" onRetry={noop} />,
    );
    expect(good).toContain('data-testid="peer-card"');
    expect(good).toContain('data-peer-mismatch="false"');
    expect(good).toContain('Selectable');
    const bad = renderToStaticMarkup(
      <PeersPanel peers={peers} pins={{ genesisHash: 'ff'.repeat(32), nowSec: 100 }} errorCode={null} lang="en" onRetry={noop} />,
    );
    expect(bad).toContain('data-peer-mismatch="true"');
    expect(bad).toContain('data-testid="peer-mismatch"');
    expect(bad).toContain('Mismatch — locked');
    expect(bad).toContain('genesis_hash mismatch');
  });

  it('labels non-https peer URLs and handles empty / error states', () => {
    const httpPeer = renderToStaticMarkup(
      <PeersPanel peers={{ cards: [{ ...card, url: 'http://remote.example' }] }} pins={{}} errorCode={null} lang="en" />,
    );
    expect(httpPeer).toContain('data-testid="peer-url-invalid"');
    expect(httpPeer).toContain('Locked');
    const empty = renderToStaticMarkup(<PeersPanel peers={{ cards: [] }} pins={{}} errorCode={null} lang="en" />);
    expect(empty).toContain('data-testid="peers-empty"');
    const err = renderToStaticMarkup(<PeersPanel peers={null} pins={{}} errorCode="E-0404" lang="en" onRetry={noop} />);
    expect(err).toContain('data-testid="peers-fail-closed"');
    expect(err).toContain('data-code="E-0404"');
  });
});

describe('TipStrip (/v1/tip header) — two finality badges, 6+4 hash, updated_at + ETag', () => {
  const tip = { height: 1234, hash: 'ab'.repeat(32), epoch: 20, finality_state: 'FINALIZED_QC', timestamp: 1_767_000_000 };
  it('renders Accepted (PoW) + Finalized (BFT), the 6+4 hash and ETag marker', () => {
    const html = renderToStaticMarkup(
      <TipStrip tip={tip} status="ok" errorCode={null} lastUpdatedAt={Date.now() - 5_000} etag="etag-1" load={{ level: 'ok' }} lang="en" onRetry={noop} />,
    );
    expect(html).toContain('data-testid="tip-strip"');
    expect(html).toContain('1234');
    expect(html).toContain('data-testid="tip-accepted-pow"');
    expect(html).toContain('Accepted (PoW)');
    expect(html).toContain('Finalized (BFT)');
    expect(html).toContain('data-testid="tip-finalized-bft"');
    expect(html).toContain('data-testid="tip-hash"');
    expect(html).toContain('ababab…abab');
    expect(html).toContain('data-testid="tip-updated"');
    expect(html).toContain('ETag ✓');
  });
  it('shows the pending BFT state honestly and a fail-closed state on error', () => {
    const pending = renderToStaticMarkup(
      <TipStrip tip={{ ...tip, finality_state: 'POW_UNFINALIZED' }} status="ok" errorCode={null} lastUpdatedAt={null} etag={null} load={null} lang="en" />,
    );
    expect(pending).toContain('Finalized (BFT): pending');
    expect(pending).toContain('data-finalized="false"');
    const err = renderToStaticMarkup(
      <TipStrip tip={null} status="error" errorCode="E-0501" lastUpdatedAt={null} etag={null} load={null} lang="en" onRetry={noop} />,
    );
    expect(err).toContain('data-testid="tip-fail-closed"');
    expect(err).toContain('data-code="E-0501"');
  });
});

describe('BundleInspector (/v1/bundles/:height) — LECB1 receipt + Redacted (Shielded)', () => {
  const okResult: BundleFetchResult = inspectBundle({
    ok: true,
    height: 77,
    epoch: 1,
    lo_height: 60,
    hi_height: 77,
    sha256: 'ee'.repeat(32),
    byte_len: 206 + 2 * 1529 + 9,
    data_hex: makeBundleHex(2, 9),
  } as CloudBundleResponse);

  it('renders the receipt, parsed header fields and the Redacted (Shielded) badge', () => {
    const html = renderToStaticMarkup(
      <BundleInspector heightInput="77" onHeightInput={noop} onFetch={noop} result={okResult} lang="en" />,
    );
    expect(html).toContain('data-testid="bundle-inspector"');
    expect(html).toContain('data-testid="bundle-result"');
    expect(html).toContain('data-testid="bundle-sha256"');
    expect(html).toContain('ee'.repeat(32));
    expect(html).toContain('[2]');
    expect(html).toContain('data-testid="bundle-circuit"');
    expect(html).toContain('data-testid="bundle-redacted"');
    expect(html).toContain('Redacted (Shielded)');
    expect(html).toContain('encrypted memo: 9 bytes');
    expect(html).toContain('not attested by /v1/bundles');
  });

  it('P2: shows calm info (no red ErrorCard) when a height is above the tip (no block yet)', () => {
    const html = renderToStaticMarkup(
      <BundleInspector heightInput="999999" onHeightInput={noop} onFetch={noop} result={{ ok: false, code: 'E-0404', notFound: true }} lang="en" />,
    );
    expect(html).toContain('data-testid="bundle-none"');
    expect(html).toContain('No block at this height yet');
    expect(html).toContain('above the current chain tip');
    expect(html).not.toContain('data-testid="bundle-error"');
    expect(html).not.toContain('ErrorCard');
    expect(html).not.toContain('Sync/indexer unavailable');
  });

  it('Phase 17B: archive_published=false summary shows real block metadata (not a bare 404)', () => {
    const result = inspectBundle({
      ok: true,
      archive_published: false,
      available: false,
      height: 32,
      epoch: 0,
      lo_height: 0,
      hi_height: 59,
      tip_height: 33,
      block_hash: 'ab'.repeat(32),
      body_root: 'cd'.repeat(32),
      block_timestamp: 1_800_000_000,
      finalized: true,
      shielded_note_tree_size: 6,
      reason: 'ARCHIVE_NOT_PUBLISHED',
    });
    expect(result.ok).toBe(false);
    const html = renderToStaticMarkup(
      <BundleInspector heightInput="32" onHeightInput={noop} onFetch={noop} result={result} lang="en" />,
    );
    expect(html).toContain('data-testid="bundle-archive-unpublished"');
    expect(html).toContain('Block exists — archive bundle for this epoch has not been published yet');
    expect(html).toContain('ARCHIVE_NOT_PUBLISHED');
    expect(html).toContain('Height 32 exists on the canonical chain and is finalized');
    expect(html).toContain('epoch 0 (heights 0..59)');
    expect(html).toContain('ab'.repeat(32));
    expect(html).not.toContain('data-testid="bundle-error"');
    expect(html).not.toContain('data-testid="bundle-none"');
    // Persian copy is localized too.
    const fa = renderToStaticMarkup(
      <BundleInspector heightInput="32" onHeightInput={noop} onFetch={noop} result={result} lang="fa" />,
    );
    expect(fa).toContain('باندل آرشیو این epoch هنوز منتشر نشده است');
  });

  it('shows the real error code on failure and disables fetch without a height', () => {
    const html = renderToStaticMarkup(
      <BundleInspector heightInput="999" onHeightInput={noop} onFetch={noop} result={{ ok: false, code: 'E-0404' }} lang="en" />,
    );
    expect(html).toContain('data-testid="bundle-error"');
    expect(html).toContain('data-code="E-0404"');
    const empty = renderToStaticMarkup(<BundleInspector heightInput="" onHeightInput={noop} onFetch={noop} result={null} lang="en" />);
    expect(empty).toMatch(/<button[^>]*disabled=""[^>]*data-testid="bundle-fetch"/);
  });
});
