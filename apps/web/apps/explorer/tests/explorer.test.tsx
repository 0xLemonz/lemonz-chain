import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  type CompactPageResponse,
  type FeeScheduleResponse,
  type TipResponse,
  type ValuePools,
} from '@lec/core';
import {
  BlockDetailCard,
  BlockFeed,
  DisclosureVerifyPanel,
  EpochFeeScheduleCard,
  ExplorerDexCard,
  ExplorerMempoolCard,
  LocalDecodePanel,
  ValuePoolsCard,
  type DecodeResult,
} from '../src/screens';
import { EXPLORER_NAV, parseExplorerRoute } from '../src/routing';
import { DEFAULT_TRANSPORT } from '../src/App';

const noop = () => {};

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
  height: 1234,
  epoch: 20,
};

const tip: TipResponse = {
  height: 1234,
  hash: 'ab'.repeat(32),
  prev_hash: 'cd'.repeat(32),
  timestamp: 1_767_000_000,
  epoch: 20,
  finality_state: 'FINALIZED_QC',
  finalized_epoch: 19,
  finalized_height: 1199,
  note_tree_size: 10,
  nullifier_tree_size: 4,
  note_root: 'aa'.repeat(32),
  nullifier_root: 'bb'.repeat(32),
  value_pools_root: 'cc'.repeat(32),
  turnstile_root: 'dd'.repeat(32),
  validator_set_root: 'ee'.repeat(32),
  fee_step: 2,
  marginal_fee_lem: 160_000,
};

const page: CompactPageResponse = {
  snapshot: { height: 1234, hash: 'ab'.repeat(32) },
  start: 1232,
  count: 2,
  blocks: [
    {
      height: 1232,
      hash: '11'.repeat(32),
      prev_hash: '00'.repeat(32),
      timestamp: 1_766_999_800,
      note_tree_size: 8,
      note_root: '22'.repeat(32),
      nullifier_tree_size: 3,
      nullifier_root: '33'.repeat(32),
      finality: 'POW_UNFINALIZED',
      txs: [],
    },
    {
      height: 1233,
      hash: '44'.repeat(32),
      prev_hash: '11'.repeat(32),
      timestamp: 1_766_999_860,
      note_tree_size: 9,
      note_root: '55'.repeat(32),
      nullifier_tree_size: 3,
      nullifier_root: '33'.repeat(32),
      finality: 'FINALIZED_QC',
      txs: [{ txid: '66'.repeat(32), fee_lem: 160000, action_slots: 2, actions: [] }],
    },
  ],
};

const fee: FeeScheduleResponse = {
  step: 2,
  marginal_fee_lem: 160_000,
  blocks_in_interval: 120,
};

describe('explorer routing (no query strings)', () => {
  it('defaults to the same-origin Live Testnet route', () => {
    expect(DEFAULT_TRANSPORT).toEqual({ mode: 'live' });
  });
  it('parses pathname-only routes and builds paths without query', () => {
    expect(parseExplorerRoute('/')).toEqual({ name: 'home' });
    expect(parseExplorerRoute('/block/12')).toEqual({ name: 'block', height: 12 });
    expect(parseExplorerRoute('/block/abc')).toEqual({ name: 'home' });
    expect(parseExplorerRoute('/block/12/')).toEqual({ name: 'block', height: 12 });
    expect(parseExplorerRoute('/tx')).toEqual({ name: 'tx' });
    expect(parseExplorerRoute('/tx?txid=deadbeef')).toEqual({ name: 'tx' });
    expect(parseExplorerRoute('/verify')).toEqual({ name: 'verify' });
    expect(parseExplorerRoute('/epoch')).toEqual({ name: 'epoch' });
    expect(parseExplorerRoute('/nope')).toEqual({ name: 'home' });
    for (const item of EXPLORER_NAV) {
      expect(item.href.includes('?')).toBe(false);
    }
  });
});

describe('ValuePoolsCard (Turnstile & Value Pools live audit)', () => {
  it('shows — with E-0404 when the indexer is unavailable', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={null} status="error" errorCode="E-0404" provenance={null} onRetry={noop} />,
    );
    expect(html).toContain('data-testid="value-pools-card"');
    expect(html).toContain('data-code="E-0404"');
    expect((html.match(/-unknown"/g) ?? []).length).toBe(6);
    expect(html).not.toMatch(/0 LEC/);
  });
  it('formats supplies from lem strings and shows provenance + roots', () => {
    const html = renderToStaticMarkup(
      <ValuePoolsCard pools={pools} status="ok" errorCode={null} provenance="state" />,
    );
    expect(html).toContain('1.25');
    expect(html).toContain('2.5');
    expect(html).toContain('0.5');
    expect(html).toContain('4.25');
    expect(html).toContain('10');
    expect(html).toContain('0.0016');
    expect(html).toContain('provenance=State');
    expect(html).toContain('ef'.repeat(32));
    expect(html).toContain('snapshot #1234');
    expect(html).toContain('1234 / 20');
    expect(html).toContain('turnstile_root');
    expect(html).toContain('epoch_enc_key_commitment');
  });
});

describe('BlockFeed (PoW + Trailing BFT finality)', () => {
  it('renders FINALIZED_QC and POW_UNFINALIZED badges with tip summary', () => {
    const html = renderToStaticMarkup(
      <BlockFeed page={page} tip={tip} genesisHash={'ab'.repeat(32)} status="ok" errorCode={null} onSelect={noop} />,
    );
    expect(html).toContain('data-testid="block-feed"');
    expect(html).toContain('data-testid="genesis-hash"');
    expect(html).toContain('ab'.repeat(32));
    expect(html).toContain('FINALIZED_QC');
    expect(html).toContain('POW_UNFINALIZED');
    expect((html.match(/data-testid="feed-row"/g) ?? []).length).toBe(2);
    // <480px: stacked card list instead of a scrollable table (locked breakpoint rule).
    expect((html.match(/data-testid="feed-card"/g) ?? []).length).toBe(2);
    expect(html).toContain('hidden overflow-x-auto sm:block');
    expect(html).toContain('Tip: block 1234');
    expect(html).toContain('epoch 20');
    expect(html).toContain('finalized height 1199');
    // Phase 8 Wave 4 (P2): no hardcoded 64/43 — without a live /v1/status the values are “—”.
    expect(html).toContain('validators: —');
    expect(html).toContain('quorum: —');
    expect(html).not.toContain('validators: 64');
    expect(html).not.toContain('quorum: 43');
    expect(html).toContain('20'); // epoch column 1233/60
  });
  it('renders live validators/quorum from /v1/status (7 / 5/7), never the hardcoded 64/43, and — when missing', () => {
    const live = renderToStaticMarkup(
      <BlockFeed
        page={page}
        tip={tip}
        genesisHash={'ab'.repeat(32)}
        nodeStatus={{ ok: true, validator_count: 7, finality_quorum: '5/7' }}
        status="ok"
        errorCode={null}
        onSelect={noop}
      />,
    );
    expect(live).toContain('data-testid="block-feed-validators-quorum"');
    expect(live).toContain('validators: 7');
    expect(live).toContain('quorum: 5/7');
    expect(live).not.toContain('validators: 64');
    expect(live).not.toContain('quorum: 43');

    const legacy = renderToStaticMarkup(
      <BlockFeed page={page} tip={tip} nodeStatus={{ ok: true }} status="ok" errorCode={null} onSelect={noop} />,
    );
    expect(legacy).toContain('validators: —');
    expect(legacy).toContain('quorum: —');
    expect(legacy).not.toContain('validators: 64');
    expect(legacy).not.toContain('quorum: 43');

    const fa = renderToStaticMarkup(
      <BlockFeed
        page={page}
        tip={tip}
        nodeStatus={{ ok: true, validator_count: 7, finality_quorum: '5/7' }}
        status="ok"
        errorCode={null}
        lang="fa"
        onSelect={noop}
      />,
    );
    expect(fa).toContain('نوک فعلی');
    expect(fa).toContain('نوک فعلی · ویرایش‌گرها: 7 · حد نصاب: 5/7');
    expect(fa).not.toContain('۶۴');
    expect(fa).not.toContain('۴۳');
  });
  it('shows UNKNOWN instead of inventing finality when the field is missing', () => {
    const html = renderToStaticMarkup(
      <BlockFeed
        page={{ ...page, blocks: [{ ...page.blocks[0]!, finality: 'UNKNOWN' }] }}
        tip={null}
        genesisHash={null}
        status="ok"
        errorCode={null}
      />,
    );
    expect(html).toContain('data-finality="UNKNOWN"');
    expect(html).toContain('—');
  });
  it('shows error code and hides rows on error', () => {
    const html = renderToStaticMarkup(
      <BlockFeed page={null} tip={null} status="error" errorCode="E-0501" onRetry={noop} />,
    );
    expect(html).toContain('data-code="E-0501"');
    expect(html).not.toContain('data-testid="feed-row"');
  });
});

describe('LocalDecodePanel (WASM-local decode, no txid in URL)', () => {
  it('renders the privacy notice and prefix-only E-0403 badge', () => {
    const result: DecodeResult = {
      kind: 'compact-tx',
      ok: true,
      tx: {
        txid: 'ab'.repeat(32),
        feeLem: '160000',
        actionSlots: 2,
        actions: [
          {
            index: 0,
            cmx: 'cd'.repeat(32),
            viewTag: '0x07',
            ephemeralKey: null,
            nullifier: null,
            ephemeralKeyPresent: false,
            ciphertextBytes: 256,
            prefixOnly: true,
          },
        ],
      },
    };
    const html = renderToStaticMarkup(
      <LocalDecodePanel kind="compact-tx" onKind={noop} input="{}" onInput={noop} onDecode={noop} result={result} />,
    );
    expect(html).toContain('data-testid="local-decode-panel"');
    expect(html).toContain('never calls /v1/tx/{txid}');
    expect(html).toContain('no txid or key ever goes into the URL');
    expect(html).toContain('data-testid="prefix-only-badge"');
    expect(html).toContain('E-0403');
    expect(html).toContain('0x07');
    expect(html).toContain('ab'.repeat(32));
  });
  it('renders memo decode and error states', () => {
    const memo = renderToStaticMarkup(
      <LocalDecodePanel
        kind="memo"
        onKind={noop}
        input="6869"
        onInput={noop}
        onDecode={noop}
        result={{ kind: 'memo', ok: true, memoText: 'hi', memoBytes: 2 }}
      />,
    );
    expect(memo).toContain('memo · 2 bytes');
    expect(memo).toContain('hi');
    const err = renderToStaticMarkup(
      <LocalDecodePanel kind="compact-tx" onKind={noop} input="x" onInput={noop} onDecode={noop} result={{ kind: 'compact-tx', ok: false, errorCode: 'E-0611' }} />,
    );
    expect(err).toContain('data-code="E-0611"');
    // P2: E-0611 in Local decode must explain invalid JSON, not "Arithmetic overflow".
    expect(err).toContain('Invalid JSON input');
    expect(err).not.toContain('Arithmetic overflow');
    const badMemo = renderToStaticMarkup(
      <LocalDecodePanel kind="memo" onKind={noop} input="zz" onInput={noop} onDecode={noop} result={{ kind: 'memo', ok: false, errorCode: 'E-0611' }} />,
    );
    expect(badMemo).toContain('Invalid memo input');
  });
});

describe('EpochFeeScheduleCard', () => {
  it('shows Unknown (E-0404) when no data and real values when connected', () => {
    const empty = renderToStaticMarkup(
      <EpochFeeScheduleCard tip={null} fee={null} status="error" errorCode="E-0404" onRetry={noop} />,
    );
    expect(empty).toContain('data-testid="epoch-fee-card"');
    expect(empty).toContain('E-0404');
    const full = renderToStaticMarkup(
      <EpochFeeScheduleCard tip={tip} fee={fee} status="ok" errorCode={null} />,
    );
    expect(full).toContain('20');
    expect(full).toContain('34 / 60');
    expect(full).toContain('160000');
    expect(full).toContain('Current interval: 120 blocks');
    expect(full).toContain('10% is cut to the tail resilience pool');
  });
});

describe('DisclosureVerifyPanel (ZIP-311, viewing-key permanence warning)', () => {
  it('shows the permanence warning and validates fingerprint format locally', () => {
    const html = renderToStaticMarkup(
      <DisclosureVerifyPanel input={'ab'.repeat(32)} onInput={noop} onVerify={noop} fingerprint={'abababababababab…abababab'} errorCode={null} />,
    );
    expect(html).toContain('data-testid="disclosure-panel"');
    expect(html).toContain('viewing access cannot be revoked once disclosed');
    expect(html).toContain('data-testid="disclosure-fingerprint"');
    expect(html).toContain('nothing was sent');
    const bad = renderToStaticMarkup(
      <DisclosureVerifyPanel input="zz" onInput={noop} onVerify={noop} fingerprint={null} errorCode="E-0302" />,
    );
    expect(bad).toContain('data-code="E-0302"');
  });
});


describe('P1-5 — /dex and /mempool are honest, never blank', () => {
  it('render the DEX portal redirect and private-mempool explanation', () => {
    expect(parseExplorerRoute('/dex')).toEqual({ name: 'dex' });
    expect(parseExplorerRoute('/mempool')).toEqual({ name: 'mempool' });
    const dex = renderToStaticMarkup(<ExplorerDexCard portalUrl="https://lemonz-portal-quu.pages.dev" />);
    expect(dex).toContain('data-testid="dex-redirect"');
    expect(dex).toContain('href="https://lemonz-portal-quu.pages.dev/dex"');
    expect(dex).toContain('data-testid="open-portal-dex"');
    const mempool = renderToStaticMarkup(<ExplorerMempoolCard onHome={noop} />);
    expect(mempool).toContain('data-testid="mempool-info"');
    expect(mempool).toContain('EncryptedMempool');
    expect(mempool).toContain('data-testid="mempool-back-home"');
  });
});

describe('P1-6 — block detail header-fetch errors stay scoped to the card', () => {
  it('shows "Block #N not found on chain" inside the block card when the header fetch 404s', () => {
    const html = renderToStaticMarkup(
      <BlockDetailCard height={999999} block={null} lang="en" errorCode="E-0404" onFetchHeader={noop} />,
    );
    expect(html).toContain('data-testid="block-detail"');
    expect(html).toContain('data-testid="block-detail-error"');
    expect(html).toContain('Block #999999 not found on chain.');
    expect(html).toContain('data-testid="block-fetch-header"');
    // No global outage banner wording inside the card.
    expect(html).not.toContain('The Live Testnet endpoint failed');
    const block = renderToStaticMarkup(
      <BlockDetailCard
        height={2}
        block={{ height: 2, hash: 'ab'.repeat(32), prev_hash: 'cd'.repeat(32), note_root: 'ef'.repeat(32), note_tree_size: 3, txs: [] }}
        lang="en"
        errorCode={null}
        onFetchHeader={noop}
      />,
    );
    expect(block).toContain('ab'.repeat(32));
    expect(block).not.toContain('data-testid="block-detail-error"');
  });
});
