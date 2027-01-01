/**
 * Phase 14C live-fix — `PrivateAssetsCard` must show a private token whose creator key
 * is stored in the encrypted vault (`CreatorKeyRecord`) even when no cm3 note row
 * exists yet (a freshly created `LECMA1 CREATE_ASSET`, has_mint = 0, like `YY`).
 *
 * The row stays honest: zero spendable balance, the stored symbol (or truncated
 * asset_id when the symbol is missing) and a `Created · no minted notes yet` badge —
 * while `token-privacy-note`, `token-creator-keys-summary` and existing `data-testid`s
 * stay intact.
 */
import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { CreatorKeyRecord, ShieldedNoteRecord, Lang } from '@lec/core';
import { TokensScreen } from '../src/tokens-screens';

const YY_ASSET = '71bea1f0940915280b1e445392b793b8ac15bfc4eae4c4a33de1d85883bb7c04';
const CREATOR_KEY: CreatorKeyRecord = {
  asset_id_hex: YY_ASSET,
  seed_hex: '11'.repeat(32),
  creator_ot_pk_hex: '22'.repeat(32),
  symbol: 'YY',
  decimals: 0,
  max_supply: '1000000',
  created_at: 1_800_000_000,
};

function renderTokens(opts: {
  lang?: Lang;
  notes?: ShieldedNoteRecord[];
  creatorKeys?: CreatorKeyRecord[];
  subTab?: 'assets' | 'create' | 'manage';
}): string {
  return renderToStaticMarkup(
    <TokensScreen
      lang={opts.lang ?? 'en'}
      transport={null as never}
      liveNode={null}
      notes={opts.notes ?? []}
      shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '22'.repeat(32) }}
      otAddresses={[]}
      creatorKeys={opts.creatorKeys ?? []}
      onApplyNotes={async () => true}
      onSaveCreatorKey={async () => true}
      onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
      blocked={false}
      initialSubTab={opts.subTab ?? 'assets'}
    />,
  );
}

describe('Phase 14C — PrivateAssetsCard displays creatorKeys honestly with zero cm3 notes', () => {
  it('EN: shows the created token row (identicon, symbol, full asset_id, 0 balance, Created badge) — not the empty state', () => {
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [] });
    expect(html).toContain('data-testid="token-assets-list"');
    expect(html).not.toContain('data-testid="token-assets-empty"');
    expect(html).not.toContain('No private token yet');
    expect(html).toContain('data-testid="token-asset-row"');
    expect(html).toContain(`data-asset-id="${YY_ASSET}"`);
    expect(html).toContain('data-testid="token-identicon"');
    expect(html).toContain('>YY<');
    expect(html).toContain(YY_ASSET);
    expect(html).toContain('data-testid="token-asset-spendable"');
    expect(html).toContain('>0<');
    expect(html).toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('Created · no minted notes yet');
    // The existing privacy note + creator-key summary remain intact.
    expect(html).toContain('data-testid="token-privacy-note"');
    expect(html).toContain('data-testid="token-creator-keys-summary"');
    expect(html).toContain('Your creator keys (1)');
    // No private note count is claimed for the created-only token.
    expect(html).not.toContain('0 private notes');
  });

  it('FA (RTL): honest Persian created-only badge, privacy note & creator summary intact', () => {
    const html = renderTokens({ lang: 'fa', creatorKeys: [CREATOR_KEY], notes: [] });
    expect(html).toContain('data-testid="token-asset-row"');
    expect(html).toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('ساخته‌شده · هنوز یادداشت ضرب‌شده‌ای ندارد');
    expect(html).toContain('data-testid="token-privacy-note"');
    expect(html).toContain('data-testid="token-creator-keys-summary"');
    expect(html).toContain('کلیدهای سازندهٔ تو (1)');
    expect(html).not.toContain('data-testid="token-assets-empty"');
  });

  it('falls back to a truncated asset_id label when the creator key has no symbol', () => {
    const noSymbol: CreatorKeyRecord = {
      asset_id_hex: YY_ASSET,
      seed_hex: '11'.repeat(32),
      creator_ot_pk_hex: '22'.repeat(32),
    };
    const html = renderTokens({ creatorKeys: [noSymbol], notes: [] });
    expect(html).toContain('data-testid="token-asset-row"');
    expect(html).toContain(`${YY_ASSET.slice(0, 10)}…`);
    expect(html).toContain(YY_ASSET);
    expect(html).toContain('Created · no minted notes yet');
  });

  it('dedupes a creator key with existing cm3 notes: one row, real note balance, no created-only badge', () => {
    const note: ShieldedNoteRecord = {
      cm_hex: '33'.repeat(32),
      value_lem: '5',
      rho_hex: '44'.repeat(32),
      rcm_hex: '55'.repeat(32),
      owner_pk_hex: '22'.repeat(32),
      leaf_index: 3,
      height: 32,
      status: 'confirmed',
      asset_id_hex: YY_ASSET,
      asset_symbol: 'YY',
      asset_decimals: 0,
    };
    const html = renderTokens({ creatorKeys: [CREATOR_KEY], notes: [note] });
    expect(html.match(/data-testid="token-asset-row"/g)?.length).toBe(1);
    expect(html).toContain('1 private note');
    expect(html).not.toContain('data-testid="token-asset-created-only"');
    expect(html).toContain('data-testid="token-creator-keys-summary"');
  });
});
