// @vitest-environment jsdom
/**
 * Safe “Clear pending / پاک کردن pending” button in `PrivateAssetsCard`.
 *
 * A stuck local `pending` token note (e.g. a `10000 YY` note pruned from the network
 * queue after the TTL change) must be dismissable with one click WITHOUT touching:
 *   - `confirmed` notes (same asset or any other),
 *   - `spent` notes,
 *   - native LEC notes (no `asset_id_hex` / all-zero asset id),
 *   - pending notes of any OTHER asset,
 *   - `creatorKeys`.
 * And the user must always pass an inline confirmation that says the removal is local
 * only and that Sync brings the note back if it is still on the network.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, useState, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import type { CreatorKeyRecord, Lang, ShieldedNoteRecord } from '@lec/core';
import { TokensScreen, isClearablePendingTokenNote } from '../src/tokens-screens';

const YY_ASSET = '71bea1f0940915280b1e445392b793b8ac15bfc4eae4c4a33de1d85883bb7c04';
const OTHER_ASSET = 'ab'.repeat(32);
const ZERO_ASSET = '0'.repeat(64);

const FA_WARNING =
  'این فقط یادداشت pending محلی این دارایی را حذف می‌کند؛ اگر هنوز روی شبکه است با Sync برمی‌گردد.';
const EN_WARNING =
  'This only removes this asset’s local pending note; if it is still on the network it comes back with Sync.';

const CREATOR_KEY: CreatorKeyRecord = {
  asset_id_hex: YY_ASSET,
  seed_hex: '11'.repeat(32),
  creator_ot_pk_hex: '22'.repeat(32),
  symbol: 'YY',
  decimals: 0,
  max_supply: '1000000',
  created_at: 1_800_000_000,
};

function note(over: Partial<ShieldedNoteRecord> & { cm_hex: string }): ShieldedNoteRecord {
  return {
    value_lem: '1',
    rho_hex: '44'.repeat(32),
    rcm_hex: '55'.repeat(32),
    owner_pk_hex: '22'.repeat(32),
    leaf_index: null,
    height: null,
    status: 'pending',
    ...over,
  } as ShieldedNoteRecord;
}

const YY_PENDING = note({
  cm_hex: 'a1'.repeat(32),
  value_lem: '10000',
  status: 'pending',
  asset_id_hex: YY_ASSET,
  asset_symbol: 'YY',
  asset_decimals: 0,
});
const YY_PENDING_SHIELD = note({
  cm_hex: 'a2'.repeat(32),
  value_lem: '4',
  status: 'pending_shield',
  asset_id_hex: YY_ASSET,
  asset_symbol: 'YY',
  asset_decimals: 0,
});
const YY_CONFIRMED = note({
  cm_hex: 'a3'.repeat(32),
  value_lem: '5',
  status: 'confirmed',
  leaf_index: 3,
  height: 32,
  asset_id_hex: YY_ASSET,
  asset_symbol: 'YY',
  asset_decimals: 0,
});
const YY_SPENT = note({
  cm_hex: 'a4'.repeat(32),
  value_lem: '7',
  status: 'spent',
  leaf_index: 1,
  height: 30,
  asset_id_hex: YY_ASSET,
  asset_symbol: 'YY',
  asset_decimals: 0,
});
const LEC_PENDING_NO_ASSET = note({ cm_hex: 'a5'.repeat(32), value_lem: '9', status: 'pending' });
const LEC_PENDING_ZERO_ASSET = note({
  cm_hex: 'a6'.repeat(32),
  value_lem: '8',
  status: 'pending',
  asset_id_hex: ZERO_ASSET,
});
const OTHER_PENDING = note({
  cm_hex: 'a7'.repeat(32),
  value_lem: '3',
  status: 'pending',
  asset_id_hex: OTHER_ASSET,
  asset_symbol: 'OT',
  asset_decimals: 0,
});
const OTHER_CONFIRMED = note({
  cm_hex: 'a8'.repeat(32),
  value_lem: '2',
  status: 'confirmed',
  leaf_index: 9,
  height: 33,
  asset_id_hex: OTHER_ASSET,
  asset_symbol: 'OT',
  asset_decimals: 0,
});

const ALL_NOTES: ShieldedNoteRecord[] = [
  YY_PENDING,
  YY_PENDING_SHIELD,
  YY_CONFIRMED,
  YY_SPENT,
  LEC_PENDING_NO_ASSET,
  LEC_PENDING_ZERO_ASSET,
  OTHER_PENDING,
  OTHER_CONFIRMED,
];

function renderTokens(opts: {
  lang?: Lang;
  notes?: ShieldedNoteRecord[];
  creatorKeys?: CreatorKeyRecord[];
  onApplyNotes?: (next: ShieldedNoteRecord[] | ((prev: ShieldedNoteRecord[]) => ShieldedNoteRecord[])) => Promise<boolean>;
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
      onApplyNotes={opts.onApplyNotes ?? (async () => true)}
      onSaveCreatorKey={async () => true}
      onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
      blocked={false}
      initialSubTab="assets"
    />,
  );
}

// ── jsdom interactive harness ────────────────────────────────────────────────────────
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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
function click(el: Element | null): void {
  if (!el) throw new Error('click: element missing');
  act(() => {
    (el as HTMLElement).click();
  });
}
async function flush(ms = 15): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}
async function waitFor(pred: () => boolean, timeoutMs = 4000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (pred()) return;
    await flush();
  }
  throw new Error('waitFor: timeout');
}

afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
});

/** Stateful parent that behaves like App's `applyShieldedNotes` (functional updater). */
type NoteUpdater = ShieldedNoteRecord[] | ((prev: ShieldedNoteRecord[]) => ShieldedNoteRecord[]);

function StatefulAssets({
  initialNotes,
  onApplyNotes,
  lang = 'en',
}: {
  initialNotes: ShieldedNoteRecord[];
  onApplyNotes: (next: NoteUpdater, prev: ShieldedNoteRecord[]) => Promise<boolean>;
  lang?: Lang;
}) {
  const [notes, setNotes] = useState<ShieldedNoteRecord[]>(initialNotes);
  const apply = async (next: NoteUpdater): Promise<boolean> => {
    const prev = notes;
    const resolved = typeof next === 'function' ? next(prev) : next;
    setNotes(resolved);
    return onApplyNotes(next, prev);
  };
  return (
    <TokensScreen
      lang={lang}
      transport={null as never}
      liveNode={null}
      notes={notes}
      shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '22'.repeat(32) }}
      otAddresses={[]}
      creatorKeys={[CREATOR_KEY]}
      onApplyNotes={apply}
      onSaveCreatorKey={async () => true}
      onFetchLeaves={async () => ({ leaves: [], noteRoot: '' }) as never}
      blocked={false}
      initialSubTab="assets"
    />
  );
}

describe('isClearablePendingTokenNote — safety predicate', () => {
  it('accepts ONLY non-confirmed, non-spent notes of the exact target token asset', () => {
    expect(isClearablePendingTokenNote(YY_PENDING, YY_ASSET)).toBe(true);
    expect(isClearablePendingTokenNote(YY_PENDING, YY_ASSET.toUpperCase())).toBe(true);
    expect(isClearablePendingTokenNote(YY_PENDING_SHIELD, YY_ASSET)).toBe(true);
  });

  it('never accepts confirmed, spent, LEC or other-asset notes', () => {
    expect(isClearablePendingTokenNote(YY_CONFIRMED, YY_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(YY_SPENT, YY_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(YY_PENDING, OTHER_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(OTHER_PENDING, YY_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(LEC_PENDING_NO_ASSET, YY_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(LEC_PENDING_ZERO_ASSET, ZERO_ASSET)).toBe(false);
    expect(isClearablePendingTokenNote(LEC_PENDING_ZERO_ASSET, YY_ASSET)).toBe(false);
    // Target itself can never be the native LEC zero asset.
    expect(isClearablePendingTokenNote(LEC_PENDING_ZERO_ASSET, ZERO_ASSET.toUpperCase())).toBe(false);
    expect(isClearablePendingTokenNote(YY_PENDING, '')).toBe(false);
    expect(isClearablePendingTokenNote(YY_PENDING, 'not-hex')).toBe(false);
  });
});

describe('PrivateAssetsCard — Clear pending button rendering', () => {
  it('EN: shows “Clear pending” only for the asset with pending notes (not for confirmed-only assets)', () => {
    const html = renderTokens({ notes: [YY_PENDING, YY_CONFIRMED], creatorKeys: [CREATOR_KEY] });
    expect(html).toContain('data-testid="token-asset-clear-pending"');
    expect(html).toContain('Clear pending');
    // No confirm dialog/warning until the user clicks.
    expect(html).not.toContain('data-testid="token-asset-clear-pending-confirm"');
    expect(html).not.toContain(EN_WARNING);
    // The pending amount badge is still shown.
    expect(html).toContain('· pending');
  });

  it('EN: no Clear pending button when every token note is confirmed (no pending)', () => {
    const html = renderTokens({ notes: [YY_CONFIRMED, OTHER_CONFIRMED], creatorKeys: [CREATOR_KEY] });
    expect(html).not.toContain('data-testid="token-asset-clear-pending"');
    expect(html).not.toContain('Clear pending');
  });

  it('EN: no Clear pending button when only LEC (native) notes are pending', () => {
    const html = renderTokens({ notes: [LEC_PENDING_NO_ASSET, LEC_PENDING_ZERO_ASSET] });
    expect(html).toContain('data-testid="token-assets-empty"');
    expect(html).not.toContain('data-testid="token-asset-clear-pending"');
  });

  it('FA (RTL): shows “پاک کردن pending” for pending token notes', () => {
    const html = renderTokens({ lang: 'fa', notes: [YY_PENDING], creatorKeys: [CREATOR_KEY] });
    expect(html).toContain('data-testid="token-asset-clear-pending"');
    expect(html).toContain('پاک کردن pending');
  });
});

describe('PrivateAssetsCard — inline confirm + safe local removal', () => {
  it('EN: click → inline confirm with local-only warning; Cancel aborts with zero vault writes', async () => {
    const calls: ShieldedNoteRecord[][] = [];
    const c = mount(
      <StatefulAssets
        initialNotes={[YY_PENDING, YY_CONFIRMED, YY_SPENT, LEC_PENDING_NO_ASSET, OTHER_PENDING]}
        onApplyNotes={async (updater, prev) => {
          calls.push(typeof updater === 'function' ? updater(prev) : updater);
          return true;
        }}
      />,
    );
    // Only YY has pending (OTHER_PENDING is a different asset → its own row+button).
    const buttons = c.querySelectorAll('[data-testid="token-asset-clear-pending"]');
    expect(buttons.length).toBe(2);
    const yyButton = c.querySelector(`[data-testid="token-asset-clear-pending"][data-asset-id="${YY_ASSET}"]`);
    click(yyButton);

    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="token-asset-clear-pending-warning"]')?.textContent).toBe(EN_WARNING);
    expect(calls).toHaveLength(0);

    click(c.querySelector('[data-testid="token-asset-clear-pending-confirm-no"]'));
    await flush();
    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm"]')).toBeNull();
    expect(calls).toHaveLength(0);
    // Row still shows its pending state and the pending note is still there.
    const yyRow = c.querySelector(`[data-testid="token-asset-row"][data-asset-id="${YY_ASSET}"]`);
    expect(yyRow?.textContent).toContain('pending');
    expect(yyRow?.textContent).toContain('1 private note');
    expect(yyRow?.querySelector('[data-testid="token-asset-clear-pending"]')).not.toBeNull();
  });

  it('EN: Confirm removes ONLY the pending notes of that asset; confirmed, spent, LEC, other assets and creatorKeys survive', async () => {
    const seenUpdaters: Array<{ before: ShieldedNoteRecord[]; after: ShieldedNoteRecord[] }> = [];
    let applyCalls = 0;
    const c = mount(
      <StatefulAssets
        initialNotes={ALL_NOTES}
        onApplyNotes={async (updater, prev) => {
          applyCalls += 1;
          const after = typeof updater === 'function' ? updater(prev) : updater;
          seenUpdaters.push({ before: prev, after });
          return true;
        }}
      />,
    );
    click(c.querySelector(`[data-testid="token-asset-clear-pending"][data-asset-id="${YY_ASSET}"]`));
    expect(c.querySelector('[data-testid="token-asset-clear-pending-warning"]')?.textContent).toBe(EN_WARNING);
    click(c.querySelector('[data-testid="token-asset-clear-pending-confirm-yes"]'));
    await waitFor(() => c.querySelector('[data-testid="token-asset-clear-pending-msg"]') !== null);

    // The updater was a functional one, resolved against the passed `prev` list.
    expect(applyCalls).toBe(1);
    expect(seenUpdaters[0]!.before).toHaveLength(ALL_NOTES.length);
    const afterCms = seenUpdaters[0]!.after.map((n) => n.cm_hex).sort();
    const expected = [
      YY_CONFIRMED.cm_hex,
      YY_SPENT.cm_hex,
      LEC_PENDING_NO_ASSET.cm_hex,
      LEC_PENDING_ZERO_ASSET.cm_hex,
      OTHER_PENDING.cm_hex,
      OTHER_CONFIRMED.cm_hex,
    ].sort();
    expect(afterCms).toEqual(expected);
    // The removed notes are exactly the local pending ones of YY.
    expect(afterCms).not.toContain(YY_PENDING.cm_hex);
    expect(afterCms).not.toContain(YY_PENDING_SHIELD.cm_hex);

    // Success notice is shown; confirm box closed.
    expect(c.querySelector('[data-testid="token-asset-clear-pending-msg"]')?.textContent).toContain('removed');
    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm"]')).toBeNull();

    // YY row now shows only the confirmed 5 balance and no pending button.
    const yyRow = c.querySelector(`[data-testid="token-asset-row"][data-asset-id="${YY_ASSET}"]`);
    expect(yyRow?.textContent).toContain('5');
    expect(yyRow?.textContent).not.toContain('pending');
    expect(yyRow?.querySelector('[data-testid="token-asset-clear-pending"]')).toBeNull();
    // The other asset's pending note is untouched — its Clear pending button stays.
    expect(
      c.querySelector(`[data-testid="token-asset-clear-pending"][data-asset-id="${OTHER_ASSET}"]`),
    ).not.toBeNull();
    // Creator key summary is intact.
    expect(c.querySelector('[data-testid="token-creator-keys-summary"]')?.textContent).toContain('Your creator keys (1)');
  });

  it('FA (RTL): confirm box shows the exact Persian local-only warning and clears safely', async () => {
    let after: ShieldedNoteRecord[] = [];
    const c = mount(
      <StatefulAssets
        lang="fa"
        initialNotes={ALL_NOTES}
        onApplyNotes={async (updater, prev) => {
          after = typeof updater === 'function' ? updater(prev) : updater;
          return true;
        }}
      />,
    );
    click(c.querySelector(`[data-testid="token-asset-clear-pending"][data-asset-id="${YY_ASSET}"]`));
    expect(c.querySelector('[data-testid="token-asset-clear-pending-warning"]')?.textContent).toBe(FA_WARNING);
    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm-yes"]')?.textContent).toBe('بله، حذف کن');
    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm-no"]')?.textContent).toBe('انصراف');
    click(c.querySelector('[data-testid="token-asset-clear-pending-confirm-yes"]'));
    await waitFor(() => c.querySelector('[data-testid="token-asset-clear-pending-msg"]') !== null);
    expect(after.map((n) => n.cm_hex).sort()).toEqual(
      [
        YY_CONFIRMED.cm_hex,
        YY_SPENT.cm_hex,
        LEC_PENDING_NO_ASSET.cm_hex,
        LEC_PENDING_ZERO_ASSET.cm_hex,
        OTHER_PENDING.cm_hex,
        OTHER_CONFIRMED.cm_hex,
      ].sort(),
    );
    expect(c.querySelector('[data-testid="token-asset-clear-pending-msg"]')?.textContent).toContain('YY');
  });

  it('vault save failure → honest error message, previous list restored via rollback, nothing reported cleared', async () => {
    const calls: NoteUpdater[] = [];
    const c = mount(
      <StatefulAssets
        initialNotes={[YY_PENDING, YY_CONFIRMED]}
        onApplyNotes={async (next) => {
          calls.push(next);
          return false;
        }}
      />,
    );
    click(c.querySelector(`[data-testid="token-asset-clear-pending"][data-asset-id="${YY_ASSET}"]`));
    click(c.querySelector('[data-testid="token-asset-clear-pending-confirm-yes"]'));
    await waitFor(() => c.querySelector('[data-testid="token-asset-clear-pending-msg"]') !== null);
    const msg = c.querySelector('[data-testid="token-asset-clear-pending-msg"]')?.textContent ?? '';
    expect(msg).toContain('nothing was removed');
    expect(msg).not.toContain('Local pending note of ');
    // First call: functional filter; second call: rollback to the previous vault list.
    expect(calls).toHaveLength(2);
    expect(typeof calls[0]).toBe('function');
    expect(calls[1]).toEqual([YY_PENDING, YY_CONFIRMED]);
    // The pending note is still shown; the confirm box stays open for a retry.
    const yyRow = c.querySelector(`[data-testid="token-asset-row"][data-asset-id="${YY_ASSET}"]`);
    expect(yyRow?.querySelector('[data-testid="token-asset-clear-pending"]')).not.toBeNull();
    expect(yyRow?.textContent).toContain('pending');
    expect(c.querySelector('[data-testid="token-asset-clear-pending-confirm"]')).not.toBeNull();
  });
});
