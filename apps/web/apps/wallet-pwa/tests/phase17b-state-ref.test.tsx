// @vitest-environment jsdom
/**
 * Phase 17B — wallet-pwa state-ref integrity under rapid sequential
 * CREATE_ASSET → MINT → SEND without waiting for a React re-render (BUG-B contract).
 *
 * The parent's `notes` / `creatorKeys` props are deliberately FROZEN (never re-rendered
 * with new values, exactly like a stale closure). Every `onApplyNotes` call must be a
 * functional updater resolved against the latest vault list, so all notes survive:
 *   1) 7 LEC fee note (spent) → 2 LEC fee change (pending)
 *   2) MINT pre-saved minted note (pending) → result
 *   3) SEND pre-save change note + mark sent note spent, issued back-to-back without
 *      waiting for a re-render
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import type {
  CloudStatusResponse,
  CreatorKeyRecord,
  ShieldedNoteRecord,
} from '@lec/core';

const CHANGE_CM_HEX = 'dd'.repeat(32);
const CHANGE_VALUE_LEM = '200000000'; // 2 LEC
const FEE_NOTE_CM_HEX = 'aa'.repeat(32);
const FEE_NOTE_VALUE_LEM = '700000000'; // 7 LEC
const MINTED_CM_HEX = 'bb'.repeat(32);
const CREATED_ASSET_HEX = 'cc'.repeat(32);
const CREATOR_PK_HEX = '99'.repeat(32);

const hoisted = vi.hoisted(() => ({
  createBuilds: 0,
  mintBuilds: 0,
  mintProofs: 0,
}));

vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return {
    ...actual,
    loadWasm: () => Promise.reject(new Error('not used')),
    openVaultRecordStore: async () => {
      throw new Error('not used');
    },
    derivePublicEd25519KeypairFromSeed: async () => ({
      publicKey: new Uint8Array(32).fill(0x99),
      accountId: new Uint8Array(20),
      accountIdHex: '00'.repeat(20),
      privateKey: {} as CryptoKey,
    }),
  };
});

vi.mock('../src/shielded-v3-witness', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/shielded-v3-witness')>();
  return {
    ...actual,
    buildLecma1CreateFeeWitness: () => {
      hoisted.createBuilds += 1;
      return {
        assetIdHex: CREATED_ASSET_HEX,
        feeWitness: new Uint8Array(128),
        feeChangeNote: {
          cm_hex: CHANGE_CM_HEX,
          value_lem: CHANGE_VALUE_LEM,
          rho_hex: '00'.repeat(32),
          rcm_hex: '22'.repeat(32),
          owner_pk_hex: '33'.repeat(32),
          status: 'pending' as const,
          note_version: 3 as const,
        },
        feeChangeLem: 200_000_000n,
      };
    },
    encodeSignedLecma1Create: async () => {
      const b = new Uint8Array(160);
      b.set(new TextEncoder().encode('LECMA1'), 0);
      return b;
    },
    buildLecma1MintWitness: (args: { assetIdHex: string; amount: bigint; assetSymbol?: string; assetDecimals?: number }) => {
      hoisted.mintBuilds += 1;
      return {
        witness: new Uint8Array(264),
        note: {
          cm_hex: MINTED_CM_HEX,
          value_lem: args.amount.toString(),
          rho_hex: '00'.repeat(32),
          rcm_hex: '44'.repeat(32),
          owner_pk_hex: '33'.repeat(32),
          status: 'pending' as const,
          note_version: 3 as const,
          asset_id_hex: args.assetIdHex,
          asset_symbol: args.assetSymbol,
          asset_decimals: args.assetDecimals,
        },
      };
    },
    encodeSignedLecma1Mint: async () => {
      const b = new Uint8Array(160);
      b.set(new TextEncoder().encode('LECMA1'), 0);
      return b;
    },
  };
});

vi.mock('../src/prover-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/prover-client')>();
  class FakeProverClient {
    disposed = false;
    async prove(_w: Uint8Array, onProgress?: (p: Record<string, unknown>) => void, circuit?: string) {
      if (circuit === 'mint_note') hoisted.mintProofs += 1;
      onProgress?.({ stage: 'proving_groth16', elapsedMs: 5 });
      return new Uint8Array(264);
    }
    dispose() {
      this.disposed = true;
    }
    cancel() {}
  }
  return { ...actual, ShieldedProverClient: FakeProverClient };
});

import { TokensScreen } from '../src/tokens-screens';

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
async function flush(ms = 25): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}
async function waitFor(pred: () => boolean, timeoutMs = 8000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (pred()) return;
    await flush(15);
  }
  throw new Error('waitFor: timeout');
}
function setNativeValue(el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : el instanceof HTMLSelectElement
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value')?.set?.call(el, value);
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }));
}
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function makeStatefulNotesVault(initial: ShieldedNoteRecord[]) {
  let vault: ShieldedNoteRecord[] = initial.slice();
  const calls: Array<{ mode: 'updater' | 'list'; size: number }> = [];
  const apply = async (
    next: ShieldedNoteRecord[] | ((prev: ShieldedNoteRecord[]) => ShieldedNoteRecord[]),
  ): Promise<boolean> => {
    const isUpdater = typeof next === 'function';
    vault = isUpdater ? next(vault) : next;
    calls.push({ mode: isUpdater ? 'updater' : 'list', size: vault.length });
    return true;
  };
  return { apply, calls, snapshot: () => vault };
}

afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
  hoisted.createBuilds = 0;
  hoisted.mintBuilds = 0;
  hoisted.mintProofs = 0;
});

describe('Phase 17B — rapid CREATE_ASSET → MINT → SEND with stale React props keeps every note', () => {
  it('all three flows merge through functional updaters; no note is clobbered', async () => {
    const feeNote: ShieldedNoteRecord = {
      cm_hex: FEE_NOTE_CM_HEX,
      value_lem: FEE_NOTE_VALUE_LEM,
      rho_hex: '01'.repeat(32),
      rcm_hex: '02'.repeat(32),
      owner_pk_hex: '33'.repeat(32),
      leaf_index: 0,
      height: 1,
      status: 'confirmed',
      note_version: 3,
    };
    // The frozen props passed to the screen for its whole lifetime (parent never re-renders
    // with new notes / creator keys — the classic stale-closure trap BUG-B fixed).
    const frozenNotes = [feeNote];
    const frozenCreatorKeys: CreatorKeyRecord[] = [
      {
        asset_id_hex: CREATED_ASSET_HEX,
        seed_hex: '55'.repeat(32),
        creator_ot_pk_hex: CREATOR_PK_HEX,
        symbol: 'ZTEST',
        decimals: 0,
        max_supply: '1000',
      },
    ];
    const vault = makeStatefulNotesVault(frozenNotes);
    const submitted: Uint8Array[] = [];
    const savedKeys: CreatorKeyRecord[] = [];

    const transport = {
      trustState: 'ok',
      fetch: async (url: string, init?: RequestInit) => {
        if (url.startsWith('/v1/submit')) {
          submitted.push(new Uint8Array(init?.body as Uint8Array));
          return jsonResponse({ ok: true, txid: 'ef'.repeat(32) }, 202);
        }
        return jsonResponse({ ok: true });
      },
    };
    const liveNode = {
      ok: true,
      height: 1,
      finalized_height: 1,
      epoch: 0,
      qc_phase: 'ok',
      load: 'ok',
      genesis_hash: 'aa'.repeat(32),
      chain_id: 'lec-cloud-1',
    } as unknown as CloudStatusResponse;

    const c = mount(
      <TokensScreen
        lang="en"
        transport={transport as never}
        liveNode={liveNode}
        notes={frozenNotes}
        shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '33'.repeat(32) }}
        otAddresses={[]}
        creatorKeys={frozenCreatorKeys}
        onApplyNotes={vault.apply}
        onSaveCreatorKey={async (k) => {
          savedKeys.push(k);
          return true;
        }}
        onFetchLeaves={async () =>
          ({
            leaves: [{ leaf_index: 0, cm_hex: FEE_NOTE_CM_HEX, height: 1, source: 'mint' }],
            noteRoot: '22'.repeat(32),
          }) as never
        }
        onStatusRefresh={() => {}}
        blocked={false}
        initialSubTab="create"
      />,
    );

    // ── 1) CREATE_ASSET ──
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-name"]') as HTMLInputElement, 'Zeta Test'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-symbol"]') as HTMLInputElement, 'ZTEST'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-decimals"]') as HTMLInputElement, '0'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-max-supply"]') as HTMLInputElement, '1000'));
    await waitFor(() => {
      const btn = c.querySelector('[data-testid="token-create-button"]') as HTMLButtonElement | null;
      return btn !== null && btn.disabled === false;
    });
    click(c.querySelector('[data-testid="token-create-button"]'));
    await waitFor(() => c.querySelector('[data-testid="token-create-result"]') !== null);
    expect(hoisted.createBuilds).toBe(1);
    expect(savedKeys).toHaveLength(1);
    let snap = vault.snapshot();
    expect(snap.find((n) => n.cm_hex === CHANGE_CM_HEX)?.status).toBe('pending');
    expect(snap.find((n) => n.cm_hex === FEE_NOTE_CM_HEX)?.status).toBe('spent');

    // ── 2) MINT — switch tab and submit immediately, while props.notes is still stale ──
    click(c.querySelector('[data-testid="token-tab-manage"]'));
    await waitFor(() => c.querySelector('[data-testid="token-manage-mint-button"]') !== null);
    act(() => setNativeValue(c.querySelector('[data-testid="token-manage-mint-amount"]') as HTMLInputElement, '5'));
    click(c.querySelector('[data-testid="token-manage-mint-button"]'));
    await waitFor(() => c.querySelector('[data-testid="token-manage-mint-result"]') !== null);
    expect(hoisted.mintBuilds).toBe(1);
    expect(hoisted.mintProofs).toBe(1);
    expect(submitted).toHaveLength(2);
    snap = vault.snapshot();
    expect(snap).toHaveLength(3);
    expect(snap.find((n) => n.cm_hex === MINTED_CM_HEX)?.status).toBe('pending');
    expect(snap.find((n) => n.cm_hex === MINTED_CM_HEX)?.value_lem).toBe('5');
    expect(snap.find((n) => n.cm_hex === CHANGE_CM_HEX)?.status).toBe('pending');

    // ── 3) SEND — same vault.updater contract the App send flow uses, issued back-to-back
    //        without any React re-render in between (pre-save change + mark sent spent). ──
    const sendChange: ShieldedNoteRecord = {
      cm_hex: 'ee'.repeat(32),
      value_lem: '3',
      rho_hex: '66'.repeat(32),
      rcm_hex: '77'.repeat(32),
      owner_pk_hex: '33'.repeat(32),
      leaf_index: 1,
      height: 2,
      status: 'pending',
      note_version: 3,
      asset_id_hex: CREATED_ASSET_HEX,
      asset_symbol: 'ZTEST',
      asset_decimals: 0,
    };
    await Promise.all([
      vault.apply((prev) => [...prev, sendChange]),
      vault.apply((prev) => prev.map((n) => (n.cm_hex === MINTED_CM_HEX ? { ...n, status: 'spent' as const } : n))),
    ]);
    snap = vault.snapshot();
    expect(snap).toHaveLength(4);
    expect(snap.find((n) => n.cm_hex === sendChange.cm_hex)?.status).toBe('pending');
    expect(snap.find((n) => n.cm_hex === MINTED_CM_HEX)?.status).toBe('spent');
    expect(snap.find((n) => n.cm_hex === CHANGE_CM_HEX)?.status).toBe('pending');
    expect(snap.find((n) => n.cm_hex === FEE_NOTE_CM_HEX)?.status).toBe('spent');

    // Every single vault write across all three flows was a functional updater.
    expect(vault.calls.every((x) => x.mode === 'updater')).toBe(true);
    expect(vault.calls[vault.calls.length - 1]!.size).toBe(4);
  });
});
