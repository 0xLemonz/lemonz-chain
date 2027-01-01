// @vitest-environment jsdom
/**
 * Phase 16F — regression suite for the wallet bugs found by the real 2-wallet E2E
 * (`research/final-release-e2e/FINAL-RELEASE-E2E-REPORT.md`):
 *
 *  1. `BUG-B [P1]` — `LECMA1 CREATE_ASSET` must never wipe the freshly appended
 *     `2 LEC` fee-change note: `onApplyNotes` now receives a functional updater that is
 *     resolved atomically against the latest vault list (real stateful mock here, NOT
 *     `async () => true`), so after spending a `7 LEC` note for the `5 LEC` fee the vault
 *     holds the spent source note AND the intact `2 LEC` change note.
 *  2. `BUG-C [P3]` — the Send success card labels the change in the SENT asset's symbol
 *     and decimals: sending `100 ZTEST` out of `250 ZTEST` shows `change 150 ZTEST`
 *     (not `change 0.0000015 LEC`), both at the `ShieldedSendCard` render level and
 *     through the real `WalletApp` send flow (App passes the asset symbol/decimals).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  MemoryVaultRecordStore,
  encodeWalletVaultBodyHex,
  encryptVaultRecord,
  initWasmFromBytes,
  type CloudStatusResponse,
  type LecWasm,
  type ShieldedNoteRecord,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { TokensScreen } from '../src/tokens-screens';
import { ShieldedSendCard, type ShieldedFlowProps } from '../src/screens';
import { computeNctRoot, frToLeHex, leHexToFrCanonical } from '../src/shielded-poseidon';
import { deriveShieldedIdentityFromPhrase } from '../src/shielded-keys';

// ───────────────────────────── module mocks ─────────────────────────────

const CHANGE_CM_HEX = 'dd'.repeat(32);
const CHANGE_VALUE_LEM = '200000000'; // 2 LEC
const FEE_NOTE_CM_HEX = 'aa'.repeat(32);
const FEE_NOTE_VALUE_LEM = '700000000'; // 7 LEC
const ZTEST_ASSET_HEX = '0a' + '00'.repeat(31);
const ZTEST_CM_HEX = '0c' + '00'.repeat(31);

const hoisted = vi.hoisted(() => ({
  loadWasm: null as null | (() => Promise<unknown>),
  store: null as null | MemoryVaultRecordStore,
  witnessBuilds: 0,
  transferBuilds: 0,
}));

vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return {
    ...actual,
    loadWasm: () => hoisted.loadWasm!(),
    openVaultRecordStore: async () => hoisted.store!,
    // Deterministic Ed25519 keypair for the CREATE flow (the mocked encoder below never signs).
    derivePublicEd25519KeypairFromSeed: async () => ({
      publicKey: new Uint8Array(32).fill(9),
      accountId: new Uint8Array(20),
      accountIdHex: '00'.repeat(20),
      privateKey: {} as CryptoKey,
    }),
  };
});

/**
 * Real stateful `onApplyNotes` mock: resolves the functional updater against the CURRENT
 * vault list (exactly what `applyShieldedNotes` in App.tsx does), so a stale-list
 * overwrite is caught immediately.
 */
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

function makeFakeLecma1Envelope(): Uint8Array {
  const b = new Uint8Array(160);
  b.set(new TextEncoder().encode('LECMA1'), 0);
  return b;
}

vi.mock('../src/shielded-v3-witness', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/shielded-v3-witness')>();
  return {
    ...actual,
    buildLecma1CreateFeeWitness: () => {
      hoisted.witnessBuilds += 1;
      return {
        assetIdHex: 'cc'.repeat(32),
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
    encodeSignedLecma1Create: async () => makeFakeLecma1Envelope(),
    buildLecs3TransferWitness: (args: { note: ShieldedNoteRecord; amountLem: bigint; recipientOwnerPkHex: string }) => {
      hoisted.transferBuilds += 1;
      const change = args.note.value_lem ? BigInt(args.note.value_lem) - args.amountLem : 0n;
      return {
        witness: new Uint8Array(2795),
        anchorHex: '11'.repeat(32),
        nullifierHex: '12'.repeat(32),
        assetTag: 10n,
        recipientNote: {
          cm_hex: 'ee'.repeat(32),
          value_lem: args.amountLem.toString(),
          rho_hex: '12'.repeat(32),
          rcm_hex: '13'.repeat(32),
          owner_pk_hex: args.recipientOwnerPkHex,
          status: 'pending' as const,
          note_version: 3 as const,
          asset_id_hex: args.note.asset_id_hex,
          asset_symbol: args.note.asset_symbol,
          asset_decimals: args.note.asset_decimals,
        },
        changeNote: {
          cm_hex: 'ff'.repeat(32),
          value_lem: change.toString(),
          rho_hex: '00'.repeat(32),
          rcm_hex: '14'.repeat(32),
          owner_pk_hex: args.note.owner_pk_hex,
          status: 'pending' as const,
          note_version: 3 as const,
          asset_id_hex: args.note.asset_id_hex,
          asset_symbol: args.note.asset_symbol,
          asset_decimals: args.note.asset_decimals,
        },
        changeLem: change,
      };
    },
  };
});

vi.mock('../src/prover-client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/prover-client')>();
  const fakeBundle = (): Uint8Array => {
    const b = new Uint8Array(420);
    b.set([0x4c, 0x45, 0x43, 0x53, 0x33], 0); // "LECS3"
    b[5] = 1;
    b[6] = 2;
    b[7] = 0;
    b[416] = 420 & 0xff;
    b[417] = (420 >> 8) & 0xff;
    return b;
  };
  class FakeProverClient {
    disposed = false;
    async prove(_witness: Uint8Array, onProgress?: (p: Record<string, unknown>) => void, circuit?: string) {
      onProgress?.({ stage: circuit === 'lecs3' ? 'proving_groth16' : 'preparing_witness', elapsedMs: 5 });
      return fakeBundle();
    }
    dispose() {
      this.disposed = true;
    }
    cancel() {}
  }
  return { ...actual, ShieldedProverClient: FakeProverClient };
});

// Imported AFTER the mocks so the App and screens use them.
import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const PASSWORD = 'correct horse battery staple';
const RECIPIENT = '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07';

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
async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 8000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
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
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  setter?.call(el, value);
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }));
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function navItem(c: HTMLElement, label: string): Element | null {
  const items = [...c.querySelectorAll('[data-testid="sidebar-nav-item"]')];
  return items.find((el) => (el.textContent ?? '').toLowerCase().includes(label.toLowerCase())) ?? null;
}

afterEach(() => {
  if (mounted) {
    act(() => mounted!.unmount());
    mounted = null;
  }
  container?.remove();
  container = null;
  hoisted.loadWasm = null;
  hoisted.store = null;
  hoisted.witnessBuilds = 0;
  hoisted.transferBuilds = 0;
});

// ═════════════════════════════ 1) BUG-B [P1] ═════════════════════════════

describe('Phase 16F (BUG-B) — CREATE_ASSET keeps the 2 LEC fee-change note in the vault', () => {
  it('spending a 7 LEC note for the 5 LEC fee leaves the change note intact (stateful onApplyNotes, functional merge)', async () => {
    const lecNote: ShieldedNoteRecord = {
      cm_hex: FEE_NOTE_CM_HEX,
      value_lem: FEE_NOTE_VALUE_LEM,
      rho_hex: '01'.repeat(32),
      rcm_hex: '02'.repeat(32),
      owner_pk_hex: '44'.repeat(32),
      leaf_index: 0,
      height: 1,
      status: 'confirmed',
      note_version: 3,
    };
    const vault = makeStatefulNotesVault([lecNote]);
    const savedKeys: unknown[] = [];
    const submitted: Uint8Array[] = [];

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
        notes={[lecNote]}
        shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: '44'.repeat(32) }}
        otAddresses={[]}
        creatorKeys={[]}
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
        networkId={0x54}
      />,
    );

    // The create card shows the 7 LEC fee note as usable.
    expect(c.querySelector('[data-testid="token-create-fee-notes"]')?.textContent).toContain('7 LEC');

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

    expect(c.querySelector('[data-testid="token-create-result"]')?.textContent).toContain('Private token ZTEST created');
    expect(submitted).toHaveLength(1);
    expect(new TextDecoder().decode(submitted[0]!.subarray(0, 6))).toBe('LECMA1');
    expect(savedKeys).toHaveLength(1);
    expect(hoisted.witnessBuilds).toBe(1);

    // ── the actual BUG-B assertion: the 2 LEC change note is still in the vault ──
    const finalNotes = vault.snapshot();
    const changeNote = finalNotes.find((n) => n.cm_hex === CHANGE_CM_HEX);
    expect(changeNote, 'change note must survive the spent update').toBeDefined();
    expect(changeNote?.value_lem).toBe(CHANGE_VALUE_LEM);
    expect(changeNote?.status).toBe('pending');
    const feeNote = finalNotes.find((n) => n.cm_hex === FEE_NOTE_CM_HEX);
    expect(feeNote?.status).toBe('spent');
    expect(finalNotes).toHaveLength(2);
    // The change note was added by the pre-prove call and was still there in the last call.
    expect(vault.calls.length).toBeGreaterThanOrEqual(2);
    expect(vault.calls[vault.calls.length - 1]!.size).toBe(2);
    expect(vault.calls.every((c) => c.mode === 'updater')).toBe(true);
  });

  it('G-13: rejects an all-zero shielded owner_pk before building the CREATE_ASSET witness (no proof, submit or vault write)', async () => {
    const zeroOwner = '0'.repeat(64);
    const lecNote: ShieldedNoteRecord = {
      cm_hex: FEE_NOTE_CM_HEX,
      value_lem: FEE_NOTE_VALUE_LEM,
      rho_hex: '01'.repeat(32),
      rcm_hex: '02'.repeat(32),
      owner_pk_hex: zeroOwner,
      leaf_index: 0,
      height: 1,
      status: 'confirmed',
      note_version: 3,
    };
    const vault = makeStatefulNotesVault([lecNote]);
    const savedKeys: unknown[] = [];
    const submitted: Uint8Array[] = [];
    const transport = {
      trustState: 'ok',
      fetch: async (url: string, init?: RequestInit) => {
        if (url.startsWith('/v1/submit')) submitted.push(new Uint8Array(init?.body as Uint8Array));
        return jsonResponse({ ok: true, txid: 'ef'.repeat(32) }, 202);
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
        notes={[lecNote]}
        shieldedIdentity={{ nkHex: '11'.repeat(32), ownerPkHex: zeroOwner }}
        otAddresses={[]}
        creatorKeys={[]}
        onApplyNotes={vault.apply}
        onSaveCreatorKey={async (k) => {
          savedKeys.push(k);
          return true;
        }}
        onFetchLeaves={async () =>
          ({
            leaves: [{ leaf_index: 0, cm_hex: FEE_NOTE_CM_HEX, height: 1, source: 'mint' }],
            noteRoot: '22'.repeat(32),
          }) as never}
        onStatusRefresh={() => {}}
        blocked={false}
        initialSubTab="create"
        networkId={0x54}
      />,
    );

    act(() => setNativeValue(c.querySelector('[data-testid="token-create-name"]') as HTMLInputElement, 'Zero Owner'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-symbol"]') as HTMLInputElement, 'ZERO'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-decimals"]') as HTMLInputElement, '0'));
    act(() => setNativeValue(c.querySelector('[data-testid="token-create-max-supply"]') as HTMLInputElement, '1000'));

    await waitFor(() => {
      const btn = c.querySelector('[data-testid="token-create-button"]') as HTMLButtonElement | null;
      return btn !== null && btn.disabled === false;
    });
    click(c.querySelector('[data-testid="token-create-button"]'));
    await waitFor(() => c.querySelector('[data-testid="token-create-error"]') !== null);

    const errText = c.querySelector('[data-testid="token-create-error"]')?.textContent ?? '';
    expect(errText).toContain('E-1103');
    expect(errText.toLowerCase()).toContain('all-zero');
    expect(hoisted.witnessBuilds).toBe(0);
    expect(savedKeys).toHaveLength(0);
    expect(submitted).toHaveLength(0);
    expect(vault.calls).toHaveLength(0);
  });
});

// ═════════════════════════════ 2) BUG-C [P3] ═════════════════════════════

describe('Phase 16F (BUG-C) — token send success card labels change in the sent asset', () => {
  function flowFor(sendState: ShieldedFlowProps['sendState'], assetIdHex: string): ShieldedFlowProps {
    return {
      ownerPkHex: '44'.repeat(32),
      notes: [],
      spendableLem: 0n,
      faucetState: { phase: 'idle' },
      assets: [
        { assetIdHex: '0'.repeat(64), symbol: 'LEC', decimals: 8, spendable: 0n, noteCount: 0 },
        { assetIdHex: ZTEST_ASSET_HEX, symbol: 'ZTEST', decimals: 0, spendable: 250n, noteCount: 1 },
      ],
      assetIdHex,
      recipient: RECIPIENT,
      onRecipient: () => {},
      amountText: '100',
      onAmountText: () => {},
      sendState,
      onSend: () => {},
    };
  }

  it('ShieldedSendCard renders "change 150 ZTEST" (not LEC) when changeSymbol/changeDecimals are set, and keeps LEC fallback', () => {
    const tokenDone = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={flowFor(
          {
            phase: 'done',
            elapsedMs: 5800,
            txid: 'cd'.repeat(32),
            bundleBytes: 420,
            changeLem: '150',
            changeSymbol: 'ZTEST',
            changeDecimals: 0,
          },
          ZTEST_ASSET_HEX,
        )}
      />,
    );
    expect(tokenDone).toContain('data-testid="shielded-send-result"');
    expect(tokenDone).toContain('change 150 ZTEST');
    expect(tokenDone).not.toContain('0.0000015 LEC');

    // Legacy fallback (no symbol/decimals passed) keeps the LEC display.
    const lecDone = renderToStaticMarkup(
      <ShieldedSendCard
        lang="en"
        blocked={false}
        flow={flowFor(
          {
            phase: 'done',
            elapsedMs: 21000,
            txid: 'ef'.repeat(32),
            bundleBytes: 420,
            changeLem: '150',
          },
          '0'.repeat(64),
        )}
      />,
    );
    expect(lecDone).toContain('0.0000015 LEC');
  });

  it('WalletApp send flow passes the selected token symbol/decimals into the success card (100 of 250 ZTEST → change 150 ZTEST)', async () => {
    const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
    const realWasm: LecWasm = await initWasmFromBytes(new Uint8Array(bytes));
    hoisted.loadWasm = async () => realWasm;

    const phrase = realWasm.generate_recovery_phrase();
    const id = await deriveShieldedIdentityFromPhrase(phrase);
    const rootHex = frToLeHex(computeNctRoot([leHexToFrCanonical(ZTEST_CM_HEX)!]));
    const tokenNote: ShieldedNoteRecord = {
      cm_hex: ZTEST_CM_HEX,
      value_lem: '250',
      rho_hex: '2a' + '00'.repeat(31),
      rcm_hex: '4d' + '00'.repeat(31),
      owner_pk_hex: id.ownerPkHex,
      leaf_index: 0,
      height: 5,
      status: 'confirmed',
      note_version: 3,
      asset_id_hex: ZTEST_ASSET_HEX,
      asset_symbol: 'ZTEST',
      asset_decimals: 0,
    };
    const bodyHex = encodeWalletVaultBodyHex({
      v: 2,
      network: 0x54,
      history: [],
      phrase,
      addressCount: 1,
      shieldedNotes: [tokenNote],
    });
    const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
    const record = await encryptVaultRecord(vault.toBytesHex(), PASSWORD, 0x54);
    hoisted.store = new MemoryVaultRecordStore();
    await hoisted.store.save(record);

    const statusBody: CloudStatusResponse = {
      ok: true,
      height: 9,
      finalized_height: 9,
      epoch: 1,
      qc_phase: 'ok',
      load: 'ok',
      genesis_hash: 'aa'.repeat(32),
    };
    const paramsBody: ShieldedParamsResponse = {
      ok: true,
      shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
      shielded_wire_magic: 'LECS1',
      shielded_wire_version: 1,
      shielded_bundle_kinds: [2, 8],
      vk2_shielded_sha256: '7f'.repeat(32),
      vk8_shielded_sha256: 'f5'.repeat(32),
      empty_root_bn254: 'ab'.repeat(32),
    };
    let submitBody: Uint8Array | null = null;
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith('/v1/status')) return jsonResponse(statusBody);
      if (url.startsWith('/v1/shielded/status')) {
        return jsonResponse({
          ok: true,
          height: 9,
          shielded_circuit_version: 1,
          shielded_domain_id: 5_505_025,
          shielded_note_tree_size: 1,
          shielded_note_root: rootHex,
          shielded_nullifier_count: 0,
          shielded_valid_anchor_count: 1,
          shielded_tx_count: 0,
          shielded_block_count: 0,
          shielded_last_height: null,
          shielded_pending_count: 0,
          shielded_pending_includable: 0,
        } satisfies ShieldedStatusResponse);
      }
      if (url.startsWith('/v1/shielded/params')) return jsonResponse(paramsBody);
      if (url.startsWith('/v1/shielded/leaves')) {
        return jsonResponse({
          ok: true,
          leaf_index_start: 0,
          leaf_index_end: 0,
          count: 1,
          total: 1,
          note_tree_size: 1,
          note_root: rootHex,
          empty_roots_bn254: [],
          leaves: [{ leaf_index: 0, cm_hex: ZTEST_CM_HEX, height: 5, source: 'masp_tx' }],
        });
      }
      if (url.startsWith('/v1/masp/assets')) return jsonResponse({ ok: true, assets: [], count: 0, pending_count: 0 });
      if (url.startsWith('/v1/submit') && init?.method === 'POST') {
        submitBody = new Uint8Array(init.body as Uint8Array);
        return jsonResponse({ ok: true, txid: 'cd'.repeat(32), state: 'accepted' }, 202);
      }
      if (url.startsWith('/v1/compact')) return jsonResponse({ ok: true, blocks: [] });
      if (url.startsWith('/v1/subtrees')) return jsonResponse({ ok: true, entries: [] });
      return jsonResponse({ ok: true });
    }) as typeof fetch;

    const c = mount(<WalletApp />);
    // Unlock the pre-seeded vault.
    await waitFor(() => c.querySelector('[data-testid="unlock-wallet-password"]') !== null);
    act(() => setNativeValue(c.querySelector('[data-testid="unlock-wallet-password"]') as HTMLInputElement, PASSWORD));
    click(c.querySelector('[data-testid="unlock-wallet-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
    await flush(40);

    // Send tab: the ZTEST asset is listed and selectable (250 spendable).
    click(navItem(c, 'Send'));
    await waitFor(() => c.querySelector('[data-testid="send-tab"]') !== null);
    await waitFor(() => c.querySelector('[data-testid="shielded-send-asset"]') !== null);
    const select = c.querySelector('[data-testid="shielded-send-asset"]') as HTMLSelectElement;
    act(() => setNativeValue(select, ZTEST_ASSET_HEX));
    await waitFor(() => c.querySelector('[data-testid="shielded-send-available"]')?.textContent?.includes('250 ZTEST') === true);

    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-recipient"]') as HTMLInputElement, RECIPIENT));
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-amount"]') as HTMLInputElement, '100'));
    await waitFor(() => {
      const btn = c.querySelector('[data-testid="shielded-send-button"]') as HTMLButtonElement | null;
      return btn !== null && btn.disabled === false;
    });
    click(c.querySelector('[data-testid="shielded-send-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-send-result"]') !== null);

    expect(hoisted.transferBuilds).toBe(1);
    expect(submitBody).not.toBeNull();
    expect(new TextDecoder().decode(submitBody!.subarray(0, 5))).toBe('LECS3');
    const resultText = c.querySelector('[data-testid="shielded-send-result"]')?.textContent ?? '';
    expect(resultText).toContain('change 150 ZTEST');
    expect(resultText).not.toContain('change 150 LEC');
    expect(resultText).not.toContain('0.0000015 LEC');
  });
});
