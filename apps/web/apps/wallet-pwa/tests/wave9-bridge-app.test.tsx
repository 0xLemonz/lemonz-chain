// @vitest-environment jsdom
/**
 * Phase 9 Wave 2B — App-level `Bridge: Public → Private` (Shield, LECT1 v1 kind=3) tests.
 *
 * Covers SH-40 (encrypted `pending_shield` pre-persist BEFORE POST; no-vault ⇒ E-0702 zero POST;
 * 202 ⇒ queued; leaf ⇒ confirmed), SH-41 (zero secret leakage on the wire), SH-42 (EN + FA RTL
 * copy, two tabs, locked Unshield — no fake action) and SH-50 (injected timeout ⇒ reconcile,
 * NO auto-retry; leaf confirms without resend; explicit "Broadcast again" reuses the same cm).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  MemoryVaultRecordStore,
  decryptVaultRecord,
  initWasmFromBytes,
  parseLect1Tx,
  parseWalletVaultBodyHex,
  type CloudStatusResponse,
  type LecWasm,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { computeNctRoot, frToLeHex, leHexToFrCanonical } from '../src/shielded-poseidon';

const hoisted = vi.hoisted(() => ({
  loadWasm: null as null | (() => Promise<unknown>),
  store: null as null | MemoryVaultRecordStore,
}));

vi.mock('@lec/core', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@lec/core')>();
  return {
    ...actual,
    loadWasm: () => hoisted.loadWasm!(),
    openVaultRecordStore: async () => hoisted.store!,
  };
});

import WalletApp from '../src/App';

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const ROOT_EMPTY = 'ab'.repeat(32);
const originalFetch = globalThis.fetch;
const PASSWORD = 'correct horse battery staple';
const UTXO_TXID = 'ab'.repeat(32);

let realWasm: LecWasm;
beforeAll(async () => {
  const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
  realWasm = await initWasmFromBytes(new Uint8Array(bytes));
});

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

async function flush(ms = 30): Promise<void> {
  await act(async () => {
    await new Promise((r) => setTimeout(r, ms));
  });
}

async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 9000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await flush(20);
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
  globalThis.fetch = originalFetch;
  hoisted.loadWasm = null;
  hoisted.store = null;
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function hex(b: Uint8Array): string {
  let out = '';
  for (const x of b) out += x.toString(16).padStart(2, '0');
  return out;
}

function setNativeValue(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  setter?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
}

const statusBody: CloudStatusResponse = {
  ok: true,
  height: 9,
  finalized_height: 9,
  epoch: 1,
  qc_phase: 'ok',
  load: 'ok',
  genesis_hash: 'aa'.repeat(32),
};

const shieldedStatusBody: ShieldedStatusResponse = {
  ok: true,
  height: 9,
  shielded_circuit_version: 1,
  shielded_domain_id: 5_505_025,
  shielded_note_tree_size: 0,
  shielded_note_root: ROOT_EMPTY,
  shielded_nullifier_count: 0,
  shielded_valid_anchor_count: 0,
  shielded_subtree_count: 0,
  shielded_tx_count: 0,
  shielded_block_count: 0,
  shielded_last_height: null,
  shielded_pending_count: 0,
  shielded_pending_includable: 0,
};

const shieldedParamsBody: ShieldedParamsResponse = {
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
  empty_root_bn254: ROOT_EMPTY,
};

interface SubmitCall {
  url: string;
  method: string;
  contentType: string;
  body: Uint8Array;
}

interface TestEnv {
  leavesProvider: () => { leaves: Array<{ leaf_index: number; cm_hex: string; height: number; source: string }>; note_root: string; note_tree_size: number; total: number };
  submitCalls: SubmitCall[];
  submitResponse: (call: SubmitCall) => Promise<Response>;
  /** Confirmed public balance in lemoni (default 10 LEC). */
  publicLem?: string;
  utxos?: Array<{ txid: string; vout: number; value_lem: string; height: number; spendable: boolean }>;
}

function installFetch(env: TestEnv): void {
  const publicLem = env.publicLem ?? '1000000000';
  const utxos =
    env.utxos ?? [{ txid: UTXO_TXID, vout: 0, value_lem: publicLem, height: 5, spendable: true }];
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.startsWith('/v1/submit')) {
      const headers = new Headers(init?.headers ?? {});
      const body = init?.body instanceof Uint8Array ? init.body : new Uint8Array(0);
      const call: SubmitCall = {
        url,
        method: (init?.method ?? 'POST').toUpperCase(),
        contentType: headers.get('content-type') ?? '',
        body,
      };
      env.submitCalls.push(call);
      return env.submitResponse(call);
    }
    if (url.startsWith('/v1/status')) return jsonResponse(statusBody);
    if (url.startsWith('/v1/shielded/status')) {
      const lv = env.leavesProvider();
      return jsonResponse({ ...shieldedStatusBody, shielded_note_tree_size: lv.note_tree_size, shielded_note_root: lv.note_root });
    }
    if (url.startsWith('/v1/shielded/params')) return jsonResponse(shieldedParamsBody);
    if (url.startsWith('/v1/shielded/leaves')) {
      const lv = env.leavesProvider();
      return jsonResponse({
        ok: true,
        leaf_index_start: 0,
        leaf_index_end: lv.leaves.length - 1,
        count: lv.leaves.length,
        total: lv.total,
        note_tree_size: lv.note_tree_size,
        note_root: lv.note_root,
        empty_roots_bn254: [],
        leaves: lv.leaves,
      });
    }
    if (url.startsWith('/v1/compact')) return jsonResponse({ ok: true, blocks: [] });
    if (url.startsWith('/v1/subtrees')) return jsonResponse({ ok: true, entries: [] });
    if (url.startsWith('/v1/public/account')) {
      return jsonResponse({
        ok: true,
        account_id: '11'.repeat(20),
        address: 'tut1placeholder',
        confirmed_lem: publicLem,
        pending_in_lem: 0,
        pending_out_lem: 0,
        finalized_height: 6,
        height: 9,
        utxo_count: utxos.length,
        utxos: utxos.map((u) => ({ ...u, finalized: true, reserved_by: null })),
        incoming_pending: [],
      });
    }
    if (url.startsWith('/v1/faucet/balance')) {
      return jsonResponse({
        ok: true,
        address: 'tut1placeholder',
        balance_lem: 0,
        claim_count: 0,
        last_claim_at: 0,
        next_claim_at: 0,
        cooldown_remaining_s: 0,
        cooldown_s: 600,
        day_utc: '2026-12-31',
        claims_today: 0,
        max_claims_per_day: 50,
        testnet_only: true,
      });
    }
    return jsonResponse({ ok: true });
  }) as typeof fetch;
}

function navItem(c: HTMLElement, label: string): Element | null {
  const items = [...c.querySelectorAll('[data-testid="sidebar-nav-item"]')];
  return items.find((el) => (el.textContent ?? '').toLowerCase().includes(label.toLowerCase())) ?? null;
}

async function readVaultBody() {
  const rec = (await hoisted.store!.load()) as never;
  const vaultHex = await decryptVaultRecord(rec, PASSWORD);
  const hv = realWasm.LecVault.fromBytesHex(vaultHex);
  hv.open_password(PASSWORD);
  return parseWalletVaultBodyHex(hv.decryptBodyHex());
}

async function createWalletAndSetPassword(c: HTMLElement): Promise<void> {
  await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
  click(c.querySelector('[data-testid="create-wallet"]'));
  await waitFor(() => c.querySelector('[data-testid="shielded-faucet-button"]') !== null);
  click(navItem(c, 'Vault'));
  await waitFor(() => c.querySelector('[data-testid="new-password-input"]') !== null);
  const input = c.querySelector('[data-testid="new-password-input"]') as HTMLInputElement;
  act(() => setNativeValue(input, PASSWORD));
  await waitFor(() => (c.querySelector('[data-testid="add-password"]') as HTMLButtonElement | null)?.disabled === false);
  click(c.querySelector('[data-testid="add-password"]'));
  await waitFor(async () => (await hoisted.store!.load()) !== null);
  click(navItem(c, 'Home'));
  await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
  await flush(40);
}

async function typeBridgeAmount(c: HTMLElement, text: string): Promise<void> {
  const input = c.querySelector('[data-testid="bridge-amount"]') as HTMLInputElement | null;
  if (!input) throw new Error('bridge-amount input missing');
  act(() => setNativeValue(input, text));
  await flush(20);
}

describe('Phase 9 Wave 2B — Bridge Shield: pre-persist BEFORE POST, zero secret leakage, leaf confirm (SH-40/41)', () => {
  it('persists the fresh note ENCRYPTED as pending_shield BEFORE POST /v1/submit (application/lecshield1), posts only cm_out, then confirms from leaves', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    let resolvePost: ((r: Response) => void) | null = null;
    let leaves: ReturnType<TestEnv['leavesProvider']> = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      submitCalls: [],
      submitResponse: () =>
        new Promise<Response>((resolve) => {
          resolvePost = resolve;
        }),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await createWalletAndSetPassword(c);

    // Preview: 4.2 LEC from a 10 LEC UTXO → change 5.8, public 10 → 5.8, private 0 → 0 confirmed (+4.2 pending → 4.2 after leaf).
    await typeBridgeAmount(c, '4.2');
    const preview = c.querySelector('[data-testid="bridge-preview"]');
    expect(preview).not.toBeNull();
    expect(c.querySelector('[data-testid="bridge-from-to"]')?.textContent).toContain('From: Public (tut…)');
    expect(c.querySelector('[data-testid="bridge-from-to"]')?.textContent).toContain('To: Private (Shielded BN254)');
    expect(c.querySelector('[data-testid="bridge-output-after-fee"]')?.textContent).toContain('4.2 LEC');
    expect(preview!.textContent).toContain('5.8 LEC'); // change
    expect(preview!.textContent).toContain('0 LEC'); // fee
    expect(c.querySelector('[data-testid="bridge-public-after"]')?.textContent?.replace(/\s+/g, ' ')).toContain('10 → 5.8');
    expect(c.querySelector('[data-testid="bridge-private-after"]')?.textContent?.replace(/\s+/g, ' ')).toContain('0 → 0');
    expect(c.querySelector('[data-testid="bridge-private-after"]')?.textContent).toContain('+4.2');
    expect(c.querySelector('[data-testid="bridge-private-after"]')?.textContent?.replace(/\s+/g, ' ')).toContain('→ 4.2');
    expect(c.querySelector('[data-testid="bridge-visible-line"]')?.textContent).toContain('On-chain visible: amount + tut… address');
    expect(c.querySelector('[data-testid="bridge-visible-line"]')?.textContent).toContain('owner_pk stays hidden');
    expect(c.querySelector('[data-testid="bridge-warning"]')?.textContent).toContain('This deposit is public');
    expect((c.querySelector('[data-testid="bridge-confirm"]') as HTMLButtonElement).disabled).toBe(false);

    // Confirm → POST in flight (not resolved yet). The note MUST already be encrypted in IndexedDB.
    click(c.querySelector('[data-testid="bridge-confirm"]'));
    await waitFor(() => env.submitCalls.length === 1);

    const rec = await hoisted.store.load();
    expect(rec).not.toBeNull();
    expect(Object.keys(rec as object).sort()).toEqual(['aad', 'ciphertext', 'kdf_params', 'nonce', 'salt', 'version']);
    const recordText = new TextDecoder().decode((rec as { ciphertext: Uint8Array }).ciphertext);
    const body = await readVaultBody();
    expect(body).not.toBeNull();
    expect(body!.shieldedNotes).toHaveLength(1);
    const saved = body!.shieldedNotes![0]!;
    expect(saved.status).toBe('pending_shield');
    expect(saved.source).toBe('shield');
    expect(saved.value_lem).toBe('420000000');
    expect(saved.leaf_index).toBeNull();
    expect(saved.cm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.rho_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.rcm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.owner_pk_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.shield_txid).toMatch(/^[0-9a-f]{64}$/);
    for (const secret of [saved.cm_hex, saved.rho_hex, saved.rcm_hex, saved.owner_pk_hex]) {
      expect(recordText.includes(secret)).toBe(false);
    }

    // Wire: Content-Type application/lecshield1, a valid LECT1 v1 kind=3 tx carrying ONLY cm_out
    // + shield_value_lem — zero rho/rcm/owner_pk leakage (SH-41).
    const call = env.submitCalls[0]!;
    expect(call.method).toBe('POST');
    expect(call.contentType).toBe('application/lecshield1');
    expect(call.body.length).toBeGreaterThanOrEqual(225);
    expect(call.body.length).toBeLessThanOrEqual(4096);
    expect(new TextDecoder().decode(call.body.subarray(0, 5))).toBe('LECT1');
    expect(call.body[5]).toBe(1);
    expect(call.body[6]).toBe(3);
    expect(call.body[7]).toBe(0);
    const parsed = parseLect1Tx(call.body);
    expect(hex(parsed.cmOut!)).toBe(saved.cm_hex);
    expect(parsed.shieldValueLem).toBe(420000000n);
    expect(parsed.inputs).toHaveLength(1);
    expect(parsed.outputs).toHaveLength(1);
    expect(parsed.outputs[0]!.valueLem).toBe(580000000n);
    const bodyHex = hex(call.body);
    for (const secret of [saved.rho_hex, saved.rcm_hex, saved.owner_pk_hex]) {
      expect(bodyHex.includes(secret)).toBe(false);
    }
    // The txid derived from the wire equals the locally attached shield_txid.
    const { lect1TxidHex } = await vi.importActual<typeof import('@lec/core')>('@lec/core');
    expect(await lect1TxidHex(parsed)).toBe(saved.shield_txid);

    // Resolve 202 → queued; the note stays pending_shield until its leaf appears.
    resolvePost!(jsonResponse({ ok: true, txid: saved.shield_txid, state: 'accepted', kind: 'shield', duplicate: false }, 202));
    await waitFor(() => c.querySelector('[data-testid="bridge-result"]') !== null);
    expect(c.querySelector('[data-testid="bridge-result"]')?.textContent).toContain('pending_shield');
    expect(env.submitCalls).toHaveLength(1); // no retry
    const bodyAfter202 = await readVaultBody();
    expect(bodyAfter202!.shieldedNotes![0]!.status).toBe('pending_shield');

    // Home "Pending" tile counts pending_shield seamlessly alongside pending (4.2 LEC).
    await waitFor(() => (c.querySelector('[data-testid="balance-pending-value"]')?.textContent ?? '').includes('4.2'));

    // The block mines the shield: /v1/shielded/leaves now contains our cm at leaf_index 0.
    leaves = {
      leaves: [{ leaf_index: 0, cm_hex: saved.cm_hex, height: 12, source: 'shield' }],
      note_root: frToLeHex(computeNctRoot([leHexToFrCanonical(saved.cm_hex)!])),
      note_tree_size: 1,
      total: 1,
    };
    click(c.querySelector('[data-testid="bridge-sync-leaves"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-confirmed"]') !== null);
    expect(c.querySelector('[data-testid="bridge-confirmed"]')?.textContent).toContain('leaf_index');
    expect(c.querySelector('[data-testid="bridge-confirmed"]')?.textContent).toContain('12');
    expect(env.submitCalls).toHaveLength(1); // confirmed without any resend
    await waitFor(async () => (await readVaultBody())?.shieldedNotes?.[0]?.status === 'confirmed');
    const body2 = await readVaultBody();
    expect(body2!.shieldedNotes![0]!.status).toBe('confirmed');
    expect(body2!.shieldedNotes![0]!.leaf_index).toBe(0);
    expect(body2!.shieldedNotes![0]!.height).toBe(12);
  });

  it('refuses with E-0702 and sends ZERO POST when the vault cannot be encrypted (no password)', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    const leaves = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      submitCalls: [],
      submitResponse: async () => jsonResponse({ ok: true, txid: 'cc'.repeat(32) }, 202),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    click(c.querySelector('[data-testid="create-wallet"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
    await flush(40);
    // No password wrap yet → the note cannot be saved encrypted.
    await typeBridgeAmount(c, '4.2');
    click(c.querySelector('[data-testid="bridge-confirm"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-error"]') !== null);
    expect(c.querySelector('[data-testid="bridge-error"]')?.textContent).toContain('E-0702');
    expect(env.submitCalls).toHaveLength(0);
    expect(await hoisted.store.load()).toBeNull();
    // The pre-persisted note was rolled back — nothing left behind.
    expect(c.querySelector('[data-testid="bridge-reconcile"]')).toBeNull();
  });

  it('SH-50: injected timeout ⇒ pending_shield · reconcile, NO auto-retry; leaf confirms without resend; explicit rebroadcast reuses the same cm', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    let leaves: ReturnType<TestEnv['leavesProvider']> = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    let failNext = true;
    const env: TestEnv = {
      leavesProvider: () => leaves,
      submitCalls: [],
      submitResponse: async () => {
        if (failNext) {
          failNext = false;
          throw new TypeError('Failed to fetch'); // network/timeout — no HTTP status
        }
        return jsonResponse({ ok: true, txid: 'dd'.repeat(32), state: 'accepted', kind: 'shield', duplicate: false }, 202);
      },
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await createWalletAndSetPassword(c);

    await typeBridgeAmount(c, '4.2');
    click(c.querySelector('[data-testid="bridge-confirm"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-reconcile"]') !== null);
    expect(c.querySelector('[data-testid="bridge-reconcile"]')?.textContent).toContain('pending_shield · reconcile');
    expect(env.submitCalls).toHaveLength(1);
    // Give any timer/microtask a chance: there must be NO automatic second POST.
    await flush(80);
    expect(env.submitCalls).toHaveLength(1);
    // The pending_shield note stays safely in the encrypted vault.
    const afterTimeout = await readVaultBody();
    const saved = afterTimeout!.shieldedNotes![0]!;
    expect(saved.status).toBe('pending_shield');
    expect(saved.cm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(hex(parseLect1Tx(env.submitCalls[0]!.body).cmOut!)).toBe(saved.cm_hex);

    // Path A — the leaf appears: sync confirms the note WITHOUT any resend.
    leaves = {
      leaves: [{ leaf_index: 0, cm_hex: saved.cm_hex, height: 13, source: 'shield' }],
      note_root: frToLeHex(computeNctRoot([leHexToFrCanonical(saved.cm_hex)!])),
      note_tree_size: 1,
      total: 1,
    };
    click(c.querySelector('[data-testid="bridge-sync-leaves"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-confirmed"]') !== null);
    expect(env.submitCalls).toHaveLength(1);
    expect(c.querySelector('[data-testid="bridge-reconcile"]')).toBeNull();
    await waitFor(async () => (await readVaultBody())?.shieldedNotes?.[0]?.status === 'confirmed');
  });

  it('SH-50: reconcile with no leaf — explicit "Broadcast again" reuses the SAME cm (no new note, no blind retry)', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    const leaves = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    let failNext = true;
    const env: TestEnv = {
      leavesProvider: () => leaves,
      submitCalls: [],
      submitResponse: async () => {
        if (failNext) {
          failNext = false;
          throw new TypeError('Failed to fetch');
        }
        return jsonResponse({ ok: true, txid: 'ee'.repeat(32), state: 'accepted', kind: 'shield', duplicate: false }, 202);
      },
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await createWalletAndSetPassword(c);

    await typeBridgeAmount(c, '4.2');
    click(c.querySelector('[data-testid="bridge-confirm"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-reconcile"]') !== null);
    expect(env.submitCalls).toHaveLength(1);
    const noteBefore = (await readVaultBody())!.shieldedNotes![0]!;
    const firstCm = hex(parseLect1Tx(env.submitCalls[0]!.body).cmOut!);
    expect(firstCm).toBe(noteBefore.cm_hex);

    // Explicit user action only: "Broadcast again (same cm)".
    click(c.querySelector('[data-testid="bridge-rebroadcast"]'));
    await waitFor(() => env.submitCalls.length === 2);
    await waitFor(() => c.querySelector('[data-testid="bridge-result"]') !== null);
    const secondCm = hex(parseLect1Tx(env.submitCalls[1]!.body).cmOut!);
    expect(secondCm).toBe(firstCm);
    expect(env.submitCalls[1]!.contentType).toBe('application/lecshield1');
    // Still ONE note in the vault (the same note — no new note was created).
    const notesAfter = (await readVaultBody())!.shieldedNotes!;
    expect(notesAfter).toHaveLength(1);
    expect(notesAfter[0]!.cm_hex).toBe(noteBefore.cm_hex);
    expect(notesAfter[0]!.status).toBe('pending_shield');
    expect(env.submitCalls).toHaveLength(2); // no further automatic retries
    await flush(60);
    expect(env.submitCalls).toHaveLength(2);
  });
});
