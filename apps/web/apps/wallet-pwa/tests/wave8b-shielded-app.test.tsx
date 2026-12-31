// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  MemoryVaultRecordStore,
  decryptVaultRecord,
  initWasmFromBytes,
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

const noop = () => {};
const ROOT_EMPTY = 'ab'.repeat(32);
const originalFetch = globalThis.fetch;
const PASSWORD = 'correct horse battery staple';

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

async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 8000): Promise<void> {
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

interface TestEnv {
  leavesProvider: () => { leaves: Array<{ leaf_index: number; cm_hex: string; height: number; source: string }>; note_root: string; note_tree_size: number; total: number };
  faucetCalls: Array<{ cm_hex: string; keys: string[] }>;
  faucetResponse: () => Promise<Response>;
}

function installFetch(env: TestEnv): void {
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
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
    if (url.startsWith('/v1/faucet/shielded')) {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as { cm_hex: string };
      env.faucetCalls.push({ cm_hex: parsed.cm_hex, keys: Object.keys(parsed) });
      return env.faucetResponse();
    }
    if (url.startsWith('/v1/compact')) return jsonResponse({ ok: true, blocks: [] });
    if (url.startsWith('/v1/subtrees')) return jsonResponse({ ok: true, entries: [] });
    if (url.startsWith('/v1/public/account')) {
      return jsonResponse({
        ok: true,
        account_id: '11'.repeat(20),
        address: 'tut1placeholder',
        confirmed_lem: 0,
        pending_in_lem: 0,
        pending_out_lem: 0,
        finalized_height: 6,
        height: 9,
        utxo_count: 0,
        utxos: [],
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
  const bodyHex = hv.decryptBodyHex();
  return parseWalletVaultBodyHex(bodyHex);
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

describe('Phase 8B Wave 7C-4 — App: Client-Blind shielded faucet saves the note ENCRYPTED before POST (Suçuk #721)', () => {
  it('pre-saves {rho,rcm,value,cm} in the encrypted vault BEFORE POST, posts only cm_hex, then syncs leaves to 10 LEC spendable', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    let resolvePost: ((r: Response) => void) | null = null;
    let leaves: ReturnType<TestEnv['leavesProvider']> = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      faucetCalls: [],
      faucetResponse: () =>
        new Promise<Response>((resolve) => {
          resolvePost = resolve;
        }),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await createWalletAndSetPassword(c);

    // Nothing stored as a note yet.
    const body0 = await readVaultBody();
    expect(body0).not.toBeNull();
    expect(body0!.shieldedNotes).toEqual([]);

    click(c.querySelector('[data-testid="shielded-faucet-button"]'));
    await waitFor(() => env.faucetCalls.length === 1);

    // POST is in flight (not resolved yet) — the note MUST already be encrypted in the vault.
    const rec = await hoisted.store.load();
    expect(rec).not.toBeNull();
    // Only the encrypted envelope is persisted: no plaintext rho/rcm/cm strings in the record.
    expect(Object.keys(rec as object).sort()).toEqual(['aad', 'ciphertext', 'kdf_params', 'nonce', 'salt', 'version']);
    const recordText = new TextDecoder().decode((rec as { ciphertext: Uint8Array }).ciphertext);
    const body = await readVaultBody();
    expect(body).not.toBeNull();
    expect(body!.shieldedNotes).toHaveLength(1);
    const saved = body!.shieldedNotes![0]!;
    expect(saved.status).toBe('pending');
    expect(saved.leaf_index).toBeNull();
    expect(saved.value_lem).toBe('1000000000');
    expect(saved.cm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.rho_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.rcm_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(saved.owner_pk_hex).toMatch(/^[0-9a-f]{64}$/);
    for (const secret of [saved.cm_hex, saved.rho_hex, saved.rcm_hex, saved.owner_pk_hex]) {
      expect(recordText.includes(secret)).toBe(false);
    }
    // Only cm_hex crossed the wire.
    expect(env.faucetCalls[0]!.keys).toEqual(['cm_hex']);
    expect(env.faucetCalls[0]!.cm_hex).toBe(saved.cm_hex);

    // Resolve the 202 Client-Blind Mint response → pending note UI.
    resolvePost!(
      jsonResponse(
        {
          ok: true,
          state: 'pending',
          mint_id: 1,
          nonce: '1',
          cm_hex: saved.cm_hex,
          value_lem: '1000000000',
          label: 'Public Mint → Private Spend (testnet only)',
          testnet_only: true,
        },
        202,
      ),
    );
    await waitFor(() => c.querySelector('[data-testid="shielded-faucet-result"]') !== null);
    expect(c.querySelector('[data-testid="shielded-faucet-result"]')?.textContent).toContain('Pending note');
    expect(c.querySelector('[data-testid="shielded-faucet-result"]')?.textContent).toContain('Public Mint → Private Spend (testnet only)');
    // No optimistic balance: still 0 LEC spendable until the leaf is observed.
    expect(c.querySelector('[data-testid="shielded-spendable-balance"]')?.textContent).toContain('0 LEC');

    // The block mines the mint: /v1/shielded/leaves now contains our cm at leaf_index 0.
    leaves = {
      leaves: [{ leaf_index: 0, cm_hex: saved.cm_hex, height: 10, source: 'mint' }],
      note_root: frToLeHex(computeNctRoot([leHexToFrCanonical(saved.cm_hex)!])),
      note_tree_size: 1,
      total: 1,
    };
    click(c.querySelector('[data-testid="shielded-sync-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-spendable-balance"]')?.textContent?.includes('10 LEC') === true);
    expect(c.querySelector('[data-testid="shielded-send-button"]')).not.toBeNull();
    // Sync persisted the confirmation + leaf index inside the encrypted vault body.
    await waitFor(async () => (await readVaultBody())?.shieldedNotes?.[0]?.status === 'confirmed');
    const body2 = await readVaultBody();
    expect(body2!.shieldedNotes![0]!.status).toBe('confirmed');
    expect(body2!.shieldedNotes![0]!.leaf_index).toBe(0);
    expect(body2!.shieldedNotes![0]!.height).toBe(10);
  });

  it('keeps the saved note recoverable when POST /v1/faucet/shielded fails (never deletes/burns it)', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    const leaves = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      faucetCalls: [],
      faucetResponse: async () => jsonResponse({ ok: false, error: { lec_code: 'E-1102', message: 'QUOTA_SHED' } }, 503),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await createWalletAndSetPassword(c);
    click(c.querySelector('[data-testid="shielded-faucet-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-faucet-error"]') !== null);
    expect(c.querySelector('[data-testid="shielded-faucet-error"]')?.textContent).toContain('E-1102');
    expect(env.faucetCalls).toHaveLength(1); // no auto-retry
    const body = await readVaultBody();
    expect(body!.shieldedNotes).toHaveLength(1);
    expect(body!.shieldedNotes![0]!.status).toBe('pending');
    expect(body!.shieldedNotes![0]!.rho_hex).toMatch(/^[0-9a-f]{64}$/);
    // The pending note remains visible in the UI.
    expect(c.querySelector('[data-testid="shielded-note-row"]')?.textContent).toContain('pending');
  });

  it('refuses to POST when the note cannot be saved encrypted (no vault password) — no note is ever lost', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    const leaves = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      faucetCalls: [],
      faucetResponse: async () => jsonResponse({ ok: true }, 202),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    click(c.querySelector('[data-testid="create-wallet"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
    await flush(40);
    // No password wrap yet → the vault cannot be encrypted to IndexedDB.
    click(c.querySelector('[data-testid="shielded-faucet-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-faucet-error"]') !== null);
    expect(c.querySelector('[data-testid="shielded-faucet-error"]')?.textContent).toContain('E-0702');
    expect(env.faucetCalls).toHaveLength(0);
    expect(await hoisted.store.load()).toBeNull();
    expect(c.querySelectorAll('[data-testid="shielded-note-row"]').length).toBe(0);
  });
});

describe('Cleanup — Receive & Send tabs lead with the real BN254 / LECT1 flows and collapse legacy Halo2', () => {
  it('Home keeps the legacy Halo2 sync inspector collapsed, Receive shows owner_pk then tut…, Send shows LECS1 then LECT1 then legacy zu…', async () => {
    hoisted.store = new MemoryVaultRecordStore();
    hoisted.loadWasm = async () => realWasm;
    const leaves = { leaves: [], note_root: ROOT_EMPTY, note_tree_size: 0, total: 0 };
    const env: TestEnv = {
      leavesProvider: () => leaves,
      faucetCalls: [],
      faucetResponse: async () => jsonResponse({ ok: true }, 202),
    };
    installFetch(env);
    const c = mount(<WalletApp />);
    await waitFor(() => (c.querySelector('[data-testid="create-wallet"]') as HTMLButtonElement | null)?.disabled === false);
    click(c.querySelector('[data-testid="create-wallet"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);

    // ---- Home: real tiles on top, legacy Halo2 sync inspector collapsed below Public LEC ----
    expect(c.querySelector('[data-testid="balance-total"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="balance-private"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="balance-public"]')).not.toBeNull();
    expect(c.querySelector('[data-testid="balance-pending"]')).not.toBeNull();
    const legacySync = c.querySelector('[data-testid="legacy-halo2-sync-details"]') as HTMLDetailsElement | null;
    expect(legacySync).not.toBeNull();
    expect(legacySync!.open).toBe(false);
    const publicCard = c.querySelector('[data-testid="public-lec-card"]')!;
    expect(publicCard.compareDocumentPosition(legacySync!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // ---- Receive: real Shielded owner_pk first, real Public tut… second, legacy Halo2 drawer last ----
    click(navItem(c, 'Receive'));
    await waitFor(() => c.querySelector('[data-testid="receive-shielded-key"]') !== null);
    const rShielded = c.querySelector('[data-testid="receive-shielded-card"]')!;
    const rPublic = c.querySelector('[data-testid="receive-public-card"]')!;
    const rLegacy = c.querySelector('[data-testid="legacy-halo2-receive-details"]') as HTMLDetailsElement;
    expect(rShielded.compareDocumentPosition(rPublic) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(rPublic.compareDocumentPosition(rLegacy) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(rLegacy.open).toBe(false);
    expect(c.querySelector('[data-testid="receive-shielded-key"]')?.textContent ?? '').toMatch(/^[0-9a-f]{64}$/);
    expect(c.querySelector('[data-testid="receive-public-address"]')?.textContent ?? '').toMatch(/^tut1/);
    expect(rShielded.textContent).toContain('Copy Shielded Key');
    expect(rPublic.textContent).toContain('Public — not private');

    // ---- Send: real Shielded LECS1 form first, real Public LECT1 second, legacy Halo2 drawer last ----
    click(navItem(c, 'Send'));
    await waitFor(() => c.querySelector('[data-testid="send-tab"]') !== null);
    const sShielded = c.querySelector('[data-testid="shielded-send-section"]')!;
    const sPublic = c.querySelector('[data-testid="public-send-card"]')!;
    const sLegacy = c.querySelector('[data-testid="legacy-halo2-send-details"]') as HTMLDetailsElement;
    expect(sShielded).not.toBeNull();
    expect(sPublic).not.toBeNull();
    expect(sLegacy).not.toBeNull();
    expect(sShielded.compareDocumentPosition(sPublic) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(sPublic.compareDocumentPosition(sLegacy) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(sLegacy.open).toBe(false);
    expect(sShielded.textContent).toContain('Send Shielded (LECS1) — BN254 Groth16');
    expect(sPublic.textContent).toContain('Public — not private');
    expect(sLegacy.textContent).toContain('Advanced — legacy Halo2 zu… preview');
  });
});
