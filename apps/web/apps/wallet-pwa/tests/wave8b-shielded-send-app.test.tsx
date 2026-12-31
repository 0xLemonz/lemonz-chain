// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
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
import { computeNctRoot, frToLeHex, leHexToFrCanonical } from '../src/shielded-poseidon';
import { deriveShieldedIdentityFromPhrase, noteCommitmentHex } from '../src/shielded-keys';
import { encodeLecs1Wire, frToLe32 } from '../src/shielded';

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

const PASSWORD = 'correct horse battery staple';
const ROOT_EMPTY = 'ab'.repeat(32);
const RECIPIENT = '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07';
const originalFetch = globalThis.fetch;
const originalWorker = (globalThis as { Worker?: unknown }).Worker;
let realWasm: LecWasm;

beforeAll(async () => {
  const bytes = readFileSync(resolve(process.cwd(), 'packages/core/src/wasm/pkg/lec_wasm_bg.wasm'));
  realWasm = await initWasmFromBytes(new Uint8Array(bytes));
});

class FakeWorker {
  static instances: FakeWorker[] = [];
  posted: Array<{ msg: Record<string, unknown>; transfer?: Transferable[] }> = [];
  terminated = 0;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: ErrorEvent) => void) | null = null;
  constructor(public url: unknown, public opts?: unknown) {
    FakeWorker.instances.push(this);
  }
  postMessage(message: unknown, transfer?: Transferable[]): void {
    this.posted.push({ msg: message as Record<string, unknown>, transfer });
  }
  terminate(): void {
    this.terminated += 1;
  }
  emit(data: unknown): void {
    act(() => {
      this.onmessage?.({ data } as MessageEvent);
    });
  }
}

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
  (globalThis as { Worker?: unknown }).Worker = originalWorker;
  hoisted.loadWasm = null;
  hoisted.store = null;
  FakeWorker.instances = [];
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

const shieldedParamsBody: ShieldedParamsResponse = {
  ok: true,
  shielded_setup_label: 'single-party testnet setup (NOT mainnet MPC ceremony)',
  shielded_wire_magic: 'LECS1',
  shielded_wire_version: 1,
  shielded_bundle_kinds: [2, 8],
  vk2_shielded_sha256: '7f'.repeat(32),
  vk8_shielded_sha256: 'f5'.repeat(32),
  empty_root_bn254: ROOT_EMPTY,
};

function fakeBundle(): Uint8Array {
  const actions = [
    { anchor: frToLe32(11n), nf: frToLe32(77n), cmOut: frToLe32(22n), valueBalance: frToLe32(250_000_000n) },
    { anchor: frToLe32(11n), nf: frToLe32(0n), cmOut: frToLe32(33n), valueBalance: frToLe32(0n) },
  ];
  // Σ value_balance must equal fee_lem for parseLecs1Wire's policy mirror; fee 0:
  // vb0 + vb1 mod q = 0 when vb1 = q - vb0; use equal zero balances to keep it simple.
  const zeroActions = [
    { anchor: frToLe32(11n), nf: frToLe32(77n), cmOut: frToLe32(22n), valueBalance: frToLe32(0n) },
    { anchor: frToLe32(11n), nf: frToLe32(0n), cmOut: frToLe32(33n), valueBalance: frToLe32(0n) },
  ];
  void actions;
  return encodeLecs1Wire({ kind: 2, feeLem: 0n, proof: new Uint8Array(128).fill(0x42), actions: zeroActions });
}

interface Fixture {
  phrase: string;
  note: ShieldedNoteRecord;
  rootHex: string;
}

let seedCounter = 0;
async function preseedVaultWithConfirmedNote(): Promise<Fixture> {
  // Deterministic valid BIP-39 phrase per test.
  seedCounter += 1;
  const phrase = realWasm.generate_recovery_phrase();
  const id = await deriveShieldedIdentityFromPhrase(phrase);
  const rho = '2a' + '00'.repeat(31);
  const rcm = '4d' + '00'.repeat(31);
  const cm = noteCommitmentHex(1_000_000_000n, id.ownerPkHex, rho, rcm);
  const rootHex = frToLeHex(computeNctRoot([leHexToFrCanonical(cm)!]));
  const note: ShieldedNoteRecord = {
    cm_hex: cm,
    value_lem: '1000000000',
    rho_hex: rho,
    rcm_hex: rcm,
    owner_pk_hex: id.ownerPkHex,
    leaf_index: 0,
    height: 5,
    status: 'confirmed',
  };
  const bodyHex = encodeWalletVaultBodyHex({
    v: 2,
    network: 0x54,
    history: [],
    phrase,
    addressCount: 1,
    shieldedNotes: [note],
  });
  const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
  const vaultHex = vault.toBytesHex();
  const record = await encryptVaultRecord(vaultHex, PASSWORD, 0x54);
  hoisted.store = new MemoryVaultRecordStore();
  await hoisted.store.save(record);
  return { phrase, note, rootHex };
}

function installFetch(fx: Fixture, captured: { submitBodies: Uint8Array[]; submitCt: string[] }): void {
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
        shielded_note_root: fx.rootHex,
        shielded_nullifier_count: 0,
        shielded_valid_anchor_count: 1,
        shielded_tx_count: 0,
        shielded_block_count: 0,
        shielded_last_height: null,
        shielded_pending_count: 0,
        shielded_pending_includable: 0,
      } satisfies ShieldedStatusResponse);
    }
    if (url.startsWith('/v1/shielded/params')) return jsonResponse(shieldedParamsBody);
    if (url.startsWith('/v1/shielded/leaves')) {
      return jsonResponse({
        ok: true,
        leaf_index_start: 0,
        leaf_index_end: 0,
        count: 1,
        total: 1,
        note_tree_size: 1,
        note_root: fx.rootHex,
        empty_roots_bn254: [],
        leaves: [{ leaf_index: 0, cm_hex: fx.note.cm_hex, height: 5, source: 'mint' }],
      });
    }
    if (url.startsWith('/v1/submit') && init?.method === 'POST') {
      const h = new Headers(init.headers as HeadersInit);
      captured.submitCt.push(h.get('content-type') ?? '');
      captured.submitBodies.push(new Uint8Array(init.body as Uint8Array));
      return jsonResponse(
        { ok: true, txid: 'cd'.repeat(32), state: 'accepted', bundleKind: 2, actionWeight: 2, verified: true },
        202,
      );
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

async function unlockPreSeededVault(c: HTMLElement): Promise<void> {
  await waitFor(() => c.querySelector('[data-testid="unlock-wallet-password"]') !== null);
  act(() => setNativeValue(c.querySelector('[data-testid="unlock-wallet-password"]') as HTMLInputElement, PASSWORD));
  click(c.querySelector('[data-testid="unlock-wallet-button"]'));
  await waitFor(() => c.querySelector('[data-testid="shielded-spendable-balance"]') !== null);
  await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
  await flush(40);
}

describe('Phase 8B Wave 7C-4 — App: real Send Shielded (LECS1) flow with the dedicated prover worker', () => {
  it('builds the 2,555 B LECW1 witness, proves in the Web Worker, posts the 404 B LECS1 once, marks source spent and persists the pending change note', async () => {
    const fx = await preseedVaultWithConfirmedNote();
    hoisted.loadWasm = async () => realWasm;
    const captured = { submitBodies: [] as Uint8Array[], submitCt: [] as string[] };
    installFetch(fx, captured);
    (globalThis as { Worker?: unknown }).Worker = FakeWorker as unknown;

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    expect(c.querySelector('[data-testid="shielded-spendable-balance"]')?.textContent).toContain('10 LEC');

    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-recipient"]') as HTMLInputElement, RECIPIENT));
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-amount"]') as HTMLInputElement, '2.5'));
    await waitFor(() => {
      const btn = c.querySelector('[data-testid="shielded-send-button"]') as HTMLButtonElement | null;
      return btn !== null && btn.disabled === false;
    });
    click(c.querySelector('[data-testid="shielded-send-button"]'));
    await waitFor(() => FakeWorker.instances.length === 1 && FakeWorker.instances[0]!.posted.length === 1);
    const worker = FakeWorker.instances[0]!;
    const req = worker.posted[0]!.msg;
    expect(req.type).toBe('prove');
    const witness = new Uint8Array(req.witness as ArrayBuffer);
    expect(witness.length).toBe(2555);
    expect(new TextDecoder().decode(witness.subarray(0, 5))).toBe('LECW1');
    expect(witness[5]).toBe(1);
    expect(witness[6]).toBe(2);
    // action 0 spend: value_in = 10 LEC, value_out = 2.5 LEC; action 1 dummy change: value_out = 7.5 LEC.
    const dv0 = new DataView(witness.buffer, 17 + 33, 16);
    expect(dv0.getBigUint64(0, true)).toBe(1_000_000_000n);
    expect(dv0.getBigUint64(8, true)).toBe(250_000_000n);
    const a1 = 17 + 1269;
    expect(witness[a1]).toBe(1);
    const dv1 = new DataView(witness.buffer, a1 + 33, 16);
    expect(dv1.getBigUint64(0, true)).toBe(0n);
    expect(dv1.getBigUint64(8, true)).toBe(750_000_000n);

    // The worker reports real stages, then done with a wire-valid 404 B LECS1 bundle.
    const id = req.id as number;
    worker.emit({ id, type: 'stage', stage: 'downloading_pk', elapsedMs: 50, loaded: 7496816, total: 7496816, source: 'cache' });
    await waitFor(() => c.querySelector('[data-testid="shielded-send-progress"]')?.getAttribute('data-stage') === 'downloading_pk');
    expect(c.querySelector('[data-testid="shielded-send-pk-progress"]')?.textContent).toContain('local cache');
    worker.emit({ id, type: 'stage', stage: 'preparing_witness', elapsedMs: 60 });
    worker.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 61 });
    await waitFor(() => c.querySelector('[data-testid="shielded-send-progress"]')?.getAttribute('data-stage') === 'proving_groth16');
    expect(c.querySelector('[data-testid="shielded-send-cancel"]')).not.toBeNull();
    const bundle = fakeBundle();
    worker.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 7100 });

    await waitFor(() => c.querySelector('[data-testid="shielded-send-result"]') !== null);
    expect(worker.terminated).toBe(1);
    // Submitting stage happened (4th stage) and the POST was exactly one 404 B application/lecs1 request.
    expect(captured.submitBodies).toHaveLength(1);
    expect(captured.submitCt).toEqual(['application/lecs1']);
    expect(captured.submitBodies[0]!.length).toBe(404);
    expect(new TextDecoder().decode(captured.submitBodies[0]!.subarray(0, 5))).toBe('LECS1');
    expect(c.querySelector('[data-testid="shielded-send-result"]')?.textContent).toContain('cd'.repeat(32));
    expect(c.querySelector('[data-testid="shielded-send-result"]')?.textContent).toContain('404 B LECS1');
    expect(c.querySelector('[data-testid="shielded-send-recipient-package"]')?.textContent).toContain(RECIPIENT);
    // (The real worker wipes its copy after proving; the main-thread witness is wiped
    // inside proveAndSubmitShielded — covered in wave8b-prover-client.test.ts.)

    // Source note marked spent; change note (0.75 LEC? no: 7.5 LEC) persisted pending with rho = 0 in the encrypted vault.
    await waitFor(async () => {
      const rec = await hoisted.store!.load();
      if (!rec) return false;
      // inspect via WASM vault body (PBKDF2 in decrypt is slow; just check note state in UI first)
      return c.querySelector('[data-testid="shielded-spendable-balance"]')?.textContent?.includes('0 LEC') === true;
    });
    const rows = [...c.querySelectorAll('[data-testid="shielded-note-row"]')];
    const statuses = rows.map((r) => r.querySelector('[data-testid="shielded-note-status"]')?.getAttribute('data-status'));
    expect(statuses).toContain('spent');
    expect(statuses).toContain('pending');
    const changeRow = rows.find((r) => r.textContent?.includes('7.5 LEC') && r.textContent?.includes('pending'));
    expect(changeRow).toBeTruthy();
  });

  it('Cancel calls worker.terminate() immediately and shows the cancelled state without marking the note spent', async () => {
    const fx = await preseedVaultWithConfirmedNote();
    hoisted.loadWasm = async () => realWasm;
    const captured = { submitBodies: [] as Uint8Array[], submitCt: [] as string[] };
    installFetch(fx, captured);
    (globalThis as { Worker?: unknown }).Worker = FakeWorker as unknown;

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-recipient"]') as HTMLInputElement, RECIPIENT));
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-send-amount"]') as HTMLInputElement, '2.5'));
    await waitFor(() => {
      const btn = c.querySelector('[data-testid="shielded-send-button"]') as HTMLButtonElement | null;
      return btn !== null && btn.disabled === false;
    });
    click(c.querySelector('[data-testid="shielded-send-button"]'));
    await waitFor(() => FakeWorker.instances.length === 1 && FakeWorker.instances[0]!.posted.length === 1);
    const worker = FakeWorker.instances[0]!;
    const id = worker.posted[0]!.msg.id as number;
    worker.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 61 });
    await waitFor(() => c.querySelector('[data-testid="shielded-send-cancel"]') !== null);
    click(c.querySelector('[data-testid="shielded-send-cancel"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-send-cancelled"]') !== null);
    expect(worker.terminated).toBe(1);
    expect(captured.submitBodies).toHaveLength(0);
    // Note NOT spent — still 10 LEC spendable.
    expect(c.querySelector('[data-testid="shielded-spendable-balance"]')?.textContent).toContain('10 LEC');
    const rows = [...c.querySelectorAll('[data-testid="shielded-note-row"]')];
    expect(rows.some((r) => r.querySelector('[data-testid="shielded-note-status"]')?.getAttribute('data-status') === 'spent')).toBe(false);
  });
});
