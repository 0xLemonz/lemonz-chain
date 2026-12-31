// @vitest-environment jsdom
/**
 * Phase 9B Wave 2C — App-level integration tests:
 *
 *  1. Live Unshield (z→t): pre-sign preview → LECW2 witness (v2 worker request) →
 *     encrypted pre-persist of the change note + spend_pending BEFORE POST →
 *     single `POST /v1/submit` (`application/lecunshield2`, 484 B LECS2) → queued →
 *     change note confirmed from leaves; zero secret leakage on the wire.
 *  2. v1 Legacy guard + one-click Upgrade: legacy note is refused for Unshield with
 *     the calm panel; Upgrade runs a v2 self-transfer (`application/lecs2`, null
 *     exit) and produces a `note_version: 2` note.
 *  3. Receive tab: one-time address generation + `zuot1…` display, encrypted
 *     vault-only persistence (never localStorage / never in any request).
 *  4. Auto-rotate on a matching note arrival (leaf sync) + reuse warning on a
 *     second note to a used address (funds stay spendable).
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import {
  MemoryVaultRecordStore,
  decryptVaultRecord,
  encryptVaultRecord,
  diversifiedPkHex,
  encodePublicAddress,
  encodeShieldedBundleV2,
  computeExtDataHashV2,
  buildRecipientPkh32,
  encodeWalletVaultBodyHex,
  initWasmFromBytes,
  parseWalletVaultBodyHex,
  type CloudStatusResponse,
  type LecWasm,
  type OneTimeAddressRecord,
  type ShieldedNoteRecord,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
} from '@lec/core';
import { computeNctRoot, frToLeHex, hashNf, leHexToFrCanonical, frToLe32 } from '../src/shielded-poseidon';
import { deriveShieldedIdentityFromPhrase, noteCommitmentHex, randomFrHex } from '../src/shielded-keys';
import type { ShieldedIdentity } from '../src/shielded-keys';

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
  (globalThis as { Worker?: unknown }).Worker = originalWorker;
  hoisted.loadWasm = null;
  hoisted.store = null;
  FakeWorker.instances = [];
  try {
    localStorage.clear();
    sessionStorage.clear();
  } catch {
    /* ignore */
  }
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
  circuit_version_v2: 2,
  vk2_v2_sha256: '0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4',
  unshield_v2_enabled: true,
  shielded_v2_domain_id: 5_505_026,
  shielded_v2_media: { unshield: 'application/lecunshield2', transfer: 'application/lecs2' },
};

interface LeavesState {
  leaves: Array<{ leaf_index: number; cm_hex: string; height: number; source: string }>;
  note_root: string;
  note_tree_size: number;
  total: number;
}

function leavesFrom(cms: string[]): LeavesState {
  return {
    leaves: cms.map((cm, i) => ({ leaf_index: i, cm_hex: cm, height: 10 + i, source: 'transfer' })),
    note_root: frToLeHex(computeNctRoot(cms.map((c) => leHexToFrCanonical(c)!))),
    note_tree_size: cms.length,
    total: cms.length,
  };
}

interface Captured {
  urls: string[];
  submitCalls: Array<{ contentType: string; body: Uint8Array }>;
  allRequests: Array<{ url: string; body: string }>;
}

function installFetch(state: {
  getLeaves: () => LeavesState;
  submitResponse?: (call: { contentType: string; body: Uint8Array }) => Response;
}): Captured {
  const captured: Captured = { urls: [], submitCalls: [], allRequests: [] };
  globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    captured.urls.push(url);
    const headers = new Headers((init?.headers ?? {}) as HeadersInit);
    let bodyText = '';
    if (init?.body instanceof Uint8Array) {
      bodyText = Buffer.from(init.body).toString('hex');
    } else if (typeof init?.body === 'string') {
      bodyText = init.body;
    }
    captured.allRequests.push({ url, body: bodyText });
    if (url.startsWith('/v1/submit') && (init?.method ?? 'POST').toUpperCase() === 'POST') {
      const contentType = headers.get('content-type') ?? '';
      const body = init?.body instanceof Uint8Array ? init.body : new Uint8Array(0);
      captured.submitCalls.push({ contentType, body });
      if (state.submitResponse) return state.submitResponse({ contentType, body });
      return jsonResponse({ ok: true, txid: 'cd'.repeat(32), state: 'accepted', bundleKind: 2, verified: true }, 202);
    }
    if (url.startsWith('/v1/status')) return jsonResponse(statusBody);
    if (url.startsWith('/v1/shielded/status')) {
      const lv = state.getLeaves();
      return jsonResponse({
        ok: true,
        height: 9,
        shielded_circuit_version: 1,
        shielded_domain_id: 5_505_025,
        shielded_note_tree_size: lv.note_tree_size,
        shielded_note_root: lv.note_root,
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
      const lv = state.getLeaves();
      return jsonResponse({
        ok: true,
        leaf_index_start: 0,
        leaf_index_end: Math.max(0, lv.leaves.length - 1),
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
  return captured;
}

interface Preseed {
  phrase: string;
  identity: ShieldedIdentity;
  notes: ShieldedNoteRecord[];
  otAddresses?: OneTimeAddressRecord[];
  otNextIndex?: number;
}

async function preseedVault(opts: {
  noteVersion?: 1 | 2;
  noteOwnerPkHex?: string;
  noteStatus?: ShieldedNoteRecord['status'];
  otAddresses?: OneTimeAddressRecord[];
  otNextIndex?: number;
} = {}): Promise<Preseed> {
  const phrase = realWasm.generate_recovery_phrase();
  const identity = await deriveShieldedIdentityFromPhrase(phrase);
  const rho = randomFrHex();
  const rcm = randomFrHex();
  const owner = opts.noteOwnerPkHex ?? identity.ownerPkHex;
  const cm = noteCommitmentHex(1_000_000_000n, owner, rho, rcm);
  const note: ShieldedNoteRecord = {
    cm_hex: cm,
    value_lem: '1000000000',
    rho_hex: rho,
    rcm_hex: rcm,
    owner_pk_hex: owner,
    leaf_index: opts.noteStatus === 'pending' ? null : 0,
    height: opts.noteStatus === 'pending' ? null : 5,
    status: opts.noteStatus ?? 'confirmed',
    ...(opts.noteVersion ? { note_version: opts.noteVersion } : {}),
  };
  const bodyHex = encodeWalletVaultBodyHexSafe({
    v: 2,
    network: 0x54,
    history: [],
    phrase,
    addressCount: 1,
    shieldedNotes: [note],
    otAddresses: opts.otAddresses ?? [],
    otNextIndex: opts.otNextIndex ?? 0,
  });
  const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
  const record = await encryptVaultRecord(vault.toBytesHex(), PASSWORD, 0x54);
  hoisted.store = new MemoryVaultRecordStore();
  await hoisted.store.save(record);
  return { phrase, identity, notes: [note], otAddresses: opts.otAddresses, otNextIndex: opts.otNextIndex };
}

function encodeWalletVaultBodyHexSafe(body: Parameters<typeof encodeWalletVaultBodyHex>[0]): string {
  return encodeWalletVaultBodyHex(body);
}

async function unlockPreSeededVault(c: HTMLElement): Promise<void> {
  await waitFor(() => c.querySelector('[data-testid="unlock-wallet-password"]') !== null);
  act(() => setNativeValue(c.querySelector('[data-testid="unlock-wallet-password"]') as HTMLInputElement, PASSWORD));
  click(c.querySelector('[data-testid="unlock-wallet-button"]'));
  await waitFor(() => c.querySelector('[data-testid="shielded-owner-pk"]') !== null);
  await flush(40);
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

/** Build a valid 484 B LECS2 bundle matching the unshield preview values. */
function lecs2Bundle(opts: {
  exit: boolean;
  recipientAccountId?: Uint8Array;
  amountLem?: bigint;
  deadlineHeight?: bigint;
  nf?: bigint;
}): Uint8Array {
  const amount = opts.exit ? (opts.amountLem ?? 700_000_000n) : 0n;
  const pkh = opts.exit ? buildRecipientPkh32(opts.recipientAccountId ?? new Uint8Array(20).fill(0x1c)) : new Uint8Array(32);
  const deadline = opts.exit ? (opts.deadlineHeight ?? 0n) : 0n;
  const ext = computeExtDataHashV2({
    actionKind: opts.exit ? 1 : 0,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    feeLem: 0n,
    deadlineHeight: deadline,
  });
  return encodeShieldedBundleV2({
    kind: 2,
    feeLem: 0n,
    proof: new Uint8Array(128).fill(0x42),
    actions: [
      { anchor: frToLe32(0x1111n), nf: frToLe32(opts.nf ?? 0x77n), cmOut: frToLe32(0x22n), valueBalance: frToLe32(amount) },
      { anchor: frToLe32(0x1112n), nf: new Uint8Array(32), cmOut: frToLe32(0x33n), valueBalance: new Uint8Array(32) },
    ],
    extDataHash: ext,
    recipientPkh32: pkh,
    unshieldAmountLem: amount,
    deadlineHeight: deadline,
  });
}

const RECIPIENT_TUT = encodePublicAddress(new Uint8Array(20).fill(0x1c), 0x54);

describe('Phase 9B Wave 2C — App: live Unshield (z→t) with LECW2→LECS2, encrypted pre-persist, single POST', () => {
  it('previews ext-bound fields, builds the 2,667 B LECW2 witness, pre-persists change note BEFORE POST, posts once application/lecunshield2, then confirms', async () => {
    const fx = await preseedVault({ noteVersion: 2 });
    hoisted.loadWasm = async () => realWasm;
    (globalThis as { Worker?: unknown }).Worker = FakeWorker as unknown;
    let leaves = leavesFrom([fx.notes[0]!.cm_hex]);
    const captured = installFetch({ getLeaves: () => leaves });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    click(c.querySelector('[data-testid="bridge-tab-unshield"]'));
    await waitFor(() => c.querySelector('[data-testid="bridge-unshield-panel"]') !== null);
    await waitFor(() => c.querySelector('[data-testid="unshield-note-option"]') !== null);
    expect(c.querySelector('[data-testid="unshield-note-v2-chip"]')?.textContent).toBe('v2');

    act(() => setNativeValue(c.querySelector('[data-testid="unshield-recipient"]') as HTMLInputElement, RECIPIENT_TUT));
    act(() => setNativeValue(c.querySelector('[data-testid="unshield-amount"]') as HTMLInputElement, '7'));
    await waitFor(() => c.querySelector('[data-testid="unshield-preview"]') !== null);
    const preview = c.querySelector('[data-testid="unshield-preview"]')!;
    expect(preview.textContent).toContain('Recipient (tut…)');
    expect(preview.textContent).toContain(RECIPIENT_TUT);
    expect(preview.textContent).toContain('7 LEC');
    expect(preview.textContent).toContain('0 LEC');
    expect(preview.textContent).toContain('deadline_height');
    // deadline = tip (shieldedStatus.height = 9) + 720 = 729
    expect(c.querySelector('[data-testid="unshield-preview-deadline"]')?.textContent).toBe('729');
    expect(preview.textContent).toContain('ext_data_hash');
    expect(preview.textContent).toContain('0x');
    expect(preview.textContent).toContain(
      'Unshield reveals the amount and recipient; wait between Shield and Unshield and vary amounts to reduce linking.',
    );
    const confirm = c.querySelector('[data-testid="unshield-confirm"]') as HTMLButtonElement;
    expect(confirm.disabled).toBe(false);

    click(confirm);
    await waitFor(() => FakeWorker.instances.length === 1 && FakeWorker.instances[0]!.posted.length === 1);
    const worker = FakeWorker.instances[0]!;
    const req = worker.posted[0]!.msg;
    expect(req.type).toBe('prove');
    expect(req.version).toBe(2);
    const witness = new Uint8Array(req.witness as ArrayBuffer);
    expect(witness.length).toBe(2667);
    expect(new TextDecoder().decode(witness.subarray(0, 5))).toBe('LECW2');
    expect(witness[5]).toBe(1);
    expect(witness[6]).toBe(2);
    const dv = new DataView(witness.buffer);
    expect(dv.getBigUint64(9, true)).toBe(0n); // fee
    expect(dv.getBigUint64(17, true)).toBe(700_000_000n); // unshield_amount
    expect(dv.getBigUint64(25, true)).toBe(729n); // deadline = tip + 720
    // recipient_pkh_32 = 0x1c×20 ‖ 0^12
    expect(Buffer.from(witness.subarray(33, 53)).toString('hex')).toBe('1c'.repeat(20));
    expect(Buffer.from(witness.subarray(53, 65)).toString('hex')).toBe('00'.repeat(12));
    // action0: real spend, static branch, value_in 10 LEC → value_out 3 LEC change
    const a0 = 65;
    expect(witness[a0]).toBe(2); // is_static flag
    expect(dv.getBigUint64(a0 + 33, true)).toBe(1_000_000_000n);
    expect(dv.getBigUint64(a0 + 41, true)).toBe(300_000_000n);
    // action1: dummy
    expect(witness[a0 + 1301]).toBe(1);

    // BEFORE the proof completes, the encrypted vault MUST already hold the pending v2
    // change note (3 LEC) and the source note's spend_pending marker.
    const bodyBefore = await readVaultBody();
    expect(bodyBefore!.shieldedNotes).toHaveLength(2);
    const sourceBefore = bodyBefore!.shieldedNotes!.find((n) => n.cm_hex === fx.notes[0]!.cm_hex)!;
    const changeBefore = bodyBefore!.shieldedNotes!.find((n) => n.cm_hex !== fx.notes[0]!.cm_hex)!;
    expect(sourceBefore.status).toBe('confirmed');
    expect(sourceBefore.spend_pending).toBe(changeBefore.cm_hex);
    expect(changeBefore.status).toBe('pending');
    expect(changeBefore.note_version).toBe(2);
    expect(changeBefore.value_lem).toBe('300000000');
    expect(changeBefore.owner_pk_hex).toBe(fx.identity.ownerPkHex);

    // Worker reports stages then a valid 484 B LECS2 exit bundle.
    const id = req.id as number;
    worker.emit({ id, type: 'stage', stage: 'downloading_pk', elapsedMs: 5, loaded: 7688976, total: 7688976, source: 'cache' });
    await waitFor(() => c.querySelector('[data-testid="unshield-progress"]') !== null);
    worker.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 60 });
    const bundle = lecs2Bundle({ exit: true, recipientAccountId: new Uint8Array(20).fill(0x1c), amountLem: 700_000_000n, deadlineHeight: 729n });
    expect(bundle.length).toBe(484);
    worker.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 7100 });

    await waitFor(() => c.querySelector('[data-testid="unshield-result"]') !== null);
    expect(worker.terminated).toBe(1);
    expect(captured.submitCalls).toHaveLength(1);
    expect(captured.submitCalls[0]!.contentType).toBe('application/lecunshield2');
    expect(captured.submitCalls[0]!.body.length).toBe(484);
    expect(Buffer.from(captured.submitCalls[0]!.body.subarray(0, 5)).toString('utf8')).toBe('LECS2');
    expect(c.querySelector('[data-testid="unshield-result"]')?.textContent).toContain('pending v2');

    // Source note marked spent; change note stays pending until its leaf appears.
    const bodyAfter = await readVaultBody();
    const sourceAfter = bodyAfter!.shieldedNotes!.find((n) => n.cm_hex === fx.notes[0]!.cm_hex)!;
    expect(sourceAfter.status).toBe('spent');
    expect(sourceAfter.spend_pending).toBeUndefined();
    const changeAfter = bodyAfter!.shieldedNotes!.find((n) => n.cm_hex === changeBefore.cm_hex)!;
    expect(changeAfter.status).toBe('pending');

    // Zero secret leakage: captured request bodies carry only the public bundle (no rho/rcm/nk).
    for (const r of captured.allRequests) {
      expect(r.url).not.toContain(fx.identity.nkHex);
      expect(r.body).not.toContain(fx.identity.nkHex);
      expect(r.body).not.toContain(fx.notes[0]!.rho_hex);
      expect(r.body).not.toContain(fx.notes[0]!.rcm_hex);
    }

    // The block includes the exit: leaves now contain the change cm at index 1.
    leaves = leavesFrom([fx.notes[0]!.cm_hex, changeBefore.cm_hex]);
    click(c.querySelector('[data-testid="bridge-sync-leaves"]'));
    await waitFor(() => c.querySelector('[data-testid="unshield-confirmed"]') !== null);
    expect(captured.submitCalls).toHaveLength(1); // no resend
    // Persist is async (AES-GCM) — wait until the encrypted vault body shows the confirmation.
    await waitFor(
      async () => {
        const b = await readVaultBody();
        return b?.shieldedNotes?.find((n) => n.cm_hex === changeBefore.cm_hex)?.status === 'confirmed';
      },
      15000,
    );
    const bodyFinal = await readVaultBody();
    const changeFinal = bodyFinal!.shieldedNotes!.find((n) => n.cm_hex === changeBefore.cm_hex)!;
    expect(changeFinal.status).toBe('confirmed');
    expect(changeFinal.leaf_index).toBe(1);
  });
});

describe('Phase 9B Wave 2C — App: v1 Legacy guard + Upgrade (v2 self-transfer → note_version 2)', () => {
  it('shows the calm legacy panel (no Unshield form/error) and the Upgrade posts one application/lecs2 z→z bundle', async () => {
    const fx = await preseedVault({}); // v1 legacy note (no note_version)
    hoisted.loadWasm = async () => realWasm;
    (globalThis as { Worker?: unknown }).Worker = FakeWorker as unknown;
    const leaves = leavesFrom([fx.notes[0]!.cm_hex]);
    const captured = installFetch({ getLeaves: () => leaves });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    click(c.querySelector('[data-testid="bridge-tab-unshield"]'));
    await waitFor(() => c.querySelector('[data-testid="unshield-legacy-panel"]') !== null);
    expect(c.querySelector('[data-testid="unshield-legacy-explanation"]')?.textContent).toContain(
      'Secure Unshield requires a v2 note',
    );
    expect(c.querySelector('[data-testid="unshield-confirm"]')).toBeNull();
    expect(c.querySelector('[data-testid="unshield-error"]')).toBeNull();

    click(c.querySelector('[data-testid="unshield-upgrade-legacy"]'));
    await waitFor(() => FakeWorker.instances.length === 1 && FakeWorker.instances[0]!.posted.length === 1);
    const worker = FakeWorker.instances[0]!;
    const req = worker.posted[0]!.msg;
    expect(req.version).toBe(2);
    const witness = new Uint8Array(req.witness as ArrayBuffer);
    expect(witness.length).toBe(2667);
    const dv = new DataView(witness.buffer);
    expect(dv.getBigUint64(17, true)).toBe(0n); // null exit: unshield_amount 0
    expect(Buffer.from(witness.subarray(33, 65)).toString('hex')).toBe('00'.repeat(32)); // recipient 0^32
    expect(dv.getBigUint64(25, true)).toBe(0n); // deadline 0
    // action0 static spend of the legacy note: value_in == value_out == 10 LEC
    expect(witness[65]).toBe(2);
    expect(dv.getBigUint64(65 + 33, true)).toBe(1_000_000_000n);
    expect(dv.getBigUint64(65 + 41, true)).toBe(1_000_000_000n);

    const id = req.id as number;
    worker.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 60 });
    const bundle = lecs2Bundle({ exit: false });
    worker.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 7000 });
    await waitFor(() => c.querySelector('[data-testid="unshield-upgrade-status"]')?.getAttribute('data-phase') === 'queued');
    expect(captured.submitCalls).toHaveLength(1);
    expect(captured.submitCalls[0]!.contentType).toBe('application/lecs2');
    expect(captured.submitCalls[0]!.body.length).toBe(484);

    const body = await readVaultBody();
    expect(body!.shieldedNotes).toHaveLength(2);
    const oldNote = body!.shieldedNotes!.find((n) => n.cm_hex === fx.notes[0]!.cm_hex)!;
    expect(oldNote.status).toBe('spent');
    const newNote = body!.shieldedNotes!.find((n) => n.cm_hex !== fx.notes[0]!.cm_hex)!;
    expect(newNote.status).toBe('pending');
    expect(newNote.note_version).toBe(2);
    expect(newNote.value_lem).toBe('1000000000');
    expect(newNote.owner_pk_hex).toBe(fx.identity.ownerPkHex);
  });
});

describe('Phase 9B Wave 2C — App: Receive one-time address (zuot1…), encrypted vault-only persistence, never localStorage', () => {
  it('auto-creates the first fresh one-time address, shows zuot1… + zu21… static, adds a new one on click, and never leaks d_hex to storage/requests', async () => {
    const fx = await preseedVault({});
    hoisted.loadWasm = async () => realWasm;
    const leaves = leavesFrom([fx.notes[0]!.cm_hex]);
    const captured = installFetch({ getLeaves: () => leaves });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    click(navItem(c, 'Receive'));
    await waitFor(() => c.querySelector('[data-testid="receive-onetime-address"]') !== null);
    // Generation finishes once the ENCRYPTED vault save resolves (button leaves busy).
    await waitFor(() => (c.querySelector('[data-testid="receive-onetime-new-button"]') as HTMLButtonElement | null)?.disabled === false);
    await flush(40);
    const firstAddr = c.querySelector('[data-testid="receive-onetime-address"]')?.textContent ?? '';
    expect(firstAddr.startsWith('zuot1')).toBe(true);
    // Static / Primary zu21… address is shown too.
    const staticAddr = c.querySelector('[data-testid="receive-static-address"]')?.textContent ?? '';
    expect(staticAddr.startsWith('zu21')).toBe(true);
    expect(c.querySelector('[data-testid="receive-onetime-new-button"]')?.textContent).toBe('New one-time address');
    expect(c.querySelector('[data-testid="receive-onetime-prior-note"]')?.textContent).toBe(
      'Previous addresses still receive funds, but reusing them lowers privacy.',
    );

    const body1 = await readVaultBody();
    expect(body1!.otAddresses).toHaveLength(1);
    const rec0 = body1!.otAddresses![0]!;
    expect(rec0.status).toBe('fresh');
    expect(rec0.index).toBe(0);
    expect(rec0.d_hex).toMatch(/^[0-9a-f]{22}$/);
    expect(rec0.owner_pk_hex).toBe(diversifiedPkHex(fx.identity.nkHex, rec0.d_hex));
    expect(body1!.otNextIndex).toBe(1);

    // New one-time address → index 1, fresh, active; index 0 is RETIRED (Phase 12B F-2) but still listed.
    click(c.querySelector('[data-testid="receive-onetime-new-button"]'));
    await waitFor(() => c.querySelector('[data-testid="receive-onetime-index"]')?.textContent?.includes('1') === true);
    await waitFor(() => (c.querySelector('[data-testid="receive-onetime-new-button"]') as HTMLButtonElement | null)?.disabled === false);
    await flush(40);
    const body2 = await readVaultBody();
    expect(body2!.otAddresses!.map((r) => r.index)).toEqual([0, 1]);
    expect(body2!.otAddresses!.map((r) => r.status)).toEqual(['retired', 'fresh']);
    expect(body2!.otNextIndex).toBe(2);
    expect(body2!.otAddresses![1]!.d_hex).not.toBe(rec0.d_hex);
    // F-2 UI: the previous row now shows the calm Retired badge (not Active), the new row is Active.
    const rows = Array.from(c.querySelectorAll('[data-testid="receive-onetime-row"]'));
    expect(rows.map((el) => el.getAttribute('data-status'))).toEqual(['retired', 'fresh']);
    expect(rows.map((el) => el.querySelector('[data-testid="receive-onetime-row-status"]')?.textContent)).toEqual([
      'Retired',
      'Active',
    ]);
    expect(c.querySelector('[data-testid="receive-onetime-active-badge"]')?.getAttribute('data-status')).toBe('fresh');
    await waitFor(() => c.querySelector('[data-testid="receive-onetime-index"]')?.textContent?.includes('1') === true);
    const secondAddr = c.querySelector('[data-testid="receive-onetime-address"]')?.textContent ?? '';
    expect(secondAddr.startsWith('zuot1')).toBe(true);
    expect(secondAddr).not.toBe(firstAddr);

    // V2-43b: localStorage / sessionStorage contain nothing of the address book; no request
    // URL or body carries d_hex / otAddresses / otNextIndex.
    for (const store of [localStorage, sessionStorage]) {
      const dump = JSON.stringify({ ...store });
      expect(dump).not.toContain(rec0.d_hex);
      expect(dump).not.toContain(body2!.otAddresses![1]!.d_hex);
      expect(dump).not.toContain('otAddresses');
      expect(dump).not.toContain('otNextIndex');
    }
    for (const r of captured.allRequests) {
      expect(r.url).not.toContain(rec0.d_hex);
      expect(r.body).not.toContain(rec0.d_hex);
      expect(r.body).not.toContain(body2!.otAddresses![1]!.d_hex);
      expect(r.url).not.toContain('otAddresses');
      expect(r.body).not.toContain('otAddresses');
    }
    // The stored encrypted record's ciphertext never contains the plaintext d_hex either.
    const rec = (await hoisted.store!.load()) as { ciphertext: Uint8Array };
    const ctHex = Buffer.from(rec.ciphertext).toString('hex');
    expect(ctHex).not.toContain(rec0.d_hex);
  });
});

describe('Phase 9B Wave 2C — App: one-time address auto-rotate on note arrival + reuse warning on import', () => {
  it('marks the fresh one-time address used + rotates when its note confirms, then accepts a second note to the used address with use_count=2 and a reuse warning', async () => {
    // Pre-generate a fresh one-time record for the wallet's identity before seeding the vault.
    // We need the identity first, so generate the phrase and derive it here.
    const phrase = realWasm.generate_recovery_phrase();
    const identity = await deriveShieldedIdentityFromPhrase(phrase);
    const dHex = '0a0b0c0d0e0f1011121314';
    const pkD = diversifiedPkHex(identity.nkHex, dHex);
    const otRecord: OneTimeAddressRecord = {
      index: 0,
      d_hex: dHex,
      owner_pk_hex: pkD,
      status: 'fresh',
      created_at: 100,
    };
    const rho = randomFrHex();
    const rcm = randomFrHex();
    const cm = noteCommitmentHex(500_000_000n, pkD, rho, rcm);
    const note: ShieldedNoteRecord = {
      cm_hex: cm,
      value_lem: '500000000',
      rho_hex: rho,
      rcm_hex: rcm,
      owner_pk_hex: pkD,
      leaf_index: null,
      height: null,
      status: 'pending',
      note_version: 2,
      address_kind: 'one_time',
      address_index: 0,
    };
    const bodyHex = encodeWalletVaultBodyHex({
      v: 2,
      network: 0x54,
      history: [],
      phrase: phrase.toLowerCase(),
      addressCount: 1,
      shieldedNotes: [note],
      otAddresses: [otRecord],
      otNextIndex: 1,
    });
    const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
    const record = await encryptVaultRecord(vault.toBytesHex(), PASSWORD, 0x54);
    hoisted.store = new MemoryVaultRecordStore();
    await hoisted.store.save(record);
    hoisted.loadWasm = async () => realWasm;

    // Leaves contain the pending note → auto leaf sync on unlock confirms it.
    const leaves = leavesFrom([cm]);
    installFetch({ getLeaves: () => leaves });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    // Wait for auto-sync to confirm the note + mark the address used + rotate.
    await waitFor(() => c.querySelector('[data-testid="shielded-note-status"][data-status="confirmed"]') !== null);
    await flush(120);
    click(navItem(c, 'Receive'));
    await waitFor(() => c.querySelectorAll('[data-testid="receive-onetime-row"]').length >= 2);
    // The encrypted persistence (AES-GCM) is async — wait until the vault body reflects the rotation.
    await waitFor(async () => {
      const b = await readVaultBody();
      return b?.otAddresses?.some((r) => r.status === 'used') === true && (b?.otAddresses?.length ?? 0) >= 2;
    }, 15000);
    const b1 = await readVaultBody();
    const usedRec = b1!.otAddresses!.find((r) => r.index === 0)!;
    expect(usedRec.status).toBe('used');
    expect(usedRec.used_by_cm_hex).toBe(cm);
    expect(usedRec.use_count).toBe(1);
    const freshRec = b1!.otAddresses!.find((r) => r.status === 'fresh')!;
    expect(freshRec.index).toBe(1);
    expect(freshRec.d_hex).not.toBe(dHex);
    expect(b1!.otNextIndex).toBe(2);
    const confirmedNote = b1!.shieldedNotes!.find((n) => n.cm_hex === cm)!;
    expect(confirmedNote.status).toBe('confirmed');
    expect(confirmedNote.address_index).toBe(0);
    expect(confirmedNote.address_kind).toBe('one_time');

    // A second note arrives at the SAME (now used) one-time address → accepted (spendable),
    // use_count increments to 2 and the UI shows the reuse warning (V2-44).
    const rho2 = randomFrHex();
    const rcm2 = randomFrHex();
    const cm2 = noteCommitmentHex(250_000_000n, pkD, rho2, rcm2);
    const pkg = JSON.stringify({
      cm_hex: cm2,
      value_lem: '250000000',
      rho_hex: rho2,
      rcm_hex: rcm2,
      owner_pk_hex: pkD,
      address_kind: 'one_time',
      address: 'ignored-by-import',
    });
    click(navItem(c, 'Home'));
    await waitFor(() => c.querySelector('[data-testid="shielded-import-input"]') !== null);
    act(() => setNativeValue(c.querySelector('[data-testid="shielded-import-input"]') as HTMLTextAreaElement, pkg));
    click(c.querySelector('[data-testid="shielded-import-button"]'));
    await waitFor(() => c.querySelector('[data-testid="shielded-import-message"]') !== null);
    expect(c.querySelector('[data-testid="shielded-import-message"]')?.textContent).toContain('reuse warning');
    await waitFor(async () => {
      const b = await readVaultBody();
      return b?.shieldedNotes?.some((n) => n.cm_hex === cm2) === true && (b?.otAddresses?.[0]?.use_count ?? 0) >= 2;
    }, 15000);
    const b2 = await readVaultBody();
    const usedRec2 = b2!.otAddresses!.find((r) => r.index === 0)!;
    expect(usedRec2.status).toBe('used');
    expect(usedRec2.use_count).toBe(2);
    const imported = b2!.shieldedNotes!.find((n) => n.cm_hex === cm2)!;
    expect(imported.address_kind).toBe('one_time');
    expect(imported.address_index).toBe(0);
    expect(imported.note_version).toBe(2);
    // The reused note is spendable once confirmed (not burned/lost).
    expect(b2!.shieldedNotes!.filter((n) => n.status === 'pending').length).toBe(1);
    expect(b2!.otNextIndex).toBe(2); // no rotation on a non-fresh (reused) address
  });
});

void hashNf;

describe('Phase 12B F-2 — New one-time address retires previous fresh entries (used stays used)', () => {
  it('retires only fresh records before rotating, keeps used unchanged, and renders Used/Retired/Active badges', async () => {
    const phrase = realWasm.generate_recovery_phrase();
    const identity = await deriveShieldedIdentityFromPhrase(phrase);
    const usedD = '0a0b0c0d0e0f1011121314';
    const freshD = '1a1b1c1d1e1f2021222324';
    const usedRec: OneTimeAddressRecord = {
      index: 0,
      d_hex: usedD,
      owner_pk_hex: diversifiedPkHex(identity.nkHex, usedD),
      status: 'used',
      created_at: 100,
      used_at: 150,
      use_count: 1,
    };
    const freshRec: OneTimeAddressRecord = {
      index: 1,
      d_hex: freshD,
      owner_pk_hex: diversifiedPkHex(identity.nkHex, freshD),
      status: 'fresh',
      created_at: 200,
    };
    const bodyHex = encodeWalletVaultBodyHex({
      v: 2,
      network: 0x54,
      history: [],
      phrase: phrase.toLowerCase(),
      addressCount: 1,
      shieldedNotes: [],
      otAddresses: [usedRec, freshRec],
      otNextIndex: 2,
    });
    const vault = realWasm.LecVault.create(BigInt(1_800_000_000), PASSWORD, '', '', '', bodyHex);
    const record = await encryptVaultRecord(vault.toBytesHex(), PASSWORD, 0x54);
    hoisted.store = new MemoryVaultRecordStore();
    await hoisted.store.save(record);
    hoisted.loadWasm = async () => realWasm;
    installFetch({ getLeaves: () => leavesFrom([]) });

    const c = mount(<WalletApp />);
    await unlockPreSeededVault(c);
    click(navItem(c, 'Receive'));
    await waitFor(() => c.querySelectorAll('[data-testid="receive-onetime-row"]').length === 2);
    // Before rotation: #0 Used, #1 fresh Active (no auto-generation — book already non-empty).
    const rowsBefore = Array.from(c.querySelectorAll('[data-testid="receive-onetime-row"]'));
    expect(rowsBefore.map((el) => el.getAttribute('data-status'))).toEqual(['used', 'fresh']);
    expect(c.querySelector('[data-testid="receive-onetime-active-badge"]')?.getAttribute('data-status')).toBe('fresh');

    click(c.querySelector('[data-testid="receive-onetime-new-button"]'));
    await waitFor(() => c.querySelector('[data-testid="receive-onetime-index"]')?.textContent?.includes('2') === true);
    await waitFor(() => (c.querySelector('[data-testid="receive-onetime-new-button"]') as HTMLButtonElement | null)?.disabled === false);
    await waitFor(async () => {
      const b = await readVaultBody();
      return b?.otAddresses?.length === 3 && b.otAddresses[1]?.status === 'retired' && b.otAddresses[2]?.status === 'fresh';
    }, 15000);

    const b = await readVaultBody();
    expect(b!.otAddresses!.map((r) => r.index)).toEqual([0, 1, 2]);
    expect(b!.otAddresses!.map((r) => r.status)).toEqual(['used', 'retired', 'fresh']);
    // `used` is never overwritten with `retired`.
    expect(b!.otAddresses![0]!.use_count).toBe(1);
    expect(b!.otAddresses![0]!.used_at).toBe(150);
    expect(b!.otNextIndex).toBe(3);
    // Old addresses remain in the book (scannable / still receive funds).
    expect(b!.otAddresses![1]!.owner_pk_hex).toBe(freshRec.owner_pk_hex);

    const rowsAfter = Array.from(c.querySelectorAll('[data-testid="receive-onetime-row"]'));
    expect(rowsAfter.map((el) => el.getAttribute('data-status'))).toEqual(['used', 'retired', 'fresh']);
    expect(rowsAfter.map((el) => el.querySelector('[data-testid="receive-onetime-row-status"]')?.textContent)).toEqual([
      'Used',
      'Retired',
      'Active',
    ]);
    expect(c.querySelector('[data-testid="receive-onetime-active-badge"]')?.getAttribute('data-status')).toBe('fresh');
  });
});
