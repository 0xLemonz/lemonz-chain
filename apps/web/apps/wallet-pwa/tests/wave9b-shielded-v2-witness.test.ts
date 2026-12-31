/**
 * Phase 9B Wave 2C — wallet-side Circuit v2 (`LECW2` → `LECS2`) witness builders,
 * ownership branch selection, and the v2 prover protocol (version 2 messages).
 *
 * Covers: `buildUnshieldWitnessV2` (exit action + dummy, change note v2, ext binding),
 * `buildSelfTransferWitnessV2` (v1 Legacy → v2 upgrade, null exit), the `v1 Legacy`
 * guard, one-time (`is_static = 0`, `d_fr`) vs static branch selection, refusal of an
 * unknown `owner_pk`, and the `ShieldedProverClient` v2 request (`version: 2`,
 * 2,667 B witness → 484 B `LECS2`).
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  ACTION_KIND_SHIELDED_TRANSFER,
  ACTION_KIND_UNSHIELD,
  LECW2_K2_BYTES,
  buildRecipientPkh32,
  computeExtDataHashV2,
  diversifierToFrHex,
  extDataHashHexV2,
  parseLecw2K2,
  type OneTimeAddressRecord,
} from '@lec/core';
import {
  LECS2_K2_BUNDLE_BYTES,
  PK2_V2_COMPRESSED_BYTES,
  PK2_V2_SHA256_PIN,
  PK2_V2_UNCOMPRESSED_SHA256_PIN,
  VK2_V2_SHA256_PIN,
} from '../src/prover-protocol';
import {
  computeNctRoot,
  frToLeHex,
  hashCm,
  hashNf,
  hashIvk,
  leHexToFrCanonical,
} from '../src/shielded-poseidon';
import { deriveShieldedIdentityFromPhrase, noteCommitmentHex, randomFrHex } from '../src/shielded-keys';
import {
  buildSelfTransferWitnessV2,
  buildUnshieldWitnessV2,
  resolveNoteSpendBranch,
  shieldedSpendableLem,
  syncShieldedNotesWithLeaves,
} from '../src/shielded-witness';
import { ShieldedProverClient, proveAndSubmitShielded, type ProverWorkerLike } from '../src/prover-client';
import { diversifiedPkHex } from '@lec/core';
import type { ShieldedNoteRecord } from '@lec/core';

const ACCOUNT_ID = new Uint8Array(20).fill(0x1c);
const D_HEX = '0102030405060708090a0b';

async function makeWalletIdentity() {
  const phrase = 'abandon '.repeat(23) + 'art';
  const id = await deriveShieldedIdentityFromPhrase(phrase);
  return id;
}

function makeConfirmedNote(args: {
  ownerPkHex: string;
  valueLem: bigint;
  leafIndex?: number;
  noteVersion?: 1 | 2;
  addressKind?: 'static' | 'one_time';
  addressIndex?: number;
}): { note: ShieldedNoteRecord; leavesHex: string[]; rootHex: string } {
  const rho = randomFrHex();
  const rcm = randomFrHex();
  const cm = noteCommitmentHex(args.valueLem, args.ownerPkHex, rho, rcm);
  const leafIndex = args.leafIndex ?? 0;
  const leaves = new Array<string>(leafIndex).fill(frToLeHex(1n)).concat(cm);
  const rootHex = frToLeHex(computeNctRoot(leaves.map((h) => leHexToFrCanonical(h)!)));
  const note: ShieldedNoteRecord = {
    cm_hex: cm,
    value_lem: args.valueLem.toString(),
    rho_hex: rho,
    rcm_hex: rcm,
    owner_pk_hex: args.ownerPkHex,
    leaf_index: leafIndex,
    height: 5,
    status: 'confirmed',
    ...(args.noteVersion ? { note_version: args.noteVersion } : {}),
    ...(args.addressKind ? { address_kind: args.addressKind } : {}),
    ...(typeof args.addressIndex === 'number' ? { address_index: args.addressIndex } : {}),
  };
  return { note, leavesHex: leaves, rootHex };
}

describe('Phase 9B Wave 2C — buildUnshieldWitnessV2 (LECW2 2,667 B, exit z→t)', () => {
  it('builds a real LECW2 witness: action0 spends the v2 note → change to static self (vb = +amount), action1 dummy', async () => {
    const id = await makeWalletIdentity();
    const { note, leavesHex, rootHex } = makeConfirmedNote({
      ownerPkHex: id.ownerPkHex,
      valueLem: 1_000_000_000n,
      noteVersion: 2,
      addressKind: 'static',
    });
    const amountLem = 700_000_000n;
    const deadlineHeight = 1234n;
    const built = buildUnshieldWitnessV2({
      note,
      nkHex: id.nkHex,
      staticOwnerPkHex: id.ownerPkHex,
      otAddresses: [],
      leavesHex,
      expectedRootHex: rootHex,
      recipientAccountId: ACCOUNT_ID,
      amountLem,
      deadlineHeight,
      nowSec: 1_800_000_000,
    });
    expect(built.witness.length).toBe(LECW2_K2_BYTES);
    expect(built.witness.length).toBe(2667);
    const parsed = parseLecw2K2(built.witness);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.meta.feeLem).toBe(0n);
    expect(parsed.meta.unshieldAmountLem).toBe(amountLem);
    expect(parsed.meta.deadlineHeight).toBe(deadlineHeight);
    expect(parsed.meta.actionKind).toBe(ACTION_KIND_UNSHIELD);
    expect(parsed.meta.recipientPkh32Hex).toBe(
      Buffer.from(buildRecipientPkh32(ACCOUNT_ID)).toString('hex'),
    );
    const a0 = parsed.meta.actions[0]!;
    expect(a0.isDummy).toBe(false);
    expect(a0.isStatic).toBe(true);
    expect(a0.valueIn).toBe(1_000_000_000n);
    expect(a0.valueOut).toBe(300_000_000n); // change = V − amount
    expect(a0.ownerPkInHex).toBe(id.ownerPkHex);
    expect(a0.ownerPkOutHex).toBe(id.ownerPkHex);
    expect(a0.dHex).toBe(frToLeHex(0n));
    expect(a0.merkleIndex).toBe(0);
    const a1 = parsed.meta.actions[1]!;
    expect(a1.isDummy).toBe(true);
    expect(a1.valueIn).toBe(0n);
    expect(a1.valueOut).toBe(0n);

    // Ext binding = Jack order over (kind=0x01, pkh32, 700,000,000, fee 0, deadline 1234).
    const expectedExt = extDataHashHexV2({
      actionKind: ACTION_KIND_UNSHIELD,
      recipientPkh32: buildRecipientPkh32(ACCOUNT_ID),
      unshieldAmountLem: amountLem,
      feeLem: 0n,
      deadlineHeight,
    });
    expect(built.extDataHashHex).toBe(expectedExt);
    expect(computeExtDataHashV2({
      actionKind: ACTION_KIND_UNSHIELD,
      recipientPkh32: buildRecipientPkh32(ACCOUNT_ID),
      unshieldAmountLem: amountLem,
      feeLem: 0n,
      deadlineHeight,
    })).toBe(leHexToFrCanonical(expectedExt));

    // Nullifier + change note (v2, rho = nf, cm = Poseidon1(Cm,[change,self,nf,rcm])).
    const nkFr = leHexToFrCanonical(id.nkHex)!;
    const rhoFr = leHexToFrCanonical(note.rho_hex)!;
    const nf = hashNf(nkFr, rhoFr, 0n);
    expect(built.nullifierHex).toBe(frToLeHex(nf));
    expect(built.changeNote.value_lem).toBe('300000000');
    expect(built.changeNote.note_version).toBe(2);
    expect(built.changeNote.status).toBe('pending');
    expect(built.changeNote.owner_pk_hex).toBe(id.ownerPkHex);
    expect(built.changeNote.rho_hex).toBe(frToLeHex(nf));
    const ownerFr = leHexToFrCanonical(id.ownerPkHex)!;
    expect(built.changeNote.cm_hex).toBe(
      frToLeHex(hashCm(300_000_000n, ownerFr, nf, leHexToFrCanonical(built.changeNote.rcm_hex)!)),
    );
    expect(built.changeLem).toBe(300_000_000n);
  });

  it('refuses a v1 Legacy note for Unshield (calm guard) and refuses unknown owner_pk / oversized amount', async () => {
    const id = await makeWalletIdentity();
    const legacy = makeConfirmedNote({ ownerPkHex: id.ownerPkHex, valueLem: 1_000_000_000n });
    expect(legacy.note.note_version).toBeUndefined();
    expect(() =>
      buildUnshieldWitnessV2({
        note: legacy.note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: [],
        leavesHex: legacy.leavesHex,
        expectedRootHex: legacy.rootHex,
        recipientAccountId: ACCOUNT_ID,
        amountLem: 100_000_000n,
        deadlineHeight: 0n,
      }),
    ).toThrow(/v2 note/);

    const v2 = makeConfirmedNote({ ownerPkHex: id.ownerPkHex, valueLem: 1_000_000_000n, noteVersion: 2 });
    // Unknown owner_pk (not static, not in otAddresses)
    const alienOwner = frToLeHex(hashIvk(12345n, 9n));
    const alien = makeConfirmedNote({ ownerPkHex: alienOwner, valueLem: 1_000_000_000n, noteVersion: 2 });
    expect(() =>
      buildUnshieldWitnessV2({
        note: alien.note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: [],
        leavesHex: alien.leavesHex,
        expectedRootHex: alien.rootHex,
        recipientAccountId: ACCOUNT_ID,
        amountLem: 100_000_000n,
        deadlineHeight: 0n,
      }),
    ).toThrow(/not derived from this wallet/);

    // amount ≥ note value ⇒ refused (change must stay >= 1)
    expect(() =>
      buildUnshieldWitnessV2({
        note: v2.note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: [],
        leavesHex: v2.leavesHex,
        expectedRootHex: v2.rootHex,
        recipientAccountId: ACCOUNT_ID,
        amountLem: 1_000_000_000n,
        deadlineHeight: 0n,
      }),
    ).toThrow(/less than the note value/);

    // Wrong Merkle root ⇒ fail closed E-1109
    expect(() =>
      buildUnshieldWitnessV2({
        note: v2.note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: [],
        leavesHex: v2.leavesHex,
        expectedRootHex: frToLeHex(999n),
        recipientAccountId: ACCOUNT_ID,
        amountLem: 100_000_000n,
        deadlineHeight: 0n,
      }),
    ).toThrow(/Merkle root/);
  });

  it('spends a one-time (diversified) note with is_static = 0 and d_fr = int_le(d_i)', async () => {
    const id = await makeWalletIdentity();
    const pkDHex = diversifiedPkHex(id.nkHex, D_HEX);
    const ot: OneTimeAddressRecord = {
      index: 0,
      d_hex: D_HEX,
      owner_pk_hex: pkDHex,
      status: 'used',
      created_at: 1,
    };
    const { note, leavesHex, rootHex } = makeConfirmedNote({
      ownerPkHex: pkDHex,
      valueLem: 1_000_000_000n,
      noteVersion: 2,
      addressKind: 'one_time',
      addressIndex: 0,
    });
    const built = buildUnshieldWitnessV2({
      note,
      nkHex: id.nkHex,
      staticOwnerPkHex: id.ownerPkHex,
      otAddresses: [ot], // used address still spendable
      leavesHex,
      expectedRootHex: rootHex,
      recipientAccountId: ACCOUNT_ID,
      amountLem: 500_000_000n,
      deadlineHeight: 0n,
    });
    const parsed = parseLecw2K2(built.witness);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const a0 = parsed.meta.actions[0]!;
    expect(a0.isStatic).toBe(false);
    expect(a0.isDummy).toBe(false);
    expect(a0.dHex).toBe(diversifierToFrHex(D_HEX));
    expect(a0.ownerPkInHex).toBe(pkDHex);
    expect(a0.valueOut).toBe(500_000_000n); // change to static self key
    expect(a0.ownerPkOutHex).toBe(id.ownerPkHex);
    // resolveNoteSpendBranch: static vs OT vs unknown
    expect(resolveNoteSpendBranch({ owner_pk_hex: id.ownerPkHex }, id.ownerPkHex, [ot])).toMatchObject({ isStatic: true });
    expect(resolveNoteSpendBranch({ owner_pk_hex: pkDHex }, id.ownerPkHex, [ot])).toMatchObject({
      isStatic: false,
      dFrHex: diversifierToFrHex(D_HEX),
      addressIndex: 0,
    });
    expect(() => resolveNoteSpendBranch({ owner_pk_hex: 'ab'.repeat(32) }, id.ownerPkHex, [ot])).toThrow(/v2 ownership/);
  });
});

describe('Phase 9B Wave 2C — buildSelfTransferWitnessV2 (v1 Legacy → v2 Upgrade, null exit z→z)', () => {
  it('spends a v1 Legacy static note and outputs a full-value v2 note to self (null exit tuple)', async () => {
    const id = await makeWalletIdentity();
    const { note, leavesHex, rootHex } = makeConfirmedNote({ ownerPkHex: id.ownerPkHex, valueLem: 1_000_000_000n });
    const built = buildSelfTransferWitnessV2({
      note,
      nkHex: id.nkHex,
      staticOwnerPkHex: id.ownerPkHex,
      otAddresses: [],
      leavesHex,
      expectedRootHex: rootHex,
      nowSec: 1_800_000_000,
    });
    const parsed = parseLecw2K2(built.witness);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.meta.unshieldAmountLem).toBe(0n);
    expect(parsed.meta.recipientPkh32Hex).toBe('00'.repeat(32));
    expect(parsed.meta.deadlineHeight).toBe(0n);
    expect(parsed.meta.actionKind).toBe(ACTION_KIND_SHIELDED_TRANSFER);
    const a0 = parsed.meta.actions[0]!;
    expect(a0.isStatic).toBe(true); // branch A static input is valid in v2
    expect(a0.valueIn).toBe(1_000_000_000n);
    expect(a0.valueOut).toBe(1_000_000_000n);
    expect(parsed.meta.actions[1]!.isDummy).toBe(true);
    // Null-exit ext_data_hash (blueprint §3.10 z→z vector).
    expect(built.extDataHashHex).toBe(extDataHashHexV2({
      actionKind: ACTION_KIND_SHIELDED_TRANSFER,
      recipientPkh32: new Uint8Array(32),
      unshieldAmountLem: 0n,
      feeLem: 0n,
      deadlineHeight: 0n,
    }));
    expect(built.extDataHashHex).toBe('fb7becc01088aa7bf7c24dc8b126511bf7b0993fd6d80e273975439047b6b91f');
    // Output note is v2 + full value, rho = nf, owner = static self.
    expect(built.outputNote.note_version).toBe(2);
    expect(built.outputNote.value_lem).toBe('1000000000');
    expect(built.outputNote.owner_pk_hex).toBe(id.ownerPkHex);
    expect(built.outputNote.rho_hex).toBe(built.nullifierHex);
    expect(built.outputNote.status).toBe('pending');
    expect(built.valueLem).toBe(1_000_000_000n);
  });
});

describe('Phase 9B Wave 2C — sync helper keeps confirmed notes spendable (used/retired OT notes included)', () => {
  it('confirms a pending note whose cm appears in leaves and keeps spendable sum', () => {
    const cm = 'ab'.repeat(32);
    const notes: ShieldedNoteRecord[] = [
      {
        cm_hex: cm,
        value_lem: '1000000000',
        rho_hex: '01' + '00'.repeat(31),
        rcm_hex: '02' + '00'.repeat(31),
        owner_pk_hex: '03'.repeat(32),
        leaf_index: null,
        height: null,
        status: 'pending',
        note_version: 2,
        address_kind: 'one_time',
        address_index: 0,
      },
    ];
    const res = syncShieldedNotesWithLeaves(notes, [{ leaf_index: 0, cm_hex: cm, height: 12, source: 'transfer' }], null);
    expect(res.matched).toBe(1);
    expect(res.notes[0]!.status).toBe('confirmed');
    expect(res.notes[0]!.note_version).toBe(2);
    expect(shieldedSpendableLem(res.notes)).toBe(1_000_000_000n);
  });
});

// ───────────────────────────── prover protocol v2 ─────────────────────────────

class FakeWorker implements ProverWorkerLike {
  posted: Array<{ msg: Record<string, unknown>; transfer?: Transferable[] }> = [];
  terminated = 0;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: ErrorEvent) => void) | null = null;
  postMessage(message: unknown, transfer?: Transferable[]): void {
    this.posted.push({ msg: message as Record<string, unknown>, transfer });
  }
  terminate(): void {
    this.terminated += 1;
  }
  emit(data: unknown): void {
    this.onmessage?.({ data } as MessageEvent);
  }
}

describe('Phase 9B Wave 2C — prover protocol v2 pins + version-2 worker request', () => {
  it('locks the v2 pins and sizes (pk2_v2 7,688,976 B 205fa4b3…, 2,667 B LECW2 → 484 B LECS2)', () => {
    expect(PK2_V2_SHA256_PIN).toBe('205fa4b3ce2272b5e8f3aa0fbdbce7574fb5ce1ad0fde7be2803441b3b36a457');
    expect(PK2_V2_UNCOMPRESSED_SHA256_PIN).toBe('aba98ca24675b618b849484f774f599a06f972f4a2c4b48eb5ba694c92904e6e');
    expect(VK2_V2_SHA256_PIN).toBe('0e246ab99253f8ee3a744965a3aba9e3b1fad00fef994dd307b539e1121ef6d4');
    expect(PK2_V2_COMPRESSED_BYTES).toBe(7_688_976);
    expect(LECW2_K2_BYTES).toBe(2667);
    expect(LECS2_K2_BUNDLE_BYTES).toBe(484);
    // Worker source references the v2 pk URL + v2 exports and produces 484 B bundles.
    const workerSrc = readFileSync(resolve(process.cwd(), 'apps/wallet-pwa/src/prover.worker.ts'), 'utf8');
    expect(workerSrc).toContain('PROVER_PK_V2_URL');
    expect(workerSrc).toContain('prove_shielded_bundle_lecs2');
    expect(workerSrc).toContain('prover_init_pk_v2');
    expect(workerSrc).toContain('PK2_V2_CACHE_NAME');
    expect(workerSrc).toContain("const LECW2_MAGIC = 'LECW2'");
  });

  it('posts a version-2 request for a LECW2 witness and resolves a 484 B LECS2 bundle; stage is submitting_lecs2', async () => {
    const worker = new FakeWorker();
    const client = new ShieldedProverClient({ workerFactory: () => worker });
    const witness = new Uint8Array(LECW2_K2_BYTES);
    witness.set(new TextEncoder().encode('LECW2'), 0);
    witness[5] = 1;
    witness[6] = 2;
    const stages: string[] = [];
    const promise = proveAndSubmitShielded<{ ok: boolean }>({
      client,
      witness,
      version: 2,
      submit: async (bundle) => {
        expect(bundle.length).toBe(484);
        expect(new TextDecoder().decode(bundle.subarray(0, 5))).toBe('LECS2');
        return { ok: true };
      },
      onProgress: (p) => stages.push(p.stage),
    });
    const req = worker.posted[0]!.msg;
    expect(req.type).toBe('prove');
    expect(req.version).toBe(2);
    expect(new Uint8Array(req.witness as ArrayBuffer).length).toBe(2667);
    const id = req.id as number;
    worker.emit({ id, type: 'stage', stage: 'downloading_pk', elapsedMs: 10 });
    worker.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 20 });
    const bundle = new Uint8Array(LECS2_K2_BUNDLE_BYTES);
    bundle.set(new TextEncoder().encode('LECS2'), 0);
    bundle[5] = 1;
    bundle[6] = 2;
    worker.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 7000 });
    const res = await promise;
    expect(res.response.ok).toBe(true);
    expect(worker.terminated).toBe(1);
    expect(stages).toContain('submitting_lecs2');
    expect(stages).not.toContain('submitting_lecs1');
  });

  it('defaults to version 1 for a v1 witness request (existing path unchanged)', async () => {
    const worker = new FakeWorker();
    const client = new ShieldedProverClient({ workerFactory: () => worker });
    const witness = new Uint8Array(2555);
    witness.set(new TextEncoder().encode('LECW1'), 0);
    const promise = client.prove(witness, () => {});
    const req = worker.posted[0]!.msg;
    expect(req.version).toBe(1);
    const id = req.id as number;
    const bundle = new Uint8Array(404);
    worker.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 10 });
    const out = await promise;
    expect(out.length).toBe(404);
  });
});
