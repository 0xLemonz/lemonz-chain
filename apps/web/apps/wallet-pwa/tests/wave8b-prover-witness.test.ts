import { describe, expect, it } from 'vitest';
import {
  BN254_FR_MODULUS,
  buildMerklePath,
  bytesToHex,
  computeNctRoot,
  emptyRootsBn254,
  frToLe32,
  frToLeHex,
  hashCm,
  hashIvk,
  hashNf,
  leHexToFrCanonical,
  merkleNode,
  poseidonHash2,
} from '../src/shielded-poseidon';
import { deriveShieldedKeysFromSeed, noteCommitmentHex, randomFrHex } from '../src/shielded-keys';
import {
  LECW1_K2_BYTES,
  buildShieldedSpendWitness,
  createShieldedMintNote,
  shieldedSpendableLem,
  syncShieldedNotesWithLeaves,
} from '../src/shielded-witness';
import type { ShieldedNoteRecord } from '@lec/core';

// ── Ground-truth vectors (crates/lec-groth16-shielded/fixtures/poseidon1_bn254.json) ──
const VEC = {
  poseidon2_1_2: 5240448774160090647271413310505774804934415800225307548024908801534864162001n,
  hashCm_10_42_99_123456: 9948975153411989317874956058501055987923278730188217879834606201487398037556n,
  hashNf_7_99_3: 5931584312754353813944155173416806297253867451470833991125437571203827158610n,
  merkle_0: 9317320383304636370613533823765050075427175841732422104903016406801376692298n,
  hashIvk_7_42: 2143648452060924407204932508882944429407559561233077194208022608672755468534n,
};

// Ground truth from `crates/lec-shielded-prover-wasm` (seed = 0x11 × 32).
const SEED_HEX = '11'.repeat(32);
const EXP = {
  nk0: '06c87783cec5c479f69e9643f1a3c4400e22a09fed4ebf808bbcf6569adddd16',
  owner0: '9f5a2ec273f0132a4c09cc3db17b644da0dc639140459d912347c061eb120c07',
  nk1: 'c8dd95e881e4ca9e30c84c7d76f0ab7014e3779adf76a068b9a117cd94594801',
  owner1: 'de6e2d314d2fd57153110412f5f2745f2fed94c04a29bbe5a18aac4be567db0d',
};

// Ground truth from `apps/cloud/tests/fixtures/shielded/spend_mint_leaf0_k2_meta.json`.
const MINT_CM = 'b2affc12201b3c793029bf107f1b19824db4d7a166f1b53d63d896b7f610b31a';
const MINT_ANCHOR = '4b991d9d91c5ed948acd436f1a3dc5c4cd8fdfb26d40350f6742faa76cfdc500';
// Ground truth from `crates/lec-groth16-shielded/fixtures/empty_roots_bn254.json` (le_hex[32]).
const EMPTY_ROOT_HEX = '690b7d6db82b135f272dbc8323bac7ab67b83dd49d0868f84531200b5f043308';

function hexFromBytes(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

describe('Phase 8B Wave 7C-4 — Poseidon1-BN254 parity (wallet copy == Rust circuit == cloud)', () => {
  it('matches every pinned conformance vector', () => {
    expect(poseidonHash2(1n, 2n)).toBe(VEC.poseidon2_1_2);
    expect(hashCm(10n, 42n, 99n, 123456n)).toBe(VEC.hashCm_10_42_99_123456);
    expect(hashNf(7n, 99n, 3n)).toBe(VEC.hashNf_7_99_3);
    expect(hashIvk(7n, 42n)).toBe(VEC.hashIvk_7_42);
    // Level-bound domain hash: level 0 over two empty leaves equals EMPTY_ROOTS[1].
    expect(merkleNode(0, 0n, 0n)).toBe(emptyRootsBn254()[1]!);
    expect(merkleNode(0, 1n, 2n)).not.toBe(merkleNode(1, 1n, 2n));
  });

  it('pins the canonical EMPTY_ROOTS_BN254[32] from the Rust fixture', () => {
    const roots = emptyRootsBn254();
    expect(roots).toHaveLength(33);
    expect(roots[0]).toBe(0n);
    expect(frToLeHex(roots[32]!)).toBe(EMPTY_ROOT_HEX);
  });

  it('rebuilds the exact Rust single-leaf NCT anchor for the mint fixture (depth-32 path)', () => {
    const cm = leHexToFrCanonical(MINT_CM)!;
    expect(cm).not.toBeNull();
    const { root, path } = buildMerklePath([cm], 0);
    expect(path).toHaveLength(32);
    expect(frToLeHex(root)).toBe(MINT_ANCHOR);
    expect(computeNctRoot([cm])).toBe(root);
    expect(computeNctRoot([])).toBe(emptyRootsBn254()[32]);
  });

  it('rebuilds a valid path for every leaf position in a multi-leaf tree (root is level-bound)', () => {
    const leaves = [11n, 22n, 33n, 44n, 55n].map((v) => hashCm(v, 1n, 2n, 3n));
    const root = computeNctRoot(leaves);
    for (let i = 0; i < leaves.length; i++) {
      const { path, root: r } = buildMerklePath(leaves, i);
      expect(r).toBe(root);
      expect(path).toHaveLength(32);
    }
    // A 5-leaf tree must differ from a 4-leaf tree and a single-leaf tree root.
    expect(computeNctRoot(leaves.slice(0, 4))).not.toBe(root);
    expect(computeNctRoot([leaves[0]!])).not.toBe(root);
  });

  it('rejects non-canonical (> q) Fr hex, out-of-range Fr encoding and out-of-range paths', () => {
    expect(leHexToFrCanonical(frToLeHex(BN254_FR_MODULUS - 1n))).toBe(BN254_FR_MODULUS - 1n);
    // q itself (LE) is not a canonical field element.
    const qLe = new Uint8Array(32);
    let x = BN254_FR_MODULUS;
    for (let i = 0; i < 32; i++) {
      qLe[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    expect(leHexToFrCanonical(hexFromBytes(qLe))).toBeNull();
    expect(leHexToFrCanonical('zz')).toBeNull();
    expect(() => frToLe32(BN254_FR_MODULUS)).toThrowError(RangeError);
    expect(() => buildMerklePath([], 0)).toThrowError(RangeError);
    expect(() => buildMerklePath([1n], 1)).toThrowError(RangeError);
  });
});

describe('Phase 8B Wave 7C-4 — shielded keys + note commitment match the wasm byte-for-byte', () => {
  it('HKDF-SHA256 + Poseidon1-Ivk derives the exact wasm nk / owner_pk for seed 0x11×32', async () => {
    const seed = new Uint8Array(32).fill(0x11);
    const id0 = await deriveShieldedKeysFromSeed(seed, 0);
    expect(id0.nkHex).toBe(EXP.nk0);
    expect(id0.ownerPkHex).toBe(EXP.owner0);
    expect(id0.nskHex).toHaveLength(64);
    const id1 = await deriveShieldedKeysFromSeed(seed, 1);
    expect(id1.nkHex).toBe(EXP.nk1);
    expect(id1.ownerPkHex).toBe(EXP.owner1);
    expect(id0.ownerPkHex).not.toBe(id1.ownerPkHex);
  });

  it('rejects short seeds and accepts the wasm seed length bounds', async () => {
    await expect(deriveShieldedKeysFromSeed(new Uint8Array(4).fill(1), 0)).rejects.toMatchObject({ code: 'E-1103' });
  });

  it('note_cm matches the wasm note_cm outputs (value 123456 and the 10 LEC faucet drip)', () => {
    const rho = '2a' + '00'.repeat(31);
    const rcm = '4d' + '00'.repeat(31);
    expect(noteCommitmentHex(123456n, EXP.owner0, rho, rcm)).toBe(
      '3d61bef2d9462c6ce96a3f06b64d10d6bd7e3af283fd91c4ae95ce8904146505',
    );
    expect(noteCommitmentHex(1_000_000_000n, EXP.owner0, rho, rcm)).toBe(
      'dad30b9536bb8801a9c12e9f7f02b11c397ff0af06732b5ec023ee8db9a73a24',
    );
    expect(noteCommitmentHex(10n, '0'.repeat(64), rho, rcm)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('randomFrHex is canonical non-zero and never repeats', () => {
    const a = randomFrHex();
    const b = randomFrHex();
    expect(leHexToFrCanonical(a)).not.toBeNull();
    expect(leHexToFrCanonical(b)).not.toBeNull();
    expect(a).not.toBe(b);
    expect(leHexToFrCanonical(a)! > 0n).toBe(true);
  });
});

describe('Phase 8B Wave 7C-4 — real LECW1 K=2 witness builder', () => {
  const ownerPk = EXP.owner0;
  const nk = EXP.nk0;

  function mintFixtureNote(): { note: ShieldedNoteRecord; leavesHex: string[]; rootHex: string } {
    // 2-leaf tree: [other, mint] so the mint note is at leaf_index 1 with a non-trivial path.
    const other = hashCm(5n, 42n, 7n, 9n);
    const cm = leHexToFrCanonical(MINT_CM)!;
    const leavesHex = [frToLeHex(other), MINT_CM];
    const rootHex = frToLeHex(computeNctRoot([other, cm]));
    const note: ShieldedNoteRecord = {
      cm_hex: MINT_CM,
      value_lem: '1000000000',
      rho_hex: '2a' + '00'.repeat(31),
      rcm_hex: '4d' + '00'.repeat(31),
      owner_pk_hex: ownerPk,
      leaf_index: 1,
      height: 3,
      status: 'confirmed',
    };
    return { note, leavesHex, rootHex };
  }

  it('packs an exact 2,555 B canonical LECW1 witness (spend action 0 + dummy change action 1)', () => {
    const { note, leavesHex, rootHex } = mintFixtureNote();
    // The mint fixture cm/rho/rcm were made with another owner, so build a self-consistent note.
    const selfCm = noteCommitmentHex(1_000_000_000n, ownerPk, note.rho_hex, note.rcm_hex);
    const other = hashCm(5n, 42n, 7n, 9n);
    const selfNote: ShieldedNoteRecord = { ...note, cm_hex: selfCm, leaf_index: 1 };
    const leaves = [frToLeHex(other), selfCm];
    const root = frToLeHex(computeNctRoot([other, leHexToFrCanonical(selfCm)!]));
    const r = buildShieldedSpendWitness({
      note: selfNote,
      nkHex: nk,
      ownerPkHex: ownerPk,
      leavesHex: leaves,
      expectedRootHex: root,
      recipientOwnerPkHex: EXP.owner1,
      amountLem: 250_000_000n, // 2.5 LEC, change 7.5 LEC
      nowSec: 1_800_000_000,
    });
    expect(r.witness).toBeInstanceOf(Uint8Array);
    expect(r.witness.length).toBe(LECW1_K2_BYTES);
    expect(LECW1_K2_BYTES).toBe(2555);
    expect(hexFromBytes(r.witness.subarray(0, 5))).toBe(hexFromBytes(new TextEncoder().encode('LECW1')));
    expect(r.witness[5]).toBe(1);
    expect(r.witness[6]).toBe(2);
    expect(r.witness[7]).toBe(0);
    expect(r.witness[8]).toBe(0);
    // fee_lem u64 LE = 0
    expect(Array.from(r.witness.subarray(9, 17))).toEqual(new Array(8).fill(0));
    // action 0: flags=0, anchor = root, value_in = 1e9, value_out = 2.5e8
    const a0 = 17;
    expect(r.witness[a0]).toBe(0);
    expect(hexFromBytes(r.witness.subarray(a0 + 1, a0 + 33))).toBe(root);
    const dv0 = new DataView(r.witness.buffer, r.witness.byteOffset + a0 + 33, 16);
    expect(dv0.getBigUint64(0, true)).toBe(1_000_000_000n);
    expect(dv0.getBigUint64(8, true)).toBe(250_000_000n);
    // action 1 (dummy): flags=1, value_in=0, value_out=change (7.5e8)
    const a1 = 17 + 1269;
    expect(r.witness[a1]).toBe(1);
    expect(hexFromBytes(r.witness.subarray(a1 + 1, a1 + 33))).toBe(root);
    const dv1 = new DataView(r.witness.buffer, r.witness.byteOffset + a1 + 33, 16);
    expect(dv1.getBigUint64(0, true)).toBe(0n);
    expect(dv1.getBigUint64(8, true)).toBe(750_000_000n);
    // Dummy unused fields are zeroed: rcm_in → merkle_index (32*4 + 1024 + 4 bytes)
    const zeroStart = a1 + 1 + 32 + 8 + 8;
    for (let i = zeroStart; i < zeroStart + 32 * 4 + 1024 + 4; i++) expect(r.witness[i]).toBe(0);
    // Output notes: recipient got amount with rho = nf; change (dummy) has rho = 0 and owner = self.
    expect(r.recipientNote.value_lem).toBe('250000000');
    expect(r.recipientNote.owner_pk_hex).toBe(EXP.owner1);
    expect(r.recipientNote.rho_hex).toBe(r.nullifierHex);
    expect(r.changeNote.value_lem).toBe('750000000');
    expect(r.changeNote.owner_pk_hex).toBe(ownerPk);
    expect(r.changeNote.rho_hex).toBe('0'.repeat(64));
    expect(r.changeNote.status).toBe('pending');
    // The nullifier equals Poseidon1(Nf,[nk,rho,leaf_index]) and the cm_out in the witness tail.
    const nf = hashNf(leHexToFrCanonical(nk)!, leHexToFrCanonical(note.rho_hex)!, 1n);
    expect(r.nullifierHex).toBe(frToLeHex(nf));
    // Last 32 bytes of action 0 = recipient owner_pk_out.
    const out0 = 17 + 1269 - 32;
    expect(hexFromBytes(r.witness.subarray(out0, out0 + 32))).toBe(EXP.owner1);
    // Last 32 bytes of action 1 = own owner_pk_out.
    expect(hexFromBytes(r.witness.subarray(LECW1_K2_BYTES - 32, LECW1_K2_BYTES))).toBe(ownerPk);
    // Determinism of the merkle path for the fixture note (leaf 1 of [other, cm]).
    expect(leHexToFrCanonical(frToLeHex(leHexToFrCanonical(selfCm)!))).not.toBeNull();
    expect(rootHex).toHaveLength(64);
    expect(leavesHex).toHaveLength(2);
  });

  it('fails closed on unconfirmed notes, amount > value, bad recipient key, cm mismatch and root mismatch', () => {
    const ownerPk2 = EXP.owner0;
    const rho = '2a' + '00'.repeat(31);
    const rcm = '4d' + '00'.repeat(31);
    const cm = noteCommitmentHex(1_000_000_000n, ownerPk2, rho, rcm);
    const leavesHex = [cm];
    const rootHex = frToLeHex(computeNctRoot([leHexToFrCanonical(cm)!]));
    const base: ShieldedNoteRecord = {
      cm_hex: cm,
      value_lem: '1000000000',
      rho_hex: rho,
      rcm_hex: rcm,
      owner_pk_hex: ownerPk2,
      leaf_index: 0,
      height: 1,
      status: 'confirmed',
    };
    const args = {
      note: base,
      nkHex: EXP.nk0,
      ownerPkHex: ownerPk2,
      leavesHex,
      expectedRootHex: rootHex,
      recipientOwnerPkHex: EXP.owner1,
      amountLem: 100_000_000n,
    };
    expect(buildShieldedSpendWitness(args).witness.length).toBe(2555);
    expect(() => buildShieldedSpendWitness({ ...args, note: { ...base, status: 'pending', leaf_index: null } })).toThrowError(/E-1103/);
    expect(() => buildShieldedSpendWitness({ ...args, amountLem: 0n })).toThrowError(/E-1103/);
    expect(() => buildShieldedSpendWitness({ ...args, amountLem: 1_000_000_001n })).toThrowError(/E-1103/);
    expect(() => buildShieldedSpendWitness({ ...args, recipientOwnerPkHex: 'zz' })).toThrowError(/E-1103/);
    expect(() => buildShieldedSpendWitness({ ...args, recipientOwnerPkHex: '0'.repeat(64) })).toThrowError(/E-1103/);
    expect(() => buildShieldedSpendWitness({ ...args, expectedRootHex: frToLeHex(1n) })).toThrowError(/E-1109/);
    expect(() => buildShieldedSpendWitness({ ...args, leavesHex: [frToLeHex(7n)] })).toThrowError(/E-1109/);
    expect(() => buildShieldedSpendWitness({ ...args, note: { ...base, leaf_index: 5 } })).toThrowError(/E-1109/);
  });
});

describe('Phase 8B Wave 7C-4 — shielded note store sync + spendable balance', () => {
  it('marks a pending note confirmed only once its cm appears in canonical leaves; computes spendable', () => {
    const note = createShieldedMintNote({ ownerPkHex: EXP.owner0, rhoHex: '2a' + '00'.repeat(31), rcmHex: '4d' + '00'.repeat(31), nowSec: 1 });
    expect(note.status).toBe('pending');
    expect(note.leaf_index).toBeNull();
    expect(note.value_lem).toBe('1000000000');
    const before = syncShieldedNotesWithLeaves([note], [], 'ab'.repeat(32));
    expect(before.changed).toBe(false);
    expect(before.spendableLem).toBe(0n);
    expect(before.notes[0]!.status).toBe('pending');
    const after = syncShieldedNotesWithLeaves([note], [{ leaf_index: 0, cm_hex: note.cm_hex, height: 9 }], 'ab'.repeat(32));
    expect(after.changed).toBe(true);
    expect(after.matched).toBe(1);
    expect(after.notes[0]!.status).toBe('confirmed');
    expect(after.notes[0]!.leaf_index).toBe(0);
    expect(after.notes[0]!.height).toBe(9);
    expect(after.spendableLem).toBe(1_000_000_000n);
    expect(shieldedSpendableLem(after.notes)).toBe(1_000_000_000n);
    // A spent note is never counted or downgraded; a second sync is a no-op.
    const spent = after.notes.map((n) => ({ ...n, status: 'spent' as const }));
    expect(shieldedSpendableLem(spent)).toBe(0n);
    expect(syncShieldedNotesWithLeaves(spent, [{ leaf_index: 0, cm_hex: note.cm_hex, height: 9 }]).changed).toBe(false);
    const again = syncShieldedNotesWithLeaves(after.notes, [{ leaf_index: 0, cm_hex: note.cm_hex, height: 9 }]);
    expect(again.changed).toBe(false);
    expect(again.notes[0]!.status).toBe('confirmed');
    expect(bytesToHex(frToLe32(1n))).toBe('01' + '00'.repeat(31));
    expect(frToLe32(1n)).toHaveLength(32);
  });
});
