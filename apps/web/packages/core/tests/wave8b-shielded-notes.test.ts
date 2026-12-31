import { describe, expect, it } from 'vitest';
import {
  encodeWalletVaultBodyHex,
  parseWalletVaultBodyHex,
  sanitizeShieldedNoteRecord,
  type ShieldedNoteRecord,
} from '../src/vault-store';

const HEX = 'ab'.repeat(32);

const note: ShieldedNoteRecord = {
  cm_hex: HEX,
  value_lem: '1000000000',
  rho_hex: '01' + '00'.repeat(31),
  rcm_hex: '02' + '00'.repeat(31),
  owner_pk_hex: '03' + '00'.repeat(31),
  leaf_index: null,
  height: null,
  status: 'pending',
};

describe('Phase 8B Wave 7C-4 — WalletVaultBody shielded notes live inside the encrypted vault body', () => {
  it('round-trips shielded notes through encodeWalletVaultBodyHex → parseWalletVaultBodyHex', () => {
    const hex = encodeWalletVaultBodyHex({
      v: 2,
      network: 0x54,
      history: ['zut1x'],
      phrase: 'word '.repeat(23) + 'word',
      addressCount: 1,
      shieldedNotes: [note, { ...note, cm_hex: 'cd'.repeat(32), status: 'confirmed', leaf_index: 4, height: 9 }],
    });
    const body = parseWalletVaultBodyHex(hex);
    expect(body).not.toBeNull();
    expect(body!.shieldedNotes).toHaveLength(2);
    expect(body!.shieldedNotes![0]).toEqual(note);
    expect(body!.shieldedNotes![1]).toMatchObject({ status: 'confirmed', leaf_index: 4, height: 9 });
    expect(body!.phrase).toContain('word');
  });

  it('defaults shieldedNotes to [] for older vault bodies (no field) and drops malformed notes', () => {
    // Legacy body JSON without shieldedNotes.
    const legacyJson = JSON.stringify({ v: 2, network: 0x54, history: [], phrase: 'hello phrase', addressCount: 1 });
    const legacyHex = Array.from(new TextEncoder().encode(legacyJson), (b) => b.toString(16).padStart(2, '0')).join('');
    const legacy = parseWalletVaultBodyHex(legacyHex);
    expect(legacy).not.toBeNull();
    expect(legacy!.shieldedNotes).toEqual([]);

    const malformedJson = JSON.stringify({
      v: 2,
      network: 0x54,
      history: [],
      phrase: 'hello phrase',
      addressCount: 1,
      shieldedNotes: [
        note,
        { ...note, cm_hex: 'zz'.repeat(32) }, // bad hex
        { ...note, status: 'weird' }, // bad status
        { ...note, value_lem: '-5' }, // bad value
        { ...note, owner_pk_hex: '00'.repeat(31) }, // short
        null,
        'string',
      ],
    });
    const badHex = Array.from(new TextEncoder().encode(malformedJson), (b) => b.toString(16).padStart(2, '0')).join('');
    const parsed = parseWalletVaultBodyHex(badHex);
    expect(parsed!.shieldedNotes).toHaveLength(1);
    expect(parsed!.shieldedNotes![0]).toEqual(note);
  });

  it('sanitizes note fields strictly and normalizes numeric value_lem', () => {
    expect(sanitizeShieldedNoteRecord({ ...note, value_lem: 1000000000 })).toMatchObject({ value_lem: '1000000000' });
    expect(sanitizeShieldedNoteRecord({ ...note, leaf_index: -1, height: 'x' })).toMatchObject({ leaf_index: null, height: null });
    expect(sanitizeShieldedNoteRecord({ ...note, nonce: '42', mint_id: 7, created_at: 123 })).toMatchObject({
      nonce: '42',
      mint_id: 7,
      created_at: 123,
    });
    expect(sanitizeShieldedNoteRecord({ ...note, nonce: 'abc' })?.nonce).toBeUndefined();
    expect(sanitizeShieldedNoteRecord(null)).toBeNull();
    expect(sanitizeShieldedNoteRecord({ ...note, cm_hex: HEX.toUpperCase() })).toBeNull();
  });
});
