import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  MemoryVaultRecordStore,
  anchorStatusNote,
  buildVaultAad,
  decryptVaultRecord,
  encodeWalletVaultBodyHex,
  encryptVaultRecord,
  initWasmFromBytes,
  loadWasm,
  normalizeRecoveryPhrase,
  parseVaultAad,
  parseVaultInfo,
  parseWalletVaultBodyHex,
  recoveryWordCount,
  validateVaultRecord,
  type EncryptedVaultRecord,
} from '@lec/core';

let wasm: Awaited<ReturnType<typeof loadWasm>>;

beforeAll(async () => {
  const bytes = readFileSync(fileURLToPath(new URL('../../../packages/core/src/wasm/pkg/lec_wasm_bg.wasm', import.meta.url)));
  wasm = await initWasmFromBytes(new Uint8Array(bytes));
});

describe('Wave 6 — 24-word BIP-39 restore normalization + checksum validation', () => {
  it('normalizes whitespace/case and validates through the WASM core', () => {
    const phrase = wasm.generate_recovery_phrase();
    expect(recoveryWordCount(phrase)).toBe(24);
    expect(wasm.validate_recovery_phrase(phrase)).toBe(true);
    const messy = `  ${phrase.toUpperCase().replace(/ /g, '\n  ')}  `;
    const normalized = normalizeRecoveryPhrase(messy);
    expect(normalized).toBe(phrase);
    expect(recoveryWordCount(normalized)).toBe(24);
    expect(wasm.validate_recovery_phrase(normalized)).toBe(true);
    expect(wasm.validate_recovery_phrase('not a valid phrase')).toBe(false);
    expect(recoveryWordCount('word1 word2 word3')).toBe(3);
    const badChecksum = normalized.split(' ').slice(0, 23).join(' ') + ' zzzzz';
    expect(wasm.validate_recovery_phrase(badChecksum)).toBe(false);
  });
});

describe('Wave 6 — P1-1 recovery wrap on backup-saved + policy completion', () => {
  it('turns the recovery chip ✓ when the phrase is saved and clears E-0702 once password + recovery exist', () => {
    const phrase = wasm.generate_recovery_phrase();
    const account = wasm.LecWallet.fromPhrase(phrase, 0, 0x54, 0);
    const bodyHex = encodeWalletVaultBodyHex({ v: 2, network: 0x54, history: [], phrase, addressCount: 1 });
    const hv = wasm.LecVault.create(BigInt(1_800_000_000), '', '', '', '', bodyHex);

    // Fresh handleCreate vault: no wraps yet ⇒ policy incomplete (E-0702).
    const initial = parseVaultInfo(hv.info_json());
    expect(initial.wraps).toEqual([]);
    expect(initial.policyOk).toBe(false);
    expect(initial.policyCode).toBe('E-0702');

    // What handleMarkBackupSaved now does ("I saved it" / backup-saved): add_recovery_wrap.
    hv.add_recovery_wrap(phrase);
    const afterSaved = parseVaultInfo(hv.info_json());
    expect(afterSaved.wraps).toContain('recovery');
    expect(afterSaved.hasRecovery).toBe(true);
    expect(afterSaved.policyOk).toBe(false);
    expect(afterSaved.policyCode).toBe('E-0702');

    // Adding the password wrap completes the multi-factor policy.
    hv.add_password_wrap('correct horse battery staple');
    const complete = parseVaultInfo(hv.info_json());
    expect(complete.wraps).toEqual(expect.arrayContaining(['password', 'recovery']));
    expect(complete.policyOk).toBe(true);
    expect(complete.policyCode).toBeNull();
    expect(complete.unlocked).toBe(true);

    // The body still restores the same account phrase + addresses.
    const decryptedHex = hv.decryptBodyHex();
    const body = parseWalletVaultBodyHex(decryptedHex);
    expect(body?.phrase).toBe(phrase);
    expect(body?.network).toBe(0x54);
    expect(wasm.LecWallet.fromPhrase(body!.phrase, 0, 0x54, 0).zu_address(0)).toBe(account.zu_address(0));
    expect(hv.toBytesHex().startsWith('4c454356')).toBe(true); // LECV magic
  });
});

describe('Wave 6 — encrypted IndexedDB vault record (Suçuk #672 / Agent #673)', () => {
  async function makeRecord(): Promise<{ record: EncryptedVaultRecord; vaultHex: string; phrase: string }> {
    const phrase = wasm.generate_recovery_phrase();
    const bodyHex = encodeWalletVaultBodyHex({ v: 2, network: 0x54, history: ['zut1hist'], phrase, addressCount: 2 });
    const hv = wasm.LecVault.create(BigInt(1_800_000_000), 'hunter2-passphrase', '', '', '', bodyHex);
    const vaultHex = hv.toBytesHex();
    const record = await encryptVaultRecord(vaultHex, 'hunter2-passphrase', 0x54, { iterations: 100_000 });
    return { record, vaultHex, phrase };
  }

  it('stores ONLY { version, salt(16B), kdf_params, nonce, ciphertext, aad } with app/schema/network AAD', async () => {
    const { record, phrase } = await makeRecord();
    expect(Object.keys(record).sort()).toEqual(['aad', 'ciphertext', 'kdf_params', 'nonce', 'salt', 'version']);
    expect(record.version).toBe(1);
    expect(record.salt).toBeInstanceOf(Uint8Array);
    expect(record.salt.length).toBe(16);
    expect(record.nonce).toBeInstanceOf(Uint8Array);
    expect(record.nonce.length).toBe(12);
    expect(record.kdf_params).toEqual({ alg: 'PBKDF2-HMAC-SHA256', iterations: 100_000 });
    expect(record.aad).toBe(buildVaultAad(0x54));
    expect(parseVaultAad(record.aad)).toEqual({ app: 'lec-wallet', schema_version: 1, network_id: 0x54 });
    expect(validateVaultRecord(record)).toBe(true);
    // Zero raw mnemonic / plaintext vault bytes in the persisted record.
    // Check the ciphertext bytes (not the JSON envelope: keys such as `nonce` or `salt`
    // legitimately contain short BIP-39 words like "once" as substrings).
    const serialized = JSON.stringify(record);
    expect(serialized).not.toContain(phrase);
    const cipherBytes = Buffer.from(record.ciphertext).toString('latin1');
    expect(cipherBytes).not.toContain(phrase);
    for (const w of phrase.split(' ').slice(0, 4)) expect(cipherBytes).not.toContain(w);
    expect(serialized.toLowerCase()).not.toContain('4c454356');
    expect(cipherBytes.toLowerCase()).not.toContain('4c454356');
    expect(validateVaultRecord({ ...record, salt: new Uint8Array(8) })).toBe(false);
    expect(validateVaultRecord({ ...record, aad: '{"app":"other","schema_version":1,"network_id":84}' })).toBe(false);
    expect(validateVaultRecord({ ...record, kdf_params: { alg: 'PBKDF2-HMAC-SHA256', iterations: 1 } })).toBe(false);
  });

  it('decrypts with the right passphrase and fails closed (E-0701) with a wrong one, never deleting the record', async () => {
    const { record, vaultHex, phrase } = await makeRecord();
    const store = new MemoryVaultRecordStore();
    await store.save(record);

    await expect(decryptVaultRecord(record, 'wrong-passphrase')).rejects.toMatchObject({ code: 'E-0701' });
    // Record is still present after a failed attempt (no auto-delete).
    const still = await store.load();
    expect(validateVaultRecord(still)).toBe(true);

    const decrypted = await decryptVaultRecord(still as EncryptedVaultRecord, 'hunter2-passphrase');
    expect(decrypted).toBe(vaultHex);
    const hv = wasm.LecVault.fromBytesHex(decrypted);
    expect(hv.is_unlocked()).toBe(false);
    hv.open_password('hunter2-passphrase');
    const body = parseWalletVaultBodyHex(hv.decryptBodyHex());
    expect(body?.phrase).toBe(phrase);
    expect(body?.history).toEqual(['zut1hist']);
    expect(body?.addressCount).toBe(2);

    // AAD tampering (network swap) fails authentication.
    const tampered = { ...record, aad: buildVaultAad(0x4c) };
    expect(validateVaultRecord(tampered)).toBe(true);
    await expect(decryptVaultRecord(tampered, 'hunter2-passphrase')).rejects.toMatchObject({ code: 'E-0701' });

    await store.clear();
    expect(await store.load()).toBeNull();
  });

  it('refuses to persist an invalid record shape', async () => {
    const store = new MemoryVaultRecordStore();
    const bad = { version: 1, salt: 'not-bytes', kdf_params: { alg: 'PBKDF2-HMAC-SHA256', iterations: 100_000 }, nonce: new Uint8Array(12), ciphertext: new Uint8Array(32), aad: buildVaultAad(0x54) };
    await expect(store.save(bad as unknown as EncryptedVaultRecord)).rejects.toMatchObject({ code: 'E-0702' });
  });
});

describe('Wave 6 — P1-3 anchor note after sync (finalized height 0)', () => {
  it('explains waiting for finality instead of "sync before spending" when finalized height is 0', () => {
    const en = anchorStatusNote({ ok: false, scanComplete: true, finalizedHeight: 0, lastHeight: 2, lang: 'en' });
    expect(en).toContain('Synced to block 2');
    expect(en).toContain('waiting for finality (finalized height 0)');
    expect(en).not.toContain('sync before spending');
    const fa = anchorStatusNote({ ok: false, scanComplete: true, finalizedHeight: 0, lastHeight: 2, lang: 'fa' });
    expect(fa).toContain('در انتظار نهایی‌شدن');
    expect(fa).not.toContain('پیش از خرج‌کردن');
    const ok = anchorStatusNote({ ok: true, anchorHeight: 7, remainingSeconds: 900, scanComplete: true, finalizedHeight: 10, lastHeight: 10, lang: 'en' });
    expect(ok).toBe('Spend-before-Sync anchor: block 7 · valid for 900 s');
    const incomplete = anchorStatusNote({ ok: false, scanComplete: false, finalizedHeight: 0, lastHeight: 1, lang: 'en' });
    expect(incomplete).toContain('E-0604');
  });
});
