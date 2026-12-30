import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { fromHex, sha256, toHex, utf8Encode } from '../src/crypto';
import { cborDecode, cborEncode } from '../src/cbor';
import {
  ArchiveConflictError,
  buildArchiveExpectation,
  normalizeHash32,
  parseStrictByteLen,
  verifyArchiveReadBack,
  verifyCheckpointLink,
  verifyEpochRpcResult,
} from '../src/archive-receipt';
import { makeTestDo } from './helpers/node-sql';

describe('crypto primitives (FIPS 180-4 SHA-256 + deterministic CBOR)', () => {
  it('sha256 matches NIST vectors and node:crypto', () => {
    expect(toHex(sha256(new Uint8Array(0)))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(toHex(sha256(utf8Encode('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
    expect(toHex(sha256(utf8Encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')))).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
    );
    // 1,000,000 'a' vector (streamed in one buffer)
    expect(toHex(sha256(new Uint8Array(1_000_000).fill(0x61)))).toBe(
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
    );
    for (const len of [1, 55, 56, 57, 63, 64, 65, 127, 128, 1000]) {
      const data = Uint8Array.from({ length: len }, (_, i) => (i * 31 + 7) & 0xff);
      const expected = createHash('sha256').update(data).digest('hex');
      expect(toHex(sha256(data))).toBe(expected);
    }
  });

  it('canonical CBOR round-trips nested meta maps and rejects malformed input', () => {
    const value = {
      a: 1,
      b: 'hello',
      c: true,
      d: null,
      e: new Uint8Array([1, 2, 3]),
      f: [1, 'two', { nested: 3 }],
      g: -5,
    };
    const enc = cborEncode(value as never);
    const dec = cborDecode(enc);
    expect(dec).toEqual(value);
    expect(cborEncode(dec)).toEqual(enc); // deterministic
    // trailing bytes
    const withTrail = new Uint8Array([...enc, 0x00]);
    expect(() => cborDecode(withTrail)).toThrow(/trailing/);
    // duplicate keys in map
    expect(() => cborDecode(Uint8Array.of(0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02))).toThrow(/duplicate/);
    // indefinite length rejected
    expect(() => cborDecode(Uint8Array.of(0x9f, 0xff))).toThrow();
  });
});

describe('P0-03 ArchiveReceipt builder + read-back verifier', () => {
  const payload = utf8Encode('canonical-block-body-bytes-v1');
  const expectation = buildArchiveExpectation('block:123', payload);
  const goodSha = toHex(sha256(payload));

  it('valid receipt round-trip', () => {
    expect(expectation.sha256).toBe(goodSha);
    expect(expectation.byte_len).toBe(payload.length);
    const receipt = verifyArchiveReadBack(
      expectation,
      { sha256: goodSha, byte_len: payload.length },
      true,
    );
    expect(receipt).toEqual({
      key: 'block:123',
      sha256: goodSha,
      byte_len: payload.length,
      inserted: true,
      verified: true,
    });
    // accepts bytes or PostgreSQL \x hex formats from the read-back
    expect(
      verifyArchiveReadBack(expectation, { sha256: fromHex(goodSha), byte_len: String(payload.length) }, true)
        .verified,
    ).toBe(true);
    expect(
      verifyArchiveReadBack(expectation, { sha256: `\\x${goodSha}`, byte_len: payload.length }, true).verified,
    ).toBe(true);
  });

  it('tampered sha256 ⇒ ARCHIVE_CONFLICT (E-1113, fail-closed)', () => {
    const tampered = (goodSha[0] === '0' ? '1' : '0') + goodSha.slice(1);
    let caught: unknown;
    try {
      verifyArchiveReadBack(expectation, { sha256: tampered, byte_len: payload.length }, true);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(ArchiveConflictError);
    const err = caught as ArchiveConflictError;
    expect(err.lecCode).toBe('E-1113');
    expect(err.httpStatus).toBe(500);
    expect(err.existingSha256).toBe(tampered);
    expect(err.message).toContain('ARCHIVE_CONFLICT');
  });

  it('truncated read-back (1 byte short) fails closed', () => {
    const truncated = payload.slice(0, -1);
    const truncatedSha = toHex(sha256(truncated));
    expect(() =>
      verifyArchiveReadBack(expectation, { sha256: truncatedSha, byte_len: truncated.length }, true),
    ).toThrow(ArchiveConflictError);
    // Same sha but wrong byte_len also fails closed.
    expect(() =>
      verifyArchiveReadBack(expectation, { sha256: goodSha, byte_len: payload.length - 1 }, true),
    ).toThrow(/byte_len mismatch/);
  });

  it('missing read-back row or malformed digest fails closed', () => {
    expect(() => verifyArchiveReadBack(expectation, null, true)).toThrow(ArchiveConflictError);
    expect(() => verifyArchiveReadBack(expectation, undefined, true)).toThrow(ArchiveConflictError);
    expect(() => verifyArchiveReadBack(expectation, { sha256: 'zz', byte_len: payload.length }, true)).toThrow(
      ArchiveConflictError,
    );
    expect(() =>
      verifyArchiveReadBack({ key: 'k', sha256: 'not-a-hash', byte_len: 1 }, { sha256: goodSha, byte_len: 1 }, true),
    ).toThrow(ArchiveConflictError);
  });

  it('duplicate same-hash idempotent accept (inserted=false, verified=true)', () => {
    const receipt = verifyArchiveReadBack(expectation, { sha256: goodSha, byte_len: payload.length }, false);
    expect(receipt.inserted).toBe(false);
    expect(receipt.verified).toBe(true);
    expect(receipt.sha256).toBe(goodSha);
  });

  it('prev_checkpoint_hash mismatch is rejected; matching link accepted', () => {
    const prev = toHex(sha256(utf8Encode('epoch-6-checkpoint')));
    const exp = buildArchiveExpectation('checkpoint:7', payload, prev);
    expect(
      verifyArchiveReadBack(exp, { sha256: goodSha, byte_len: payload.length, prev_checkpoint_hash: prev }, true)
        .verified,
    ).toBe(true);
    // different predecessor ⇒ reject
    const otherPrev = toHex(sha256(utf8Encode('epoch-5-checkpoint')));
    expect(() =>
      verifyArchiveReadBack(exp, { sha256: goodSha, byte_len: payload.length, prev_checkpoint_hash: otherPrev }, true),
    ).toThrow(/PREV_CHECKPOINT_HASH_MISMATCH/);
    // genesis (null) link accepted only against null
    expect(() => verifyCheckpointLink(null, null)).not.toThrow();
    expect(() => verifyCheckpointLink(null, prev)).toThrow(ArchiveConflictError);
    expect(() => verifyCheckpointLink(prev, null)).toThrow(ArchiveConflictError);
    expect(normalizeHash32(`\\x${goodSha.toUpperCase()}`)).toBe(goodSha);
  });

  it('verifyEpochRpcResult maps OK / ARCHIVE_CONFLICT / mismatched stored digest', () => {
    const ok = verifyEpochRpcResult(
      { key: 'epoch:7', sha256: goodSha, byte_len: payload.length },
      { status: 'OK', stored_sha256: `\\x${goodSha}`, stored_byte_len: payload.length },
    );
    expect(ok.verified).toBe(true);
    expect(() =>
      verifyEpochRpcResult(
        { key: 'epoch:7', sha256: goodSha, byte_len: payload.length },
        { status: 'ARCHIVE_CONFLICT', stored_sha256: `\\x${'11'.repeat(32)}`, stored_byte_len: 5 },
      ),
    ).toThrow(ArchiveConflictError);
    expect(() =>
      verifyEpochRpcResult(
        { key: 'epoch:7', sha256: goodSha, byte_len: payload.length },
        { status: 'OK', stored_sha256: `\\x${'11'.repeat(32)}`, stored_byte_len: payload.length },
      ),
    ).toThrow(ArchiveConflictError);
    expect(() =>
      verifyEpochRpcResult(
        { key: 'epoch:7', sha256: goodSha, byte_len: payload.length },
        { status: 'OK', stored_sha256: `\\x${goodSha}`, stored_byte_len: payload.length - 3 },
      ),
    ).toThrow(ArchiveConflictError);
  });
  it('byte_len read-back rejects empty/whitespace/boolean values (Number("") === 0 trap, Jack #583 P2)', () => {
    // Strict parser itself:
    expect(parseStrictByteLen(0)).toBe(0);
    expect(parseStrictByteLen(19)).toBe(19);
    expect(parseStrictByteLen('19')).toBe(19);
    expect(parseStrictByteLen('0')).toBe(0);
    expect(Number.isNaN(parseStrictByteLen(''))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen('   '))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen(false))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen('019'))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen('1.0'))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen(null))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen(undefined))).toBe(true);
    expect(Number.isNaN(parseStrictByteLen(Number.MAX_SAFE_INTEGER + 1))).toBe(true);
    // An empty payload (expected byte_len = 0) must NOT accept byte_len "" / "   " / false.
    const zeroSha = toHex(sha256(new Uint8Array(0)));
    const zeroExp = { key: 'empty:0', sha256: zeroSha, byte_len: 0 };
    expect(verifyArchiveReadBack(zeroExp, { sha256: zeroSha, byte_len: 0 }, true).verified).toBe(true);
    expect(verifyArchiveReadBack(zeroExp, { sha256: zeroSha, byte_len: '0' }, true).verified).toBe(true);
    for (const bad of ['', '   ', false as unknown as string, '00', ' 0'] ) {
      expect(() =>
        verifyArchiveReadBack(zeroExp, { sha256: zeroSha, byte_len: bad as never }, true),
      ).toThrow(ArchiveConflictError);
    }
  });

  it('verifyEpochRpcResult passes through an optional inserted flag and defaults to false', () => {
    const exp = { key: 'epoch:7', sha256: goodSha, byte_len: payload.length };
    const base = { status: 'OK', stored_sha256: `\\x${goodSha}`, stored_byte_len: payload.length };
    expect(verifyEpochRpcResult(exp, base).inserted).toBe(false);
    expect(verifyEpochRpcResult(exp, { ...base, inserted: true }).inserted).toBe(true);
  });

});

describe('P0-03 ChainDO archive gate — conflict blocks local prune (#550/#553)', () => {
  it('test_archive_conflict_blocks_local_prune', async () => {
    const { doObj } = await makeTestDo();
    const data = utf8Encode('encrypted-note-bundle-epoch-0');
    const put = doObj.putNoteBundle(0, data);
    expect(put.ok).toBe(true);
    expect(put.hi_height).toBe(59);
    // Same-hash duplicate write is idempotent (no error, no double write).
    const writesBefore = doObj.dataWrites;
    expect(doObj.putNoteBundle(0, data).sha256).toBe(put.sha256);
    expect(doObj.dataWrites).toBe(writesBefore);
    // Different digest for the same (epoch, range) is rejected hard.
    expect(() => doObj.putNoteBundle(0, utf8Encode('tampered-bundle'))).toThrow(ArchiveConflictError);

    // Remote archive returns a DIFFERENT sha256 for the same epoch.
    const wrongSha = toHex(sha256(utf8Encode('remote-corrupted-copy')));
    let caught: unknown;
    try {
      doObj.applyArchiveReadBack('note_bundle', '0', { sha256: wrongSha, byte_len: data.length }, true);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(ArchiveConflictError);
    expect((caught as ArchiveConflictError).lecCode).toBe('E-1113');

    // sync is halted, outbox row stays synced=0, NO local row was pruned.
    const sync = doObj.syncState();
    expect(sync.halted).toBe(1);
    expect(sync.halt_reason).toContain('ARCHIVE_CONFLICT');
    const rc = doObj.getArchiveReceipt(0);
    expect(rc).not.toBeNull();
    expect(rc!.synced).toBe(false);
    expect(doObj.getBundleForHeight(10)).not.toBeNull();
    expect(doObj.pruneSyncedNoteBundles(100_000)).toBe(0); // halted ⇒ zero pruning
    expect(doObj.getBundleForHeight(10)).not.toBeNull();
  });

  it('test_archive_truncated_readback_fails_closed (1 byte short ⇒ zero prune)', async () => {
    const { doObj } = await makeTestDo();
    const data = utf8Encode('another-epoch-bundle-payload-0123456789');
    const put = doObj.putNoteBundle(1, data);
    const truncated = data.slice(0, -1);
    const truncatedSha = toHex(sha256(truncated));
    expect(() =>
      doObj.applyArchiveReadBack('note_bundle', String(put.lo_height), { sha256: truncatedSha, byte_len: truncated.length }, true),
    ).toThrow(ArchiveConflictError);
    expect(doObj.syncState().halted).toBe(1);
    expect(doObj.pruneSyncedNoteBundles(100_000)).toBe(0);
    expect(doObj.getBundleForHeight(61)).not.toBeNull();
  });

  it('verified read-back marks synced=1, permits prune, and repeat is idempotent', async () => {
    const { doObj } = await makeTestDo();
    const data = utf8Encode('good-epoch-bundle');
    const put = doObj.putNoteBundle(0, data);
    expect(doObj.pruneSyncedNoteBundles(60)).toBe(0); // not synced yet → never pruned
    const applied = doObj.applyArchiveReadBack(
      'note_bundle',
      String(put.lo_height),
      { sha256: put.sha256, byte_len: put.byte_len },
      true,
    );
    expect(applied.synced).toBe(true);
    expect(doObj.syncState().halted).toBe(0);
    expect(doObj.getArchiveReceipt(0)!.synced).toBe(true);
    // Re-applying the same verified receipt is idempotent (inserted=false, no extra writes).
    const w = doObj.dataWrites;
    const again = doObj.applyArchiveReadBack(
      'note_bundle',
      String(put.lo_height),
      { sha256: put.sha256, byte_len: put.byte_len },
      true,
    );
    expect(again.inserted).toBe(false);
    expect(doObj.dataWrites).toBe(w);
    // Now pruning is allowed only after synced=1.
    expect(doObj.pruneSyncedNoteBundles(60)).toBe(1);
    expect(doObj.getBundleForHeight(0)).toBeNull();
  });

  it('epoch outbox receipt tracks synced/halted state and rejects unknown rows', async () => {
    const { doObj } = await makeTestDo();
    const payload = utf8Encode('epoch-2-archive-payload');
    const enq = doObj.enqueueEpochOutbox(2, payload);
    expect(enq.byte_len).toBe(payload.length);
    expect(doObj.getArchiveReceipt(2)).toMatchObject({ epoch: 2, synced: false, halted: false });
    expect(() => doObj.applyArchiveReadBack('epoch', '99', { sha256: enq.sha256, byte_len: enq.byte_len }, true)).toThrow(
      ArchiveConflictError,
    );
    // Remote RPC status ARCHIVE_CONFLICT halts sync even if read-back looked equal.
    expect(() =>
      doObj.applyArchiveReadBack('epoch', '2', { sha256: enq.sha256, byte_len: enq.byte_len }, true, 'ARCHIVE_CONFLICT'),
    ).toThrow(ArchiveConflictError);
    expect(doObj.syncState().halted).toBe(1);
    expect(doObj.getArchiveReceipt(2)!.synced).toBe(false);
  });
});
