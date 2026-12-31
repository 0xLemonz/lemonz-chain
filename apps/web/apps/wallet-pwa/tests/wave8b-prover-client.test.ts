import { describe, expect, it } from 'vitest';
import {
  PK2_COMPRESSED_BYTES,
  PK2_SHA256_PIN,
  PK2_UNCOMPRESSED_BYTES,
  PK2_UNCOMPRESSED_SHA256_PIN,
  PK2_CACHE_URL,
  LECW1_K2_WITNESS_BYTES,
  LECS1_K2_BUNDLE_BYTES,
  ProverError,
  decodePkCacheFrame,
  encodePkCacheFrame,
  sha256HexOf,
  verifyPkCacheFrame,
} from '../src/prover-protocol';
import {
  ShieldedProverClient,
  proveAndSubmitShielded,
  type ProveProgressHandler,
  type ProverWorkerLike,
} from '../src/prover-client';
import type { ProverProgress } from '../src/prover-protocol';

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

function makeWitness(): Uint8Array {
  const w = new Uint8Array(LECW1_K2_WITNESS_BYTES);
  w.set(new TextEncoder().encode('LECW1'), 0);
  w[5] = 1;
  w[6] = 2;
  w[7] = 0xaa; // secret-ish byte that must never leak back
  return w;
}

function makeBundle(): Uint8Array {
  const b = new Uint8Array(LECS1_K2_BUNDLE_BYTES);
  b.set(new TextEncoder().encode('LECS1'), 0);
  b[5] = 1;
  b[6] = 2;
  return b;
}

describe('Phase 8B Wave 7C-4 — prover protocol pins + Cache API frame integrity', () => {
  it('locks the exact prover artifact pins (compressed 7.50 MB e7107e87…, uncompressed 15 MB c3a0658a…)', () => {
    expect(PK2_SHA256_PIN).toBe('e7107e874cc0e02bfab63bc7450a7fb7e704290343dc6951d7358e31e94cf877');
    expect(PK2_UNCOMPRESSED_SHA256_PIN).toBe('c3a0658a5f5dc8297a64b4cac531549ce46bede99876209e8f30c776ac09da0a');
    expect(PK2_COMPRESSED_BYTES).toBe(7_496_816);
    expect(PK2_UNCOMPRESSED_BYTES).toBe(14_993_584);
    expect(LECW1_K2_WITNESS_BYTES).toBe(2555);
    expect(LECS1_K2_BUNDLE_BYTES).toBe(404);
    expect(PK2_CACHE_URL).toContain('pk2-shielded-uncompressed');
  });

  it('encodes/decodes the `sha256(uncompressed) || uncompressed` frame with strict length checks', async () => {
    const payload = new Uint8Array(PK2_UNCOMPRESSED_BYTES);
    payload[0] = 0x42;
    const frame = encodePkCacheFrame(PK2_UNCOMPRESSED_SHA256_PIN, payload);
    expect(frame.length).toBe(32 + PK2_UNCOMPRESSED_BYTES);
    const dec = decodePkCacheFrame(frame);
    expect(dec).not.toBeNull();
    expect(dec!.digestHex).toBe(PK2_UNCOMPRESSED_SHA256_PIN);
    expect(dec!.payload.length).toBe(PK2_UNCOMPRESSED_BYTES);
    expect(dec!.payload[0]).toBe(0x42);
    // Wrong length frames are rejected (never a partial parse).
    expect(decodePkCacheFrame(frame.slice(0, frame.length - 1))).toBeNull();
    expect(decodePkCacheFrame(new Uint8Array(10))).toBeNull();
    // Integrity check fails closed for a payload whose SHA-256 ≠ the pinned uncompressed pin.
    expect(await verifyPkCacheFrame(frame)).toBeNull();
    // Self-consistent frame with a wrong (non-pinned) digest is still rejected.
    const digest = await sha256HexOf(payload);
    const selfFrame = encodePkCacheFrame(digest, payload);
    expect(await verifyPkCacheFrame(selfFrame)).toBeNull();
    expect(() => encodePkCacheFrame('zz', payload)).toThrowError(ProverError);
  });
});

describe('Phase 8B Wave 7C-4 — ShieldedProverClient worker lifecycle', () => {
  it('transfers the witness, forwards the 3 worker stages, resolves the 404 B bundle and terminates the worker', async () => {
    const workers: FakeWorker[] = [];
    const client = new ShieldedProverClient({
      workerFactory: () => {
        const w = new FakeWorker();
        workers.push(w);
        return w;
      },
    });
    const witness = makeWitness();
    const stages: ProverProgress[] = [];
    const p = client.prove(witness, (x) => stages.push(x));
    expect(workers).toHaveLength(1);
    const w = workers[0]!;
    expect(client.busy).toBe(true);
    expect(w.posted).toHaveLength(1);
    const req = w.posted[0]!.msg;
    expect(req.type).toBe('prove');
    const sentWitness = new Uint8Array(req.witness as ArrayBuffer);
    expect(sentWitness.length).toBe(LECW1_K2_WITNESS_BYTES);
    expect(sentWitness[7]).toBe(0xaa);
    // Copy transferred, caller buffer untouched.
    expect(sentWitness.buffer).not.toBe(witness.buffer);
    expect(witness[7]).toBe(0xaa);
    expect((w.posted[0]!.transfer ?? []).length).toBe(1);

    const id = req.id as number;
    w.emit({ id, type: 'stage', stage: 'downloading_pk', elapsedMs: 12, loaded: 4096, total: PK2_COMPRESSED_BYTES, source: 'network' });
    w.emit({ id, type: 'stage', stage: 'preparing_witness', elapsedMs: 30 });
    w.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 31 });
    expect(stages.map((s) => s.stage)).toEqual(['downloading_pk', 'preparing_witness', 'proving_groth16']);
    expect(stages[0]!.loaded).toBe(4096);
    expect(stages[0]!.total).toBe(PK2_COMPRESSED_BYTES);
    expect(stages[0]!.source).toBe('network');

    const bundle = makeBundle();
    w.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 7000 });
    const got = await p;
    expect(got).toBeInstanceOf(Uint8Array);
    expect(got.length).toBe(LECS1_K2_BUNDLE_BYTES);
    expect(new TextDecoder().decode(got.subarray(0, 5))).toBe('LECS1');
    expect(w.terminated).toBe(1);
    expect(client.busy).toBe(false);

    // A second prove respawns a fresh worker (the warm Cache API path is inside that worker).
    const p2 = client.prove(makeWitness(), () => {});
    expect(workers).toHaveLength(2);
    const w2 = workers[1]!;
    w2.emit({ id: (w2.posted[0]!.msg.id as number), type: 'error', code: 'E-1113', message: 'E-1113 WITNESS_INVALID: bad' });
    await expect(p2).rejects.toMatchObject({ code: 'E-1113' });
    expect(w2.terminated).toBe(1);
  });

  it('cancel() rejects E-0501 and terminates the worker immediately (WASM RAM freed); next prove spawns a new worker', async () => {
    const workers: FakeWorker[] = [];
    const client = new ShieldedProverClient({
      workerFactory: () => {
        const w = new FakeWorker();
        workers.push(w);
        return w;
      },
    });
    const p = client.prove(makeWitness(), () => {});
    expect(client.busy).toBe(true);
    client.cancel();
    await expect(p).rejects.toMatchObject({ code: 'E-0501' });
    expect(workers[0]!.terminated).toBe(1);
    expect(client.busy).toBe(false);
    // Terminated worker messages are ignored; a fresh prove gets a fresh worker.
    const p2 = client.prove(makeWitness(), () => {});
    expect(workers).toHaveLength(2);
    expect(client.busy).toBe(true);
    client.cancel();
    await expect(p2).rejects.toBeInstanceOf(ProverError);
  });

  it('rejects a concurrent second prove (single in-flight proof per client) and a worker crash fails closed', async () => {
    const workers: FakeWorker[] = [];
    const client = new ShieldedProverClient({
      workerFactory: () => {
        const w = new FakeWorker();
        workers.push(w);
        return w;
      },
    });
    const p = client.prove(makeWitness(), () => {});
    await expect(client.prove(makeWitness(), () => {})).rejects.toMatchObject({ code: 'E-0501' });
    workers[0]!.onerror?.({ message: 'boom' } as ErrorEvent);
    await expect(p).rejects.toMatchObject({ code: 'E-0611' });
    expect(workers[0]!.terminated).toBe(1);
  });
});

describe('Phase 8B Wave 7C-4 — proveAndSubmitShielded: 4 real stages, live elapsed, witness wiped', () => {
  it('emits downloading_pk → preparing_witness → proving_groth16 → submitting_lecs1 then submits the 404 B bundle', async () => {
    const workers: FakeWorker[] = [];
    const client = new ShieldedProverClient({
      workerFactory: () => {
        const w = new FakeWorker();
        workers.push(w);
        return w;
      },
    });
    const witness = makeWitness();
    let clock = 1000;
    const stages: ProverProgress[] = [];
    let submitted: Uint8Array | null = null;
    const submit = async (bytes: Uint8Array) => {
      submitted = bytes;
      return { ok: true, txid: 'ab'.repeat(32), verified: true };
    };
    const promise = proveAndSubmitShielded<{ txid: string; verified: boolean }>({
      client,
      witness,
      submit,
      now: () => clock,
      onProgress: (x) => {
        clock += 250;
        stages.push(x);
      },
    });
    const w = workers[0]!;
    const id = w.posted[0]!.msg.id as number;
    w.emit({ id, type: 'stage', stage: 'downloading_pk', elapsedMs: 1, loaded: 100, total: 200, source: 'network' });
    w.emit({ id, type: 'stage', stage: 'preparing_witness', elapsedMs: 2 });
    w.emit({ id, type: 'stage', stage: 'proving_groth16', elapsedMs: 3 });
    const bundle = makeBundle();
    w.emit({ id, type: 'done', bundle: bundle.buffer, elapsedMs: 4 });
    const { response, bundle: out } = await promise;
    expect(stages.map((s) => s.stage)).toEqual([
      'downloading_pk',
      'preparing_witness',
      'proving_groth16',
      'submitting_lecs1',
    ]);
    // elapsedMs is rebased to the whole send via the injected clock (250 ms ticks).
    expect(stages[0]!.elapsedMs).toBe(0);
    expect(stages[3]!.elapsedMs).toBe(750);
    expect(submitted).not.toBeNull();
    expect(submitted!.length).toBe(404);
    expect(out.length).toBe(404);
    expect(response.txid).toBe('ab'.repeat(32));
    // Witness secrets are wiped on the main thread after proving.
    expect(Array.from(witness.subarray(0, LECW1_K2_WITNESS_BYTES)).every((b) => b === 0)).toBe(true);
  });

  it('propagates a submit failure without retrying and keeps the bundle return out of scope', async () => {
    const workers: FakeWorker[] = [];
    const client = new ShieldedProverClient({ workerFactory: () => { const w = new FakeWorker(); workers.push(w); return w; } });
    let submits = 0;
    const promise = proveAndSubmitShielded({
      client,
      witness: makeWitness(),
      submit: async () => {
        submits += 1;
        throw Object.assign(new Error('422 E-1105 BAD_ANCHOR'), { code: 'E-1105' });
      },
      onProgress: () => {},
    });
    const w = workers[0]!;
    const id = w.posted[0]!.msg.id as number;
    w.emit({ id, type: 'done', bundle: makeBundle().buffer, elapsedMs: 1 });
    await expect(promise).rejects.toMatchObject({ code: 'E-1105' });
    expect(submits).toBe(1); // NO auto-retry
  });
});
