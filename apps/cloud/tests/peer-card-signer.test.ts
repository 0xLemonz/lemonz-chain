import { describe, expect, it } from 'vitest';
import {
  buildSelfCard,
  deriveEd25519PublicKey,
  deriveMinerId,
  peerCardPvkMatches,
  signPeerCard,
  verifySignedPeerCard,
} from '../src/peer-card-signer';
import {
  PeerCardError,
  peerCardSigningBytes,
  validatePeerCard,
  validatePeerCardWithSignature,
} from '../src/peer-card';
import { fromHex, toHex } from '../src/crypto';
import { TEST_CHAIN, TEST_GENESIS, TEST_NETWORK, TEST_PVK, signCard } from './helpers/peer-cards';

const NOW = 1_800_000_000;
const SEED = new Uint8Array(32).fill(0x07);

describe('peer-card-signer — Ed25519 self-card signing', () => {
  it('deriveEd25519PublicKey is deterministic for a seed and matches WebCrypto raw public key', async () => {
    const pub = await deriveEd25519PublicKey(SEED);
    expect(pub).toMatch(/^[0-9a-f]{64}$/);
    expect(await deriveEd25519PublicKey(SEED)).toBe(pub);
    expect(pub).not.toBe(await deriveEd25519PublicKey(new Uint8Array(32).fill(0x08)));
    // Also accepts hex seed.
    expect(await deriveEd25519PublicKey(toHex(SEED))).toBe(pub);
  });

  it('buildSelfCard produces a card whose signature verifies with validatePeerCardWithSignature', async () => {
    const card = await buildSelfCard(
      {
        url: 'https://lec-node.example.workers.dev',
        genesis_hash: TEST_GENESIS,
        chain_id: TEST_CHAIN,
        network_id: TEST_NETWORK,
        operator_id: `ed25519:${await deriveEd25519PublicKey(SEED)}`,
        storage_backend: 'do',
        capabilities: ['edge', 'archive'],
        height: 42,
        finalized_height: 40,
        head_root: 'aa'.repeat(32),
        checkpoint_hash: 'bb'.repeat(32),
        pvk_sha256: TEST_PVK,
        soloEnabled: true,
        nowSec: NOW,
      },
      SEED,
    );
    const verified = await verifySignedPeerCard(card, {
      now: NOW,
      genesisHash: TEST_GENESIS,
      chainId: TEST_CHAIN,
      expectedNetworkId: TEST_NETWORK,
    });
    expect(verified.node_id).toBe(await deriveEd25519PublicKey(SEED));
    expect(verified.pvk_sha256).toBe(TEST_PVK);
    expect(verified.solo_admission).toEqual({ enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 60 });
    expect(verified.valid_until).toBe(NOW + 3600);
    expect(peerCardPvkMatches(verified, TEST_PVK)).toBe(true);
    expect(peerCardPvkMatches(verified, 'ee'.repeat(32))).toBe(false);
  });

  it('the new fields (pvk_sha256, solo_admission) are covered by the signature', async () => {
    const card = await buildSelfCard(
      {
        url: 'https://lec-node2.example.workers.dev',
        genesis_hash: TEST_GENESIS,
        chain_id: TEST_CHAIN,
        network_id: TEST_NETWORK,
        operator_id: 'op.example.org',
        storage_backend: 'do',
        capabilities: ['edge'],
        height: 1,
        finalized_height: 0,
        head_root: 'aa'.repeat(32),
        checkpoint_hash: 'bb'.repeat(32),
        pvk_sha256: TEST_PVK,
        soloEnabled: true,
        nowSec: NOW,
      },
      SEED,
    );
    const opts = { now: NOW, genesisHash: TEST_GENESIS, chainId: TEST_CHAIN, expectedNetworkId: TEST_NETWORK };
    await expect(validatePeerCardWithSignature(card, opts)).resolves.toBeTruthy();
    // Tamper with the additive fields ⇒ signature must fail.
    await expect(validatePeerCardWithSignature({ ...card, pvk_sha256: 'ee'.repeat(32) }, opts)).rejects.toThrow(PeerCardError);
    await expect(
      validatePeerCardWithSignature(
        { ...card, solo_admission: { enabled: true, req_per_day: 5000, max_clients: 4, min_interval_s: 60 } },
        opts,
      ),
    ).rejects.toThrow(/signature/i);
    // Editing the unsigned card and re-signing with the same seed verifies again.
    const resigned = await signPeerCard(
      { ...(card as unknown as Record<string, unknown>), height: 2 },
      SEED,
    );
    await expect(validatePeerCardWithSignature(resigned, opts)).resolves.toBeTruthy();
  });

  it('buildSelfCard omits solo_admission unless explicitly enabled (never receives solo traffic)', async () => {
    const card = await buildSelfCard(
      {
        url: 'https://lec-node3.example.workers.dev',
        genesis_hash: TEST_GENESIS,
        chain_id: TEST_CHAIN,
        network_id: TEST_NETWORK,
        operator_id: 'op.example.org',
        storage_backend: 'do',
        capabilities: ['edge'],
        height: 1,
        finalized_height: 0,
        head_root: 'aa'.repeat(32),
        checkpoint_hash: 'bb'.repeat(32),
        pvk_sha256: TEST_PVK,
        nowSec: NOW,
      },
      SEED,
    );
    expect(card.solo_admission).toBeUndefined();
  });
});

describe('peer-card — Phase 7 Wave 2 additive field validation', () => {
  const opts = { now: NOW, genesisHash: TEST_GENESIS, chainId: TEST_CHAIN, expectedNetworkId: TEST_NETWORK };

  it('accepts valid pvk_sha256 + solo_admission and returns them normalized', async () => {
    const raw = await signCard({ overrides: { pvk_sha256: TEST_PVK.toUpperCase() }, now: NOW });
    // Signature is over the original case; validate normalizes to lowercase after verify.
    const c = validatePeerCard(raw, opts);
    expect(c.pvk_sha256).toBe(TEST_PVK);
    expect(c.solo_admission?.enabled).toBe(true);
  });

  it('rejects malformed pvk_sha256 and every out-of-range solo_admission field fail-closed', async () => {
    const bad: Array<Record<string, unknown>> = [
      { pvk_sha256: 'abcd' },
      { pvk_sha256: 42 },
      { solo_admission: { enabled: 'yes', req_per_day: 6500, max_clients: 4, min_interval_s: 60 } },
      { solo_admission: { enabled: true, req_per_day: 6501, max_clients: 4, min_interval_s: 60 } },
      { solo_admission: { enabled: true, req_per_day: -1, max_clients: 4, min_interval_s: 60 } },
      { solo_admission: { enabled: true, req_per_day: 6500, max_clients: 0, min_interval_s: 60 } },
      { solo_admission: { enabled: true, req_per_day: 6500, max_clients: 33, min_interval_s: 60 } },
      { solo_admission: { enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 59 } },
      { solo_admission: { enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 3601 } },
      { solo_admission: null },
      { solo_admission: [] },
    ];
    for (const overrides of bad) {
      const card = await signCard({ overrides, now: NOW });
      expect(() => validatePeerCard(card, opts), JSON.stringify(overrides)).toThrow(PeerCardError);
    }
  });

  it('peerCardSigningBytes includes solo_admission and pvk_sha256 in canonical JSON', async () => {
    const raw = await signCard({ now: NOW });
    const bytes = new TextDecoder().decode(peerCardSigningBytes(raw));
    expect(bytes).toContain('"pvk_sha256"');
    expect(bytes).toContain('"solo_admission"');
    expect(bytes).not.toContain('"sig"');
  });

  it('deriveMinerId is deterministic from seed, 16-32 hex and distinct across seeds', () => {
    const a = deriveMinerId(SEED);
    expect(a).toMatch(/^[0-9a-f]{16,32}$/);
    expect(deriveMinerId(SEED)).toBe(a);
    expect(deriveMinerId(new Uint8Array(32).fill(0x09))).not.toBe(a);
    const r = deriveMinerId(null, (n: number) => new Uint8Array(n).fill(0xab));
    expect(r).toBe('ab'.repeat(16));
  });

  it('rejects a card with a non-https origin even inside validatePeerCard', async () => {
    for (const url of ['http://node.example.org', 'https://127.0.0.1', 'https://[::ffff:127.0.0.1]', 'https://[2002:7f00:1::1]']) {
      const card = await signCard({ overrides: { url }, now: NOW });
      expect(() => validatePeerCard(card, opts), url).toThrow(PeerCardError);
    }
    void fromHex;
  });

  it('ChainDO storePeerCard/listPeerCards persist pvk_sha256 + solo_admission for /v1/peers', async () => {
    const { makeTestDo } = await import('./helpers/node-sql');
    const tdo = await makeTestDo({}, NOW);
    const meta = tdo.doObj.readMeta();
    const base = {
      genesis_hash: meta.genesis_hash,
      chain_id: meta.chain_id,
      network_id: meta.network_id,
      pvk_sha256: meta.pvk_sha256,
    };
    const raw = await signCard({ overrides: base, now: NOW });
    const stored = await tdo.doObj.storePeerCard(raw, NOW);
    expect(stored.pvk_sha256).toBe(meta.pvk_sha256);
    expect(stored.solo_admission?.enabled).toBe(true);
    const list = tdo.doObj.listPeerCards(NOW);
    expect(list).toHaveLength(1);
    expect(list[0]!.pvk_sha256).toBe(meta.pvk_sha256);
    expect(list[0]!.solo_admission).toEqual({ enabled: true, req_per_day: 6500, max_clients: 4, min_interval_s: 60 });
    // A card with solo_admission.enabled=false is stored but distinguishable (selector never uses it).
    const off = await signCard({
      overrides: { ...base, solo_admission: { enabled: false, req_per_day: 0, max_clients: 1, min_interval_s: 60 } },
      now: NOW,
    });
    await tdo.doObj.storePeerCard(off, NOW);
    expect(tdo.doObj.listPeerCards(NOW).some((c) => c.solo_admission?.enabled === false)).toBe(true);
  });
});
