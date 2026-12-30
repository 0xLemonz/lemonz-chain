import { describe, expect, it } from 'vitest';
import {
  PeerCardError,
  SMALL_ORDER_ED25519,
  isForbiddenAddress,
  isForbiddenIPv4,
  isForbiddenIPv6,
  peerCardSigningBytes,
  resolveAndValidatePeerUrl,
  safePeerFetch,
  validatePeerCard,
  validatePeerCardWithSignature,
  validatePeerUrl,
  verifyPeerCardSignature,
  verifyPeerQuorum,
  type PeerCard,
} from '../src/peer-card';
import { fromHex, toHex, utf8Encode } from '../src/crypto';

const NOW = 1_800_000_000;
const GENESIS = 'ab'.repeat(32);
const CHAIN_ID = 'lec-cloud-1';
const NETWORK_ID = 1;
const OPERATORS = ['op1.example.org', 'op2.example.org', 'op3.example.org'];

async function newKeypair() {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  return { kp, pubHex: toHex(pub) };
}

async function signCard(unsigned: Record<string, unknown>, privateKey: CryptoKey): Promise<PeerCard> {
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, peerCardSigningBytes(unsigned)));
  return { ...unsigned, sig: toHex(sig) } as PeerCard;
}

async function makeCard(overrides: Record<string, unknown> = {}, kpOverride?: CryptoKeyPair): Promise<PeerCard> {
  const kp = kpOverride ?? (await newKeypair()).kp;
  const unsigned: Record<string, unknown> = {
    node_id: kpOverride ? toHex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))) : undefined,
    url: 'https://node1.example.org',
    genesis_hash: GENESIS,
    chain_id: CHAIN_ID,
    network_id: NETWORK_ID,
    operator_id: OPERATORS[0],
    storage_backend: 'neon',
    capabilities: ['edge', 'archive'],
    height: 1000,
    finalized_height: 960,
    head_root: 'cd'.repeat(32),
    checkpoint_hash: 'ef'.repeat(32),
    ts: NOW - 10,
    valid_until: NOW + 600,
    ...overrides,
  };
  if (unsigned.node_id === undefined) {
    unsigned.node_id = toHex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)));
  }
  return signCard(unsigned, kp.privateKey);
}

const BASE_OPTS = { now: NOW, genesisHash: GENESIS, chainId: CHAIN_ID, expectedNetworkId: NETWORK_ID };

describe('PeerCard SSRF guard matrix (#550/#551)', () => {
  it('test_peer_card_blocks_private_loopback_metadata_ips', async () => {
    const badUrls: Array<[string, string]> = [
      ['http://node.example.org', 'NOT_HTTPS'],
      ['ftp://node.example.org', 'NOT_HTTPS'],
      ['https://127.0.0.1/', 'SSRF_FORBIDDEN_IP'],
      ['https://127.1.2.3/', 'SSRF_FORBIDDEN_IP'],
      ['https://[::1]/', 'SSRF_FORBIDDEN_IP'],
      ['https://10.0.0.1/', 'SSRF_FORBIDDEN_IP'],
      ['https://10.255.255.255/', 'SSRF_FORBIDDEN_IP'],
      ['https://172.16.0.1/', 'SSRF_FORBIDDEN_IP'],
      ['https://172.31.255.255/', 'SSRF_FORBIDDEN_IP'],
      ['https://192.168.0.1/', 'SSRF_FORBIDDEN_IP'],
      ['https://169.254.169.254/latest/meta-data', 'SSRF_FORBIDDEN_IP'],
      ['https://[fd00::1]/', 'SSRF_FORBIDDEN_IP'],
      ['https://[fc00::1]/', 'SSRF_FORBIDDEN_IP'],
      ['https://[fe80::1]/', 'SSRF_FORBIDDEN_IP'],
      ['https://[::ffff:127.0.0.1]/', 'SSRF_FORBIDDEN_IP'],
      ['https://100.64.0.1/', 'SSRF_FORBIDDEN_IP'],
      ['https://0.0.0.0/', 'SSRF_FORBIDDEN_IP'],
      ['https://2130706433/', 'SSRF_FORBIDDEN_IP'], // decimal IPv4
      ['https://0x7f000001/', 'SSRF_FORBIDDEN_IP'], // hex IPv4
      ['https://user:pass@node.example.org', 'CREDENTIALS_IN_URL'],
      ['https://node.example.org:8443/', 'FORBIDDEN_PORT'],
      ['https://localhost/', 'SSRF_FORBIDDEN_HOST'],
      ['https://foo.localhost/', 'SSRF_FORBIDDEN_HOST'],
      ['https://node.local/', 'SSRF_FORBIDDEN_HOST'],
      ['https://metadata.google.internal/', 'SSRF_FORBIDDEN_HOST'],
      ['https://node.example.org/exploit.js', 'NON_DATA_ONLY_URL'],
      ['https://node.example.org/module.mjs', 'NON_DATA_ONLY_URL'],
      ['https://node.example.org/blob.wasm', 'NON_DATA_ONLY_URL'],
      ['https://node.example.org/page.html', 'NON_DATA_ONLY_URL'],
    ];
    for (const [url, reason] of badUrls) {
      let caught: unknown;
      try {
        validatePeerUrl(url);
      } catch (e) {
        caught = e;
      }
      expect(caught, url).toBeInstanceOf(PeerCardError);
      expect((caught as PeerCardError).reason, url).toBe(reason);
    }
    // A clean https data endpoint passes.
    expect(validatePeerUrl('https://node1.example.org/v1').toString()).toBe('https://node1.example.org/v1');

    // Address-class matrix directly.
    expect(isForbiddenAddress('127.0.0.1')).toBe(true);
    expect(isForbiddenAddress('169.254.169.254')).toBe(true);
    expect(isForbiddenAddress('10.0.0.1')).toBe(true);
    expect(isForbiddenAddress('172.16.0.1')).toBe(true);
    expect(isForbiddenAddress('172.32.0.1')).toBe(false);
    expect(isForbiddenAddress('192.168.0.1')).toBe(true);
    expect(isForbiddenAddress('::1')).toBe(true);
    expect(isForbiddenAddress('fc00::1')).toBe(true);
    expect(isForbiddenAddress('fd00:ec2::254')).toBe(true);
    expect(isForbiddenAddress('8.8.8.8')).toBe(false);
    expect(isForbiddenAddress('2606:4700::1111')).toBe(false);
    expect(isForbiddenIPv4('10.0.0.1')).toBe(true);
    expect(isForbiddenIPv6('::ffff:10.0.0.1')).toBe(true);
    // Phase 6 SSRF matrix: IPv4-mapped (dotted + hex + translated) and transition ranges.
    expect(isForbiddenAddress('::ffff:127.0.0.1')).toBe(true);
    expect(isForbiddenAddress('::ffff:7f00:1')).toBe(true);
    expect(isForbiddenAddress('::ffff:169.254.169.254')).toBe(true);
    expect(isForbiddenAddress('::ffff:0:127.0.0.1')).toBe(true); // IPv4-translated SIIT
    expect(isForbiddenAddress('::ffff:0:7f00:1')).toBe(true);
    expect(isForbiddenAddress('2002:7f00:1::')).toBe(true); // 6to4 embedding 127.0.0.1
    expect(isForbiddenAddress('2002:a9fe:a9fe::')).toBe(true); // 6to4 embedding metadata IP
    expect(isForbiddenAddress('2001:0:4136:e378:8000:63bf:3fff:fdd2')).toBe(true); // Teredo
    expect(isForbiddenAddress('2001:db8::1')).toBe(true); // documentation
    expect(isForbiddenAddress('fec0::1')).toBe(true); // deprecated site-local
    expect(isForbiddenAddress('100::1')).toBe(true); // discard-only
    expect(isForbiddenAddress('192.88.99.1')).toBe(true); // deprecated 6to4 relay anycast
    expect(isForbiddenAddress('::127.0.0.1')).toBe(true); // IPv4-compatible
    expect(isForbiddenAddress('2001:4860:4860::8888')).toBe(false); // public Google DNS v6
    expect(isForbiddenAddress('2606:4700:4700::1111')).toBe(false); // public Cloudflare v6
    expect(isForbiddenAddress('192.88.98.1')).toBe(false);
    expect(() => validatePeerUrl('https://[::ffff:127.0.0.1]/')).toThrow(PeerCardError);
    await expect(
      resolveAndValidatePeerUrl('https://mapped.example.org', async () => ['::ffff:127.0.0.1']),
    ).rejects.toMatchObject({ reason: 'SSRF_FORBIDDEN_ADDRESS' });
    await expect(
      resolveAndValidatePeerUrl('https://siit.example.org', async () => ['::ffff:0:10.0.0.1']),
    ).rejects.toMatchObject({ reason: 'SSRF_FORBIDDEN_ADDRESS' });
    await expect(
      resolveAndValidatePeerUrl('https://six2four.example.org', async () => ['2002:0a00:0001::']),
    ).rejects.toMatchObject({ reason: 'SSRF_FORBIDDEN_ADDRESS' });
  });

  it('DNS rebinding: every A/AAAA answer is checked; no answers fails closed', async () => {
    await expect(
      resolveAndValidatePeerUrl('https://rebind.example.org', async () => ['93.184.216.34', '10.0.0.5']),
    ).rejects.toMatchObject({ reason: 'SSRF_FORBIDDEN_ADDRESS' });
    await expect(
      resolveAndValidatePeerUrl('https://rebind.example.org', async () => ['2606:4700::1111', 'fd00::1234']),
    ).rejects.toMatchObject({ reason: 'SSRF_FORBIDDEN_ADDRESS' });
    await expect(resolveAndValidatePeerUrl('https://ok.example.org', async () => [])).rejects.toMatchObject({
      reason: 'DNS_NO_RESULTS',
    });
    const ok = await resolveAndValidatePeerUrl('https://ok.example.org', async () => ['93.184.216.34', '2606:4700::1111']);
    expect(ok.hostname).toBe('ok.example.org');
  });

  it('redirects (3xx) are never followed, even to a private IP', async () => {
    let seenInit: RequestInit | undefined;
    const fetchImpl = (async (_input: string | URL | Request, init?: RequestInit) => {
      seenInit = init;
      return new Response(null, { status: 302, headers: { location: 'https://127.0.0.1/admin' } });
    }) as typeof fetch;
    await expect(
      safePeerFetch('https://node.example.org/v1/peers', {
        ...BASE_OPTS,
        fetchImpl,
        resolver: async () => ['93.184.216.34'],
      }),
    ).rejects.toMatchObject({ reason: 'REDIRECT_FORBIDDEN' });
    expect(seenInit?.redirect).toBe('manual');
  });

  it('PeerCard with a bad URL is rejected by validatePeerCard', async () => {
    const card = await makeCard({ url: 'https://169.254.169.254/latest' });
    expect(() => validatePeerCard(card, BASE_OPTS)).toThrow(PeerCardError);
  });
});

describe('PeerCard field / signature / data-only rules', () => {
  it('valid signed card passes full validation', async () => {
    const card = await makeCard();
    const valid = await validatePeerCardWithSignature(card, BASE_OPTS);
    expect(valid.node_id).toBe(card.node_id);
    expect(await verifyPeerCardSignature(card)).toBe(true);
  });

  it('valid_until expiry, TTL cap, future ts and wrong chain/network are rejected', async () => {
    const card = await makeCard();
    expect(() => validatePeerCard(card, { ...BASE_OPTS, now: card.valid_until + 1 })).toThrowError(
      expect.objectContaining({ reason: 'EXPIRED' }),
    );
    const longTtl = await makeCard({ ts: NOW, valid_until: NOW + 3601 });
    expect(() => validatePeerCard(longTtl, BASE_OPTS)).toThrowError(expect.objectContaining({ reason: 'TTL_TOO_LONG' }));
    const future = await makeCard({ ts: NOW + 600, valid_until: NOW + 1200 });
    expect(() => validatePeerCard(future, BASE_OPTS)).toThrowError(expect.objectContaining({ reason: 'FUTURE_CARD' }));
    const wrongNet = await makeCard({ network_id: 2 });
    expect(() => validatePeerCard(wrongNet, BASE_OPTS)).toThrowError(expect.objectContaining({ reason: 'WRONG_NETWORK' }));
    const wrongChain = await makeCard({ chain_id: 'other-chain' });
    expect(() => validatePeerCard(wrongChain, BASE_OPTS)).toThrowError(expect.objectContaining({ reason: 'WRONG_CHAIN' }));
    const wrongGenesis = await makeCard({ genesis_hash: '11'.repeat(32) });
    expect(() => validatePeerCard(wrongGenesis, BASE_OPTS)).toThrowError(expect.objectContaining({ reason: 'WRONG_CHAIN' }));
    const untrusted = await makeCard({ operator_id: 'unregistered.example.org' });
    expect(() =>
      validatePeerCard(untrusted, { ...BASE_OPTS, verifiedOperators: ['op1.example.org'] }),
    ).toThrowError(expect.objectContaining({ reason: 'UNVERIFIED_OPERATOR' }));
  });

  it('test_peer_card_rejects_non_canonical_or_stale_sig (tamper, small-order, non-data-only)', async () => {
    const card = await makeCard();
    // Tampering any signed field breaks the Ed25519 signature.
    const tampered = { ...card, height: card.height + 1 };
    expect(await verifyPeerCardSignature(tampered)).toBe(false);
    await expect(validatePeerCardWithSignature(tampered, BASE_OPTS)).rejects.toMatchObject({ reason: 'BAD_SIGNATURE' });
    // Truncated / garbage signature rejected structurally.
    expect(() => validatePeerCard({ ...card, sig: 'zz'.repeat(32) }, BASE_OPTS)).toThrow(PeerCardError);
    expect(() => validatePeerCard({ ...card, sig: '00'.repeat(63) }, BASE_OPTS)).toThrow(PeerCardError);
    // Small-order Ed25519 public keys are rejected before any signature verify.
    for (const small of SMALL_ORDER_ED25519) {
      expect(() => validatePeerCard({ ...card, node_id: small }, BASE_OPTS)).toThrowError(
        expect.objectContaining({ reason: 'SMALL_ORDER_KEY' }),
      );
    }
    expect(() => validatePeerCard({ ...card, operator_id: `ed25519:${'00'.repeat(32)}` }, BASE_OPTS)).toThrowError(
      expect.objectContaining({ reason: 'SMALL_ORDER_KEY' }),
    );
    // Data-only enforcement: script/wasm capabilities and script URL paths are refused.
    expect(() => validatePeerCard({ ...card, capabilities: ['edge', 'wasm'] }, BASE_OPTS)).toThrowError(
      expect.objectContaining({ reason: 'FORBIDDEN_CAPABILITY' }),
    );
    expect(() => validatePeerCard({ ...card, capabilities: ['script-host'] }, BASE_OPTS)).toThrowError(
      expect.objectContaining({ reason: 'FORBIDDEN_CAPABILITY' }),
    );
    expect(() => validatePeerCard({ ...card, url: 'https://node.example.org/wallet.wasm' }, BASE_OPTS)).toThrowError(
      expect.objectContaining({ reason: 'NON_DATA_ONLY_URL' }),
    );
    // Allowed capabilities stay intact.
    const ok = validatePeerCard({ ...card, capabilities: ['edge', 'data', 'ohttp-gw'] }, BASE_OPTS);
    expect(ok.capabilities).toEqual(['edge', 'data', 'ohttp-gw']);
  });
});

describe('Anti-Sybil PeerCard quorum (K=3 from >=2 verified operators)', () => {
  it('accepts K=3 cards from >=2 distinct verified operators on the same checkpoint', async () => {
    const keys = await Promise.all([newKeypair(), newKeypair(), newKeypair()]);
    const cards = [
      await makeCard({ operator_id: OPERATORS[0], node_id: keys[0]!.pubHex }, keys[0]!.kp),
      await makeCard({ operator_id: OPERATORS[1], node_id: keys[1]!.pubHex }, keys[1]!.kp),
      await makeCard({ operator_id: OPERATORS[0], node_id: keys[2]!.pubHex }, keys[2]!.kp),
    ];
    const quorum = verifyPeerQuorum(cards, { ...BASE_OPTS, verifiedOperators: OPERATORS });
    expect(quorum.nodes).toHaveLength(3);
    expect(new Set(quorum.operators).size).toBeGreaterThanOrEqual(2);
    expect(quorum.finalized_height).toBe(960);
    expect(quorum.checkpoint_hash).toBe('ef'.repeat(32));
  });

  it('single-operator Sybil rejection (3 distinct nodes, 1 operator) fails closed', async () => {
    const keys = await Promise.all([newKeypair(), newKeypair(), newKeypair()]);
    const sybil = await Promise.all(
      keys.map((k) => makeCard({ operator_id: OPERATORS[0], node_id: k.pubHex }, k.kp)),
    );
    expect(() => verifyPeerQuorum(sybil, { ...BASE_OPTS, verifiedOperators: OPERATORS })).toThrowError(
      expect.objectContaining({ reason: 'SYBIL_SINGLE_OPERATOR' }),
    );
    // Registry with <2 verified operators is fail-closed even if cards claim otherwise.
    expect(() => verifyPeerQuorum(sybil, { ...BASE_OPTS, verifiedOperators: [OPERATORS[0]!] })).toThrowError(
      expect.objectContaining({ reason: 'INSUFFICIENT_OPERATORS' }),
    );
  });

  it('requires the 3 cards to agree on the finalized checkpoint', async () => {
    const keys = await Promise.all([newKeypair(), newKeypair(), newKeypair()]);
    const c1 = await makeCard({ operator_id: OPERATORS[0], node_id: keys[0]!.pubHex }, keys[0]!.kp);
    const c2 = await makeCard({ operator_id: OPERATORS[1], node_id: keys[1]!.pubHex }, keys[1]!.kp);
    const c3 = await makeCard(
      { operator_id: OPERATORS[1], node_id: keys[2]!.pubHex, checkpoint_hash: '99'.repeat(32) },
      keys[2]!.kp,
    );
    expect(() => verifyPeerQuorum([c1, c2, c3], { ...BASE_OPTS, verifiedOperators: OPERATORS })).toThrowError(
      expect.objectContaining({ reason: 'QUORUM_MISMATCH' }),
    );
    expect(() => verifyPeerQuorum([c1, c2], { ...BASE_OPTS, verifiedOperators: OPERATORS })).toThrowError(
      expect.objectContaining({ reason: 'INSUFFICIENT_CARDS' }),
    );
    // Duplicate cards of the same node_id never count twice (only 2 distinct nodes remain).
    expect(() => verifyPeerQuorum([c1, c1, c2], { ...BASE_OPTS, verifiedOperators: OPERATORS })).toThrowError(
      expect.objectContaining({ reason: 'QUORUM_MISMATCH' }),
    );
  });
});

// Keep fromHex/utf8Encode referenced (used by future signature vectors).
void fromHex;
void utf8Encode;
