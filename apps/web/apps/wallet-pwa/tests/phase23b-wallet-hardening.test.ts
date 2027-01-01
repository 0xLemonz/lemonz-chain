/**
 * Phase 23B — regression tests for the wallet P2 honesty/validation gaps:
 *  - G-12: the network selector only offers live testnet; mainnet/devnet/regtest are
 *    disabled address-format previews labeled "(not live yet)".
 *  - G-13: a zero shielded owner_pk / creator authority key is rejected client-side BEFORE
 *    any CREATE_ASSET witness/proof work (so no fee is burned and no unspendable change
 *    note can be produced).
 */
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_WALLET_NETWORK_ID,
  WALLET_NETWORK_OPTIONS,
  isLiveWalletNetwork,
  walletNetworkOptionLabel,
} from '../src/network';
import { ShieldedV3WitnessError, buildLecma1CreateFeeWitness } from '../src/shielded-v3-witness';

describe('Phase 23B (G-12) — wallet network selector honesty', () => {
  it('only testnet is live; mainnet/devnet/regtest are disabled previews labeled not live yet', () => {
    expect(DEFAULT_WALLET_NETWORK_ID).toBe(0x54);
    expect(WALLET_NETWORK_OPTIONS.filter((o) => o.live).map((o) => o.id)).toEqual([0x54]);
    expect(isLiveWalletNetwork(0x54)).toBe(true);
    expect(isLiveWalletNetwork(0x4c)).toBe(false);
    expect(isLiveWalletNetwork(0x44)).toBe(false);
    expect(isLiveWalletNetwork(0x52)).toBe(false);

    const labels = WALLET_NETWORK_OPTIONS.map((o) => walletNetworkOptionLabel(o, 'en'));
    expect(labels).toContain('testnet (zut)');
    for (const [i, opt] of WALLET_NETWORK_OPTIONS.entries()) {
      if (opt.live) continue;
      expect(labels[i]).toContain('not live yet');
      expect(walletNetworkOptionLabel(opt, 'fa')).toContain('هنوز زنده نیست');
    }
  });
});

describe('Phase 23B (G-13) — zero owner key rejected before CREATE_ASSET witness', () => {
  it('refuses an all-zero static shielded owner_pk before touching the fee note', () => {
    let err: unknown;
    try {
      buildLecma1CreateFeeWitness({ staticOwnerPkHex: '0'.repeat(64) } as never);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ShieldedV3WitnessError);
    expect((err as ShieldedV3WitnessError).code).toBe('E-1103');
    expect((err as Error).message).toMatch(/owner_pk is all-zero/i);
  });

  it('refuses an all-zero creator_ot_pk authority key before proving', () => {
    let err: unknown;
    try {
      buildLecma1CreateFeeWitness({
        staticOwnerPkHex: '01' + '00'.repeat(31),
        creatorOtPkHex: '0'.repeat(64),
        name: 'Zero Authority',
        symbol: 'ZERO',
        description: '',
      } as never);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ShieldedV3WitnessError);
    expect((err as ShieldedV3WitnessError).code).toBe('E-1103');
    expect((err as Error).message).toMatch(/creator_ot_pk is all-zero/i);
  });
});
