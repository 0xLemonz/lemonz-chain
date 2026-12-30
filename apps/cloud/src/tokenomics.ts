/**
 * Cloud-LEC tokenomics — a byte-for-byte mirror of the locked Rust schedule in
 * `crates/lec-primitives/src/tokenomics.rs` + `turnstile.rs` (Blueprint §4.5 / §5.5):
 *
 *  - `1 LEC = 10^8 lemoni` (`LEM_PER_LEC`);
 *  - era 0..=4: `5.0 / 2^era` LEC per block (`500,000,000 >> era` lemoni);
 *  - era >= 5 (from height 10,500,000): tail emission `0.25 LEC/block` (`25,000,000` lemoni),
 *    no further halving and no lockbox jump (Round 3 lock);
 *  - 70 / 20 / 10 split: miner / validators / lockbox;
 *  - during the bootstrap window (heights ≤ `bootstrap_epoch_end × 60`) the 20 %
 *    validator share is routed to the Lockbox (Steering #298) — zero personal
 *    validator reward.
 *
 * `ChainDO` does not execute coinbase accounting itself (the cloud zero-knowledge
 * sidecar only enforces commitments + nullifiers), so `/v1/value-pools` derives the
 * canonical supply buckets deterministically from the committed tip height with the
 * same schedule the full Rust node applies. No number is invented: totals are
 * exactly `cumulative_issuance = transparent + shielded + lockbox` and
 * `total_supply = cumulative_issuance` (v1 has no burn).
 */

export const LEM_PER_LEC = 100_000_000;
export const INITIAL_BLOCK_REWARD_LEM = 500_000_000;
export const HALVING_INTERVAL_BLOCKS = 2_100_000;
export const TAIL_EMISSION_LEM = 25_000_000;
export const ERAS_BEFORE_TAIL = 5;

export function eraForHeight(height: number): number {
  return Math.floor(height / HALVING_INTERVAL_BLOCKS);
}

/** `block_subsidy_lem(height)` — subsidy of the block at `height` (in lemoni). */
export function blockSubsidyLem(height: number): bigint {
  const era = eraForHeight(height);
  if (era < ERAS_BEFORE_TAIL) return BigInt(INITIAL_BLOCK_REWARD_LEM) >> BigInt(era);
  return BigInt(TAIL_EMISSION_LEM);
}

/** 70 / 20 / 10 split; `lockbox = amount - miner - validators` (sum always exact). */
export function splitReward(amount: bigint): { miner: bigint; validators: bigint; lockbox: bigint } {
  const miner = (amount * 7000n) / 10000n;
  const validators = (amount * 2000n) / 10000n;
  const lockbox = amount - miner - validators;
  return { miner, validators, lockbox };
}

/** Cumulative issuance for all blocks in `[0, height)` (same closed form as Rust). */
export function cumulativeIssuanceLem(height: number): bigint {
  if (height <= 0) return 0n;
  const fullEras = Math.min(Math.floor(height / HALVING_INTERVAL_BLOCKS), ERAS_BEFORE_TAIL);
  let issued = 0n;
  for (let era = 0; era < fullEras; era++) {
    issued += BigInt(HALVING_INTERVAL_BLOCKS) * (BigInt(INITIAL_BLOCK_REWARD_LEM) >> BigInt(era));
  }
  const covered = fullEras * HALVING_INTERVAL_BLOCKS;
  const remaining = height - covered;
  if (fullEras === ERAS_BEFORE_TAIL) {
    issued += BigInt(remaining) * BigInt(TAIL_EMISSION_LEM);
  } else {
    issued += BigInt(remaining) * (BigInt(INITIAL_BLOCK_REWARD_LEM) >> BigInt(fullEras));
  }
  return issued;
}

export interface DerivedValuePools {
  transparent_supply: string;
  shielded_pool_supply: string;
  lockbox_supply: string;
  total_supply: string;
  cumulative_issuance: string;
  cumulative_fees: string;
}

/**
 * Deterministic value-pool snapshot after `tipHeight` blocks (heights 1..tipHeight).
 * O(eras) — never loops per block.
 */
export function deriveValuePools(tipHeight: number, bootstrapEndHeight: number): DerivedValuePools {
  let transparent = 0n;
  let lockbox = 0n;
  let issued = 0n;
  if (tipHeight > 0) {
    let era = 0;
    while (era * HALVING_INTERVAL_BLOCKS < tipHeight) {
      const eraStart = Math.max(1, era * HALVING_INTERVAL_BLOCKS);
      const eraEnd = Math.min(tipHeight, (era + 1) * HALVING_INTERVAL_BLOCKS - 1);
      const n = BigInt(Math.max(0, eraEnd - eraStart + 1));
      if (n > 0n) {
        const subsidy = era < ERAS_BEFORE_TAIL ? BigInt(INITIAL_BLOCK_REWARD_LEM) >> BigInt(era) : BigInt(TAIL_EMISSION_LEM);
        const split = splitReward(subsidy);
        const bootEnd = Math.max(0, Math.min(tipHeight, Math.floor(bootstrapEndHeight)));
        const bootCount = eraStart <= bootEnd ? BigInt(Math.max(0, Math.min(eraEnd, bootEnd) - eraStart + 1)) : 0n;
        issued += n * subsidy;
        transparent += n * split.miner + (n - bootCount) * split.validators;
        lockbox += n * split.lockbox + bootCount * split.validators;
      }
      era += 1;
    }
  }
  const total = issued;
  const shielded = 0n; // cloud sidecar tracks commitments only — no shielded supply accounting
  return {
    transparent_supply: transparent.toString(),
    shielded_pool_supply: shielded.toString(),
    lockbox_supply: lockbox.toString(),
    total_supply: total.toString(),
    cumulative_issuance: issued.toString(),
    cumulative_fees: '0',
  };
}
