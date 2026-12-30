/**
 * Semantic design tokens mirrored from `tailwind-preset.cjs` (single source of truth
 * for JS consumers and contrast tests). Dark-first, WCAG AA verified.
 */
export const tokens = {
  bg: {
    canvas: '#171516',
    surface1: '#211E1F',
    surface2: '#2B2728',
    inset: '#0F0E0E',
  },
  border: {
    subtle: '#454243',
    strong: '#7A7475',
  },
  text: {
    primary: '#F5F4F4',
    secondary: '#CFCBCC',
    tertiary: '#A9A4A5',
    disabled: '#8C8788',
  },
  accent: '#F69C0A',
  success: '#32D583',
  warning: '#FDB022',
  danger: '#F97066',
  info: '#53B1FD',
  violet: '#B692F6',
  trust: {
    live: '#F69C0A',
    local: '#32D583',
    ohttp: '#53B1FD',
    tor: '#B692F6',
    blocked: '#F97066',
  },
} as const;

/** Relative luminance (WCAG 2.x). */
export function relativeLuminance(hex: string): number {
  const h = hex.replace('#', '');
  const rgb = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);
  const lin = rgb.map((c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4)));
  return 0.2126 * (lin[0] ?? 0) + 0.7152 * (lin[1] ?? 0) + 0.0722 * (lin[2] ?? 0);
}

/** WCAG contrast ratio between two hex colors. */
export function contrastRatio(a: string, b: string): number {
  const la = relativeLuminance(a);
  const lb = relativeLuminance(b);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

export type NetworkId = 0x4c | 0x54 | 0x44 | 0x52;

export interface NetworkInfo {
  id: NetworkId;
  name: 'mainnet' | 'testnet' | 'devnet' | 'regtest';
  zuHrp: string;
  tuHrp: string;
  p2pPort: number;
  rpcPort: number;
}

export const NETWORKS: Record<NetworkId, NetworkInfo> = {
  0x4c: { id: 0x4c, name: 'mainnet', zuHrp: 'zu', tuHrp: 'tu', p2pPort: 17100, rpcPort: 17101 },
  0x54: { id: 0x54, name: 'testnet', zuHrp: 'zut', tuHrp: 'tut', p2pPort: 27100, rpcPort: 27101 },
  0x44: { id: 0x44, name: 'devnet', zuHrp: 'zud', tuHrp: 'tud', p2pPort: 37100, rpcPort: 37101 },
  0x52: { id: 0x52, name: 'regtest', zuHrp: 'zur', tuHrp: 'tur', p2pPort: 37100, rpcPort: 37101 },
};

export const LEM_PER_LEC = 100_000_000n;

/** Consensus display constants (Blueprint §1.2). */
export const CONSENSUS = {
  blockTimeSeconds: 60,
  epochBlocks: 60,
  lwmaN: 60,
  validatorCount: 64,
  quorumVotes: 43,
  validatorBondLec: 2_500,
  anchorWindowBlocks: 1_440,
  anchorMaxAgeSeconds: 86_400,
  memoRetentionBlocks: 1_440,
  frameBucket2: 16_384,
  frameBucket8: 32_768,
  verifyEvery: 16,
  subtreeDepth: 16,
  subtreeLeaves: 65_536,
  initialBlockRewardLem: 500_000_000n,
  marginalFeeInitialLem: 160_000n,
  tailEmissionLem: 25_000_000n,
  fifthHalvingHeight: 10_500_000,
  halvingIntervalBlocks: 2_100_000,
  graceActions: 2,
  coinbaseMaturityBlocks: 120,
  finalityLagBlocks: 2,
  webWasmMemoryCapBytes: 512 * 1024 * 1024,
} as const;

/** Format `lem` as a canonical LEC decimal string (max 8 decimals, trimmed). */
export function formatLem(lem: bigint | number): string {
  const v = BigInt(lem);
  const whole = v / LEM_PER_LEC;
  const frac = v % LEM_PER_LEC;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(8, '0').replace(/0+$/, '');
  return `${whole.toString()}.${fracStr}`;
}

/** Parse a strict decimal LEC amount into `lem` (rejects commas, signs, exponent). */
export function parseLecToLem(input: string): bigint | null {
  if (!/^\d+(\.\d{1,8})?$/.test(input)) return null;
  if (/^0+(\.0+)?$/.test(input)) return null;
  const [whole, frac = ''] = input.split('.');
  const w = BigInt(whole ?? '0');
  const f = BigInt((frac + '00000000').slice(0, 8));
  return w * LEM_PER_LEC + f;
}
