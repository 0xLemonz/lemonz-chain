/**
 * Shielded Swap (DEX) interface logic: quote math + EncryptedMempool / Shielded
 * Intents flow state machine. Pure functions (fully unit-tested).
 *
 * No privacy-in-flight claim: intents commit inside the EncryptedMempool and are
 * revealed in solver batches; amount, timing, pair choice and batch composition leak.
 */

export type DexPair = 'LEC/BTC' | 'LEC/XMR';
export type DexSide = 'sell_lec' | 'buy_lec';

export const DEX_SOLVER_FEE_BPS_MAX = 1000; // 10%
export const DEX_SLIPPAGE_BPS_MAX = 5000; // 50%
export const DEX_EXPIRY_MIN_BLOCKS = 10;
export const DEX_EXPIRY_MAX_BLOCKS = 240;
export const DEX_REFUND_DELAY_BLOCKS = 1440; // 24 h

export interface DexQuote {
  pair: DexPair;
  side: DexSide;
  amountInLem: bigint;
  amountInAsset: bigint; // asset sats (BTC/XMR) for sell_lec; lem for buy_lec
  midPriceScaled: bigint; // 1e8-scaled asset per LEC
  solverFeeBps: number;
  slippageBps: number;
  grossOut: bigint;
  solverFee: bigint;
  expectedOut: bigint;
  minOut: bigint;
  tipHeight: number;
  expiryBlocks: number;
  expiryHeight: number;
  refundHeight: number;
}

export type QuoteResult =
  | { ok: true; quote: DexQuote }
  | { ok: false; code: string; message: string };

const SCALE = 100_000_000n;

export function computeDexQuote(input: {
  pair: DexPair;
  side: DexSide;
  amountInLem?: bigint;
  amountInAsset?: bigint;
  midPriceScaled: bigint;
  solverFeeBps: number;
  slippageBps: number;
  tipHeight: number;
  expiryBlocks: number;
}): QuoteResult {
  const fail = (code: string, message: string): QuoteResult => ({ ok: false, code, message });
  if (!Number.isFinite(input.tipHeight) || input.tipHeight <= 0) {
    return fail('E-0404', 'Tip height is unknown — connect a protected route first.');
  }
  if (!Number.isInteger(input.expiryBlocks) || input.expiryBlocks < DEX_EXPIRY_MIN_BLOCKS || input.expiryBlocks > DEX_EXPIRY_MAX_BLOCKS) {
    return fail('E-0106', `Expiry must be between ${DEX_EXPIRY_MIN_BLOCKS} and ${DEX_EXPIRY_MAX_BLOCKS} blocks.`);
  }
  if (input.solverFeeBps < 0 || input.solverFeeBps > DEX_SOLVER_FEE_BPS_MAX) {
    return fail('E-0106', 'Solver fee is outside the allowed range (0–1000 bps).');
  }
  if (input.slippageBps < 0 || input.slippageBps > DEX_SLIPPAGE_BPS_MAX) {
    return fail('E-0106', 'Slippage tolerance is outside the allowed range (0–5000 bps).');
  }
  if (input.midPriceScaled <= 0n) return fail('E-0611', 'Mid price must be > 0.');
  const amountInLem = input.amountInLem ?? 0n;
  if (input.side === 'sell_lec') {
    if (amountInLem <= 0n) return fail('E-0106', 'Amount must be > 0.');
    const grossOut = (amountInLem * input.midPriceScaled) / SCALE;
    if (grossOut <= 0n) return fail('E-0106', 'Amount is too small for this pair.');
    const solverFee = (grossOut * BigInt(input.solverFeeBps)) / 10_000n;
    const expectedOut = grossOut - solverFee;
    const minOut = (expectedOut * BigInt(10_000 - input.slippageBps)) / 10_000n;
    if (expectedOut <= 0n || minOut <= 0n) return fail('E-0106', 'Net output after fees is zero.');
    const expiryHeight = input.tipHeight + input.expiryBlocks;
    return {
      ok: true,
      quote: {
        pair: input.pair,
        side: input.side,
        amountInLem,
        amountInAsset: 0n,
        midPriceScaled: input.midPriceScaled,
        solverFeeBps: input.solverFeeBps,
        slippageBps: input.slippageBps,
        grossOut,
        solverFee,
        expectedOut,
        minOut,
        tipHeight: input.tipHeight,
        expiryBlocks: input.expiryBlocks,
        expiryHeight,
        refundHeight: expiryHeight + DEX_REFUND_DELAY_BLOCKS,
      },
    };
  }
  // buy_lec: asset in → LEC out.
  const amountInAsset = input.amountInAsset ?? 0n;
  if (amountInAsset <= 0n) return fail('E-0106', 'Amount must be > 0.');
  const grossOut = (amountInAsset * SCALE) / input.midPriceScaled;
  if (grossOut <= 0n) return fail('E-0106', 'Amount is too small for this pair.');
  const solverFee = (grossOut * BigInt(input.solverFeeBps)) / 10_000n;
  const expectedOut = grossOut - solverFee;
  const minOut = (expectedOut * BigInt(10_000 - input.slippageBps)) / 10_000n;
  if (expectedOut <= 0n || minOut <= 0n) return fail('E-0106', 'Net output after fees is zero.');
  const expiryHeight = input.tipHeight + input.expiryBlocks;
  return {
    ok: true,
    quote: {
      pair: input.pair,
      side: input.side,
      amountInLem: 0n,
      amountInAsset,
      midPriceScaled: input.midPriceScaled,
      solverFeeBps: input.solverFeeBps,
      slippageBps: input.slippageBps,
      grossOut,
      solverFee,
      expectedOut,
      minOut,
      tipHeight: input.tipHeight,
      expiryBlocks: input.expiryBlocks,
      expiryHeight,
      refundHeight: expiryHeight + DEX_REFUND_DELAY_BLOCKS,
    },
  };
}

// ---------------------------------------------------------------------------------------------
// EncryptedMempool / Shielded Intents state machine
// ---------------------------------------------------------------------------------------------

export type DexPhase =
  | 'idle'
  | 'quoted'
  | 'intent_created'
  | 'committed'
  | 'revealed'
  | 'settled'
  | 'refunded'
  | 'failed';

export interface DexIntent {
  intentId: string;
  pair: DexPair;
  side: DexSide;
  amountIn: string;
  minOut: string;
  expiryHeight: number;
  refundHeight: number;
  nonce: string;
}

export interface DexState {
  phase: DexPhase;
  quote: DexQuote | null;
  intent: DexIntent | null;
  batchId: number | null;
  errorCode: string | null;
}

export const initialDexState: DexState = {
  phase: 'idle',
  quote: null,
  intent: null,
  batchId: null,
  errorCode: null,
};

export type DexAction =
  | { type: 'quote'; quote: DexQuote }
  | { type: 'create_intent'; intent: DexIntent }
  | { type: 'commit'; batchId: number }
  | { type: 'reveal' }
  | { type: 'settle' }
  | { type: 'refund' }
  | { type: 'fail'; code: string }
  | { type: 'reset' };

export function dexReducer(state: DexState, action: DexAction): DexState {
  switch (action.type) {
    case 'quote':
      return { ...initialDexState, phase: 'quoted', quote: action.quote };
    case 'create_intent':
      if (state.phase !== 'quoted' || !state.quote) return { ...state, errorCode: 'E-0106' };
      return { ...state, phase: 'intent_created', intent: action.intent };
    case 'commit':
      if (state.phase !== 'intent_created') return { ...state, errorCode: 'E-0106' };
      return { ...state, phase: 'committed', batchId: action.batchId };
    case 'reveal':
      if (state.phase !== 'committed') return { ...state, errorCode: 'E-0106' };
      return { ...state, phase: 'revealed' };
    case 'settle':
      if (state.phase !== 'revealed') return { ...state, errorCode: 'E-0106' };
      return { ...state, phase: 'settled' };
    case 'refund':
      if (state.phase !== 'committed' && state.phase !== 'revealed' && state.phase !== 'intent_created') {
        return { ...state, errorCode: 'E-0106' };
      }
      return { ...state, phase: 'refunded' };
    case 'fail':
      return { ...state, phase: 'failed', errorCode: action.code };
    case 'reset':
      return initialDexState;
  }
}

export interface DexStep {
  key: 'commit' | 'order_commit' | 'batch_reveal' | 'settlement';
  labelEn: string;
  labelFa: string;
  detailEn: string;
  detailFa: string;
}

export const DEX_STEPS: DexStep[] = [
  {
    key: 'commit',
    labelEn: 'Intent commit',
    labelFa: 'ثبت نیت (Commit)',
    detailEn: 'Your wallet signs a shielded intent; only a commitment enters the EncryptedMempool.',
    detailFa: 'کیف‌پول نیت محرمانه را امضا می‌کند؛ فقط تعهد آن وارد EncryptedMempool می‌شود.',
  },
  {
    key: 'order_commit',
    labelEn: 'Order commit',
    labelFa: 'تعهد سفارش',
    detailEn: 'The solver locks its side of the trade in a shared order commitment.',
    detailFa: 'حل‌کننده سمت خود معامله را در تعهد مشترک قفل می‌کند.',
  },
  {
    key: 'batch_reveal',
    labelEn: 'Batch reveal',
    labelFa: 'افشای دسته‌ای',
    detailEn: 'Intents are revealed together in solver batches; ordering is synchronized to limit MEV.',
    detailFa: 'نیت‌ها با هم در دسته‌های حل‌کننده افشا می‌شوند؛ ترتیب همگام می‌شود تا MEV کم شود.',
  },
  {
    key: 'settlement',
    labelEn: 'Settlement',
    labelFa: 'تسویه',
    detailEn: 'The LEC leg settles as a shielded transaction; the outer leg settles per the solver’s rail.',
    detailFa: 'سمت LEC به‌صورت تراکنش محرمانه تسویه می‌شود؛ سمت بیرونی طبق راه‌حل حل‌کننده تسویه می‌شود.',
  },
];

export const DEX_LEAKAGE_NOTICE = {
  titleEn: 'No privacy-in-flight claim',
  titleFa: 'هیچ ادعای حریم خصوصیِ در-flight وجود ندارد',
  bodyEn:
    'EncryptedMempool hides intent contents until the batch reveal. After reveal, the traded pair, amount, timing and batch composition are public — and the outer asset (BTC/XMR) settles on a transparent chain with KYC at the edge. Lemonz never holds your keys or your funds.',
  bodyFa:
    'EncryptedMempool محتوای نیت را تا افشای دسته‌ای پنهان می‌کند. پس از افشا، جفت معامله، مبلغ، زمان و ترکیب دسته عمومی می‌شود — و دارایی بیرونی (BTC/XMR) روی زنجیرهٔ شفاف و با KYC در لبه تسویه می‌شود. Lemonz هرگز کلید یا دارایی شما را نگه نمی‌دارد.',
  leakageEn: [
    'Amount and pair become public at batch reveal.',
    'Timing and batch composition can be correlated by observers.',
    'Outer-chain settlement links your edge identity (KYC) to the traded amount.',
    'Refunds after expiry are visible when they settle.',
  ],
  leakageFa: [
    'مبلغ و جفت معامله در افشای دسته‌ای عمومی می‌شود.',
    'زمان و ترکیب دسته برای ناظران قابل همبستگی است.',
    'تسویهٔ زنجیرهٔ بیرونی هویت لبه (KYC) را به مبلغ معامله وصل می‌کند.',
    'بازگشت وجه پس از انقضا هنگام تسویه قابل مشاهده است.',
  ],
} as const;

/** Generate a deterministic-looking intent id from quote fields + nonce (UI preview). */
export function previewIntent(quote: DexQuote, nonceHex: string): DexIntent {
  const amountIn = quote.side === 'sell_lec' ? quote.amountInLem.toString() : quote.amountInAsset.toString();
  const source = `${quote.pair}|${quote.side}|${amountIn}|${quote.minOut}|${quote.expiryHeight}|${nonceHex}`;
  let h = 0x811c9dc5;
  const bytes: number[] = [];
  for (let i = 0; i < source.length; i++) {
    h ^= source.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  for (let i = 0; i < 4; i++) bytes.push((h >>> (i * 8)) & 0xff);
  const intentId = bytes.map((b) => b.toString(16).padStart(2, '0')).join('') + nonceHex.slice(0, 8);
  return {
    intentId,
    pair: quote.pair,
    side: quote.side,
    amountIn,
    minOut: quote.minOut.toString(),
    expiryHeight: quote.expiryHeight,
    refundHeight: quote.refundHeight,
    nonce: nonceHex,
  };
}
