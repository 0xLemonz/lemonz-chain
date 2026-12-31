/**
 * Pure wallet UI state helpers shared by wallet-pwa and its tests:
 * onboarding (1-tap + deferred backup), send evaluation (validation + poisoning +
 * privacy implications), and sync progress adaptation from WASM JSON.
 */
import {
  checkAddressPoisoning,
  validateDestination,
  type DestinationResult,
  type PoisoningFinding,
} from './address';
import { parseAmountLem } from './uri';
import { evaluatePrivacyImplications, type PrivacyContext, type PrivacyImplication } from './privacy-sheet';
import type { NetworkId } from './tokens';
import type { TrustState } from './trust';
import type { Lang } from './errors';

export type OnboardingStep = 'welcome' | 'creating' | 'ready';

export interface OnboardingState {
  step: OnboardingStep;
  backupDeferred: boolean;
  phraseSaved: boolean;
  recoveryPhrase: string;
  accountPath: string;
  errorCode: string | null;
}

export type OnboardingAction =
  | { type: 'create-start' }
  | { type: 'create-failed'; code: string }
  | { type: 'create-ready'; recoveryPhrase: string; accountPath: string }
  | { type: 'defer-backup' }
  | { type: 'backup-saved' }
  | { type: 'reset' };

export const initialOnboarding: OnboardingState = {
  step: 'welcome',
  backupDeferred: false,
  phraseSaved: false,
  recoveryPhrase: '',
  accountPath: '',
  errorCode: null,
};

export function onboardingReducer(state: OnboardingState, action: OnboardingAction): OnboardingState {
  switch (action.type) {
    case 'create-start':
      return { ...state, step: 'creating', errorCode: null };
    case 'create-failed':
      return { ...state, step: 'welcome', errorCode: action.code };
    case 'create-ready':
      return {
        ...state,
        step: 'ready',
        recoveryPhrase: action.recoveryPhrase,
        accountPath: action.accountPath,
        errorCode: null,
      };
    case 'defer-backup':
      return { ...state, backupDeferred: true, phraseSaved: false };
    case 'backup-saved':
      return { ...state, backupDeferred: false, phraseSaved: true };
    case 'reset':
      return { ...initialOnboarding };
  }
}

export interface SendInput {
  address: string;
  amountText: string;
  memoText: string;
  addressReused: boolean;
  addressPoisoning?: PoisoningFinding | null;
  hasMemoCustom?: boolean;
}

export interface SendEvaluation {
  destination: DestinationResult;
  amountLem: bigint | null;
  amountError: boolean;
  memoAllowed: boolean;
  poisoning: PoisoningFinding | null;
  implications: PrivacyImplication[];
  canReview: boolean;
}

export function evaluateSend(params: {
  input: SendInput;
  networkId: NetworkId;
  history: readonly string[];
  transport: TrustState | 'clearnet';
  sendMax?: boolean;
}): SendEvaluation {
  const { input, networkId, history, transport } = params;
  const destination = validateDestination(input.address.trim(), networkId);
  const amountLem = parseAmountLem(input.amountText.trim());
  const poisoning =
    input.addressPoisoning ?? (destination.ok ? checkAddressPoisoning(destination.canonical, history) : null);
  const memoAllowed = destination.ok && destination.memoAllowed;
  const hasMemo = (memoAllowed && input.memoText.trim().length > 0) || !!input.hasMemoCustom;
  let implications: PrivacyImplication[] = [];
  if (destination.ok) {
    const ctx: PrivacyContext = {
      recipientKind: destination.kind,
      addressPoisoning: poisoning !== null,
      addressReused: input.addressReused,
      isNewAddress: false,
      sendMax: params.sendMax ?? false,
      transport,
      hasMemo,
      amountLem: amountLem ?? 0n,
      poolCrossing: destination.kind === 'transparent-tu',
    };
    implications = evaluatePrivacyImplications(ctx);
  }
  const canReview = destination.ok && amountLem !== null;
  return {
    destination,
    amountLem,
    amountError: input.amountText.trim().length > 0 && amountLem === null,
    memoAllowed,
    poisoning,
    implications,
    canReview,
  };
}

/** Parse a `progress_json` / `sync_progress_json` payload from WASM. */
export interface WalletProgressLike {
  height: number;
  target_height: number;
  blocks_left: number;
  pct: number;
  eta_seconds: number | null;
  show_blocks_only: boolean;
}

export function parseProgress(raw: string): WalletProgressLike | null {
  try {
    const parsed = JSON.parse(raw) as { ok?: boolean; progress?: Record<string, unknown> } & Record<string, unknown>;
    const p = (parsed.progress ?? parsed) as Record<string, unknown>;
    if (typeof p.height !== 'number' || typeof p.target_height !== 'number') return null;
    return {
      height: p.height,
      target_height: p.target_height,
      blocks_left: typeof p.blocks_left === 'number' ? p.blocks_left : Math.max(0, p.target_height - p.height),
      pct: typeof p.pct === 'number' ? p.pct : 0,
      eta_seconds: typeof p.eta_seconds === 'number' ? p.eta_seconds : null,
      show_blocks_only: p.show_blocks_only === true,
    };
  } catch {
    return null;
  }
}

/**
 * Human note for the Spend-before-Sync anchor area (Wave 6 / P1-3).
 *
 * After a successful sync on a chain whose finalized height is still 0 there is no
 * anchor yet — telling the user to "sync before spending" would be misleading.
 */
export interface AnchorNoteInput {
  ok: boolean;
  anchorHeight?: number;
  remainingSeconds?: number;
  scanComplete: boolean;
  finalizedHeight: number | null;
  lastHeight: number | null;
  /** On-chain `shielded_note_tree_size` from `/v1/shielded/status` — `0` means the pool has no notes yet. */
  shieldedNoteTreeSize?: number | null;
  lang: Lang;
}

export function anchorStatusNote(input: AnchorNoteInput): string {
  const fa = input.lang === 'fa';
  if (input.ok) {
    const h = input.anchorHeight !== undefined ? String(input.anchorHeight) : '—';
    const s = input.remainingSeconds !== undefined ? String(input.remainingSeconds) : '—';
    return fa
      ? `لنگر Spend-before-Sync: بلاک ${h} · ${s} ثانیه اعتبار`
      : `Spend-before-Sync anchor: block ${h} · valid for ${s} s`;
  }
  // Wave 7A: an honestly empty shielded pool (0 notes on-chain) has no anchor to give —
  // say so calmly instead of the misleading “sync before spending” E-0604 error.
  if (input.scanComplete && input.shieldedNoteTreeSize === 0) {
    return fa
      ? 'هنوز هیچ نوت شیلددی روی زنجیره ثبت نشده — استخر خصوصی خالی است (۰ نوت).'
      : 'No shielded notes on-chain yet — pool is empty (0 notes).';
  }
  const scanned = input.lastHeight !== null ? String(input.lastHeight) : '—';
  if (input.scanComplete && input.finalizedHeight === 0) {
    return fa
      ? `تا بلاک ${scanned} همگام شد — در انتظار نهایی‌شدن (ارتفاع نهایی‌شده ۰)؛ هنوز لنگر در دسترس نیست.`
      : `Synced to block ${scanned} — waiting for finality (finalized height 0); no anchor available yet.`;
  }
  return fa
    ? 'لنگر معتبر در دسترس نیست (E-0604) — پیش از خرج‌کردن همگام‌سازی کن.'
    : 'No valid anchor (E-0604) — sync before spending.';
}

/** Labels used by the wallet/explorer (kept tiny; UI uses Lang). */
export function peerLabel(kind: 'shielded-zu' | 'transparent-tu', lang: Lang): string {
  if (lang === 'fa') return kind === 'shielded-zu' ? 'محرمانه (zu…)' : 'شفاف (tu…)';
  return kind === 'shielded-zu' ? 'Shielded (zu…)' : 'Transparent (tu…)';
}
