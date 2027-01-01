import { useState } from 'react';
import {
  AddressDiff,
  Banner,
  Button,
  CopyButton,
  ErrorCard,
  Field,
  GraftingStatus,
  MonoAddress,
  PrivacyImplicationsSheet,
  SectionCard,
  SyncProgressBar,
  TrustBadge,
  ViewingKeyWarningDialog,
  cx,
  formatLem,
  inputClass,
  lemViewToBigInt,
  shieldedLecPoolTotal,
  type CloudStatusResponse,
  type FaucetBalanceResponse,
  type FaucetClaimResponse,
  type Lang,
  type Lect1AmountParse,
  type Lect1PlanResult,
  type OnboardingState,
  type ObservedLike,
  type PrivacyImplication,
  type ProgressLike,
  type PublicAccountResponse,
  type PublicAddressCheck,
  type SendEvaluation,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
  type ShieldedSubmitResponse,
  type ShieldedNoteRecord,
  type OneTimeAddressRecord,
  type TrustState,
  type ViewingKeyExportAck,
  type VaultInfo,
  type WalletProgressLike,
  type PoisoningFinding,
  type ByocNodeValidation,
} from '@lec/core';
import { CopyHash, StatusPill } from '@lec/ui';
import {
  SHIELDED_DOMAIN_ID,
  SHIELDED_MAX_BUNDLE_BYTES,
  SHIELDED_PROVER_WASM_BUNDLED,
  SHIELDED_SETUP_LABEL_FALLBACK,
  SHIELDED_WIRE_MAGIC,
  SHIELDED_WIRE_VERSION,
  bytesToHex,
  parseLecs1Hex,
  parseLecs1Wire,
  truncateMiddle,
  type Lecs1Meta,
  type Lecs1ParseResult,
} from './shielded';
import { leHexToFrCanonical } from './shielded-poseidon';
import { parseShieldedAmountLem } from './shielded-keys';
import {
  activeOneTimeRecord,
  decodeUnshieldRecipient,
  formatDeadlineHeight,
  oneTimeAddressString,
  staticShieldedAddress,
  type UnshieldPreview,
} from './shielded-address';

/** Format a view amount (`number | string | bigint`) as a LEC decimal string; `—` when malformed. */
export function lemText(v: number | string | bigint | null | undefined): string {
  const b = lemViewToBigInt(v);
  if (b === null) return '—';
  try {
    return formatLem(b);
  } catch {
    return '—';
  }

}

export interface BalanceView {
  spendable: ObservedLike;
  pending: ObservedLike;
  incomplete: ObservedLike;
  restricted: ObservedLike;
  scanComplete: boolean;
  noteCount: number;
}

export interface GraftingInfo {
  size: number;
  completeSubtrees: number;
  grafted: number;
  verified: number;
}

/** Parse a decimal amount into integer units for `decimals` (strict, no float drift). */
export function parseAssetUnits(text: string, decimals: number): bigint | null {
  const t = text.trim();
  if (!/^\d+(\.\d+)?$/.test(t)) return null;
  if (decimals < 0 || decimals > 18) return null;
  const [whole, frac = ''] = t.split('.');
  if (frac.length > decimals) return null;
  const padded = (decimals === 0 ? '' : frac.padEnd(decimals, '0'));
  const digits = `${whole}${padded}`.replace(/^0+(?=\d)/, '');
  if (digits.length > 20) return null;
  return BigInt(digits === '' ? '0' : digits);
}

/** Format integer units for `decimals` (trimmed trailing zeros). */
export function formatUnitsPlain(value: bigint, decimals: number): string {
  if (decimals <= 0) return value.toString();
  const neg = value < 0n;
  const abs = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole.toString()}${frac.length > 0 ? `.${frac}` : ''}`;
}

const LEC_DEFAULT_ASSET: ShieldedAssetOption = {
  assetIdHex: '0'.repeat(64),
  symbol: 'LEC',
  decimals: 8,
  spendable: 0n,
  noteCount: 0,
};

// ---------------------------------------------------------------------------------------------
// Onboarding (1-tap + deferred backup)
// ---------------------------------------------------------------------------------------------

export function OnboardingScreen({
  lang,
  state,
  wasmReady = true,
  onStart,
  onRestore,
  onDeferBackup,
  onGoToBackup,
  onPhraseSaved,
  onReset,
}: {
  lang: Lang;
  state: OnboardingState;
  /** Phase 8 Wave 4 (P1): WASM crypto engine is loaded — CTAs stay disabled with a clear hint until ready. */
  wasmReady?: boolean;
  onStart: () => void;
  /** Restore an existing wallet from a 24-word BIP-39 phrase (normalized + validated by WASM). */
  onRestore?: (phrase: string) => void;
  onDeferBackup: () => void;
  onGoToBackup: () => void;
  onPhraseSaved: () => void;
  onReset: () => void;
}) {
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restorePhrase, setRestorePhrase] = useState('');
  if (state.step === 'welcome' || state.step === 'creating') {
    return (
      <SectionCard
        title={lang === 'fa' ? 'به Lemonz Wallet خوش آمدی' : 'Welcome to Lemonz Wallet'}
        subtitle={
          lang === 'fa'
            ? 'پیش‌فرض محرمانه (zu…) · کلیدها فقط در WASM دستگاه شما'
            : 'Shielded-first (zu…) · keys stay in this device’s WASM memory'
        }
        testId="onboarding-welcome"
      >
        <ul className="mb-4 space-y-1.5 text-xs leading-5 text-fg2">
          <li>• {lang === 'fa' ? 'ساخت کیف‌پول با یک لمس؛ پشتیبان‌گیری بعداً.' : 'One-tap wallet creation; backup can wait.'}</li>
          <li>• {lang === 'fa' ? 'هیچ تحلیلی و کوکی وجود ندارد.' : 'No analytics, no cookies, no clearnet fallback.'}</li>
          <li>• {lang === 'fa' ? 'کلید مشاهده هرگز قابل لغو نیست — قبل از اشتراک هشدار می‌بینی.' : 'Viewing access can never be revoked — you are warned before sharing.'}</li>
        </ul>
        {state.errorCode ? <ErrorCard code={state.errorCode} lang={lang} className="mb-3" /> : null}
        {!wasmReady ? (
          <p
            role="status"
            aria-live="polite"
            data-testid="wasm-loading-hint"
            className="mb-3 flex items-center gap-2 rounded-field border border-info/40 bg-info/10 px-2.5 py-2 text-xs text-fg2"
          >
            <span aria-hidden="true" className="inline-block h-2 w-2 animate-pulse rounded-full bg-info" />
            {lang === 'fa' ? 'در حال بارگذاری موتور رمزنگاری WASM…' : 'Loading WASM crypto engine…'}
          </p>
        ) : null}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={onStart}
            disabled={state.step === 'creating' || !wasmReady}
            data-testid="create-wallet"
            className="w-full sm:w-auto"
          >
            {state.step === 'creating'
              ? lang === 'fa'
                ? 'در حال ساخت…'
                : 'Creating…'
              : !wasmReady
                ? lang === 'fa'
                  ? 'در حال بارگذاری WASM…'
                  : 'Loading WASM…'
                : lang === 'fa'
                  ? 'ساخت کیف‌پول (یک لمس)'
                  : 'Create wallet (1 tap)'}
          </Button>
          <Button
            variant="secondary"
            onClick={() => setRestoreOpen((v) => !v)}
            disabled={state.step === 'creating' || !wasmReady}
            data-testid="restore-wallet"
            className="w-full sm:w-auto"
          >
            {lang === 'fa' ? 'بازیابی از ۲۴ کلمه' : 'Restore from 24 words'}
          </Button>
        </div>
        {restoreOpen ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-surface2/60 p-3" data-testid="restore-panel">
            <Field
              label={lang === 'fa' ? 'عبارت بازیابی ۲۴ کلمه‌ای (BIP-39)' : '24-word BIP-39 recovery phrase'}
              hint={
                lang === 'fa'
                  ? 'هر ۲۴ کلمه را با فاصله بچسبان؛ همه‌چیز محلی می‌ماند و هرگز ارسال نمی‌شود.'
                  : 'Paste all 24 words separated by spaces; everything stays local and is never sent.'
              }
            >
              <textarea
                className={cx(inputClass, 'min-h-[96px] py-2 font-mono text-xs')}
                dir="ltr"
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                placeholder="word1 word2 … word24"
                value={restorePhrase}
                onChange={(e) => setRestorePhrase(e.target.value)}
                data-testid="restore-phrase-input"
              />
            </Field>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Button
                onClick={() => onRestore?.(restorePhrase)}
                disabled={restorePhrase.trim().length === 0 || !wasmReady}
                data-testid="restore-confirm"
              >
                {lang === 'fa' ? 'بازیابی کیف‌پول' : 'Restore wallet'}
              </Button>
              <Button variant="ghost" onClick={() => setRestorePhrase('')} data-testid="restore-clear">
                {lang === 'fa' ? 'پاک‌کردن' : 'Clear'}
              </Button>
            </div>
          </div>
        ) : null}
      </SectionCard>
    );
  }
  return (
    <SectionCard
      title={lang === 'fa' ? 'کیف‌پول ساخته شد' : 'Wallet created'}
      subtitle={state.accountPath}
      testId="onboarding-ready"
    >
      {state.backupDeferred ? (
        <Banner tone="warn" className="mb-3">
          {lang === 'fa'
            ? 'پشتیبان‌گیری به تعویق افتاد: هنوز عبارت بازیابی را ذخیره نکرده‌ای. بدون آن، بازیابی کیف‌پول ممکن نیست.'
            : 'Backup deferred: you have not saved a recovery phrase yet. Without it this wallet cannot be restored.'}
        </Banner>
      ) : state.phraseSaved ? (
        <Banner tone="success" className="mb-3">
          {lang === 'fa' ? 'عبارت بازیابی ذخیره شد.' : 'Recovery phrase saved.'}
        </Banner>
      ) : null}
      <div className="flex flex-col gap-2 sm:flex-row">
        <Button onClick={onGoToBackup} data-testid="go-backup">
          {lang === 'fa' ? 'پشتیبان‌گیری (عبارت بازیابی)' : 'Set up recovery backup'}
        </Button>
        {state.backupDeferred ? null : (
          <Button variant="secondary" onClick={onDeferBackup} data-testid="defer-backup">
            {lang === 'fa' ? 'بعداً' : 'Later'}
          </Button>
        )}
        {state.phraseSaved ? (
          <Button variant="secondary" onClick={onPhraseSaved}>
            {lang === 'fa' ? 'تأیید ذخیره' : 'Mark saved'}
          </Button>
        ) : null}
        <Button variant="ghost" onClick={onReset}>
          {lang === 'fa' ? 'شروع دوباره' : 'Start over'}
        </Button>
      </div>
    </SectionCard>
  );
}

/** Honest scan-state copy for the activity ledger: before the first sync there is no
 * error to report yet — show “not synced yet” with NO E-0403 badge. */
export function scanStateLabel(scanComplete: boolean, notSyncedYet: boolean, lang: Lang): string {
  const fa = lang === 'fa';
  if (scanComplete) return fa ? 'کامل' : 'complete';
  if (notSyncedYet) return fa ? 'هنوز همگام‌نشده' : 'not synced yet';
  return fa ? 'ناتمام — E-0403' : 'incomplete — E-0403';
}

/**
 * Phase 12B F-1 — calm honest scan state for the live Cloud-LEC (BN254 Groth16) chain.
 * There the shielded note tree is synced through `/v1/shielded/leaves` (BN254 notes),
 * so the legacy Halo2 compact-frontier scan does not apply and must NOT surface E-0403.
 */
export function bn254ScanStateLabel(tipHeight: number | null, leavesSynced: boolean, lang: Lang): string {
  const fa = lang === 'fa';
  const tip = tipHeight !== null ? String(tipHeight) : '—';
  if (leavesSynced) {
    return fa
      ? `همگام با برگ‌های محرمانهٔ BN254 (ارتفاع نوک ${tip})`
      : `Synced via BN254 shielded leaves (tip height ${tip})`;
  }
  return fa
    ? `زنجیرهٔ درختی BN254 — در انتظار برگ‌های محرمانه (ارتفاع نوک ${tip})`
    : `BN254 leaf-tree chain — awaiting shielded leaves (tip height ${tip})`;
}

// ---------------------------------------------------------------------------------------------
// Home — ONE private LEC coin: unified Private LEC card + MASP v3 private assets
// ---------------------------------------------------------------------------------------------

export interface HomeShieldedSummary {
  /** True after the first successful GET /v1/shielded/leaves sync for this wallet. */
  synced: boolean;
  /** Confirmed unspent MASP notes total, in lemoni (bigint — no float drift). */
  confirmedLem: bigint;
  /** Pending (`status === 'pending'`) notes total, in lemoni. */
  pendingLem: bigint;
  confirmedCount: number;
  pendingCount: number;
  /** Confirmed legacy v1/v2 LEC notes still spendable through the `is_legacy` branch. */
  legacyConfirmedCount?: number;
  legacyConfirmedLem?: bigint;
}

/** Honest live-registry state of a MASP v3 private asset. */
export type MaspAssetLiveStatus = 'live' | 'pending' | 'created';

/** One private MASP v3 asset held as shielded notes (aggregated locally from the vault). */
export interface HomeAssetSummary {
  /** 32-byte LE Fr hex asset tag (`asset_id`). */
  assetIdHex: string;
  symbol: string;
  decimals: number;
  /** Confirmed spendable units (or lemoni for LEC) in this asset. */
  spendable: bigint;
  /** Pending units in this asset. */
  pending: bigint;
  noteCount: number;
  /** Registry state from `GET /v1/masp/assets` (Live / Pending / Created). */
  status?: MaspAssetLiveStatus;
  /** Optional turnstile metadata from the live registry. */
  name?: string;
  totalSupply?: string;
  maxSupply?: string;
  createdHeight?: number;
  txid?: string | null;
  /** True when this wallet holds the one-time creator key for the asset. */
  hasCreatorKey?: boolean;
}

export interface HomeBalanceTile {
  testId: string;
  label: string;
  /** Decimal LEC string, or '—' when the value is genuinely unknown (never a fake 0). */
  value: string;
  known: boolean;
  /** Small neutral status chip (e.g. "waiting for block", "Not synced yet"), or null. */
  chip: string | null;
  subtitle: string;
  tone: 'accent' | 'default';
}

function formatUnits(value: bigint, decimals: number): string {
  if (decimals <= 0) return value.toString();
  const neg = value < 0n;
  const abs = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole.toString()}${frac.length > 0 ? `.${frac}` : ''}`;
}

/**
 * Pure builder for the unified Home summary tiles (Shielded-Only):
 * **Private LEC** (spendable), **Pending**, **Notes**, **Legacy v1** — there is no
 * public/transparent balance anywhere on the Shielded-Only chain.
 */
export function buildHomeBalanceTiles(lang: Lang, shielded: HomeShieldedSummary): HomeBalanceTile[] {
  const fa = lang === 'fa';
  const known = shielded.synced;
  const legacyCount = shielded.legacyConfirmedCount ?? 0;
  const legacyLem = shielded.legacyConfirmedLem ?? 0n;
  const chipNotSynced = fa ? 'همگام‌نشده' : 'Not synced yet';
  const chipWaitingBlock = fa ? 'در انتظار بلاک' : 'waiting for block';

  const privateTile: HomeBalanceTile = {
    testId: 'balance-private',
    label: fa ? 'LEC خصوصی' : 'Private LEC',
    value: known ? formatLem(shielded.confirmedLem) : '—',
    known,
    chip: known ? (shielded.pendingLem > 0n ? chipWaitingBlock : null) : chipNotSynced,
    subtitle: known
      ? fa
        ? `قابل‌خرج ${formatLem(shielded.confirmedLem)} · در انتظار ${formatLem(shielded.pendingLem)} · ${shielded.confirmedCount} یادداشت`
        : `Spendable ${formatLem(shielded.confirmedLem)} · Pending ${formatLem(shielded.pendingLem)} · ${shielded.confirmedCount} note${shielded.confirmedCount === 1 ? '' : 's'}`
      : fa
        ? 'برای بارگذاری «همگام‌سازی برگه‌های محرمانه» را بزن'
        : 'Press “Sync shielded leaves” to load it',
    tone: 'accent',
  };

  const pendingTile: HomeBalanceTile = {
    testId: 'balance-pending',
    label: fa ? 'در انتظار' : 'Pending',
    value: known ? formatLem(shielded.pendingLem) : '—',
    known,
    chip: shielded.pendingLem > 0n ? chipWaitingBlock : null,
    subtitle: known
      ? shielded.pendingLem > 0n
        ? fa
          ? `${shielded.pendingCount} یادداشت در انتظار تأیید در برگه‌ها`
          : `${shielded.pendingCount} note${shielded.pendingCount === 1 ? '' : 's'} waiting for a block`
        : fa
          ? 'یادداشت در انتظاری نیست'
          : 'no pending notes'
      : chipNotSynced,
    tone: 'default',
  };

  const notesTile: HomeBalanceTile = {
    testId: 'balance-notes',
    label: fa ? 'یادداشت‌ها' : 'Notes',
    value: known ? String(shielded.confirmedCount) : '—',
    known,
    chip: null,
    subtitle: known
      ? fa
        ? `${shielded.confirmedCount} تأییدشده · ${shielded.pendingCount} در انتظار`
        : `${shielded.confirmedCount} confirmed · ${shielded.pendingCount} pending`
      : chipNotSynced,
    tone: 'default',
  };

  const legacyTile: HomeBalanceTile = {
    testId: 'balance-legacy',
    label: fa ? 'میراث v1' : 'Legacy v1',
    value: known ? formatLem(legacyLem) : '—',
    known,
    chip: legacyCount > 0 ? (fa ? 'قابل‌خرج' : 'spendable') : null,
    subtitle: known
      ? legacyCount > 0
        ? fa
          ? `${legacyCount} یادداشت قدیمی — با ارسال بعدی خودکار به v3 ارتقا می‌یابد`
          : `${legacyCount} legacy note${legacyCount === 1 ? '' : 's'} — auto-upgraded to v3 on your next send`
        : fa
          ? 'یادداشت قدیمی باقی نمانده'
          : 'No legacy notes left'
      : chipNotSynced,
    tone: 'default',
  };

  return [privateTile, pendingTile, notesTile, legacyTile];
}

export function HomeScreen({
  lang,
  shielded,
  assets,
}: {
  lang: Lang;
  /** Real MASP shielded note summary (confirmed + pending, from the encrypted note store). */
  shielded: HomeShieldedSummary;
  /** Private MASP v3 token assets held as shielded notes (LEC excluded). */
  assets?: readonly HomeAssetSummary[];
}) {
  const fa = lang === 'fa';
  const tiles = buildHomeBalanceTiles(lang, shielded);
  const tokenAssets = assets ?? [];
  return (
    <div className="space-y-4" data-testid="home-screen">
      <Banner tone="info">
        <span data-testid="home-balance-note">
          {fa
            ? 'یک سکهٔ خصوصی LEC: تمام موجودی تو در یادداشت‌های محرمانهٔ MASP v3 است — هیچ موجودی یا آدرس شفافی وجود ندارد. اعداد از ایندکسر زنده خوانده می‌شوند؛ هر جا هنوز همگام نشده «—» نمایش داده می‌شود، نه صفر ساختگی.'
            : 'One private LEC coin: your whole balance lives in MASP v3 shielded notes — there is no transparent balance or address. Numbers come from the live indexer; anything not synced yet shows “—” — never a fake zero.'}
        </span>
      </Banner>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4" data-testid="home-balance-tiles">
        {tiles.map((tile) => (
          <div
            key={tile.testId}
            data-testid={tile.testId}
            data-known={tile.known ? 'true' : 'false'}
            className={cx(
              'flex min-w-0 flex-col rounded-card border p-3',
              tile.tone === 'accent' ? 'border-accent/50 bg-accent/5' : 'border-borderSubtle bg-surface2/60',
            )}
          >
            <div className="break-words text-[11px] font-semibold uppercase tracking-wide text-fg3">{tile.label}</div>
            <div className="mt-1.5 flex flex-wrap items-baseline gap-x-1.5 gap-y-1">
              <span className={cx('inline-flex items-baseline gap-1', tile.known ? 'text-fg' : 'text-fg3')}>
                <bdi
                  dir="ltr"
                  data-testid={`${tile.testId}-value`}
                  className={cx('font-mono text-xl tabular-nums', tile.known && 'font-semibold')}
                >
                  {tile.value}
                </bdi>
                {tile.known && tile.testId !== 'balance-notes' ? <span className="text-xs text-fg3">LEC</span> : null}
              </span>
              {tile.chip ? (
                <span
                  data-testid={`${tile.testId}-chip`}
                  className="max-w-full break-words rounded-chip border border-borderSubtle bg-surface1 px-1.5 py-0.5 text-[10px] text-fg3"
                >
                  {tile.chip}
                </span>
              ) : null}
            </div>
            <p
              data-testid={`${tile.testId}-subtitle`}
              className="mt-1 break-words text-[11px] leading-4 text-fg3 [overflow-wrap:anywhere]"
            >
              {tile.subtitle}
            </p>
          </div>
        ))}
      </div>
      <section
        className="rounded-card border border-borderSubtle bg-surface1 p-3 shadow-e2"
        data-testid="masp-assets-card"
      >
        <div className="mb-2 flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-fg">{fa ? 'دارایی‌های خصوصی MASP v3' : 'Private MASP v3 assets'}</h2>
          <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 text-[10px] text-fg3">
            {tokenAssets.length > 0
              ? fa
                ? `${tokenAssets.length} دارایی`
                : `${tokenAssets.length} asset${tokenAssets.length === 1 ? '' : 's'}`
              : 'v3 MASP'}
          </span>
        </div>
        {tokenAssets.length === 0 ? (
          <p className="text-[11px] leading-5 text-fg3" data-testid="masp-assets-empty">
            {fa
              ? 'هنوز توکن خصوصی نداری — در بخش «توکن‌ها» می‌توانی کارخانهٔ توکن MASP v3 را بسازی.'
              : 'No private tokens yet — create one from the MASP v3 token factory in Tokens.'}
          </p>
        ) : (
          <ul className="space-y-1.5" data-testid="masp-assets-list">
            {tokenAssets.map((asset) => {
              const assetId = asset.assetIdHex.toLowerCase();
              const status: MaspAssetLiveStatus =
                asset.status ??
                (asset.noteCount > 0 || asset.spendable > 0n || asset.pending > 0n ? 'live' : 'created');
              const badgeLabel =
                status === 'live'
                  ? fa
                    ? 'زنده'
                    : 'Live'
                  : status === 'pending'
                    ? fa
                      ? 'در انتظار · منتظر بلاک بعدی'
                      : 'Pending · awaiting next block'
                    : fa
                      ? 'ساخته‌شده · هنوز یادداشت ضرب‌شده‌ای ندارد'
                      : 'Created · no minted notes yet';
              const badgeClass =
                status === 'live'
                  ? 'border-success/50 bg-success/10 text-success'
                  : status === 'pending'
                    ? 'border-warning/50 bg-warning/10 text-warning'
                    : 'border-borderSubtle bg-surface2 text-fg3';
              let supplyLine: string | null = null;
              if (asset.totalSupply !== undefined) {
                try {
                  const total = formatUnits(BigInt(asset.totalSupply), asset.decimals);
                  const max = asset.maxSupply !== undefined ? formatUnits(BigInt(asset.maxSupply), asset.decimals) : null;
                  supplyLine = max !== null ? `${total} / ${max}` : total;
                } catch {
                  supplyLine = null;
                }
              }
              return (
                <li
                  key={assetId}
                  data-testid="masp-asset-row"
                  data-asset-id={assetId}
                  data-status={status}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-field border border-borderSubtle bg-canvas px-2.5 py-1.5"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-xs font-semibold text-fg">{asset.symbol}</span>
                      <span
                        data-testid="masp-asset-badge"
                        data-status={status}
                        className={cx(
                          'inline-flex max-w-full items-center rounded-chip border px-1.5 py-0.5 text-[10px] font-semibold',
                          badgeClass,
                        )}
                      >
                        {badgeLabel}
                      </span>
                    </div>
                    <bdi
                      dir="ltr"
                      data-testid="masp-asset-id"
                      title={assetId}
                      className="mt-0.5 block break-all font-mono text-[10px] text-fg3"
                    >
                      {assetId.slice(0, 16)}…{assetId.slice(-8)}
                    </bdi>
                    {supplyLine !== null ? (
                      <div className="mt-0.5 text-[10px] text-fg3" data-testid="masp-asset-supply">
                        {fa ? 'عرضه' : 'Supply'}{' '}
                        <bdi dir="ltr" className="font-mono tabular-nums">
                          {supplyLine}
                        </bdi>
                      </div>
                    ) : null}
                  </div>
                  <div className="text-right">
                    <div className="font-mono text-xs tabular-nums text-fg" dir="ltr" data-testid="masp-asset-spendable">
                      {formatUnits(asset.spendable, asset.decimals)}
                    </div>
                    <div className="text-[10px] text-fg3" data-testid="masp-asset-notes">
                      {fa
                        ? `${asset.noteCount} یادداشت خصوصی`
                        : `${asset.noteCount} private note${asset.noteCount === 1 ? '' : 's'}`}
                    </div>
                    {asset.pending > 0n ? (
                      <div className="text-[10px] text-warning" data-testid="masp-asset-pending-amount">
                        {formatUnits(asset.pending, asset.decimals)} {fa ? 'در انتظار' : 'pending'}
                      </div>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

/**
 * Legacy Halo2 verification sync (`/v1/compact` + `/v1/subtrees`, VERIFY_EVERY = 16).
 * Collapsed by default at the bottom of Home so a normal user never sees a legacy
 * `E-0403`/`E-0404` on load, while it stays reachable for debugging and existing tests.
 */
export function LegacyHalo2SyncDetails({
  lang,
  progress,
  grafting,
  kickingIdle = false,
  bn254Tip = null,
  trustState,
  syncing,
  syncErrorCode,
  lastHeight,
  anchorNote,
  onSync,
  onRetryTransport,
}: {
  lang: Lang;
  progress: WalletProgressLike | null;
  grafting: GraftingInfo;
  kickingIdle?: boolean;
  /** Phase 12B F-1 — live Cloud-LEC BN254 tip when the legacy Halo2 scan does not apply. */
  bn254Tip?: number | null;
  trustState: TrustState;
  syncing: boolean;
  syncErrorCode: string | null;
  lastHeight: number | null;
  anchorNote: string | null;
  onSync: () => void;
  onRetryTransport: () => void;
}) {
  const blocked = trustState === 'blocked';
  const fa = lang === 'fa';
  return (
    <details
      data-testid="legacy-halo2-sync-details"
      className="group rounded-card border border-borderSubtle bg-surface1/50"
    >
      <summary className="flex cursor-pointer list-none items-center justify-between gap-2 rounded-card px-3 py-2.5 text-xs font-semibold text-fg3 hover:text-fg [&::-webkit-details-marker]:hidden">
        <span className="flex min-w-0 items-center gap-2">
          <span aria-hidden="true" className="inline-block shrink-0 transition-transform group-open:rotate-90">
            ▸
          </span>
          <span className="break-words">
            {fa ? 'پیشرفته — بازبینی سینک قدیمی Halo2' : 'Advanced — legacy Halo2 sync inspector'}
          </span>
        </span>
        <span className="shrink-0 font-mono text-[10px] font-normal text-fg3">legacy</span>
      </summary>
      <div className="border-t border-borderSubtle p-3">
        {bn254Tip !== null ? (
          <Banner tone="info" className="mb-3" data-testid="legacy-halo2-bn254-note">
            {fa
              ? `این زنجیرهٔ Cloud-LEC (BN254 Groth16) است: درخت یادداشت‌های محرمانه از /v1/shielded/leaves همگام می‌شود و اسکن قدیمی Halo2 روی compact اعمال نمی‌شود (ارتفاع نوک ${bn254Tip}).`
              : `This is a live Cloud-LEC (BN254 Groth16) chain: the shielded note tree syncs via /v1/shielded/leaves, so the legacy Halo2 compact scan does not apply (tip height ${bn254Tip}).`}
          </Banner>
        ) : kickingIdle ? (
          <Banner tone="info" className="mb-3">
            {fa
              ? 'سینک قدیمی Halo2 هنوز اجرا نشده — «همگام‌سازی» را بزن تا وضعیت قدیمی بارگذاری شود.'
              : 'Legacy Halo2 sync has not run yet — press Sync now to load it.'}
          </Banner>
        ) : null}
        <SectionCard
          title={fa ? 'همگام‌سازی محرمانه' : 'Private sync'}
          subtitle={
            fa
              ? 'فقط /v1/compact و /v1/subtrees — هرگز /v1/tx/{txid}'
              : 'Only /v1/compact and /v1/subtrees — never /v1/tx/{txid}'
          }
          testId="sync-card"
          actions={<TrustBadge state={trustState} lang={lang} onRetry={onRetryTransport} />}
        >
          {progress ? (
            <SyncProgressBar progress={progress as ProgressLike} lang={lang} />
          ) : (
            <p className="text-xs text-fg3">
              {fa ? 'هنوز همگام‌سازی شروع نشده.' : 'Sync has not started yet.'}
            </p>
          )}
          <div className="mt-3">
            <GraftingStatus
              size={grafting.size}
              completeSubtrees={grafting.completeSubtrees}
              grafted={grafting.grafted}
              verified={grafting.verified}
              idle={kickingIdle}
              lang={lang}
            />
          </div>
          {syncErrorCode ? (
            <div className="mt-3">
              <ErrorCard code={syncErrorCode} lang={lang} onRetry={blocked ? undefined : onSync} />
            </div>
          ) : null}
          {blocked ? (
            <Banner tone="danger" className="mt-3">
              {fa
                ? 'مسیر محافظت‌شده‌ای تنظیم نشده (نود محلی / OHTTP / Tor). ارسال و همگام‌سازی متوقف است — کیف‌پول هرگز به clearnet برنمی‌گردد.'
                : 'No protected route is configured (local node / OHTTP / Tor). Sending and syncing are stopped — the wallet never falls back to clearnet.'}
            </Banner>
          ) : null}
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button onClick={onSync} disabled={blocked || syncing} data-testid="sync-button">
              {syncing ? (fa ? 'در حال همگام‌سازی…' : 'Syncing…') : fa ? 'همگام‌سازی' : 'Sync now'}
            </Button>
            {lastHeight !== null ? (
              <span className="text-xs text-fg3">
                {fa ? 'آخرین بلاک اسکن‌شده: ' : 'Last scanned block: '}
                <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                  {lastHeight}
                </bdi>
              </span>
            ) : null}
          </div>
          {anchorNote ? <p className="mt-2 text-[11px] text-fg3">{anchorNote}</p> : null}
        </SectionCard>
      </div>
    </details>
  );
}

// ---------------------------------------------------------------------------------------------
// Receive — addresses + ZIP-321 builder
// ---------------------------------------------------------------------------------------------

export function ReceiveScreen({
  lang,
  shieldedOwnerPkHex,
  addresses,
  activeIndex,
  onActiveIndex,
  onNewAddress,
  amountText,
  onAmountText,
  memoText,
  onMemoText,
  messageText,
  onMessageText,
  builtUri,
  onBuildUri,
  uriError,
  oneTimeAddresses,
  onNewOneTimeAddress,
  oneTimeBusy,
  oneTimeMessage,
  networkId,
}: {
  lang: Lang;
  /** Real Shielded BN254 receiving key (`owner_pk`, 32-byte LE Fr hex = 64 hex chars). */
  shieldedOwnerPkHex: string | null;
  /** Legacy Halo2 `zu…` addresses (kept only inside the collapsed advanced drawer). */
  addresses: string[];
  activeIndex: number;
  onActiveIndex: (i: number) => void;
  onNewAddress: () => void;
  amountText: string;
  onAmountText: (v: string) => void;
  memoText: string;
  onMemoText: (v: string) => void;
  messageText: string;
  onMessageText: (v: string) => void;
  builtUri: string | null;
  onBuildUri: () => void;
  uriError: string | null;
  /** Phase 9B — local one-time/stealth address book (vault-only, encrypted). */
  oneTimeAddresses?: readonly OneTimeAddressRecord[];
  onNewOneTimeAddress?: () => void;
  oneTimeBusy?: boolean;
  oneTimeMessage?: { ok: boolean; code?: string | null; message?: string | null } | null;
  /** Active wallet network id for address encoding (defaults to testnet 0x54). */
  networkId?: number;
}) {
  const fa = lang === 'fa';
  const current = addresses[activeIndex] ?? '';
  const otNet = networkId ?? 0x54;
  const otRecords = oneTimeAddresses ?? [];
  const activeOt = activeOneTimeRecord(otRecords) ?? null;
  const staticAddr = staticShieldedAddress(shieldedOwnerPkHex, otNet);
  const otBadgeLabel = (r: OneTimeAddressRecord): string =>
    r.status === 'fresh'
      ? fa
        ? 'فعال'
        : 'Active'
      : r.status === 'used'
        ? fa
          ? 'استفاده‌شده'
          : 'Used'
        : fa
          ? 'بازنشسته'
          : 'Retired';
  return (
    <div className="space-y-4" data-testid="receive-screen">
      {/* 2b) Phase 9B — One-Time Diversified / Stealth Address (zuot1…) — zero server calls */}
      <SectionCard
        title={fa ? 'آدرس یک‌بارمصرف — Stealth (zuot1…)' : 'One-Time Address — Stealth (zuot1…)'}
        subtitle={
          fa
            ? 'برای هر پرداخت یک آدرس تازه؛ کاملاً محلی و بدون تماس با سرور — آدرس‌های قبلی همچنان پول می‌گیرند.'
            : 'A fresh address per payment; purely local, zero server calls — previous addresses still receive funds.'
        }
        testId="receive-onetime-card"
        actions={
          <span
            data-testid="receive-onetime-badge"
            className="inline-flex items-center rounded-chip border border-success/50 bg-success/10 px-2 py-0.5 text-[10px] font-semibold text-success"
          >
            {fa ? 'یک‌بارمصرف — Stealth' : 'One-time — stealth'}
          </span>
        }
      >
        {/* Static / Primary shielded address (zu21…) */}
        <div className="rounded-card border border-borderSubtle bg-canvas p-3" data-testid="receive-static-address-block">
          <div className="break-words text-[10px] font-semibold uppercase tracking-wide text-fg3">
            {fa ? 'آدرس ثابت / اصلی (zu2…)' : 'Static / Primary address (zu2…)'}
          </div>
          {staticAddr ? (
            <>
              <MonoAddress value={staticAddr} full testId="receive-static-address" className="mt-1" />
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <CopyButton value={staticAddr} lang={lang} label={fa ? 'کپی آدرس ثابت' : 'Copy static address'} />
              </div>
              <p className="mt-1 text-[10px] leading-4 text-fg3">
                {fa
                  ? 'آدرس ثابت قابل استفادهٔ مجدد است — کمترین حریم خصوصی؛ در صورت امکان از آدرس یک‌بارمصرف استفاده کن.'
                  : 'Static address is reusable — lowest privacy. Prefer a one-time address whenever possible.'}
              </p>
            </>
          ) : (
            <p className="mt-1 text-[11px] text-fg3" data-testid="receive-static-address-missing">
              {fa ? 'در حال مشتق‌سازی آدرس ثابت از کلید محرمانه…' : 'Deriving the static address from your shielded key…'}
            </p>
          )}
        </div>

        {/* Active one-time address (zuot1…) */}
        <div className="mt-3 rounded-card border border-accent/40 bg-accent/5 p-3" data-testid="receive-onetime-active">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-[10px] font-semibold uppercase tracking-wide text-fg3">
              {fa ? 'آدرس یک‌بارمصرف فعلی (zuot1…)' : 'Current one-time address (zuot1…)'}
            </span>
            {activeOt ? (
              <span
                data-testid="receive-onetime-active-badge"
                data-status={activeOt.status}
                className={cx(
                  'rounded-chip px-2 py-0.5 text-[10px] font-semibold',
                  activeOt.status === 'fresh' ? 'bg-success/10 text-success' : 'bg-surface2 text-fg3',
                )}
              >
                {otBadgeLabel(activeOt)}
              </span>
            ) : null}
          </div>
          {activeOt ? (
            <>
              <MonoAddress
                value={oneTimeAddressString(activeOt, otNet)}
                full
                testId="receive-onetime-address"
                className="mt-1"
              />
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <CopyButton
                  value={oneTimeAddressString(activeOt, otNet)}
                  lang={lang}
                  label={fa ? 'کپی آدرس یک‌بارمصرف' : 'Copy one-time address'}
                />
                <span className="font-mono text-[10px] text-fg3" data-testid="receive-onetime-index">
                  index <bdi dir="ltr">{activeOt.index}</bdi>
                </span>
              </div>
            </>
          ) : (
            <p className="mt-1 text-[11px] text-fg3" data-testid="receive-onetime-empty">
              {fa
                ? 'هنوز آدرس یک‌بارمصرفی نساخته‌ای — دکمهٔ «آدرس یک‌بارمصرف جدید» را بزن.'
                : 'No one-time address yet — press “New one-time address”.'}
            </p>
          )}
          <div className="mt-3">
            <Button
              onClick={() => onNewOneTimeAddress?.()}
              disabled={!onNewOneTimeAddress || oneTimeBusy === true}
              data-testid="receive-onetime-new-button"
            >
              {fa ? 'آدرس یک‌بارمصرف جدید' : 'New one-time address'}
            </Button>
          </div>
          {oneTimeMessage && !oneTimeMessage.ok ? (
            <p className="mt-1 text-[11px] text-danger" data-testid="receive-onetime-error">
              <bdi dir="ltr" className="font-mono">
                {oneTimeMessage.code ?? 'E-0702'}
              </bdi>
              {oneTimeMessage.message ? ` — ${oneTimeMessage.message}` : ''}
            </p>
          ) : null}
          <p className="mt-2 text-[11px] leading-5 text-warning" data-testid="receive-onetime-prior-note">
            {fa
              ? 'آدرس‌های قبلی هنوز پول دریافت می‌کنند، ولی استفادهٔ دوباره از آن‌ها حریم خصوصی را کم می‌کند.'
              : 'Previous addresses still receive funds, but reusing them lowers privacy.'}
          </p>
        </div>

        {otRecords.length > 0 ? (
          <ul className="mt-3 space-y-1" data-testid="receive-onetime-list">
            {otRecords.map((r) => {
              const addr = oneTimeAddressString(r, otNet);
              return (
                <li
                  key={r.index}
                  data-testid="receive-onetime-row"
                  data-status={r.status}
                  data-ot-index={r.index}
                  className="rounded-field border border-borderSubtle bg-canvas px-2 py-1.5 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-fg3">
                      #<bdi dir="ltr">{r.index}</bdi>
                    </span>
                    <span className="flex items-center gap-2">
                      <span
                        data-testid="receive-onetime-row-status"
                        className={cx(
                          'rounded-chip px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                          r.status === 'fresh' ? 'bg-success/10 text-success' : 'bg-surface2 text-fg3',
                        )}
                      >
                        {otBadgeLabel(r)}
                      </span>
                      {typeof r.use_count === 'number' && r.use_count > 1 ? (
                        <span className="rounded-chip bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning" data-testid="receive-onetime-reuse-count">
                          x<bdi dir="ltr">{r.use_count}</bdi>
                        </span>
                      ) : null}
                    </span>
                  </div>
                  <MonoAddress value={addr} full testId="receive-onetime-row-address" className="mt-1 !text-[11px]" />
                  {r.status !== 'fresh' || (r.use_count ?? 0) > 1 ? (
                    <p className="mt-1 text-[10px] leading-4 text-warning" data-testid="receive-onetime-reuse-warning">
                      {fa
                        ? 'این آدرس یک‌بارمصرف قبلاً استفاده شده — پول امن است و می‌توانی خرجش کنی، ولی با پرداخت قبلی قابل پیوند است. آدرس یک‌بارمصرف تازه را به اشتراک بگذار.'
                        : 'This one-time address was already used — funds are safe and spendable, but they are linkable to the previous payment. Share your fresh one-time address instead.'}
                    </p>
                  ) : null}
                  <div className="mt-1">
                    <CopyButton value={addr} lang={lang} label={fa ? 'کپی' : 'Copy'} />
                  </div>
                </li>
              );
            })}
          </ul>
        ) : null}
        <Banner tone="info" className="mt-3">
          <span data-testid="receive-onetime-explain">
            {fa
              ? 'آدرس‌های یک‌بارمصرف فقط روی همین دستگاه ساخته و در Vault رمزگذاری‌شده نگه داشته می‌شوند؛ پس از دریافت، آدرس خودکار استفاده‌شده علامت می‌خورد و آدرس تازه آماده می‌شود.'
              : 'One-time addresses are generated on this device only inside the encrypted vault; after a matching note arrives the address is marked used and a fresh one is rotated in automatically.'}
          </span>
        </Banner>
      </SectionCard>


      {/* 1) REAL private receiving key — Shielded BN254 owner_pk */}
      <SectionCard
        title={fa ? 'کلید دریافتی محرمانه — MASP v3 (LEC)' : 'Shielded receiving key — MASP v3 (LEC)'}
        subtitle={
          fa
            ? 'کلید دریافتی محرمانهٔ تو (owner_pk) — برای پرداخت‌های خصوصی LEC و توکن‌ها روی زنجیرهٔ Shielded-Only'
            : 'Your shielded receiving key (owner_pk) — for private LEC and token payments on the Shielded-Only chain'
        }
        testId="receive-shielded-card"
        actions={
          <span
            data-testid="receive-shielded-badge"
            className="inline-flex items-center rounded-chip border border-success/50 bg-success/10 px-2 py-0.5 text-[10px] font-semibold text-success"
          >
            {fa ? 'محرمانه — پرایوت' : 'Private — shielded'}
          </span>
        }
      >
        <div className="rounded-card border border-borderSubtle bg-canvas p-3">
          <div className="break-words text-[10px] font-semibold uppercase tracking-wide text-fg3">
            {fa ? 'کلید دریافتی محرمانهٔ شما (owner_pk)' : 'Your shielded receiving key (owner_pk)'}
          </div>
          {shieldedOwnerPkHex ? (
            <>
              <CopyHash
                value={shieldedOwnerPkHex}
                lang={lang}
                label={fa ? 'کپی کلید محرمانه (Copy Shielded Key)' : 'Copy Shielded Key'}
                testId="receive-shielded-key"
                buttonTestId="receive-shielded-key-copy"
                className="mt-1"
              />
              <div className="mt-2">
                <span data-testid="receive-shielded-copy-button">
                  <CopyButton
                    value={shieldedOwnerPkHex}
                    lang={lang}
                    label={fa ? 'کپی کلید محرمانه' : 'Copy Shielded Key'}
                  />
                </span>
              </div>
            </>
          ) : (
            <p className="mt-1 text-[11px] text-fg3" data-testid="receive-shielded-key-missing">
              {fa ? 'در حال مشتق‌سازی کلید محرمانه از کیف‌پول…' : 'Deriving your shielded key from the wallet…'}
            </p>
          )}
        </div>
        <Banner tone="info" className="mt-3">
          <span data-testid="receive-shielded-explain">
            {fa
              ? 'این کلید ۶۴ رقمی hex را برای پرداخت‌های خصوصی به اشتراک بگذار — آدرس یک‌بارمصرف (zuot1…) بهترین حریم را می‌دهد. هرگز عبارت بازیابی یا nk را به کسی نده.'
              : 'Share this 64-hex key for private payments — the one-time address (zuot1…) gives the best privacy. Never share your seed phrase or nk.'}
          </span>
        </Banner>
      </SectionCard>

      {/* 3) Legacy Halo2 zut… address + ZIP-321 builder — collapsed by default */}
      <details
        data-testid="legacy-halo2-receive-details"
        className="group rounded-card border border-borderSubtle bg-surface1/50"
      >
        <summary className="flex cursor-pointer list-none items-center gap-2 rounded-card px-3 py-2.5 text-xs font-semibold text-fg3 hover:text-fg [&::-webkit-details-marker]:hidden">
          <span aria-hidden="true" className="inline-block shrink-0 transition-transform group-open:rotate-90">
            ▸
          </span>
          <span className="break-words">
            {fa ? 'پیشرفته — آدرس قدیمی Halo2 (zut…)' : 'Advanced — legacy Halo2 zut… address'}
          </span>
        </summary>
        <div className="space-y-4 border-t border-borderSubtle p-3">
          <SectionCard
            title={fa ? 'دریافت قدیمی (آدرس zut… Halo2)' : 'Legacy receive (Halo2 zut… address)'}
            subtitle={
              fa
                ? `آدرس ${activeIndex + 1} از ${addresses.length} — نگاشت قدیمی Halo2 (فقط برای خواندن/تاریخچه)؛ برای دریافت واقعی از آدرس یک‌بارمصرف یا کلید محرمانه استفاده کن`
                : `Address ${activeIndex + 1} of ${addresses.length} — legacy Halo2 mapping (read-only history); use the one-time address or shielded key above to actually receive`
            }
            actions={
              <Button variant="secondary" onClick={onNewAddress} data-testid="new-address">
                {fa ? 'آدرس تازه' : 'New address'}
              </Button>
            }
          >
            <div className="rounded-card border border-borderSubtle bg-canvas p-3">
              <MonoAddress value={current} full testId="receive-address" />
              <div className="mt-2 flex items-center gap-2">
                <CopyButton value={current} lang={lang} />
                <div className="flex flex-wrap gap-1">
                  {addresses.map((_, i) => (
                    <button
                      key={i}
                      type="button"
                      onClick={() => onActiveIndex(i)}
                      aria-label={`Address ${i + 1}`}
                      aria-pressed={i === activeIndex}
                      className={cx(
                        'min-h-[44px] min-w-[44px] rounded-field border px-2 font-mono text-xs tabular-nums',
                        i === activeIndex
                          ? 'border-accent bg-accent/10 text-accent'
                          : 'border-borderSubtle text-fg3 hover:text-fg',
                      )}
                    >
                      {i + 1}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <Banner tone="info" className="mt-3">
              {fa
                ? 'کلید مشاهده همهٔ این آدرس‌ها را می‌بیند؛ آدرس تازه فقط لینک‌پذیری عمومی را کم می‌کند.'
                : 'Your viewing key sees all of these addresses; a fresh address only reduces public linkability.'}
            </Banner>
          </SectionCard>

          <SectionCard
            title={fa ? 'ساخت درخواست پرداخت (ZIP-321)' : 'Payment request builder (ZIP-321)'}
            subtitle={fa ? 'lemonz:zu1…?amount=…&memo=…&message=…' : 'lemonz:zu1…?amount=…&memo=…&message=…'}
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field
                label={fa ? 'مبلغ (LEC)' : 'Amount (LEC)'}
                hint={fa ? 'حداکثر ۸ رقم اعشار' : 'Up to 8 decimals'}
              >
                <input
                  className={inputClass}
                  dir="ltr"
                  inputMode="decimal"
                  placeholder="1.25"
                  value={amountText}
                  onChange={(e) => onAmountText(e.target.value)}
                  data-testid="uri-amount"
                />
              </Field>
              <Field label={fa ? 'پیام (اختیاری)' : 'Message (optional)'}>
                <input
                  className={inputClass}
                  placeholder={fa ? 'برای ناهار' : 'for lunch'}
                  value={messageText}
                  onChange={(e) => onMessageText(e.target.value)}
                  data-testid="uri-message"
                />
              </Field>
            </div>
            <div className="mt-3">
              <Field label={fa ? 'memo (اختیاری، فقط آدرس محرمانه)' : 'Memo (optional, shielded only)'}>
                <input
                  className={inputClass}
                  placeholder="invoice #7"
                  value={memoText}
                  onChange={(e) => onMemoText(e.target.value)}
                  data-testid="uri-memo"
                />
              </Field>
            </div>
            <Button className="mt-3" variant="secondary" onClick={onBuildUri} data-testid="build-uri">
              {fa ? 'ساخت URI' : 'Build URI'}
            </Button>
            {uriError ? <ErrorCard code={uriError} lang={lang} className="mt-3" /> : null}
            {builtUri ? (
              <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3">
                <bdi
                  dir="ltr"
                  className="block break-all font-mono text-[12px] leading-5 text-fg2"
                  data-testid="built-uri"
                >
                  {builtUri}
                </bdi>
                <div className="mt-2">
                  <CopyButton value={builtUri} lang={lang} />
                </div>
              </div>
            ) : null}
          </SectionCard>
        </div>
      </details>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Send — validation, poisoning red diff, privacy sheet
// ---------------------------------------------------------------------------------------------

export function VaultScreen({
  lang,
  info,
  password,
  onPassword,
  onUnlockPassword,
  recovery,
  onRecovery,
  onUnlockRecovery,
  prfSupported,
  onUnlockPrf,
  newPassword,
  onNewPassword,
  onSetPassword,
  newRecoveryPhrase,
  onGenerateRecovery,
  backupRevealed,
  onRevealBackup,
  onMarkBackupSaved,
  onEnablePrf,
  onLock,
  vaultErrorCode,
  viewKeyAck,
  onViewKeyAck,
  viewKeyDialogOpen,
  onOpenViewKeyDialog,
  onCloseViewKeyDialog,
  onConfirmViewKey,
  viewKeyRevealed,
  persisted = false,
}: {
  lang: Lang;
  info: VaultInfo;
  password: string;
  onPassword: (v: string) => void;
  onUnlockPassword: () => void;
  recovery: string;
  onRecovery: (v: string) => void;
  onUnlockRecovery: () => void;
  prfSupported: boolean;
  onUnlockPrf: () => void;
  newPassword: string;
  onNewPassword: (v: string) => void;
  onSetPassword: () => void;
  newRecoveryPhrase: string;
  onGenerateRecovery: () => void;
  backupRevealed: boolean;
  onRevealBackup: () => void;
  onMarkBackupSaved: () => void;
  onEnablePrf: () => void;
  onLock: () => void;
  vaultErrorCode: string | null;
  viewKeyAck: ViewingKeyExportAck;
  onViewKeyAck: (ack: ViewingKeyExportAck) => void;
  viewKeyDialogOpen: boolean;
  onOpenViewKeyDialog: () => void;
  onCloseViewKeyDialog: () => void;
  onConfirmViewKey: () => void;
  viewKeyRevealed: boolean;
  /** Wave 6: encrypted vault record is saved in IndexedDB (unlock after reload). */
  persisted?: boolean;
}) {
  return (
    <div className="space-y-4" data-testid="vault-screen">
      <SectionCard
        title={lang === 'fa' ? 'قفل والت' : 'Vault lock'}
        subtitle={
          info.unlocked
            ? lang === 'fa'
              ? 'باز است — DEK فقط در حافظهٔ WASM نگه داشته می‌شود'
              : 'Unlocked — the DEK is held only in WASM memory'
            : lang === 'fa'
              ? 'قفل است'
              : 'Locked'
        }
        actions={
          info.unlocked ? (
            <Button variant="secondary" onClick={onLock} data-testid="vault-lock">
              {lang === 'fa' ? 'قفل' : 'Lock'}
            </Button>
          ) : null
        }
      >
        <div className="flex flex-wrap gap-2 text-[11px]">
          {['password', 'recovery', 'webauthn-prf'].map((w) => (
            <span
              key={w}
              className={cx(
                'rounded-chip border px-2 py-0.5 font-mono',
                info.wraps.includes(w)
                  ? 'border-success/50 bg-success/10 text-success'
                  : 'border-borderSubtle text-fg3',
              )}
            >
              {w}
              {info.wraps.includes(w) ? ' ✓' : ''}
            </span>
          ))}
        </div>
        {!info.policyOk ? (
          <Banner tone="warn" className="mt-3">
            {lang === 'fa'
              ? `سیاست والت کامل نیست (${info.policyCode ?? 'E-0702'}): حداقل ۲ wrap + Recovery + (Password یا PRF) لازم است.`
              : `Vault policy incomplete (${info.policyCode ?? 'E-0702'}): needs ≥ 2 wraps + Recovery + (Password or PRF).`}
          </Banner>
        ) : (
          <Banner tone="success" className="mt-3">
            {lang === 'fa' ? 'سیاست چندعاملی برقرار است.' : 'Multi-factor policy satisfied.'}
          </Banner>
        )}
        {persisted ? (
          <p className="mt-2 text-[11px] leading-5 text-fg3" data-testid="vault-persisted">
            {lang === 'fa'
              ? 'قفل رمزنگاری‌شده روی این دستگاه ذخیره شد — پس از رفرش با گذرواژه باز می‌شود.'
              : 'Encrypted vault saved on this device — after a reload, unlock with your passphrase.'}
          </p>
        ) : null}
        {vaultErrorCode ? <ErrorCard code={vaultErrorCode} lang={lang} className="mt-3" /> : null}
      </SectionCard>

      {!info.unlocked ? (
        <SectionCard title={lang === 'fa' ? 'باز کردن قفل' : 'Unlock'}>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <Field label={lang === 'fa' ? 'رمز عبور' : 'Password'}>
                <input
                  type="password"
                  className={inputClass}
                  value={password}
                  onChange={(e) => onPassword(e.target.value)}
                  data-testid="unlock-password-input"
                />
              </Field>
              <Button className="mt-2" variant="secondary" onClick={onUnlockPassword} data-testid="unlock-password">
                {lang === 'fa' ? 'باز کردن با رمز' : 'Unlock with password'}
              </Button>
            </div>
            <div>
              <Field label={lang === 'fa' ? 'عبارت بازیابی (۲۴ کلمه)' : 'Recovery phrase (24 words)'}>
                <textarea
                  className={cx(inputClass, 'min-h-[88px] py-2 font-mono text-xs')}
                  dir="ltr"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  value={recovery}
                  onChange={(e) => onRecovery(e.target.value)}
                  data-testid="unlock-recovery-input"
                />
              </Field>
              <Button className="mt-2" variant="secondary" onClick={onUnlockRecovery} data-testid="unlock-recovery">
                {lang === 'fa' ? 'باز کردن با عبارت بازیابی' : 'Unlock with recovery phrase'}
              </Button>
            </div>
          </div>
          <div className="mt-3 border-t border-borderSubtle pt-3">
            <Button onClick={onUnlockPrf} data-testid="unlock-prf">
              {prfSupported
                ? lang === 'fa'
                  ? 'باز کردن با WebAuthn PRF (اثر انگشت/چهره)'
                  : 'Unlock with WebAuthn PRF (fingerprint / face)'
                : lang === 'fa'
                  ? 'WebAuthn PRF در این مرورگر پشتیبانی نمی‌شود (E-0703)'
                  : 'WebAuthn PRF is not supported in this browser (E-0703)'}
            </Button>
          </div>
        </SectionCard>
      ) : (
        <SectionCard title={lang === 'fa' ? 'افزودن عامل‌ها و پشتیبان‌گیری' : 'Add factors & backup'}>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <Field label={lang === 'fa' ? 'تنظیم رمز عبور (Argon2id wrap)' : 'Set password (Argon2id wrap)'}>
                <input
                  type="password"
                  className={inputClass}
                  value={newPassword}
                  onChange={(e) => onNewPassword(e.target.value)}
                  data-testid="new-password-input"
                />
              </Field>
              <Button className="mt-2" variant="secondary" onClick={onSetPassword} disabled={newPassword.length < 8} data-testid="add-password">
                {lang === 'fa' ? 'افزودن رمز' : 'Add password wrap'}
              </Button>
            </div>
            <div>
              <div className="mb-1 text-xs font-semibold text-fg2">
                {lang === 'fa' ? 'عبارت بازیابی (Wrap بازیابی)' : 'Recovery phrase (recovery wrap)'}
              </div>
              {newRecoveryPhrase ? (
                backupRevealed ? (
                  <div className="rounded-card border border-warning/50 bg-warning/5 p-2">
                    <bdi dir="ltr" className="block font-mono text-[12px] leading-5 text-fg" data-testid="recovery-phrase">
                      {newRecoveryPhrase}
                    </bdi>
                    <Button className="mt-2" variant="secondary" onClick={onMarkBackupSaved} data-testid="backup-saved">
                      {lang === 'fa' ? 'ذخیره کردم' : 'I saved it'}
                    </Button>
                  </div>
                ) : (
                  <Button variant="secondary" onClick={onRevealBackup} data-testid="reveal-backup">
                    {lang === 'fa' ? 'نمایش عبارت بازیابی' : 'Reveal recovery phrase'}
                  </Button>
                )
              ) : (
                <Button variant="secondary" onClick={onGenerateRecovery} data-testid="generate-recovery">
                  {lang === 'fa' ? 'ساخت عبارت بازیابی' : 'Generate recovery phrase'}
                </Button>
              )}
            </div>
          </div>
          <div className="mt-3 border-t border-borderSubtle pt-3">
            <Button variant="secondary" onClick={onEnablePrf} data-testid="enable-prf">
              {prfSupported
                ? lang === 'fa'
                  ? 'افزودن WebAuthn PRF (محدود به این credential)'
                  : 'Add WebAuthn PRF wrap (bound to this credential)'
                : lang === 'fa'
                  ? 'PRF پشتیبانی نمی‌شود (E-0703)'
                  : 'PRF not supported (E-0703)'}
            </Button>
          </div>
        </SectionCard>
      )}

      <SectionCard
        title={lang === 'fa' ? 'کلید مشاهده / افشا (ZIP-311)' : 'Viewing key / disclosure (ZIP-311)'}
        subtitle={
          lang === 'fa'
            ? 'دسترسی مشاهده پس از افشا هرگز قابل لغو نیست'
            : 'Viewing access cannot be revoked once disclosed'
        }
      >
        <Button variant="danger" onClick={onOpenViewKeyDialog} data-testid="open-viewkey">
          {lang === 'fa' ? 'خروجی کلید مشاهده…' : 'Export viewing key…'}
        </Button>
        {viewKeyRevealed ? (
          <Banner tone="danger" className="mt-3">
            {lang === 'fa'
              ? 'خروجی کلید مشاهده فقط در محیط محلی انجام می‌شود و در URL/تاریخچه قرار نمی‌گیرد. دسترسی مشاهده قابل لغو نیست.'
              : 'Viewing-key export happens locally only and is never placed in a URL or history. Viewing access cannot be revoked.'}
          </Banner>
        ) : null}
      </SectionCard>

      <ViewingKeyWarningDialog
        open={viewKeyDialogOpen}
        ack={viewKeyAck}
        onChange={onViewKeyAck}
        onClose={onCloseViewKeyDialog}
        onConfirm={onConfirmViewKey}
        lang={lang}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// BYOC node URL switcher (Cloud-LEC node — https:// or loopback http for `wrangler dev`)
// ---------------------------------------------------------------------------------------------

export function ByocNodeSwitcher({
  lang,
  value,
  onChange,
  onApply,
  validation,
  appliedKind = null,
}: {
  lang: Lang;
  value: string;
  onChange: (v: string) => void;
  onApply: () => void;
  validation: ByocNodeValidation | null;
  appliedKind?: 'https' | 'loopback' | null;
}) {
  const invalid = validation !== null && !validation.ok;
  return (
    <SectionCard
      title={lang === 'fa' ? 'نود BYOC (Cloud-LEC)' : 'BYOC node (Cloud-LEC)'}
      subtitle={
        lang === 'fa'
          ? 'نود خودت را وصل کن: فقط https:// یا آدرس loopback برای wrangler dev'
          : 'Point the wallet at your own node: https:// only, or a loopback URL for wrangler dev'
      }
      testId="byoc-switcher"
      actions={
        appliedKind ? (
          <span
            data-testid="byoc-applied"
            data-kind={appliedKind}
            className="rounded-chip border border-success/45 bg-success/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-success"
          >
            {appliedKind === 'loopback' ? 'route: local' : 'route: byoc'}
          </span>
        ) : null
      }
    >
      <Field
        label={lang === 'fa' ? 'آدرس نود BYOC' : 'BYOC node URL'}
        hint={
          lang === 'fa'
            ? 'مثال: https://node.your-domain.org یا http://127.0.0.1:8787'
            : 'e.g. https://node.your-domain.org or http://127.0.0.1:8787'
        }
        error={
          invalid
            ? validation.reason === 'insecure'
              ? lang === 'fa'
                ? 'فقط https:// مجاز است (یا loopback برای dev) — E-0501'
                : 'Only https:// is allowed (or a loopback URL for dev) — E-0501'
              : lang === 'fa'
                ? 'آدرس نود نامعتبر است — E-0106'
                : 'Invalid node URL — E-0106'
            : undefined
        }
      >
        <input
          className={cx(inputClass, 'font-mono text-[12px]')}
          dir="ltr"
          spellCheck={false}
          autoComplete="off"
          placeholder="https://node.your-domain.org"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          data-testid="byoc-node-url"
        />
      </Field>
      {validation && validation.ok ? (
        <p data-testid="byoc-url-kind" data-kind={validation.kind} className="mt-1 text-[11px] text-success">
          {validation.kind === 'loopback'
            ? lang === 'fa'
              ? 'نود loopback → مسیر «نود محلی» (فقط 127.0.0.1/localhost)'
              : 'Loopback node → “Local node” route (127.0.0.1/localhost only)'
            : lang === 'fa'
              ? 'نود https → مسیر «BYOC» (اتصال مستقیم HTTPS به نود خودت)'
              : 'HTTPS node → “BYOC” route (direct HTTPS to your own node)'}
        </p>
      ) : null}
      {invalid ? (
        <p role="alert" data-testid="byoc-url-error" data-reason={validation.reason} className="mt-1 text-[11px] text-danger">
          {validation.reason === 'insecure'
            ? lang === 'fa'
              ? 'http:// به میزبان راه دور مجاز نیست — clearnet leak (E-0501)'
              : 'Plain http:// to a remote host is not allowed — clearnet leak (E-0501)'
            : validation.reason === 'empty'
              ? lang === 'fa'
                ? 'آدرس نود را وارد کن.'
                : 'Enter a node URL.'
              : lang === 'fa'
                ? 'URL قابل تجزیه نیست.'
                : 'URL cannot be parsed.'}
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={onApply} disabled={!validation?.ok} data-testid="byoc-apply">
          {lang === 'fa' ? 'استفاده از این نود BYOC' : 'Use this BYOC node'}
        </Button>
        <span className="text-[11px] leading-5 text-fg3">
          {lang === 'fa'
            ? 'نود Cloud-LEC فقط به درخواست هم‌مبدأ پاسخ می‌دهد؛ اتصال مستقیم HTTPS ناشناس نیست (برای حریم شبکه از OHTTP/Tor استفاده کن).'
            : 'A Cloud-LEC node answers same-origin requests only; a direct HTTPS route is not anonymised (use OHTTP/Tor for network privacy).'}
        </span>
      </div>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Live Testnet node status (same-origin /v1 proxy)
// ---------------------------------------------------------------------------------------------

export function LiveNodeCard({
  lang,
  trustState,
  node,
  error,
  onRefresh,
}: {
  lang: Lang;
  trustState: TrustState;
  node: CloudStatusResponse | null;
  error: string | null;
  onRefresh: () => void;
}) {
  if (trustState !== 'live') return null;
  const fa = lang === 'fa';
  return (
    <SectionCard
      title={fa ? 'نود تست‌نت زنده (پروکسی هم‌مبدأ /v1)' : 'Live Testnet node (same-origin /v1 proxy)'}
      subtitle={
        fa
          ? 'دادهٔ عمومی فقط‌خواندنی از ایندکسر هم‌مبدأ؛ برای حریم کامل OHTTP/BYOC را در «شبکه» انتخاب کن.'
          : 'Read-only public testnet data via the same-origin indexer; switch to OHTTP / BYOC in Network for full privacy.'
      }
      testId="live-node-card"
      actions={
        <>
          <StatusPill tone="ok" dot testId="live-node-pill">
            {fa ? 'تست‌نت زنده' : 'Live Testnet'}
          </StatusPill>
          <Button variant="secondary" onClick={onRefresh} data-testid="live-node-refresh">
            {fa ? 'به‌روزرسانی' : 'Refresh'}
          </Button>
        </>
      }
    >
      {node ? (
        <dl className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4" data-testid="live-node-values">
          <div>
            <dt className="text-[10px] uppercase text-fg3">{fa ? 'ارتفاع نوک' : 'tip height'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg" data-testid="live-node-height">
                {node.height ?? '—'}
              </bdi>
            </dd>
          </div>
          <div>
            <dt className="text-[10px] uppercase text-fg3">{fa ? 'نهایی‌شده' : 'finalized height'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {node.finalized_height ?? '—'}
              </bdi>
            </dd>
          </div>
          <div>
            <dt className="text-[10px] uppercase text-fg3">{fa ? 'بار' : 'load'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono text-fg" data-testid="live-node-load">
                {typeof node.load === 'string' ? node.load : '—'}
              </bdi>
            </dd>
          </div>
          <div>
            <dt className="text-[10px] uppercase text-fg3">genesis</dt>
            <dd>
              <bdi dir="ltr" className="font-mono text-fg" data-testid="live-node-genesis">
                {node.genesis_hash ? `${node.genesis_hash.slice(0, 12)}…` : '—'}
              </bdi>
            </dd>
          </div>
        </dl>
      ) : (
        <p className="text-xs text-fg3" data-testid="live-node-empty">
          {error
            ? `${fa ? 'وضعیت نود در دسترس نیست' : 'Node status unavailable'} — ${error}`
            : fa
              ? 'در حال خواندن وضعیت زنده…'
              : 'Reading live status…'}
        </p>
      )}
      {error && node ? (
        <p className="mt-2 text-[11px] text-danger" data-testid="live-node-error">
          {error}
        </p>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Testnet-only faucet (honest: separate server ledger, NOT a shielded Groth16 note)
// ---------------------------------------------------------------------------------------------

export interface FaucetUiState {
  phase: 'idle' | 'loading' | 'ok' | 'error';
  claim?: FaucetClaimResponse;
  errorCode?: string | null;
  errorMessage?: string | null;
  httpStatus?: number | null;
  retryAfterSec?: number | null;
}

/** Map a faucet failure to a clear, honest message (404/403 disabled, 429 cooldown, 503 busy). */
export type ShieldedSubmitUiState =
  | { phase: 'idle' }
  | { phase: 'submitting' }
  | { phase: 'ok'; response: ShieldedSubmitResponse }
  | { phase: 'error'; errorCode?: string | null; errorMessage?: string | null };

// ---------------------------------------------------------------------------------------------
// Phase 8B Wave 7C-4 — real browser shielded flow UI state (faucet mint + LECS1 send)
// ---------------------------------------------------------------------------------------------

export type ShieldedFaucetUiState =
  | { phase: 'idle' }
  | { phase: 'requesting' }
  | { phase: 'ok'; label: string; cm_hex: string; value_lem: string; nonce?: string | null; mint_id?: number | null }
  | { phase: 'error'; errorCode?: string | null; errorMessage?: string | null };

export type ShieldedSendPhase =
  | 'idle'
  | 'downloading_pk'
  | 'preparing_witness'
  | 'proving_groth16'
  | 'submitting_lecs1'
  | 'submitting_lecs2'
  | 'submitting_lecs3'
  | 'submitting_lecm3'
  | 'submitting_lecma1'
  | 'done'
  | 'error'
  | 'cancelled';

export interface ShieldedSendUiState {
  phase: ShieldedSendPhase;
  /** Live elapsed wall-clock time from the start of the send (ms). */
  elapsedMs?: number;
  progress?: { loaded?: number; total?: number; source?: 'cache' | 'network'; message?: string } | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  txid?: string | null;
  bundleBytes?: number;
  changeLem?: string | null;
  /** Symbol of the asset the change is denominated in (`ZTEST`, `LEC`, …). */
  changeSymbol?: string | null;
  /** Decimals of the change asset (`0` for whole-unit tokens, `8` for LEC). */
  changeDecimals?: number | null;
  recipientPackage?: {
    cm_hex: string;
    value_lem: string;
    rho_hex: string;
    rcm_hex: string;
    owner_pk_hex: string;
    asset_id_hex?: string;
    asset_symbol?: string;
    asset_decimals?: number;
    note_version?: 1 | 2 | 3;
  } | null;
}

export interface ShieldedNoteView {
  cm_hex: string;
  value_lem: string;
  status: 'pending' | 'pending_shield' | 'confirmed' | 'spent';
  leaf_index: number | null;
  height: number | null;
  /** `3` = MASP v3 note; `2` = Circuit v2; absent/1 ⇒ calm `v1 Legacy` chip. */
  note_version?: 1 | 2 | 3;
  /** MASP v3 asset tag (64-hex LE Fr) — absent = native LEC. */
  asset_id_hex?: string;
  asset_symbol?: string;
  asset_decimals?: number;
  source?: string;
  address_kind?: 'static' | 'one_time';
  address_index?: number;
  spend_pending?: string;
}

/** One spendable asset option in the shielded send form. */
export interface ShieldedAssetOption {
  /** 64-hex asset tag (`asset_id`); all-zero = native LEC. */
  assetIdHex: string;
  symbol: string;
  decimals: number;
  spendable: bigint;
  noteCount: number;
}

export const LEC_ASSET_ID_HEX = '0'.repeat(64);

export interface ShieldedFlowProps {
  /** This wallet's public shielded receiving key (owner_pk, 32-byte LE Fr hex). */
  ownerPkHex: string | null;
  notes: ShieldedNoteView[];
  /** Confirmed (spendable) shielded balance in lemoni. */
  spendableLem: bigint;
  syncing?: boolean;
  onSync?: () => void;
  faucetState: ShieldedFaucetUiState;
  faucetBusy?: boolean;
  onRequestFaucet?: () => void;
  /** Private assets held as MASP v3 notes (LEC first + token notes). */
  assets?: ShieldedAssetOption[];
  /** Currently selected asset tag (defaults to LEC). */
  assetIdHex?: string;
  onAssetIdHex?: (v: string) => void;
  recipient: string;
  onRecipient: (v: string) => void;
  amountText: string;
  onAmountText: (v: string) => void;
  sendState: ShieldedSendUiState;
  sendBusy?: boolean;
  onSend: () => void;
  onCancelSend?: () => void;
  onDismissSend?: () => void;
  importText?: string;
  onImportText?: (v: string) => void;
  onImportNote?: () => void;
  importMessage?: { ok: boolean; code?: string | null; message?: string | null } | null;
}

const EMPTY_SHIELDED_FLOW: ShieldedFlowProps = {
  ownerPkHex: null,
  notes: [],
  spendableLem: 0n,
  faucetState: { phase: 'idle' },
  recipient: '',
  onRecipient: () => {},
  amountText: '',
  onAmountText: () => {},
  sendState: { phase: 'idle' },
  onSend: () => {},
};

const SHIELDED_SEND_BUSY_PHASES: readonly ShieldedSendPhase[] = [
  'downloading_pk',
  'preparing_witness',
  'proving_groth16',
  'submitting_lecs1',
  'submitting_lecs2',
  'submitting_lecs3',
  'submitting_lecm3',
  'submitting_lecma1',
];

export function isShieldedSendBusyPhase(phase: ShieldedSendPhase): boolean {
  return SHIELDED_SEND_BUSY_PHASES.includes(phase);
}

export function formatElapsedMs(ms: number | null | undefined): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return '0.0s';
  return `${(ms / 1000).toFixed(1)}s`;
}

function shieldedStageLabel(phase: ShieldedSendPhase, fa: boolean): string {
  switch (phase) {
    case 'downloading_pk':
      return fa ? 'در حال آماده‌سازی کلید اثبات (pk2)…' : 'Preparing proving key (pk2)…';
    case 'preparing_witness':
      return fa ? 'در حال ساخت و اعتبارسنجی شاهد LECW1…' : 'Preparing witness (LECW1)…';
    case 'proving_groth16':
      return fa ? 'در حال اثبات Groth16 (BN254)… چند ثانیه طول می‌کشد' : 'Proving Groth16 (BN254)… may take a few seconds';
    case 'submitting_lecs1':
    case 'submitting_lecs2':
      return fa ? 'در حال ارسال باندل به /v1/submit…' : 'Submitting bundle to /v1/submit…';
    case 'submitting_lecs3':
      return fa ? 'در حال ارسال باندل LECS3 به /v1/submit…' : 'Submitting LECS3 bundle to /v1/submit…';
    case 'submitting_lecm3':
      return fa ? 'در حال ارسال باندل LECM3 به /v1/submit…' : 'Submitting LECM3 bundle to /v1/submit…';
    case 'submitting_lecma1':
      return fa ? 'در حال ارسال پاکت LECMA1 به /v1/submit…' : 'Submitting LECMA1 envelope to /v1/submit…';
    case 'done':
      return fa ? 'ارسال محرمانه پذیرفته شد' : 'Shielded send accepted';
    case 'cancelled':
      return fa ? 'ارسال محرمانه لغو شد' : 'Shielded send cancelled';
    case 'error':
      return fa ? 'ارسال محرمانه ناموفق بود' : 'Shielded send failed';
    default:
      return '';
  }
}

function shieldNum(v: number | undefined | null): string {
  return typeof v === 'number' && Number.isFinite(v) ? String(v) : '—';
}

/**
 * Real private payment form — **Send Shielded (LECS3 / MASP v3)**.
 * Shared by the Home shielded wallet card and the Send tab (one real flow, one set of handlers).
 * The LECS3 bundle hides sender, receiver, amount AND asset type.
 */
export function ShieldedSendCard({
  lang,
  flow,
  blocked,
}: {
  lang: Lang;
  flow: ShieldedFlowProps;
  blocked: boolean;
}) {
  const fa = lang === 'fa';
  const f = flow;
  const confirmedCount = f.notes.filter((n) => n.status === 'confirmed').length;
  const pendingCount = f.notes.filter((n) => n.status === 'pending').length;
  const assets =
    f.assets && f.assets.length > 0
      ? f.assets
      : [{ ...LEC_DEFAULT_ASSET, spendable: f.spendableLem, noteCount: confirmedCount }];
  const selected = assets.find((a) => a.assetIdHex === (f.assetIdHex ?? LEC_ASSET_ID_HEX)) ?? assets[0]!;
  const isLec = selected.assetIdHex === LEC_ASSET_ID_HEX;
  const amountLem = isLec ? parseShieldedAmountLem(f.amountText) : parseAssetUnits(f.amountText, selected.decimals);
  const amountPositive = amountLem !== null && amountLem > 0n;
  const recipientTrim = f.recipient.trim();
  // Phase 14F (F-W-1) — accept BOTH v2 shielded address forms: static `zu21…` and one-time `zuot1…`
  // (legacy Halo2 `zut1…`/`zu1…` stay rejected here, matching the message below).
  const recipientShieldedPrefix = /^(zu21|zuot1)/i.test(recipientTrim);
  const recipientFr = recipientTrim && !recipientShieldedPrefix ? leHexToFrCanonical(recipientTrim.toLowerCase()) : null;
  const recipientAddrLike = /^(zu21|zuot1)[a-z0-9]{20,}$/i.test(recipientTrim);
  const recipientValid = recipientAddrLike || (recipientFr !== null && recipientFr > 0n);
  const sendBusy = f.sendBusy === true || isShieldedSendBusyPhase(f.sendState.phase);
  // A token present in the wallet (e.g. from creatorKeys) with 0 minted notes is still a
  // real MASP v3 asset: keep it selectable and explain honestly why Send is disabled.
  const hasNonLecAsset = assets.some((a) => a.assetIdHex !== LEC_ASSET_ID_HEX);
  const selectedZeroToken = !isLec && selected.spendable === 0n && selected.noteCount === 0;
  const canSend =
    SHIELDED_PROVER_WASM_BUNDLED &&
    !blocked &&
    !sendBusy &&
    !!f.ownerPkHex &&
    recipientValid &&
    amountPositive &&
    selected.spendable >= amountLem!;
  const pkg = f.sendState.recipientPackage;
  const pkgJson = pkg ? JSON.stringify(pkg) : '';
  return (
    <SectionCard
      title={fa ? 'ارسال محرمانه (LECS3 / MASP v3)' : 'Send Shielded (LECS3 / MASP v3)'}
      subtitle={
        fa
          ? 'فرستنده، گیرنده، مبلغ و نوع دارایی پنهان است · کارمزد ۰ · باندل ۴۲۰ بایتی LECS3 به /v1/submit'
          : 'Sender, receiver, amount & asset type stay hidden · fee 0 · 420-byte LECS3 bundle to /v1/submit'
      }
      testId="shielded-send-section"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {f.onSync ? (
            <Button
              variant="secondary"
              onClick={() => f.onSync?.()}
              disabled={blocked || f.syncing === true}
              data-testid="shielded-send-sync-button"
            >
              {f.syncing ? (fa ? 'در حال خواندن برگه‌ها…' : 'Syncing leaves…') : fa ? 'به‌روزرسانی برگه‌ها' : 'Sync shielded leaves'}
            </Button>
          ) : null}
          <span
            data-testid="shielded-send-badge"
            className="inline-flex items-center rounded-chip border border-success/50 bg-success/10 px-2 py-0.5 text-[10px] font-semibold text-success"
          >
            {fa ? 'محرمانه — پرایوت' : 'Private — shielded'}
          </span>
        </div>
      }
    >
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-fg3" data-testid="shielded-send-available">
        <span>
          {fa ? 'قابل خرج محرمانه:' : 'Shielded spendable:'}{' '}
          <bdi dir="ltr" className="font-mono font-semibold tabular-nums text-fg">
            {formatUnitsPlain(selected.spendable, selected.decimals)} {selected.symbol}
          </bdi>
        </span>
        <span data-testid="shielded-send-note-counts">
          {fa ? `${confirmedCount} تأییدشده` : `${confirmedCount} confirmed`}
          {pendingCount > 0 ? ` · ${pendingCount} ${fa ? 'در انتظار بلاک' : 'pending block'}` : ''}
        </span>
      </div>
      <p className="mt-0.5 text-[11px] leading-5 text-fg3">
        {fa
          ? 'کارمزد ۰ · باقی‌مانده به خودت برمی‌گردد · گیرنده با آدرس یک‌بارمصرف (zuot1…) یا کلید owner_pk دریافت می‌کند. اثبات واقعی Groth16 در همین مرورگر ساخته می‌شود؛ فرستنده، گیرنده، مبلغ و نوع توکن روی زنجیره پنهان است. یادداشت‌های قدیمی v1/v2 هم با شاخهٔ is_legacy خودکار خرج و به v3 ارتقا می‌یابند.'
          : 'Fee 0 · change goes back to you · the recipient receives with a one-time address (zuot1…) or their owner_pk. A real Groth16 proof is built in this browser; sender, receiver, amount and asset type stay hidden on chain. Legacy v1/v2 notes are spent through the is_legacy branch and auto-upgrade to v3.'}
      </p>
      {hasNonLecAsset || assets.length > 1 ? (
        <div className="mt-2">
          <Field label={fa ? 'دارایی' : 'Asset'}>
            <select
              className={inputClass}
              value={selected.assetIdHex}
              onChange={(e) => f.onAssetIdHex?.(e.target.value)}
              data-testid="shielded-send-asset"
            >
              {assets.map((a) => {
                const zeroToken = a.assetIdHex !== LEC_ASSET_ID_HEX && a.spendable === 0n && a.noteCount === 0;
                return (
                  <option key={a.assetIdHex} value={a.assetIdHex}>
                    {a.symbol} — {formatUnitsPlain(a.spendable, a.decimals)}
                    {zeroToken ? (fa ? ' (ابتدا Mint یا دریافت کنید)' : ' (mint or receive first)') : ''}
                  </option>
                );
              })}
            </select>
          </Field>
        </div>
      ) : null}
      {selectedZeroToken ? (
        <p className="mt-1 text-[11px] leading-5 text-warning" data-testid="shielded-send-zero-balance-hint">
          {fa
            ? `${selected.symbol} هنوز یادداشت تأییدشده‌ای ندارد — ابتدا از بخش «مدیریت مالکیت» Mint کن یا انتقال دریافت کن. تا آن زمان ارسال غیرفعال است.`
            : `${selected.symbol} has no confirmed notes yet — mint it in Owner controls or receive a transfer first. Send stays disabled at 0 balance.`}
        </p>
      ) : null}
      <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
        <Field
          label={fa ? 'گیرنده — آدرس zuot1…/zu2… یا کلید owner_pk' : 'Recipient — zuot1…/zu2… address or owner_pk hex'}
          hint={fa ? 'آدرس یک‌بارمصرف (zuot1…) توصیه می‌شود' : 'A one-time address (zuot1…) is recommended'}
        >
          <input
            className={cx(inputClass, 'font-mono text-[11px]')}
            dir="ltr"
            spellCheck={false}
            autoComplete="off"
            placeholder="zuot1… or 9f5a2ec2…"
            value={f.recipient}
            onChange={(e) => f.onRecipient(e.target.value)}
            data-testid="shielded-send-recipient"
          />
        </Field>
        <Field
          label={fa ? `مبلغ (${selected.symbol})` : `Amount (${selected.symbol})`}
          hint={
            fa
              ? `حداکثر ${selected.decimals} اعشار · از یادداشت‌های تأییدشده`
              : `Max ${selected.decimals} decimals · from confirmed notes`
          }
        >
          <input
            className={cx(inputClass, 'font-mono text-[11px]')}
            dir="ltr"
            inputMode="decimal"
            autoComplete="off"
            placeholder="2.5"
            value={f.amountText}
            onChange={(e) => f.onAmountText(e.target.value)}
            data-testid="shielded-send-amount"
          />
        </Field>
      </div>
      {recipientTrim && !recipientValid ? (
        <p className="mt-1 text-[11px] text-danger" data-testid="shielded-send-recipient-error">
          {fa
            ? 'گیرنده باید آدرس zuot1…/zu2… یا کلید owner_pk متعارف (۶۴ hex) باشد.'
            : 'Recipient must be a zuot1…/zu2… address or a canonical owner_pk (64 hex chars).'}
        </p>
      ) : null}
      {f.amountText.trim() && !amountPositive ? (
        <p className="mt-1 text-[11px] text-danger" data-testid="shielded-send-amount-error">
          {fa
            ? `مبلغ باید عددی مثبت با حداکثر ${selected.decimals} اعشار باشد.`
            : `Amount must be a positive number with at most ${selected.decimals} decimals.`}
        </p>
      ) : null}
      {amountLem !== null && selected.spendable < amountLem ? (
        <p className="mt-1 text-[11px] text-warning" data-testid="shielded-send-insufficient">
          {fa
            ? `موجودی قابل خرج کافی نیست (${formatUnitsPlain(selected.spendable, selected.decimals)} ${selected.symbol}).`
            : `Insufficient spendable balance (${formatUnitsPlain(selected.spendable, selected.decimals)} ${selected.symbol}).`}
        </p>
      ) : null}
      {confirmedCount === 0 && !selectedZeroToken ? (
        <p className="mt-1 text-[11px] text-fg3" data-testid="shielded-send-no-notes">
          {fa
            ? 'هنوز یادداشت تأییدشده‌ای نداری — از فاوست محرمانه ووچر (۱۰ LEC) بگیر و پس از استخراج بلاک «به‌روزرسانی برگه‌ها» را بزن.'
            : 'No confirmed shielded note yet — claim the voucher faucet (10 LEC), then Sync shielded leaves after a block.'}
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => f.onSend()} disabled={!canSend} data-testid="shielded-send-button">
          {sendBusy
            ? fa
              ? 'در حال ارسال محرمانه…'
              : 'Sending shielded…'
            : fa
              ? 'ارسال محرمانه (LECS3)'
              : 'Send Shielded (LECS3)'}
        </Button>
        {sendBusy && f.onCancelSend ? (
          <Button variant="secondary" onClick={() => f.onCancelSend?.()} data-testid="shielded-send-cancel">
            {fa ? 'لغو' : 'Cancel'}
          </Button>
        ) : null}
        {f.sendState.phase !== 'idle' && !sendBusy && f.onDismissSend ? (
          <Button variant="ghost" onClick={() => f.onDismissSend?.()} data-testid="shielded-send-dismiss">
            {fa ? 'پاک‌کردن وضعیت' : 'Clear'}
          </Button>
        ) : null}
        {blocked ? (
          <span className="text-[11px] text-warning">{fa ? 'مسیر فعلی مسدود است' : 'Current route is blocked'}</span>
        ) : null}
      </div>

      {sendBusy ? (
        <div
          className="mt-2 rounded-field border border-accent/40 bg-accent/5 p-2.5 text-[11px] text-fg2"
          data-testid="shielded-send-progress"
          data-stage={f.sendState.phase}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-fg">{shieldedStageLabel(f.sendState.phase, fa)}</span>
            <bdi dir="ltr" className="font-mono tabular-nums text-fg" data-testid="shielded-send-elapsed">
              {formatElapsedMs(f.sendState.elapsedMs)}
            </bdi>
          </div>
          {f.sendState.phase === 'downloading_pk' && f.sendState.progress ? (
            <div className="mt-1 text-[10px] text-fg3" data-testid="shielded-send-pk-progress">
              {f.sendState.progress.source === 'cache'
                ? fa
                  ? 'کلید اثبات از کش محلی (با بررسی یکپارچگی) بارگذاری شد'
                  : 'proving key loaded from local cache (integrity verified)'
                : `${Math.round(f.sendState.progress.loaded ?? 0)} / ${f.sendState.progress.total ?? 0} B`}
              {f.sendState.progress.message ? ` · ${f.sendState.progress.message}` : ''}
            </div>
          ) : null}
          {f.sendState.phase === 'proving_groth16' ? (
            <div className="mt-1 text-[10px] text-fg3">
              {fa ? 'اثبات در Web Worker جداگانه اجرا می‌شود؛ لغو یعنی terminate فوری حافظهٔ WASM.' : 'Proving runs in a dedicated Web Worker; Cancel terminates it and frees WASM RAM immediately.'}
            </div>
          ) : null}
        </div>
      ) : null}

      {f.sendState.phase === 'done' ? (
        <div
          className="mt-2 rounded-field border border-success/40 bg-success/5 p-2.5 text-[11px] text-fg2"
          data-testid="shielded-send-result"
        >
          <div className="font-semibold text-success">
            {fa ? 'باندل LECS3 پذیرفته شد (mempool محرمانه)' : 'LECS3 bundle accepted into the shielded mempool'}
          </div>
          {f.sendState.txid ? (
            <div className="mt-1 break-all font-mono text-[10px]" data-testid="shielded-send-txid">
              txid <bdi dir="ltr">{f.sendState.txid}</bdi>
            </div>
          ) : null}
          <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-fg3">
            <span>{f.sendState.bundleBytes ?? 420} B LECS3</span>
            {f.sendState.changeLem ? (
              <span>
                {fa ? 'باقی‌مانده' : 'change'}{' '}
                {typeof f.sendState.changeDecimals === 'number'
                  ? `${formatUnitsPlain(BigInt(f.sendState.changeLem), f.sendState.changeDecimals)} ${f.sendState.changeSymbol ?? 'LEC'}`
                  : `${lemText(f.sendState.changeLem)} LEC`}
              </span>
            ) : null}
            <span>{fa ? 'زمان' : 'elapsed'} <bdi dir="ltr">{formatElapsedMs(f.sendState.elapsedMs)}</bdi></span>
          </div>
          {pkg ? (
            <div className="mt-2 rounded-field border border-borderSubtle bg-canvas p-2" data-testid="shielded-send-recipient-package">
              <div className="text-[10px] font-semibold text-fg">
                {fa ? 'بستهٔ یادداشت گیرنده (خارج از باند، به گیرنده بده)' : 'Recipient note package (share out-of-band with the recipient)'}
              </div>
              <p className="mt-0.5 text-[10px] leading-4 text-fg3">
                {fa
                  ? 'گیرنده این JSON را در بخش «ورود یادداشت محرمانه» وارد می‌کند تا پس از استخراج بلاک یادداشتش را ببیند و خرج کند.'
                  : 'The recipient pastes this JSON into “Import shielded note” so their wallet can sync and spend it after a block.'}
              </p>
              <textarea
                className={cx(inputClass, 'mt-1 min-h-[54px] py-1.5 font-mono text-[10px]')}
                dir="ltr"
                readOnly
                value={pkgJson}
                data-testid="shielded-send-recipient-package-json"
              />
              <CopyButton value={pkgJson} lang={lang} label={fa ? 'کپی بستهٔ گیرنده' : 'Copy recipient package'} />
            </div>
          ) : null}
        </div>
      ) : null}
      {f.sendState.phase === 'error' ? (
        <div
          role="alert"
          className="mt-2 rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger"
          data-testid="shielded-send-error"
        >
          {fa ? 'ارسال محرمانه ناموفق بود: ' : 'Shielded send failed: '}
          <bdi dir="ltr" className="font-mono">
            {f.sendState.errorCode ?? 'E-0404'}
          </bdi>
          {f.sendState.errorMessage ? <span className="break-all"> — {f.sendState.errorMessage}</span> : null}
        </div>
      ) : null}
      {f.sendState.phase === 'cancelled' ? (
        <div
          className="mt-2 rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px] text-fg3"
          data-testid="shielded-send-cancelled"
        >
          {fa ? 'ارسال محرمانه لغو شد — حافظهٔ WASM آزاد شد.' : 'Shielded send cancelled — WASM memory freed.'}
        </div>
      ) : null}

      {f.onImportNote ? (
        <details className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="shielded-import-drawer">
          <summary className="cursor-pointer text-[11px] font-semibold text-fg">
            {fa ? 'ورود یادداشت محرمانهٔ دریافتی' : 'Import shielded note (received)'}
          </summary>
          <p className="mt-1 text-[10px] leading-4 text-fg3">
            {fa
              ? 'JSON بستهٔ یادداشت گیرنده را وارد کن؛ فقط اگر owner_pk با کلید تو یکی باشد و cm بازتولید شود پذیرفته می‌شود.'
              : 'Paste the recipient note package JSON; it is accepted only when owner_pk matches your key and cm re-derives exactly.'}
          </p>
          <textarea
            className={cx(inputClass, 'mt-1 min-h-[54px] py-1.5 font-mono text-[10px]')}
            dir="ltr"
            spellCheck={false}
            autoComplete="off"
            placeholder='{"cm_hex":"…","value_lem":"…","rho_hex":"…","rcm_hex":"…","owner_pk_hex":"…"}'
            value={f.importText ?? ''}
            onChange={(e) => f.onImportText?.(e.target.value)}
            data-testid="shielded-import-input"
          />
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => f.onImportNote?.()} disabled={blocked || !(f.importText ?? '').trim()} data-testid="shielded-import-button">
              {fa ? 'ورود یادداشت' : 'Import note'}
            </Button>
            {f.importMessage ? (
              <span
                data-testid="shielded-import-message"
                className={f.importMessage.ok ? 'text-[11px] text-success' : 'text-[11px] text-danger'}
              >
                {f.importMessage.ok
                  ? (f.importMessage.message ?? '').trim().length > 0
                    ? f.importMessage.message
                    : fa
                      ? 'یادداشت وارد شد (در انتظار تأیید در برگه‌ها).'
                      : 'Note imported (pending until its leaf appears).'
                  : `${f.importMessage.code ?? 'E-1103'} — ${f.importMessage.message ?? ''}`}
              </span>
            ) : null}
          </div>
        </details>
      ) : null}
    </SectionCard>
  );
}

export type VoucherFaucetUiState =
  | { phase: 'idle' }
  | { phase: 'requesting' }
  | { phase: 'downloading_pk' }
  | { phase: 'preparing_witness' }
  | { phase: 'proving_groth16' }
  | { phase: 'submitting_lecm3' }
  | { phase: 'ok'; cm_hex: string; value_lem: string; nonce?: string | null }
  | {
      phase: 'error';
      errorCode?: string | null;
      errorMessage?: string | null;
      /** Phase 16B/16D — real HTTP status so 429/503 get a truthful cooldown + reassurance. */
      httpStatus?: number | null;
      /** Real Retry-After / retry_after_sec cooldown in seconds. */
      retryAfterSec?: number | null;
    };

/**
 * Phase 14D — **Faucet (Shielded Testnet)**: `POST /v1/faucet/voucher` → local `LEMW3`
 * witness → in-browser `prove_lecm3` → 388 B `LECM3` bundle → `POST /v1/submit`
 * (`application/lecm3`). The voucher is bearer; the recipient owner key never leaves
 * the device. The older client-blind `POST /v1/faucet/shielded` (LECSM1) button stays
 * wired below for the transition until the Shielded-Only cutover height `H`.
 */
/** Phase 16D — human-readable cooldown for a real Retry-After / retry_after_sec value. */
export function formatRetryCooldown(seconds: number, fa = false): string {
  const s = Math.max(1, Math.ceil(seconds));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m > 0 && rem > 0) return fa ? `${m} دقیقه و ${rem} ثانیه` : `${m}m ${rem}s`;
  if (m > 0) return fa ? `${m} دقیقه` : `${m}m`;
  return fa ? `${rem} ثانیه` : `${rem}s`;
}

export function ShieldedVoucherFaucetCard({
  lang,
  state,
  busy,
  blocked,
  onRequest,
  onDismiss,
}: {
  lang: Lang;
  state: VoucherFaucetUiState;
  busy: boolean;
  blocked: boolean;
  onRequest: () => void;
  onDismiss?: () => void;
}) {
  const fa = lang === 'fa';
  const working =
    busy ||
    state.phase === 'requesting' ||
    state.phase === 'downloading_pk' ||
    state.phase === 'preparing_witness' ||
    state.phase === 'proving_groth16' ||
    state.phase === 'submitting_lecm3';
  return (
    <SectionCard
      title={fa ? 'فاوست تست‌نت محرمانه — ووچر LECM3 (۱۰ LEC)' : 'Faucet (Shielded Testnet) — LECM3 voucher (10 LEC)'}
      subtitle={
        fa
          ? 'POST /v1/faucet/voucher → شاهد LEMW3 محلی → اثبات prove_lecm3 در مرورگر → باندل ۳۸۸ بایتی LECM3 به /v1/submit'
          : 'POST /v1/faucet/voucher → local LEMW3 witness → in-browser prove_lecm3 → 388-byte LECM3 bundle to /v1/submit'
      }
      testId="voucher-faucet-card"
      actions={
        <span
          data-testid="voucher-faucet-badge"
          className="inline-flex items-center rounded-chip border border-violet/50 bg-violet/10 px-2 py-0.5 text-[10px] font-semibold text-violet"
        >
          {fa ? 'کلاینت‌کور — v3 MASP' : 'client-blind — v3 MASP'}
        </span>
      }
    >
      <p className="text-[11px] leading-5 text-fg3" data-testid="voucher-faucet-explain">
        {fa
          ? 'ووچر ۱۰ LEC از لبه گرفته می‌شود و فقط cm3 های خروجی محلی (LEMW3 → LECM3) به /v1/submit می‌رود؛ کلید گیرنده و rcm هرگز از دستگاه خارج نمی‌شوند. مرز صادقانه: صدور ووچر روی لبه به‌ازای هر IP محدود می‌شود و سقف روزانهٔ تست‌نت دارد؛ زمان درخواست می‌تواند با IP روی لبه پیوند بخورد و پاسخ‌های 429/503 یک Retry-After واقعی برمی‌گردانند.'
          : 'A bearer voucher is fetched from the edge and only the locally computed output cm3s (LEMW3 → LECM3) go to /v1/submit; the recipient key and rcm never leave this device. Honest boundary: voucher issuance is rate-limited at the edge per IP and capped by a daily testnet limit, so claim timing can be linked to your IP at the edge; 429/503 responses carry a real Retry-After cooldown.'}
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => onRequest()} disabled={blocked || working} data-testid="voucher-faucet-button">
          {working
            ? fa
              ? 'در حال دریافت فاوست محرمانه…'
              : 'Requesting shielded faucet…'
            : fa
              ? 'دریافت ۱۰ LEC از فاوست ووچر (v3)'
              : 'Claim 10 LEC from voucher faucet (v3)'}
        </Button>
        {state.phase !== 'idle' && !working && onDismiss ? (
          <Button variant="ghost" onClick={() => onDismiss?.()} data-testid="voucher-faucet-dismiss">
            {fa ? 'پاک‌کردن وضعیت' : 'Clear'}
          </Button>
        ) : null}
        {blocked ? (
          <span className="text-[11px] text-warning">{fa ? 'مسیر فعلی مسدود است' : 'Current route is blocked'}</span>
        ) : null}
      </div>
      {working ? (
        <div className="mt-2 rounded-field border border-accent/40 bg-accent/5 p-2.5 text-[11px] text-fg2" data-testid="voucher-faucet-progress" data-stage={state.phase}>
          {state.phase === 'requesting'
            ? fa
              ? 'در حال گرفتن ووچر از POST /v1/faucet/voucher…'
              : 'Requesting the voucher from POST /v1/faucet/voucher…'
            : state.phase === 'downloading_pk'
              ? fa
                ? 'در حال بارگذاری کلید اثبات MintNoteCircuit (۰٫۳۷ MB)…'
                : 'Loading the MintNoteCircuit proving key (0.37 MB)…'
              : state.phase === 'preparing_witness'
                ? fa
                  ? 'در حال ساخت شاهد LEMW3…'
                  : 'Preparing LEMW3 witness…'
                : state.phase === 'proving_groth16'
                  ? fa
                    ? 'در حال اثبات Groth16 (MintNoteCircuit)…'
                    : 'Proving Groth16 (MintNoteCircuit)…'
                  : fa
                    ? 'در حال ارسال باندل LECM3 به /v1/submit…'
                    : 'Submitting LECM3 bundle to /v1/submit…'}
        </div>
      ) : null}
      {state.phase === 'ok' ? (
        <div className="mt-2 rounded-field border border-warning/40 bg-warning/5 p-2.5 text-[11px] text-fg2" data-testid="voucher-faucet-result">
          <div className="font-semibold text-warning">
            {fa ? 'یادداشت ۱۰ LEC در انتظار بلاک' : '10 LEC note pending — waiting for a block'}
          </div>
          <div className="mt-1 break-all font-mono text-[10px]" data-testid="voucher-faucet-cm">
            cm3 <bdi dir="ltr">{state.cm_hex}</bdi>
          </div>
          <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-fg3">
            <span>{lemText(state.value_lem)} LEC</span>
            {state.nonce ? <span>nonce <bdi dir="ltr">{state.nonce}</bdi></span> : null}
            <span>{fa ? 'پس از استخراج بلاک «به‌روزرسانی برگه‌ها» را بزن.' : 'Press “Sync shielded leaves” after a block.'}</span>
          </div>
        </div>
      ) : null}
      {state.phase === 'error' ? (
        (() => {
          const httpStatus = typeof state.httpStatus === 'number' ? state.httpStatus : null;
          const rateLimited =
            httpStatus === 429 ||
            (httpStatus === null && state.errorCode === 'E-1101' && /rate.?limit/i.test(state.errorMessage ?? ''));
          const unavailable = httpStatus === 503;
          const retryRaw = state.retryAfterSec;
          const retry =
            typeof retryRaw === 'number' && Number.isFinite(retryRaw) && retryRaw > 0 ? Math.ceil(retryRaw) : null;
          if (rateLimited || unavailable) {
            const cooldown = retry !== null ? formatRetryCooldown(retry, fa) : null;
            return (
              <div
                role="alert"
                className="mt-2 break-words rounded-field border border-warning/50 bg-warning/5 p-2.5 text-[11px] text-fg2"
                data-testid="voucher-faucet-error"
                data-http-status={String(httpStatus ?? '')}
              >
                <div className="font-semibold text-warning">
                  {rateLimited
                    ? fa
                      ? 'محدودیت نرخ فاوست (HTTP 429) — درخواست رد شد'
                      : 'Faucet rate limited (HTTP 429) — request refused'
                    : fa
                      ? 'فاوست موقتاً در دسترس نیست (HTTP 503)'
                      : 'Faucet temporarily unavailable (HTTP 503)'}
                </div>
                {retry !== null ? (
                  <div className="mt-1 leading-5" data-testid="voucher-faucet-retry-after" data-retry-after-sec={retry}>
                    {fa ? 'زمان انتظار واقعی: ' : 'Real cooldown: '}
                    <bdi dir="ltr" className="font-mono">
                      {cooldown} ({retry} s)
                    </bdi>
                    {fa ? ' — پس از آن دوباره تلاش کن.' : ' — try again after that.'}
                  </div>
                ) : (
                  <div className="mt-1 leading-5 text-fg3" data-testid="voucher-faucet-retry-after-missing">
                    {fa
                      ? 'سرور Retry-After نداد؛ کمی بعد دوباره تلاش کن.'
                      : 'The server did not send Retry-After; try again shortly.'}
                  </div>
                )}
                <div className="mt-1 leading-5" data-testid="voucher-faucet-notes-safe">
                  {fa
                    ? 'یادداشت‌های موجود شما در امان‌اند — چیزی ارسال یا گم نشد؛ فقط درخواست فاوست رد شد.'
                    : 'Your existing notes are safe — nothing was sent or lost; only the faucet request was refused.'}
                </div>
                {state.errorCode || state.errorMessage ? (
                  <div className="mt-1 break-all font-mono text-[10px] text-fg3">
                    <bdi dir="ltr">{state.errorCode ?? 'E-1101'}</bdi>
                    {state.errorMessage ? <span> — {state.errorMessage}</span> : null}
                  </div>
                ) : null}
              </div>
            );
          }
          return (
            <div
              role="alert"
              className="mt-2 break-words rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger"
              data-testid="voucher-faucet-error"
            >
              {fa ? 'فاوست ووچر ناموفق بود: ' : 'Voucher faucet failed: '}
              <bdi dir="ltr" className="font-mono">
                {state.errorCode ?? 'E-0404'}
              </bdi>
              {state.errorMessage ? <span className="break-all"> — {state.errorMessage}</span> : null}
            </div>
          );
        })()
      ) : null}
    </SectionCard>
  );
}

export function ShieldedPoolCard({
  lang,
  status,
  statusError,
  params,
  paramsError,
  loading = false,
  blocked,
  onRefresh,
  onSubmit,
  submitBusy = false,
  submitState,
  onClearSubmitState,
  flow,
}: {
  lang: Lang;
  status: ShieldedStatusResponse | null;
  statusError: string | null;
  params: ShieldedParamsResponse | null;
  paramsError: string | null;
  loading?: boolean;
  blocked: boolean;
  onRefresh: () => void;
  /** Submit a wire-valid raw `LECS1` bundle to `POST /v1/submit` (Content-Type: application/lecs1). */
  onSubmit: (bytes: Uint8Array) => void;
  submitBusy?: boolean;
  submitState: ShieldedSubmitUiState;
  onClearSubmitState?: () => void;
  /** Phase 8B Wave 7C-4 — real shielded faucet mint + `Send Shielded (LECS1)` flow. */
  flow?: ShieldedFlowProps;
}) {
  const fa = lang === 'fa';
  const f: ShieldedFlowProps = flow ?? EMPTY_SHIELDED_FLOW;
  const [hexInput, setHexInput] = useState('');
  const [parsed, setParsed] = useState<Lecs1ParseResult | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const setupLabel =
    typeof params?.shielded_setup_label === 'string' && params.shielded_setup_label.trim()
      ? params.shielded_setup_label.trim()
      : SHIELDED_SETUP_LABEL_FALLBACK;
  const noteRoot = typeof status?.shielded_note_root === 'string' && /^[0-9a-fA-F]{64}$/.test(status.shielded_note_root) ? status.shielded_note_root : null;

  const onHexChange = (value: string) => {
    setHexInput(value);
    setFileError(null);
    setParsed(value.trim() === '' ? null : parseLecs1Hex(value));
  };

  const onFilePicked = async (file: File | null) => {
    if (!file) return;
    setFileError(null);
    if (file.size > SHIELDED_MAX_BUNDLE_BYTES) {
      setHexInput('');
      setParsed({ ok: false, code: 'E-1106', message: `file is ${file.size} B > ${SHIELDED_MAX_BUNDLE_BYTES} B cap` });
      return;
    }
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      setHexInput(bytesToHex(buf));
      setParsed(parseLecs1Wire(buf));
    } catch {
      setFileError('could not read the selected file');
    }
  };

  const meta: Lecs1Meta | null = parsed && parsed.ok ? parsed.meta : null;
  const canSubmit = !!parsed && parsed.ok && !blocked && !submitBusy && submitState.phase !== 'submitting';

  const stat = (labelEn: string, labelFa: string, value: string, testId: string) => (
    <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid={testId}>
      <div className="break-words text-[10px] font-semibold uppercase tracking-wide text-fg3 [overflow-wrap:anywhere]">{fa ? labelFa : labelEn}</div>
      <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
        {value}
      </bdi>
    </div>
  );

  return (
    <SectionCard
      title={fa ? 'استخر Shielded-Only — MASP v3 (LEC خصوصی)' : 'Shielded-Only pool — MASP v3 (Private LEC)'}
      subtitle={
        fa
          ? 'وضعیت زندهٔ درخت یادداشت BN254، نوليفایرها و mempool از /v1/shielded/status'
          : 'Live BN254 note-tree, nullifier and mempool status from /v1/shielded/status'
      }
      testId="shielded-pool-card"
      actions={
        <>
          <span
            data-testid="shielded-setup-badge"
            title={
              fa
                ? 'تنظیم کلیدها تک‌نفره و فقط برای تست‌نت است — تشریفات MPC مین‌نت نیست'
                : 'Pinned keys come from a single-party testnet setup — NOT a mainnet MPC ceremony'
            }
            className="inline-flex items-center rounded-chip border border-violet/50 bg-violet/10 px-2 py-0.5 text-[10px] font-semibold text-violet"
          >
            {setupLabel}
          </span>
          <span
            data-testid="shielded-value-model-badge"
            title={
              fa
                ? 'MASP v3: فرستنده، گیرنده، مبلغ و نوع دارایی در انتقال خصوصی پنهان است'
                : 'MASP v3: sender, receiver, amount and asset type stay hidden in a private transfer'
            }
            className="inline-flex items-center rounded-chip border border-success/50 bg-success/10 px-2 py-0.5 text-[10px] font-semibold text-success"
          >
            {fa ? 'MASP v3 — مبلغ و نوع دارایی پنهان' : 'MASP v3 — amount & asset hidden'}
          </span>
          <Button variant="secondary" onClick={onRefresh} disabled={blocked || loading} data-testid="shielded-refresh">
            {loading ? (fa ? 'در حال خواندن…' : 'Refreshing…') : fa ? 'به‌روزرسانی' : 'Refresh'}
          </Button>
        </>
      }
    >
      <Banner tone="info">
        <span data-testid="shielded-public-vs-shielded">
          {fa
            ? 'زنجیرهٔ Shielded-Only است: یک سکهٔ خصوصی LEC و توکن‌های خصوصی MASP v3 — هیچ موجودی یا آدرس شفافی وجود ندارد. انتقال‌ها با مدار ShieldedActionCircuitV3 (۳۶٬۸۶۷ محدودیت) اثبات می‌شوند و اثبات واقعی Groth16 در همین مرورگر در یک Web Worker هم‌مبدأ ساخته می‌شود؛ کلید اثبات v3 (۸ MB) فقط یک‌بار با بررسی SHA-256 بارگیری می‌شود.'
            : 'This is the Shielded-Only chain: one private LEC coin and private MASP v3 tokens — there is no transparent balance or address. Transfers are proved by ShieldedActionCircuitV3 (36,867 constraints) and the real Groth16 proof is built in this browser in a dedicated same-origin Web Worker; the 8 MB v3 proving key is lazy-fetched once and SHA-256 pin-verified.'}
        </span>
      </Banner>

      {statusError && !status ? (
        <p className="mt-3 text-[11px] text-danger" data-testid="shielded-status-error">
          {fa ? 'خواندن وضعیت استخر محرمانه ناموفق بود — ' : 'Could not read /v1/shielded/status — '}
          <bdi dir="ltr" className="font-mono">
            {statusError}
          </bdi>
        </p>
      ) : null}
      {paramsError && !params ? (
        <p className="mt-2 text-[11px] text-danger" data-testid="shielded-params-error">
          {fa ? 'خواندن پارامترهای محرمانه ناموفق بود — ' : 'Could not read /v1/shielded/params — '}
          <bdi dir="ltr" className="font-mono">
            {paramsError}
          </bdi>
        </p>
      ) : null}

      <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {stat('shielded_note_tree_size', 'اندازهٔ درخت یادداشت', status ? shieldNum(status.shielded_note_tree_size) : statusError ? '—' : '—', 'shielded-tree-size')}
        {stat('shielded_tx_count', 'تعداد تراکنش', status ? shieldNum(status.shielded_tx_count) : '—', 'shielded-tx-count')}
        {stat('shielded_pending_count', 'در انتظار mempool', status ? shieldNum(status.shielded_pending_count) : '—', 'shielded-pending-count')}
        {stat('shielded_nullifier_count', 'نوليفایرهای مصرف‌شده', status ? shieldNum(status.shielded_nullifier_count) : '—', 'shielded-nullifier-count')}
        {stat('shielded_valid_anchor_count', 'لنگرهای معتبر', status ? shieldNum(status.shielded_valid_anchor_count) : '—', 'shielded-valid-anchor-count')}
        {stat('shielded_circuit_version', 'نسخهٔ مدار', status?.shielded_circuit_version !== undefined ? `v${status.shielded_circuit_version}` : params?.shielded_circuit_version !== undefined ? `v${params.shielded_circuit_version}` : '—', 'shielded-circuit-version')}
        {stat('shielded_domain_id', 'domain_id', status?.shielded_domain_id !== undefined ? String(status.shielded_domain_id) : params?.shielded_domain_id !== undefined ? String(params.shielded_domain_id) : String(SHIELDED_DOMAIN_ID), 'shielded-domain-id')}
        {stat('wire / kind', 'سیم / نوع', `${params?.shielded_wire_magic ?? SHIELDED_WIRE_MAGIC} v${params?.shielded_wire_version ?? SHIELDED_WIRE_VERSION}`, 'shielded-wire-info')}
        {stat('masp_v3_enabled', 'MASP v3 فعال', status?.masp_v3_enabled === true ? 'true' : status?.masp_v3_enabled === false ? 'false' : '—', 'shielded-masp-v3-enabled')}
        {stat('shielded_only_active', 'کات‌اور Shielded-Only', status?.shielded_only_active === true ? 'active' : status?.shielded_only_active === false ? 'pre-cutover' : '—', 'shielded-only-active')}
        {stat(
          status?.total_shielded_lec_lem !== undefined ? 'total_shielded_lec_lem — total shielded LEC pool (incl. MASP v3)' : 'shielded_pool_supply_lem — legacy v1/v2 LEC pool',
          status?.total_shielded_lec_lem !== undefined ? 'کل استخر خصوصی LEC (شامل MASP v3)' : 'استخر خصوصی LEC (فقط v1/v2)',
          lemText(shieldedLecPoolTotal(status)),
          'shielded-pool-supply',
        )}
        {stat('shielded_leaf_count', 'برگ‌های NCT', status ? shieldNum(status.shielded_leaf_count) : '—', 'shielded-leaf-count')}
        {stat('masp_asset_count', 'توکن‌های خصوصی v3', status ? shieldNum(status.masp_asset_count) : '—', 'shielded-masp-asset-count')}
        {stat('burned_public_supply_lem', 'عرضهٔ عمومی سوخته (تاریخی)', status ? lemText(status.burned_public_supply_lem ?? '0') : '—', 'shielded-burned-public-supply')}
      </div>

      <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]">
        <div className="text-fg3">shielded_note_root</div>
        {noteRoot ? (
          <CopyHash value={noteRoot} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-note-root" buttonTestId="shielded-note-root-copy" />
        ) : (
          <span className="font-mono text-fg3" data-testid="shielded-note-root-unknown">
            —
          </span>
        )}
        {params ? (
          <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div>
              <div className="text-fg3">vk2_shielded_sha256</div>
              {typeof params.vk2_shielded_sha256 === 'string' ? (
                <CopyHash value={params.vk2_shielded_sha256} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-vk2" buttonTestId="shielded-vk2-copy" />
              ) : (
                <span className="font-mono text-fg3">—</span>
              )}
            </div>
            <div>
              <div className="text-fg3">vk8_shielded_sha256</div>
              {typeof params.vk8_shielded_sha256 === 'string' ? (
                <CopyHash value={params.vk8_shielded_sha256} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-vk8" buttonTestId="shielded-vk8-copy" />
              ) : (
                <span className="font-mono text-fg3">—</span>
              )}
            </div>
          </div>
        ) : null}
      </div>

      <p
        data-testid="shielded-proving-status"
        data-prover-bundled={SHIELDED_PROVER_WASM_BUNDLED ? 'true' : 'false'}
        className="mt-3 rounded-field border border-warning/40 bg-warning/5 px-2.5 py-2 text-[11px] leading-5 text-fg2"
      >
        {SHIELDED_PROVER_WASM_BUNDLED
          ? fa
            ? 'پروور ark-groth16 در مرورگر فعال است: اثبات واقعی v3 (LECW3 / LECW3F) در یک Web Worker هم‌مبدأ (worker-src self، بدون blob:) انجام می‌شود؛ کلید اثبات v3 (۸٫۰ MB) و کلید فاوست ووچر (۰٫۳۷ MB) فقط هنگام اولین نیاز و با بررسی SHA-256 بارگیری و در Cache API محلی نگه داشته می‌شوند. هیچ اثبات ساختگی ساخته نمی‌شود.'
            : 'The ark-groth16 prover WASM is bundled in this build: real v3 proving (LECW3 / LECW3F) runs in a dedicated same-origin Web Worker (worker-src self, no blob:); the 8.0 MB v3 proving key and the 0.37 MB voucher-mint key are lazy-fetched on first need, verified against their SHA-256 pins and cached locally in the Cache API. No proof is ever fabricated.'
          : fa
            ? 'اثبات محرمانه در مرورگر: در این بیلد موجود نیست — WASM پروور ark-groth16 (proving_key برای ShieldedActionCircuit<2>) داخل apps/web کامپایل نشده.'
            : 'In-browser shielded proving: not available in this build.'}
      </p>

      {/* Phase 8B Wave 7C-4 — encrypted shielded wallet: notes, faucet mint, real Send Shielded */}
      {(() => {
        const identity = f.ownerPkHex;
        const faucetBusy = f.faucetBusy === true || f.faucetState.phase === 'requesting';
        const confirmedCount = f.notes.filter((n) => n.status === 'confirmed').length;
        const pendingCount = f.notes.filter((n) => n.status === 'pending').length;
        return (
          <div className="mt-3 space-y-3" data-testid="shielded-wallet-flow">
            <div className="rounded-card border border-borderSubtle bg-surface2/50 p-3" data-testid="shielded-wallet">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-fg">
                    {fa ? 'کیف پول محرمانه — یادداشت‌های BN254' : 'Shielded wallet — BN254 notes'}
                  </div>
                  <div className="mt-0.5 text-[11px] text-fg3">
                    {fa
                      ? 'یادداشت‌ها فقط به‌صورت رمزگذاری‌شده در Vault محلی نگه داشته می‌شوند؛ rho/rcm هرگز از دستگاه خارج نمی‌شوند.'
                      : 'Notes live only inside the encrypted local vault; rho/rcm never leave this device.'}
                  </div>
                </div>
                <Button
                  variant="secondary"
                  onClick={() => f.onSync?.()}
                  disabled={blocked || f.syncing === true || !f.onSync}
                  data-testid="shielded-sync-button"
                >
                  {f.syncing ? (fa ? 'در حال خواندن برگه‌ها…' : 'Syncing leaves…') : fa ? 'به‌روزرسانی برگه‌ها' : 'Sync shielded leaves'}
                </Button>
              </div>

              <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]">
                  <div className="text-fg3">{fa ? 'کلید دریافتی محرمانهٔ شما (owner_pk)' : 'Your shielded receiving key (owner_pk)'}</div>
                  {identity ? (
                    <CopyHash
                      value={identity}
                      lang={lang}
                      label={fa ? 'کپی کلید محرمانه (Copy Shielded Key)' : 'Copy Shielded Key'}
                      truncate={{ head: 12, tail: 8 }}
                      testId="shielded-owner-pk"
                      buttonTestId="shielded-owner-pk-copy"
                      className="mt-1"
                    />
                  ) : (
                    <span className="mt-1 block font-mono text-fg3" data-testid="shielded-owner-pk-missing">
                      —
                    </span>
                  )}
                  <div className="mt-1 text-[10px] text-fg3">
                    {fa
                      ? 'این کلید را با دکمهٔ Copy به فرستنده بده (نه عبارت بازیابی یا nk را هرگز!).'
                      : 'Share this key (Copy Shielded Key) with a sender — never share your phrase or nk.'}
                  </div>
                </div>
                <div className="rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]">
                  <div className="text-fg3">{fa ? 'موجودی قابل خرج محرمانه' : 'Shielded spendable balance'}</div>
                  <bdi
                    dir="ltr"
                    className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg"
                    data-testid="shielded-spendable-balance"
                  >
                    {`${formatLem(f.spendableLem)} LEC`}
                  </bdi>
                  <div className="mt-1 text-[10px] text-fg3" data-testid="shielded-note-counts">
                    {fa
                      ? `${confirmedCount} تأییدشده · ${pendingCount} در انتظار بلاک`
                      : `${confirmedCount} confirmed · ${pendingCount} pending block`}
                  </div>
                </div>
              </div>

              {f.notes.length > 0 ? (
                <ul className="mt-2 space-y-1" data-testid="shielded-notes-list">
                  {f.notes.map((n) => (
                    <li
                      key={n.cm_hex}
                      data-testid="shielded-note-row"
                      className="flex flex-wrap items-center justify-between gap-2 rounded-field border border-borderSubtle bg-canvas px-2 py-1.5 text-[11px]"
                    >
                      <span className="font-mono text-fg2" title={n.cm_hex}>
                        cm <bdi dir="ltr">{truncateMiddle(n.cm_hex, 10, 6)}</bdi>
                      </span>
                      <span className="flex items-center gap-2">
                        <bdi dir="ltr" className="font-mono text-fg">
                          {n.asset_symbol && n.asset_id_hex && n.asset_id_hex !== LEC_ASSET_ID_HEX
                            ? `${formatUnitsPlain(BigInt(n.value_lem), n.asset_decimals ?? 0)} ${n.asset_symbol}`
                            : `${lemText(n.value_lem)} LEC`}
                        </bdi>
                        <span
                          data-testid="shielded-note-version-chip"
                          data-version={(n.note_version ?? 1) === 3 ? '3' : (n.note_version ?? 1) === 2 ? '2' : '1'}
                          className="rounded-chip border border-borderSubtle bg-surface2 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fg3"
                          title={
                            (n.note_version ?? 1) === 3
                              ? fa
                                ? 'یادداشت MASP v3 (cm3) — دارایی و مبلغ خصوصی'
                                : 'MASP v3 cm3 note — private asset & amount'
                              : (n.note_version ?? 1) === 2
                                ? fa
                                  ? 'یادداشت مدار v2 — با ارسال بعدی خودکار به v3 ارتقا می‌یابد'
                                  : 'Circuit v2 note — auto-upgrades to v3 on your next send'
                                : fa
                                  ? 'یادداشت قدیمی v1 — با ارسال بعدی خودکار به v3 ارتقا می‌یابد'
                                  : 'Legacy v1 note — auto-upgrades to v3 on your next send'
                          }
                        >
                          {(n.note_version ?? 1) === 3
                            ? 'v3 MASP'
                            : (n.note_version ?? 1) === 2
                              ? 'v2'
                              : 'v1 Legacy'}
                        </span>
                        <span
                          data-testid="shielded-note-status"
                          data-status={n.status}
                          className={cx(
                            'rounded-chip px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                            n.status === 'confirmed'
                              ? 'bg-success/10 text-success'
                              : n.status === 'spent'
                                ? 'bg-surface2 text-fg3'
                                : 'bg-warning/10 text-warning',
                          )}
                        >
                          {n.status === 'confirmed'
                            ? fa
                              ? `تأییدشده · برگه #${n.leaf_index ?? '—'}`
                              : `confirmed · leaf #${n.leaf_index ?? '—'}`
                            : n.status === 'spent'
                              ? fa
                                ? 'خرج‌شده'
                                : 'spent'
                              : n.status === 'pending_shield'
                                ? fa
                                  ? 'pending_shield — در انتظار بلاک'
                                  : 'pending_shield — waiting for a block'
                                : fa
                                  ? 'در انتظار بلاک'
                                  : 'pending — waiting for a block'}
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
              ) : null}

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <Button
                  onClick={() => f.onRequestFaucet?.()}
                  disabled={blocked || faucetBusy || !identity || !f.onRequestFaucet}
                  data-testid="shielded-faucet-button"
                >
                  {faucetBusy
                    ? fa
                      ? 'در حال درخواست فاوست محرمانه…'
                      : 'Requesting shielded mint…'
                    : fa
                      ? 'درخواست ۱۰ LEC محرمانه (Faucet)'
                      : 'Request Shielded 10 LEC (Faucet)'}
                </Button>
                <span
                  data-testid="shielded-mint-label"
                  className="rounded-chip border border-violet/50 bg-violet/10 px-2 py-0.5 text-[10px] font-semibold text-violet"
                >
                  {fa ? 'ضرب کلاینت‌کور (LECSM1) — تست‌نت' : 'Client-blind mint (LECSM1) — testnet'}
                </span>
              </div>
              <p className="mt-1 text-[10px] leading-4 text-fg3">
                {fa
                  ? 'یادداشت پیش از ارسال POST به‌صورت رمزگذاری‌شده در Vault ذخیره می‌شود؛ فقط cm_hex (تعهد یادداشت) به سرور می‌رود و ارزش آن ۱۰ LEC تست‌نت است.'
                  : 'The note is saved encrypted in the vault BEFORE the POST; only cm_hex (the note commitment) is sent, for a fixed 10 testnet LEC drip.'}
              </p>
              {f.faucetState.phase === 'ok' ? (
                <div
                  className="mt-2 rounded-field border border-warning/40 bg-warning/5 p-2.5 text-[11px] text-fg2"
                  data-testid="shielded-faucet-result"
                >
                  <div className="font-semibold text-warning">
                    {fa ? 'یادداشت در انتظار بلاک (Pending note)' : 'Pending note — waiting for a block'}
                  </div>
                  <div className="mt-1 break-all font-mono text-[10px]" data-testid="shielded-faucet-cm">
                    cm <bdi dir="ltr">{f.faucetState.cm_hex}</bdi>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-fg3">
                    <span>{f.faucetState.label}</span>
                    <span>{lemText(f.faucetState.value_lem)} LEC</span>
                    {typeof f.faucetState.mint_id === 'number' ? <span>mint #{f.faucetState.mint_id}</span> : null}
                  </div>
                </div>
              ) : null}
              {f.faucetState.phase === 'error' ? (
                <div
                  role="alert"
                  className="mt-2 rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger"
                  data-testid="shielded-faucet-error"
                >
                  {fa ? 'درخواست فاوست محرمانه ناموفق بود: ' : 'Shielded faucet failed: '}
                  <bdi dir="ltr" className="font-mono">
                    {f.faucetState.errorCode ?? 'E-0404'}
                  </bdi>
                  {f.faucetState.errorMessage ? <span className="break-all"> — {f.faucetState.errorMessage}</span> : null}
                </div>
              ) : null}
            </div>

            <ShieldedSendCard lang={lang} flow={f} blocked={blocked} />
          </div>
        );
      })()}

      <details className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3" data-testid="shielded-raw-drawer">
        <summary className="cursor-pointer text-xs font-semibold text-fg" data-testid="shielded-raw-summary">
          {fa ? 'بررسی / ارسال باندل خام LECS1' : 'Verify / Submit raw LECS1 bundle'}
        </summary>
        <p className="mt-2 text-[11px] leading-5 text-fg3">
          {fa
            ? 'هدر سیم LECS1 (magic، version، kind، flags، طول، trailer و فیلدهای متعارف < q) همین‌جا در مرورگر اعتبارسنجی می‌شود؛ اثبات Groth16 فقط روی لبه تأیید می‌شود. باندل به‌صورت باینری با Content-Type: application/lecs1 به /v1/submit فرستاده می‌شود.'
            : 'The LECS1 wire header (magic, version, kind, flags, exact length, total_len trailer and canonical < q BN254 Fr fields) is validated here in the browser; the Groth16 proof itself is verified only by the edge. The bundle is posted binary to /v1/submit with Content-Type: application/lecs1.'}
        </p>
        <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label={fa ? 'فایل باینری باندل (≤ 1,172 بایت)' : 'Bundle binary file (≤ 1,172 bytes)'} hint=".bin / .lecs1">
            <input
              type="file"
              accept=".bin,.lecs1,application/octet-stream"
              className="block w-full text-[11px] text-fg2 file:me-2 file:rounded-field file:border file:border-borderSubtle file:bg-surface2 file:px-2 file:py-1 file:text-[11px] file:text-fg"
              onChange={(e) => void onFilePicked(e.target.files?.[0] ?? null)}
              data-testid="shielded-file-input"
            />
          </Field>
          <Field label={fa ? 'یا hex باندل LECS1' : 'or paste LECS1 bundle hex'} hint={fa ? '4c45435331… (پیشوند 0x و فاصله مجاز است)' : '4c45435331… (0x prefix and whitespace ok)'}>
            <textarea
              className={cx(inputClass, 'min-h-[72px] py-2 font-mono text-[11px]')}
              dir="ltr"
              spellCheck={false}
              autoComplete="off"
              placeholder="4c45435331010200…"
              value={hexInput}
              onChange={(e) => onHexChange(e.target.value)}
              data-testid="shielded-hex-input"
            />
          </Field>
        </div>
        {fileError ? (
          <p className="mt-2 text-[11px] text-danger" role="alert" data-testid="shielded-file-error">
            {fileError}
          </p>
        ) : null}
        {parsed && !parsed.ok ? (
          <p className="mt-2 text-[11px] text-danger" role="alert" data-testid="shielded-parse-error">
            <bdi dir="ltr" className="font-mono">
              {parsed.code}
            </bdi>{' '}
            — {parsed.message}
          </p>
        ) : null}
        {meta ? (
          <div className="mt-3 rounded-field border border-borderSubtle bg-surface2/60 p-2.5 text-[11px]" data-testid="shielded-raw-meta">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div>
                <div className="text-fg3">wire version</div>
                <bdi dir="ltr" className="font-mono text-fg" data-testid="shielded-raw-version">
                  v{meta.wireVersion}
                </bdi>
              </div>
              <div>
                <div className="text-fg3">bundle kind / actions</div>
                <bdi dir="ltr" className="font-mono text-fg" data-testid="shielded-raw-kind">
                  {meta.kind} ({meta.actionWeight})
                </bdi>
              </div>
              <div>
                <div className="text-fg3">byte length / trailer</div>
                <bdi dir="ltr" className="font-mono text-fg" data-testid="shielded-raw-length">
                  {meta.byteLength} B / {meta.totalLenTrailer} ✓
                </bdi>
              </div>
              <div>
                <div className="text-fg3">fee_lem</div>
                <bdi dir="ltr" className="font-mono text-fg" data-testid="shielded-raw-fee">
                  {meta.feeLem.toString()}
                </bdi>
              </div>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <span
                data-testid="shielded-raw-value-balance"
                data-ok={meta.valueBalanceMatchesFee ? 'true' : 'false'}
                className={cx(
                  'rounded-chip border px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                  meta.valueBalanceMatchesFee ? 'border-success/50 bg-success/10 text-success' : 'border-danger/50 bg-danger/10 text-danger',
                )}
              >
                Σ value_balance mod q = {meta.sumValueBalanceModQ.toString()} {meta.valueBalanceMatchesFee ? '== fee_lem ✓' : '!= fee_lem ✗'}
              </span>
              <span className="text-[10px] text-fg3">proof prefix{' '}<bdi dir="ltr" className="font-mono">{truncateMiddle(meta.proofHex, 16, 8)}</bdi></span>
            </div>
            <ul className="mt-2 space-y-1">
              {meta.actions.map((a) => (
                <li key={a.index} className="rounded-field border border-borderSubtle bg-canvas p-2" data-testid="shielded-raw-action">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-[10px] text-fg3">action[{a.index}]</span>
                    <span
                      data-testid="shielded-raw-action-kind"
                      className={cx(
                        'rounded-chip px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                        a.isDummy ? 'bg-surface2 text-fg3' : 'bg-violet/10 text-violet',
                      )}
                    >
                      {a.isDummy ? 'dummy (nf=0)' : 'spend'}
                    </span>
                  </div>
                  <bdi dir="ltr" className="mt-1 block break-all font-mono text-[10px] text-fg2">
                    anchor {truncateMiddle(a.anchorHex, 12, 8)} · nf {truncateMiddle(a.nfHex, 12, 8)} · cm_out {truncateMiddle(a.cmOutHex, 12, 8)} · vb {truncateMiddle(a.valueBalanceHex, 12, 8)}
                  </bdi>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              if (parsed && parsed.ok) onSubmit(parsed.bytes);
            }}
            disabled={!canSubmit}
            data-testid="shielded-submit-button"
          >
            {submitBusy || submitState.phase === 'submitting'
              ? fa
                ? 'در حال ارسال…'
                : 'Submitting…'
              : fa
                ? 'ارسال LECS1 به /v1/submit'
                : 'Submit LECS1 to /v1/submit'}
          </Button>
          {submitState.phase !== 'idle' && onClearSubmitState ? (
            <Button variant="ghost" onClick={onClearSubmitState} data-testid="shielded-submit-clear">
              {fa ? 'پاک‌کردن وضعیت' : 'Clear status'}
            </Button>
          ) : null}
          {blocked ? (
            <span className="text-[11px] text-warning">{fa ? 'مسیر فعلی مسدود است' : 'Current route is blocked'}</span>
          ) : null}
        </div>
        {submitState.phase === 'ok' ? (
          <div className="mt-3 rounded-field border border-success/40 bg-success/5 p-2.5 text-[11px] text-fg2" data-testid="shielded-submit-result">
            <div className="font-semibold text-success">
              {fa ? 'پذیرفته شد در mempool محرمانه' : 'Accepted into the shielded mempool'}
            </div>
            <div className="mt-1 break-all font-mono text-[11px]" data-testid="shielded-submit-txid">
              txid <bdi dir="ltr">{submitState.response.txid ?? '—'}</bdi>
            </div>
            <div className="mt-1 flex flex-wrap gap-2 text-fg3">
              <span>state {submitState.response.state ?? '—'}</span>
              <span>kind {submitState.response.bundleKind ?? '—'}</span>
              <span>weight {submitState.response.actionWeight ?? '—'}</span>
              <span>verified {submitState.response.verified === true ? 'true ✓' : String(submitState.response.verified ?? '—')}</span>
              {submitState.response.duplicate ? <span>{fa ? '(تکراری)' : '(duplicate)'}</span> : null}
            </div>
          </div>
        ) : null}
        {submitState.phase === 'error' ? (
          <div className="mt-3 rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger" role="alert" data-testid="shielded-submit-error">
            {fa ? 'ارسال ناموفق: ' : 'Submit failed: '}
            <bdi dir="ltr" className="font-mono">
              {submitState.errorCode ?? 'E-0404'}
            </bdi>
            {submitState.errorMessage ? <span className="break-all"> — {submitState.errorMessage}</span> : null}
          </div>
        ) : null}
      </details>
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Phase 8 Wave 2B — Public LEC (transparent `LECT1`) balance + send
// ---------------------------------------------------------------------------------------------

export interface PublicSendStatus {
  phase: 'idle' | 'signing' | 'broadcasting' | 'queued' | 'error';
  txid?: string;
  errorCode?: string | null;
  errorMessage?: string | null;
  blockHeight?: number | null;
}

export type BridgeTab = 'shield' | 'unshield';

export interface BridgeShieldUiState {
  phase: 'idle' | 'signing' | 'broadcasting' | 'queued' | 'reconcile' | 'error';
  txid?: string | null;
  cmHex?: string | null;
  /** Block height of the change output once the shield tx is included (null while queued). */
  blockHeight?: number | null;
  errorCode?: string | null;
  errorMessage?: string | null;
}

/** Phase 9B Wave 2C — live Unshield (z→t) state on the Bridge card. */
export interface BridgeUnshieldUiState {
  phase: 'idle' | 'preparing' | 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs2' | 'queued' | 'reconcile' | 'error' | 'confirmed';
  txid?: string | null;
  /** Change note cm (pre-persisted pending v2 note back to the static key). */
  changeCmHex?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  /** Height of the block that included the exit once its change leaf is confirmed. */
  blockHeight?: number | null;
}

/** Phase 9B Wave 2C — Upgrade (v2 self-transfer) state for a `v1 Legacy` note. */
export interface BridgeUpgradeUiState {
  phase: 'idle' | 'preparing' | 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecs2' | 'queued' | 'reconcile' | 'error';
  txid?: string | null;
  outputCmHex?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
}

export interface BridgeCardProps {
  lang: Lang;
  tab: BridgeTab;
  onTab: (t: BridgeTab) => void;
  amountText: string;
  onAmountText: (v: string) => void;
  onMax?: () => void;
  amountCheck: Lect1AmountParse | null;
  plan: Lect1PlanResult | null;
  spendableCount: number;
  spendableLem: bigint;
  /** Confirmed public (`tut…`) balance in lemoni; null until loaded. */
  publicConfirmedLem: bigint | null;
  /** Confirmed shielded (BN254) balance in lemoni. */
  shieldedConfirmedLem: bigint;
  /** True after the first successful `/v1/shielded/leaves` sync. */
  shieldedSynced: boolean;
  publicAddress: string;
  ownerPkHex: string | null;
  busy: boolean;
  status: BridgeShieldUiState;
  blocked: boolean;
  networkId?: number;
  explorerBase: string;
  onConfirm: () => void;
  onSyncLeaves?: () => void;
  onRebroadcast?: () => void;
  onClearStatus?: () => void;
  /** Set once the `pending_shield` note's `cm` appears in `/v1/shielded/leaves` (confirmed). */
  noteConfirmed?: { leafIndex: number | null; height: number | null } | null;
  // ---- Phase 9B Wave 2C — live Unshield (z→t) tab + v1 Legacy guard + Upgrade ----
  /** All shielded notes in the encrypted vault (Unshield picker + v1 Legacy guard). */
  notes: readonly ShieldedNoteRecord[];
  unshieldNoteCm: string | null;
  onUnshieldNote: (cmHex: string) => void;
  unshieldRecipient: string;
  onUnshieldRecipient: (v: string) => void;
  unshieldAmount: string;
  onUnshieldAmount: (v: string) => void;
  /** Recomputed `ext_data_hash`-bound pre-sign preview (`buildUnshieldPreview`). */
  unshieldPreview: UnshieldPreview;
  unshieldStatus: BridgeUnshieldUiState;
  unshieldBusy: boolean;
  onUnshield: () => void;
  onUpgradeLegacy: (cmHex: string) => void;
  upgradeBusy?: boolean;
  upgradeStatus?: BridgeUpgradeUiState | null;
}

export function UnlockWalletScreen({
  lang,
  password,
  wasmReady = true,
  onPassword,
  onUnlock,
  busy = false,
  errorCode,
  onResetConfirmed,
}: {
  lang: Lang;
  password: string;
  /** Phase 8 Wave 4 (P1): WASM crypto engine is loaded — Unlock stays disabled with a clear hint until ready. */
  wasmReady?: boolean;
  onPassword: (v: string) => void;
  onUnlock: (passphrase: string) => void;
  busy?: boolean;
  errorCode: string | null;
  /** Explicit user confirmation required before the stored record is deleted. */
  onResetConfirmed: () => void;
}) {
  const fa = lang === 'fa';
  const [confirmReset, setConfirmReset] = useState(false);
  return (
    <SectionCard
      title={fa ? 'باز کردن قفل کیف‌پول' : 'Unlock wallet'}
      subtitle={
        fa
          ? 'یک قفل رمزنگاری‌شده روی این دستگاه ذخیره شده — با گذرواژه بازش کن'
          : 'An encrypted vault is saved on this device — unlock it with your passphrase'
      }
      testId="unlock-wallet"
    >
      <p className="mb-3 text-xs leading-5 text-fg2">
        {fa
          ? 'هیچ عبارتی در مرورگر به‌صورت خام ذخیره نشده؛ فقط رکورد رمزنگاری‌شده (AES-GCM + PBKDF2) در IndexedDB است. گذرواژهٔ اشتباه فقط خطای محلی می‌دهد و چیزی را پاک نمی‌کند.'
          : 'No phrase is stored in plaintext — only an encrypted record (AES-GCM + PBKDF2) in IndexedDB. A wrong passphrase is a local error only and never deletes the record.'}
      </p>
      <Field label={fa ? 'گذرواژه' : 'Passphrase'}>
        <input
          type="password"
          className={inputClass}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          value={password}
          onChange={(e) => onPassword(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && wasmReady) onUnlock(password);
          }}
          data-testid="unlock-wallet-password"
        />
      </Field>
      {!wasmReady ? (
        <p
          role="status"
          aria-live="polite"
          data-testid="wasm-loading-hint"
          className="mt-3 flex items-center gap-2 rounded-field border border-info/40 bg-info/10 px-2.5 py-2 text-xs text-fg2"
        >
          <span aria-hidden="true" className="inline-block h-2 w-2 animate-pulse rounded-full bg-info" />
          {fa ? 'در حال بارگذاری موتور رمزنگاری WASM…' : 'Loading WASM crypto engine…'}
        </p>
      ) : null}
      {errorCode ? <ErrorCard code={errorCode} lang={lang} className="mt-3" /> : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button
          onClick={() => onUnlock(password)}
          disabled={busy || password.length === 0 || !wasmReady}
          data-testid="unlock-wallet-button"
        >
          {busy
            ? fa
              ? 'در حال باز کردن…'
              : 'Unlocking…'
            : !wasmReady
              ? fa
                ? 'در حال بارگذاری WASM…'
                : 'Loading WASM…'
              : fa
                ? 'باز کردن قفل'
                : 'Unlock wallet'}
        </Button>
      </div>
      <div className="mt-4 border-t border-borderSubtle pt-3">
        {!confirmReset ? (
          <Button variant="ghost" onClick={() => setConfirmReset(true)} data-testid="reset-wallet-button">
            {fa ? 'بازنشانی / ساخت کیف‌پول جدید' : 'Reset / Create new wallet'}
          </Button>
        ) : (
          <div className="rounded-card border border-danger/50 bg-danger/5 p-3 text-xs leading-5 text-fg2" data-testid="reset-wallet-confirm-panel">
            <p className="font-semibold text-fg">
              {fa
                ? 'این کار قفل ذخیره‌شده روی این دستگاه را برای همیشه حذف می‌کند. بدون عبارت بازیابی، کیف‌پول قابل بازیابی نیست.'
                : 'This permanently deletes the encrypted vault saved on this device. Without the recovery phrase the wallet cannot be restored.'}
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Button variant="danger" onClick={onResetConfirmed} data-testid="reset-wallet-confirm">
                {fa ? 'حذف و شروع دوباره' : 'Delete & start new'}
              </Button>
              <Button variant="ghost" onClick={() => setConfirmReset(false)} data-testid="reset-wallet-cancel">
                {fa ? 'انصراف' : 'Cancel'}
              </Button>
            </div>
          </div>
        )}
      </div>
    </SectionCard>
  );
}
