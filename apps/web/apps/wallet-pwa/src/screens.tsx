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
// Home — Total / Private (Shielded BN254) / Public (tut…) / Pending, all real & live
// ---------------------------------------------------------------------------------------------

export interface HomeShieldedSummary {
  /** True after the first successful GET /v1/shielded/leaves sync for this wallet. */
  synced: boolean;
  /** Confirmed unspent Shielded BN254 notes total, in lemoni (bigint — no float drift). */
  confirmedLem: bigint;
  /** Pending (`status === 'pending'`) shielded notes total, in lemoni. */
  pendingLem: bigint;
  confirmedCount: number;
  pendingCount: number;
}

export interface HomePublicSummary {
  /** True when GET /v1/public/account returned a balance for this wallet. */
  loaded: boolean;
  /** Confirmed transparent LEC balance in lemoni; null when not loaded / malformed. */
  confirmedLem: bigint | null;
  /** Pending incoming transparent LEC in lemoni; null when not loaded / malformed. */
  pendingInLem: bigint | null;
  /** Real network error code from GET /v1/public/account, when it failed. */
  error: string | null;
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

/**
 * Pure builder for the four Home summary tiles: Total, Private — Shielded, Public — tut…, Pending.
 * Every sum is done in `lem` with BigInt (zero float drift); an unknown side is shown as "—"
 * until it has actually been synced — never as an invented zero.
 */
export function buildHomeBalanceTiles(
  lang: Lang,
  shielded: HomeShieldedSummary,
  pub: HomePublicSummary,
): HomeBalanceTile[] {
  const fa = lang === 'fa';
  const shKnown = shielded.synced;
  const pubConfirmed: bigint | null = pub.loaded && pub.confirmedLem !== null ? pub.confirmedLem : null;
  const pubKnown = pubConfirmed !== null;
  const privPending = shielded.pendingLem;
  const pubPending = pub.pendingInLem ?? 0n;
  const pubPendingKnown = pub.loaded && pub.pendingInLem !== null;
  const pendingKnown = shKnown && pubPendingKnown;
  const pendingTotal = privPending + pubPending;

  const chipNotSynced = fa ? 'همگام‌نشده' : 'Not synced yet';
  const chipPartial = fa ? 'ناقص' : 'Partial';
  const chipWaitingBlock = fa ? 'در انتظار بلاک' : 'waiting for block';

  // ---- 1) Total = Shielded confirmed + Public confirmed --------------------------------
  let total: HomeBalanceTile;
  if (shKnown && pubConfirmed !== null) {
    const sum = shielded.confirmedLem + pubConfirmed;
    const pendingPart = pendingKnown ? pendingTotal : privPending;
    total = {
      testId: 'balance-total',
      label: fa ? 'جمع کل' : 'Total',
      value: formatLem(sum),
      known: true,
      chip: null,
      subtitle:
        pendingPart > 0n
          ? fa
            ? `+ ${formatLem(pendingPart)} LEC در انتظار`
            : `+ ${formatLem(pendingPart)} LEC pending`
          : fa
            ? `پرایوت ${formatLem(shielded.confirmedLem)} · پابلیک ${formatLem(pubConfirmed)}`
            : `Private ${formatLem(shielded.confirmedLem)} · Public ${formatLem(pubConfirmed)}`,
      tone: 'accent',
    };
  } else {
    const knownParts: string[] = [];
    if (shKnown) knownParts.push(fa ? `پرایوت ${formatLem(shielded.confirmedLem)} LEC` : `Private ${formatLem(shielded.confirmedLem)} LEC`);
    if (pubConfirmed !== null) knownParts.push(fa ? `پابلیک ${formatLem(pubConfirmed)} LEC` : `Public ${formatLem(pubConfirmed)} LEC`);
    total = {
      testId: 'balance-total',
      label: fa ? 'جمع کل' : 'Total',
      value: '—',
      known: false,
      chip: shKnown || pubKnown ? chipPartial : chipNotSynced,
      subtitle:
        knownParts.length > 0
          ? `${knownParts.join(' · ')} · ${
              shKnown ? (fa ? 'پابلیک هنوز بارگذاری نشده' : 'Public not loaded yet') : fa ? 'پرایوت هنوز همگام‌نشده' : 'Private not synced yet'
            }`
          : fa
            ? 'در انتظار بارگذاری هر دو موجودی'
            : 'Waiting for both balances to load',
      tone: 'accent',
    };
  }

  // ---- 2) Private — Shielded BN254 confirmed unspent notes -----------------------------
  const privateTile: HomeBalanceTile = {
    testId: 'balance-private',
    label: fa ? 'پرایوت — Shielded' : 'Private — Shielded',
    value: shKnown ? formatLem(shielded.confirmedLem) : '—',
    known: shKnown,
    chip: shKnown ? (privPending > 0n ? chipWaitingBlock : null) : chipNotSynced,
    subtitle: shKnown
      ? privPending > 0n
        ? fa
          ? `${formatLem(privPending)} LEC در انتظار · ${shielded.pendingCount} یادداشت`
          : `${formatLem(privPending)} LEC pending · ${shielded.pendingCount} note${shielded.pendingCount === 1 ? '' : 's'}`
        : shielded.confirmedCount > 0
          ? fa
            ? `${shielded.confirmedCount} یادداشت تأییدشده`
            : `${shielded.confirmedCount} confirmed note${shielded.confirmedCount === 1 ? '' : 's'}`
          : fa
            ? 'یادداشت محرمانهٔ تأییدشده‌ای نیست'
            : 'No confirmed shielded notes'
      : privPending > 0n
        ? fa
          ? `${formatLem(privPending)} LEC در انتظار · برگه‌ها هنوز همگام نشده`
          : `${formatLem(privPending)} LEC pending · leaves not synced yet`
        : fa
          ? 'برای بارگذاری «به‌روزرسانی برگه‌ها» را بزن'
          : 'Press “Sync shielded leaves” to load it',
    tone: 'default',
  };

  // ---- 3) Public — transparent LEC (tut…) confirmed balance ----------------------------
  const publicTile: HomeBalanceTile = {
    testId: 'balance-public',
    label: fa ? 'پابلیک — tut…' : 'Public — tut…',
    value: pubConfirmed !== null ? formatLem(pubConfirmed) : '—',
    known: pubConfirmed !== null,
    chip:
      pubConfirmed !== null
        ? pubPending > 0n
          ? fa
            ? 'ورودی در انتظار'
            : 'pending in'
          : null
        : pub.error ?? (fa ? 'بارگذاری نشده' : 'Not loaded'),
    subtitle:
      pubConfirmed !== null
        ? pubPending > 0n
          ? fa
            ? `+ ${formatLem(pubPending)} LEC در انتظار ورود`
            : `+ ${formatLem(pubPending)} LEC pending incoming`
          : fa
            ? 'تأییدشده · شفاف (نه محرمانه)'
            : 'confirmed · transparent (not private)'
        : pub.error
          ? fa
            ? `خواندن حساب عمومی ناموفق بود — ${pub.error}`
            : `Could not read the public account — ${pub.error}`
          : fa
            ? 'حساب عمومی هنوز بارگذاری نشده'
            : 'Public account not loaded yet',
    tone: 'default',
  };

  // ---- 4) Pending = Shielded pending + Public pending incoming -------------------------
  let pendingTile: HomeBalanceTile;
  if (pendingKnown) {
    pendingTile = {
      testId: 'balance-pending',
      label: fa ? 'در انتظار' : 'Pending',
      value: formatLem(pendingTotal),
      known: true,
      chip: pendingTotal > 0n ? chipWaitingBlock : null,
      subtitle:
        pendingTotal > 0n
          ? fa
            ? `پرایوت ${formatLem(privPending)} · پابلیک ${formatLem(pubPending)}`
            : `Private ${formatLem(privPending)} · Public ${formatLem(pubPending)}`
          : fa
            ? 'تراکنش در انتظاری نیست'
            : 'no pending txs',
      tone: 'default',
    };
  } else {
    const knownParts: string[] = [];
    if (shKnown) knownParts.push(fa ? `پرایوت ${formatLem(privPending)} LEC` : `Private ${formatLem(privPending)} LEC`);
    if (pubPendingKnown) knownParts.push(fa ? `پابلیک ${formatLem(pubPending)} LEC` : `Public ${formatLem(pubPending)} LEC`);
    pendingTile = {
      testId: 'balance-pending',
      label: fa ? 'در انتظار' : 'Pending',
      value: '—',
      known: false,
      chip: shKnown || pubPendingKnown ? chipPartial : chipNotSynced,
      subtitle:
        knownParts.length > 0
          ? `${knownParts.join(' · ')} · ${
              shKnown ? (fa ? 'پابلیک هنوز بارگذاری نشده' : 'Public not loaded yet') : fa ? 'پرایوت هنوز همگام‌نشده' : 'Private not synced yet'
            }`
          : fa
            ? 'در انتظار بارگذاری هر دو موجودی'
            : 'Waiting for both balances to load',
      tone: 'default',
    };
  }

  return [total, privateTile, publicTile, pendingTile];
}

export function HomeScreen({
  lang,
  shielded,
  publicBalance,
}: {
  lang: Lang;
  /** Real Shielded BN254 note summary (confirmed + pending, from the encrypted note store). */
  shielded: HomeShieldedSummary;
  /** Real transparent Public LEC (`tut…`) balance from GET /v1/public/account. */
  publicBalance: HomePublicSummary;
}) {
  const fa = lang === 'fa';
  const tiles = buildHomeBalanceTiles(lang, shielded, publicBalance);
  return (
    <div className="space-y-4" data-testid="home-screen">
      <Banner tone="info">
        <span data-testid="home-balance-note">
          {fa
            ? 'موجودی زنده: «پرایوت» یعنی یادداشت‌های محرمانهٔ BN254 (Shielded) و «پابلیک» یعنی LEC شفاف (tut…). اعداد از ایندکسر زنده خوانده می‌شوند؛ هر جا هنوز همگام نشده «—» نمایش داده می‌شود، نه صفر ساختگی.'
            : 'Live balances: “Private” is your Shielded BN254 notes and “Public” is transparent LEC (tut…). Numbers come from the live indexer; anything not synced yet shows “—” — never a fake zero.'}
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
                {tile.known ? <span className="text-xs text-fg3">LEC</span> : null}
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
  publicAddress,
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
  /** Real transparent Public LEC receiving address (`tut…`). */
  publicAddress: string;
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
      {/* 1) REAL private receiving key — Shielded BN254 owner_pk */}
      <SectionCard
        title={fa ? 'دریافت محرمانه — Shielded BN254 (LECS1)' : 'Receive privately — Shielded BN254 (LECS1)'}
        subtitle={
          fa
            ? 'کلید دریافتی محرمانهٔ تو (owner_pk) — برای پرداخت محرمانهٔ LECS1 روی تست‌نت'
            : 'Your shielded receiving key (owner_pk) — for private LECS1 payments on testnet'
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
              ? 'این کلید ۶۴ رقمی hex را به هر کسی که می‌خواهد پرداخت محرمانهٔ LECS1 روی تست‌نت برایت بفرستد بده — هرگز عبارت بازیابی یا nk را به کسی نده.'
              : 'Share this 64-hex key with anyone sending you a private LECS1 payment on testnet — never share your seed phrase or nk.'}
          </span>
        </Banner>
      </SectionCard>

      {/* 2) REAL public receiving address — transparent LEC (tut…) */}
      <SectionCard
        title={fa ? 'دریافت عمومی — LEC پابلیک (tut…)' : 'Receive publicly — Public LEC (tut…)'}
        subtitle={
          fa
            ? 'آدرس شفاف LECT1 روی تست‌نت — همه روی زنجیره می‌بینند'
            : 'Transparent LECT1 address on testnet — visible to everyone on chain'
        }
        testId="receive-public-card"
        actions={<PublicBadge lang={lang} />}
      >
        <div className="rounded-card border border-borderSubtle bg-canvas p-3">
          <div className="break-words text-[10px] font-semibold uppercase tracking-wide text-fg3">
            {fa ? 'نشانی عمومی LEC (tut…)' : 'Public LEC address (tut…)'}
          </div>
          {publicAddress ? (
            <>
              <CopyHash
                value={publicAddress}
                lang={lang}
                label={fa ? 'کپی آدرس عمومی' : 'Copy Public Address'}
                truncate={{ head: 14, tail: 10 }}
                testId="receive-public-address"
                buttonTestId="receive-public-address-copy"
                className="mt-1"
              />
              <div className="mt-2">
                <span data-testid="receive-public-copy-button">
                  <CopyButton value={publicAddress} lang={lang} label={fa ? 'کپی آدرس عمومی' : 'Copy Public Address'} />
                </span>
              </div>
            </>
          ) : (
            <p className="mt-1 text-[11px] text-fg3" data-testid="receive-public-address-missing">
              {fa ? 'در حال مشتق‌سازی آدرس عمومی از کیف‌پول…' : 'Deriving your public address from the wallet…'}
            </p>
          )}
        </div>
        <Banner tone="warn" className="mt-3">
          {fa
            ? 'پابلیک — نه محرمانه: این آدرس، موجودی و تاریخچه‌اش روی زنجیره برای همه قابل خواندن است.'
            : 'Public — not private: this address, its balance and its history are readable by everyone on chain.'}
        </Banner>
      </SectionCard>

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
                ? `آدرس ${activeIndex + 1} از ${addresses.length} — نگاشت قدیمی Halo2؛ برای دریافت واقعی از کلید محرمانه یا آدرس عمومی بالا استفاده کن`
                : `Address ${activeIndex + 1} of ${addresses.length} — legacy Halo2 mapping; use the shielded key or public address above to actually receive`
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

export function SendScreen({
  lang,
  address,
  onAddress,
  amountText,
  onAmountText,
  memoText,
  onMemoText,
  evaluation,
  history,
  onReview,
  privacyOpen,
  accepted,
  onToggleConsent,
  onClosePrivacy,
  onProceed,
  sendErrorCode,
  sendResult,
  transportState,
  onClearResult,
  noSpendableNotes = false,
}: {
  lang: Lang;
  address: string;
  onAddress: (v: string) => void;
  amountText: string;
  onAmountText: (v: string) => void;
  memoText: string;
  onMemoText: (v: string) => void;
  evaluation: SendEvaluation;
  history: string[];
  onReview: () => void;
  privacyOpen: boolean;
  accepted: string[];
  onToggleConsent: (id: string, checked: boolean) => void;
  onClosePrivacy: () => void;
  onProceed: () => void;
  sendErrorCode: string | null;
  sendResult: { txid: string; feeLem: string; changeLem: string; proofBytes: number } | null;
  transportState: TrustState;
  onClearResult: () => void;
  /** P2: scanned balance has zero notes — tell the user clearly instead of a cryptic failure. */
  noSpendableNotes?: boolean;
}) {
  const dest = evaluation.destination;
  return (
    <div className="space-y-4" data-testid="send-screen">
      <SectionCard
        title={lang === 'fa' ? 'ارسال (محرمانه — فاز ۸B)' : 'Send (shielded — Phase 8B)'}
        subtitle={lang === 'fa' ? 'آدرس مقصد، مبلغ و memo — همه محلی اعتبارسنجی می‌شوند؛ مدار محرمانه فاز ۸B است (ارتقای BN254 Groth16)' : 'Destination, amount and memo — validated locally; the shielded circuit is Phase 8B (BN254 Groth16 upgrade)'}
        actions={<TrustBadge state={transportState} lang={lang} />}
      >
        {noSpendableNotes ? (
          <div className="mb-3">
            <Banner tone="info">
              <span data-testid="send-no-notes">
                {lang === 'fa'
                  ? 'هنوز یادداشت محرمانهٔ قابل‌خرجی ندارید — همگام‌سازی کنید یا از فاست تست‌نت LEC بگیرید.'
                  : 'No spendable shielded notes yet — sync or get testnet LEC first.'}
              </span>
            </Banner>
          </div>
        ) : null}
        <Field
          label={lang === 'fa' ? 'آدرس مقصد (zu… محرمانه یا tu… شفاف)' : 'Destination address (shielded zu… or transparent tu…)'}
          hint={lang === 'fa' ? 'آدرس را کامل و کوچک‌حرفی کپی کن' : 'Paste the full lowercase address'}
          error={!dest.ok && address.trim().length > 0 ? dest.message : undefined}
        >
          <input
            className={cx(inputClass, 'font-mono text-[12px]')}
            dir="ltr"
            spellCheck={false}
            autoComplete="off"
            placeholder="zu1… or tu1…"
            value={address}
            onChange={(e) => onAddress(e.target.value)}
            data-testid="send-address"
          />
        </Field>
        {dest.ok ? (
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-fg3">
            <span
              data-testid="dest-kind"
              className={cx(
                'rounded-chip px-1.5 py-0.5 font-semibold',
                dest.kind === 'shielded-zu' ? 'bg-success/15 text-success' : 'bg-warning/15 text-warning',
              )}
            >
              {dest.kind === 'shielded-zu'
                ? lang === 'fa'
                  ? 'محرمانه (zu…)'
                  : 'Shielded (zu…)'
                : lang === 'fa'
                  ? 'شفاف (tu…) — عمومی'
                  : 'Transparent (tu…) — public'}
            </span>
            <span>{dest.canonical.length} chars</span>
          </div>
        ) : null}

        {evaluation.poisoning ? (
          <div className="mt-3">
            <AddressDiff finding={evaluation.poisoning as PoisoningFinding} lang={lang} />
          </div>
        ) : null}

        <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field
            label={lang === 'fa' ? 'مبلغ (LEC)' : 'Amount (LEC)'}
            hint={lang === 'fa' ? 'ارقام ساده، حداکثر ۸ اعشار' : 'Plain digits, max 8 decimals'}
            error={evaluation.amountError ? (lang === 'fa' ? 'مبلغ نامعتبر است.' : 'Invalid amount.') : undefined}
          >
            <input
              className={inputClass}
              dir="ltr"
              inputMode="decimal"
              placeholder="1.25"
              value={amountText}
              onChange={(e) => onAmountText(e.target.value)}
              data-testid="send-amount"
            />
          </Field>
          <Field
            label={lang === 'fa' ? 'memo (اختیاری)' : 'Memo (optional)'}
            hint={
              dest.ok && !evaluation.memoAllowed
                ? lang === 'fa'
                  ? 'روی آدرس شفاف tu… memo مجاز نیست.'
                  : 'Memo is not allowed on a transparent tu… address.'
                : lang === 'fa'
                  ? 'فقط گیرنده و OVK فرستنده می‌توانند رمزگشایی کنند'
                  : 'Only the recipient and your OVK can decrypt it'
            }
          >
            <input
              className={inputClass}
              value={memoText}
              onChange={(e) => onMemoText(e.target.value)}
              disabled={dest.ok && !evaluation.memoAllowed}
              data-testid="send-memo"
            />
          </Field>
        </div>

        {history.length > 0 ? (
          <div className="mt-3 text-[11px] text-fg3">
            {lang === 'fa'
              ? `تاریخچهٔ مقصدهای قبلی (${history.length}): مقصد جدید با آن‌ها مقایسه شد.`
              : `Previous destinations (${history.length}): the new destination was compared against them.`}
          </div>
        ) : null}

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Button onClick={onReview} disabled={!evaluation.canReview} data-testid="review-send">
            {lang === 'fa' ? 'بررسی پیامدهای حریم خصوصی' : 'Review privacy implications'}
          </Button>
          {sendResult ? (
            <Button variant="secondary" onClick={onClearResult}>
              {lang === 'fa' ? 'پاک‌کردن نتیجه' : 'Clear result'}
            </Button>
          ) : null}
        </div>
        {sendErrorCode ? (
          <div className="mt-3">
            <ErrorCard code={sendErrorCode} lang={lang} />
          </div>
        ) : null}
        {sendResult ? (
          <div className="mt-3 rounded-card border border-success/40 bg-success/5 p-3 text-xs text-fg2" data-testid="send-result">
            <div className="font-semibold text-success">
              {lang === 'fa' ? 'تراکنش محلی ساخته و تأیید شد (k = 13) — هنوز پخش نشده' : 'Transaction built and verified locally (k = 13) — not broadcast yet'}
            </div>
            <dl className="mt-2 grid grid-cols-1 gap-1 sm:grid-cols-2">
              <div>
                <dt className="text-fg3">txid</dt>
                <dd>
                  <MonoAddress value={sendResult.txid} full />
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{lang === 'fa' ? 'کارمزد (lem)' : 'Fee (lem)'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums">
                    {sendResult.feeLem}
                  </bdi>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{lang === 'fa' ? 'باقی‌مانده (lem)' : 'Change (lem)'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums">
                    {sendResult.changeLem}
                  </bdi>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{lang === 'fa' ? 'حجم اثبات (بایت)' : 'Proof size (bytes)'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums">
                    {sendResult.proofBytes}
                  </bdi>
                </dd>
              </div>
            </dl>
          </div>
        ) : null}
      </SectionCard>

      <PrivacyImplicationsSheet
        open={privacyOpen}
        implications={evaluation.implications as PrivacyImplication[]}
        accepted={accepted}
        onToggle={onToggleConsent}
        onClose={onClosePrivacy}
        onProceed={onProceed}
        lang={lang}
        transportLabel={
          transportState === 'blocked'
            ? lang === 'fa'
              ? 'مسیر امن در دسترس نیست (Fail-Closed)'
              : 'No protected route (Fail-Closed)'
            : undefined
        }
      />
    </div>
  );
}

/**
 * Legacy Halo2 `Send (shielded — Phase 8B)` validator form, collapsed by default on the
 * Send tab so nobody hits a dead-end Halo2 form while the real LECS1 / LECT1 flows are above.
 */
export function LegacyHalo2SendDetails(props: Parameters<typeof SendScreen>[0]) {
  const fa = props.lang === 'fa';
  return (
    <details
      data-testid="legacy-halo2-send-details"
      className="group rounded-card border border-borderSubtle bg-surface1/50"
    >
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-card px-3 py-2.5 text-xs font-semibold text-fg3 hover:text-fg [&::-webkit-details-marker]:hidden">
        <span aria-hidden="true" className="inline-block shrink-0 transition-transform group-open:rotate-90">
          ▸
        </span>
        <span className="break-words">
          {fa ? 'پیشرفته — پیش‌نمایش قدیمی Halo2 (zu…)' : 'Advanced — legacy Halo2 zu… preview'}
        </span>
      </summary>
      <div className="border-t border-borderSubtle p-3">
        <SendScreen {...props} />
      </div>
    </details>
  );
}

// ---------------------------------------------------------------------------------------------
// Vault — WebAuthn PRF / password / recovery, backup, viewing-key warning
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
            ? 'مثال: https://lec-node.example.workers.dev یا http://127.0.0.1:8787'
            : 'e.g. https://lec-node.example.workers.dev or http://127.0.0.1:8787'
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
          placeholder="https://lec-node.example.workers.dev"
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
export function faucetErrorText(state: FaucetUiState, lang: Lang): string {
  const fa = lang === 'fa';
  const code = state.errorCode ?? 'E-0404';
  const status = state.httpStatus ?? null;
  const retry = state.retryAfterSec ?? null;
  const msg = state.errorMessage ?? '';
  if (status === 404 || status === 403 || /FAUCET_DISABLED/i.test(msg)) {
    return fa
      ? 'فاست روی این شبکه غیرفعال است (فقط تست‌نت lec-cloud-1).'
      : 'Faucet is disabled on this network (testnet lec-cloud-1 only).';
  }
  if (status === 429 || code === 'E-1101') {
    if (/FAUCET_DAILY_CAP/i.test(msg)) {
      return fa
        ? `سقف روزانهٔ فاست پر شده — ${retry ?? 0} ثانیهٔ دیگر (پس از ۰۰:۰۰ UTC) دوباره امتحان کن.`
        : `Daily faucet cap reached — retry in ${retry ?? 0}s (after 00:00 UTC).`;
    }
    if (/FAUCET_FULL/i.test(msg)) {
      return fa
        ? 'دفتر فاست پر است — کمی بعد دوباره امتحان کن (۴۲۹).'
        : 'Faucet ledger is full — retry later (429).';
    }
    if (retry !== null && retry > 0) {
      return fa
        ? `همین حالا دریافت کردی — ${retry} ثانیهٔ دیگر دوباره امتحان کن.`
        : `Cooldown active — try again in ${retry}s.`;
    }
    return fa ? 'محدودیت نرخ فاست فعال است — کمی بعد دوباره امتحان کن.' : 'Faucet rate limit active — try again shortly.';
  }
  if (status === 503 || code === 'E-1102' || code === 'E-1107') {
    return fa
      ? 'نود شلوغ است یا سهمیهٔ روزانهٔ آن تمام شده (E-1102) — بعداً دوباره امتحان کن.'
      : 'Node busy or daily quota shed (E-1102) — try again later.';
  }
  if (status === 413 || code === 'E-1106') {
    return fa ? 'درخواست بزرگ‌تر از حد مجاز است.' : 'Request body exceeds the size limit.';
  }
  if (code === 'E-0501') {
    return fa ? 'مسیر فعلی مسدود است — در «شبکه» یک مسیر فعال انتخاب کن.' : 'Current route is blocked — pick an active route in Network.';
  }
  if (code === 'E-0101') {
    return fa ? 'اول «ساخت کیف‌پول (۱ لمس)» را بزن.' : 'Tap “Create wallet (1 tap)” first.';
  }
  return fa ? `خطای فاست (${code}) — دوباره امتحان کن.` : `Faucet error (${code}) — retry.`;
}

export type FaucetMintPhase = 'confirmed' | 'mempool' | 'pending' | 'unconfigured' | 'rejected' | 'unsupported' | 'none';

/** Derive the honest on-chain LECT1 mint status from the claim + live public account. */
export function faucetMintView(
  claim: FaucetClaimResponse,
  account: PublicAccountResponse | null,
): { phase: FaucetMintPhase; blockHeight: number | null; txid: string | null } {
  const txid = typeof claim.mint_txid === 'string' && claim.mint_txid.length > 0 ? claim.mint_txid : null;
  if (txid) {
    const utxo = account?.utxos?.find((u) => u.txid === txid);
    if (utxo) return { phase: 'confirmed', blockHeight: utxo.height, txid };
    const pending = account?.incoming_pending?.some((p) => p.txid === txid) ?? false;
    if (pending) return { phase: 'mempool', blockHeight: null, txid };
    return { phase: claim.mint_state === 'pending' ? 'pending' : 'mempool', blockHeight: null, txid };
  }
  switch (claim.mint_state) {
    case 'unconfigured':
      return { phase: 'unconfigured', blockHeight: null, txid: null };
    case 'rejected':
      return { phase: 'rejected', blockHeight: null, txid: null };
    case 'unsupported_address':
      return { phase: 'unsupported', blockHeight: null, txid: null };
    default:
      return { phase: 'none', blockHeight: null, txid: null };
  }
}

export function FaucetCard({
  lang,
  address,
  balance,
  balanceError,
  state,
  blocked,
  onRequest,
  onRefresh,
  publicAccount = null,
  explorerBase = 'https://lemonz-explorer-6zt.pages.dev',
}: {
  lang: Lang;
  /** Compact public receiving address (testnet transparent `tut…` — never a seed phrase or viewing key). */
  address: string;
  balance: FaucetBalanceResponse | null;
  balanceError: string | null;
  state: FaucetUiState;
  blocked: boolean;
  onRequest: () => void;
  onRefresh: () => void;
  /** Live `/v1/public/account` view — used to show real mint tx inclusion honestly. */
  publicAccount?: PublicAccountResponse | null;
  /** Explorer base for `/block/{H}` links (never `/tx/{txid}`). */
  explorerBase?: string;
}) {
  const fa = lang === 'fa';
  const shortAddr = address.length > 24 ? `${address.slice(0, 12)}…${address.slice(-6)}` : address;
  let balanceText: string;
  if (balance) {
    balanceText = `${formatLem(BigInt(balance.balance_lem))} LEC`;
  } else if (balanceError) {
    balanceText = `— (${balanceError})`;
  } else {
    balanceText = '—';
  }
  return (
    <SectionCard
      title={fa ? 'دریافت LEC تست‌نت (فاست)' : 'Request Testnet LEC (Faucet)'}
      subtitle={
        fa
          ? 'فقط برای تست‌نت — دفتر جداگانهٔ سرور؛ یادداشت محرمانهٔ Groth16 نیست'
          : 'Testnet-only — separate server ledger; it is NOT a shielded Groth16 note'
      }
      testId="faucet-card"
      actions={
        <span
          data-testid="faucet-testnet-badge"
          className="inline-flex items-center rounded-chip border border-warning/60 bg-warning/10 px-2 py-0.5 text-[10px] font-bold tracking-wide text-warning"
        >
          TESTNET ONLY
        </span>
      }
    >
      <p className="text-[11px] leading-5 text-fg3">
        {fa
          ? 'این مبلغ ارزش واقعی ندارد و در دفتر جداگانهٔ سرور (با هش SHA-256 آدرس) نگه داشته می‌شود؛ با یادداشت‌های محرمانهٔ Groth16 یکی نیست. فقط آدرس فشردهٔ عمومی دریافت تست‌نت (tut…) را می‌فرستیم — هرگز آدرس محرمانهٔ ۲٬۷۱۱ کاراکتری zut…، عبارت بازیابی یا کلید مشاهده را نه!'
          : 'Testnet play-money with no real value, kept in a separate server ledger (keyed by a SHA-256 hash of your address); it is not a shielded Groth16 note. Only your compact PUBLIC receiving address on testnet (tut…, ~60 B JSON) is sent — never the 2,711-char shielded zut… address, your seed phrase or viewing key.'}
        {fa
          ? ' برای آدرس شفاف tut…، فاست یک تراکنش واقعی mint از نوع LECT1 روی زنجیره می‌سازد (Public — not private).'
          : ' For a transparent tut… address the faucet now also creates a real on-chain LECT1 mint tx (Public — not private).'}
      </p>
      <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3">
        <div className="text-[10px] uppercase tracking-wide text-fg3">
          {fa ? 'آدرس عمومی دریافت تست‌نت (tut…)' : 'Public receiving address — testnet (tut…)'}
        </div>
        {address ? (
          <bdi dir="ltr" className="mt-1 block break-all font-mono text-[11px] text-fg2" data-testid="faucet-address">
            {shortAddr}
          </bdi>
        ) : (
          <p className="mt-1 text-[11px] text-fg3" data-testid="faucet-need-wallet">
            {fa
              ? 'اول «ساخت کیف‌پول (۱ لمس)» را بزن — فاست به آدرس عمومی دریافت نیاز دارد.'
              : 'Tap “Create wallet (1 tap)” first — the faucet needs your public receiving address.'}
          </p>
        )}
      </div>
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-[10px] uppercase tracking-wide text-fg3">
            {fa ? 'موجودی فاست تست‌نت' : 'Testnet Faucet balance'}
          </div>
          <bdi dir="ltr" className="font-mono tabular-nums text-sm text-fg" data-testid="faucet-balance">
            {balanceText}
          </bdi>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={onRequest} disabled={blocked || !address || state.phase === 'loading'} data-testid="faucet-request">
            {state.phase === 'loading' ? (fa ? 'در حال درخواست…' : 'Requesting…') : fa ? 'دریافت ۱۰ LEC' : 'Request 10 LEC'}
          </Button>
          <Button variant="secondary" onClick={onRefresh} disabled={blocked || !address} data-testid="faucet-refresh">
            {fa ? 'به‌روزرسانی موجودی' : 'Refresh balance'}
          </Button>
        </div>
      </div>
      {state.phase === 'ok' && state.claim ? (
        <div className="mt-3 rounded-card border border-success/40 bg-success/5 p-3 text-xs text-fg2" data-testid="faucet-result">
          {fa
            ? `${formatLem(BigInt(state.claim.amount_lem))} LEC تست‌نت دریافت شد · claim #${state.claim.claim_id} · دریافت بعدی پس از ${state.claim.cooldown_s} ثانیه`
            : `Received ${formatLem(BigInt(state.claim.amount_lem))} testnet LEC · claim #${state.claim.claim_id} · next claim after ${state.claim.cooldown_s}s`}
          {(() => {
            const mint = faucetMintView(state.claim!, publicAccount);
            if (mint.phase === 'none') return null;
            return (
              <div className="mt-2 border-t border-success/30 pt-2" data-testid="faucet-mint-status" data-mint-phase={mint.phase}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded-chip border border-warning/60 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">Public — not private</span>
                  <span className="text-[11px] text-fg3">{fa ? 'تراکنش mint روی زنجیره (LECT1)' : 'on-chain LECT1 mint tx'}</span>
                </div>
                {mint.txid ? (
                  <div className="mt-1 break-all font-mono text-[11px] text-fg2" data-testid="faucet-mint-txid">
                    <bdi dir="ltr">{mint.txid}</bdi>
                  </div>
                ) : null}
                <div className="mt-1 text-[11px]">
                  {mint.phase === 'confirmed' ? (
                    <span data-testid="faucet-mint-confirmed">
                      {fa ? 'تأییدشده در بلاک ' : 'confirmed at block '}
                      {mint.blockHeight !== null ? (
                        <a
                          href={`${explorerBase}/block/${mint.blockHeight}`}
                          target="_blank"
                          rel="noreferrer"
                          className="font-mono text-accent underline"
                          data-testid="faucet-mint-block-link"
                        >
                          <bdi dir="ltr">{mint.blockHeight}</bdi>
                        </a>
                      ) : (
                        <bdi dir="ltr" className="font-mono">—</bdi>
                      )}
                    </span>
                  ) : mint.phase === 'mempool' || mint.phase === 'pending' ? (
                    <span data-testid="faucet-mint-queued">{fa ? 'در صف mempool — در انتظار بلاک بعدی' : 'queued in mempool — awaiting the next block'}</span>
                  ) : mint.phase === 'unconfigured' ? (
                    <span data-testid="faucet-mint-unconfigured">
                      {fa
                        ? 'کلید اپراتور فاست روی این نود تنظیم نشده — فقط اعتبار دفتر فاست ثبت شد (mint روی زنجیره انجام نشد).'
                        : 'Faucet operator key is not configured on this node — ledger credit only, no on-chain mint.'}
                    </span>
                  ) : mint.phase === 'rejected' ? (
                    <span className="text-danger" data-testid="faucet-mint-rejected">
                      {fa ? `mint رد شد: ${state.claim?.mint_error ?? 'unknown'}` : `mint rejected: ${state.claim?.mint_error ?? 'unknown'}`}
                    </span>
                  ) : (
                    <span data-testid="faucet-mint-unsupported">
                      {fa
                        ? 'آدرس محرمانه حساب عمومی ندارد — فقط اعتبار دفتر فاست ثبت شد.'
                        : 'Shielded address has no public account — faucet ledger credit only.'}
                    </span>
                  )}
                </div>
              </div>
            );
          })()}
        </div>
      ) : null}
      {state.phase === 'error' ? (
        <div role="alert" data-testid="faucet-error" data-code={state.errorCode ?? ''} data-http={state.httpStatus ?? ''} className="mt-3 rounded-card border border-danger/40 bg-danger/5 p-3 text-xs text-danger">
          {faucetErrorText(state, lang)}
        </div>
      ) : null}
      {blocked ? (
        <Banner tone="danger" className="mt-3">
          {fa ? 'مسیر فعلی مسدود است (Fail-Closed) — فاست به یک مسیر فعال نیاز دارد.' : 'Current route is blocked (Fail-Closed) — the faucet needs an active route.'}
        </Banner>
      ) : null}
    </SectionCard>
  );
}



// ---------------------------------------------------------------------------------------------
// Phase 8B Wave 5 — Shielded pool (BN254 Groth16 `LECS1`) status + raw bundle drawer
// ---------------------------------------------------------------------------------------------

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
  recipientPackage?: {
    cm_hex: string;
    value_lem: string;
    rho_hex: string;
    rcm_hex: string;
    owner_pk_hex: string;
  } | null;
}

export interface ShieldedNoteView {
  cm_hex: string;
  value_lem: string;
  status: 'pending' | 'pending_shield' | 'confirmed' | 'spent';
  leaf_index: number | null;
  height: number | null;
  /** Phase 9B — `2` = Circuit v2 note; absent/1 ⇒ calm `v1 Legacy` chip. */
  note_version?: 1 | 2;
  address_kind?: 'static' | 'one_time';
  address_index?: number;
  spend_pending?: string;
}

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
      return fa ? 'در حال ارسال باندل LECS1 به /v1/submit…' : 'Submitting LECS1 bundle to /v1/submit…';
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
 * Real private payment form — `Send Shielded (LECS1) — BN254 Groth16`.
 * Shared by the Home shielded wallet card and the Send tab (one real flow, one set of handlers).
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
  const amountLem = parseShieldedAmountLem(f.amountText);
  const recipientFr = f.recipient.trim() ? leHexToFrCanonical(f.recipient.trim()) : null;
  const recipientValid = recipientFr !== null && recipientFr > 0n;
  const sendBusy = f.sendBusy === true || isShieldedSendBusyPhase(f.sendState.phase);
  const canSend =
    SHIELDED_PROVER_WASM_BUNDLED &&
    !blocked &&
    !sendBusy &&
    !!f.ownerPkHex &&
    recipientValid &&
    amountLem !== null &&
    f.spendableLem >= amountLem;
  const confirmedCount = f.notes.filter((n) => n.status === 'confirmed').length;
  const pendingCount = f.notes.filter((n) => n.status === 'pending').length;
  const pkg = f.sendState.recipientPackage;
  const pkgJson = pkg ? JSON.stringify(pkg) : '';
  return (
    <SectionCard
      title={fa ? 'ارسال محرمانه (LECS1) — BN254 Groth16' : 'Send Shielded (LECS1) — BN254 Groth16'}
      subtitle={
        fa
          ? 'اثبات واقعی Groth16 در همین مرورگر · کارمزد ۰ · باندل ۴۰۴ بایتی LECS1 به /v1/submit'
          : 'Real Groth16 proof in this browser · fee 0 · 404-byte LECS1 bundle to /v1/submit'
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
            {formatLem(f.spendableLem)} LEC
          </bdi>
        </span>
        <span data-testid="shielded-send-note-counts">
          {fa ? `${confirmedCount} تأییدشده` : `${confirmedCount} confirmed`}
          {pendingCount > 0 ? ` · ${pendingCount} ${fa ? 'در انتظار بلاک' : 'pending block'}` : ''}
        </span>
      </div>
      <p className="mt-0.5 text-[11px] leading-5 text-fg3">
        {fa
          ? 'کارمزد ۰ · باقی‌مانده به خودت برمی‌گردد · گیرنده با کلید owner_pk خودش دریافت می‌کند. اثبات واقعی Groth16 در همین مرورگر ساخته می‌شود و باندل ۴۰۴ بایتی LECS1 به /v1/submit می‌رود.'
          : 'Fee 0 · change goes back to you · the recipient receives with their own owner_pk. A real Groth16 proof is built in this browser and the 404-byte LECS1 bundle is posted to /v1/submit.'}
      </p>
      <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
        <Field
          label={fa ? 'کلید محرمانهٔ گیرنده (owner_pk hex)' : 'Recipient shielded key (owner_pk hex)'}
          hint={fa ? '۶۴ کاراکتر hex — از دکمهٔ Copy گیرنده' : '64 hex chars — copied from the recipient'}
        >
          <input
            className={cx(inputClass, 'font-mono text-[11px]')}
            dir="ltr"
            spellCheck={false}
            autoComplete="off"
            placeholder="9f5a2ec2…"
            value={f.recipient}
            onChange={(e) => f.onRecipient(e.target.value)}
            data-testid="shielded-send-recipient"
          />
        </Field>
        <Field
          label={fa ? 'مبلغ (LEC)' : 'Amount (LEC)'}
          hint={fa ? 'حداکثر ۸ اعشار · از یک یادداشت تأییدشده' : 'Max 8 decimals · from one confirmed note'}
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
      {f.recipient.trim() && !recipientValid ? (
        <p className="mt-1 text-[11px] text-danger" data-testid="shielded-send-recipient-error">
          {fa ? 'کلید گیرنده باید یک Fr متعارف (< q) و غیرصفر باشد (۶۴ hex).' : 'Recipient key must be a canonical non-zero BN254 Fr (64 hex chars).'}
        </p>
      ) : null}
      {f.amountText.trim() && amountLem === null ? (
        <p className="mt-1 text-[11px] text-danger" data-testid="shielded-send-amount-error">
          {fa ? 'مبلغ باید عددی مثبت با حداکثر ۸ اعشار باشد.' : 'Amount must be a positive number with at most 8 decimals.'}
        </p>
      ) : null}
      {amountLem !== null && f.spendableLem < amountLem ? (
        <p className="mt-1 text-[11px] text-warning" data-testid="shielded-send-insufficient">
          {fa
            ? `موجودی قابل خرج کافی نیست (${formatLem(f.spendableLem)} LEC).`
            : `Insufficient spendable balance (${formatLem(f.spendableLem)} LEC).`}
        </p>
      ) : null}
      {confirmedCount === 0 ? (
        <p className="mt-1 text-[11px] text-fg3" data-testid="shielded-send-no-notes">
          {fa
            ? 'هنوز یادداشت تأییدشده‌ای نداری — از فاوست محرمانه بگیر و پس از استخراج بلاک «به‌روزرسانی برگه‌ها» را بزن.'
            : 'No confirmed shielded note yet — request the shielded faucet, then Sync shielded leaves after a block.'}
        </p>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => f.onSend()} disabled={!canSend} data-testid="shielded-send-button">
          {sendBusy
            ? fa
              ? 'در حال ارسال محرمانه…'
              : 'Sending shielded…'
            : fa
              ? 'ارسال محرمانه (LECS1)'
              : 'Send Shielded (LECS1)'}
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
            {fa ? 'باندل LECS1 پذیرفته شد (mempool محرمانه)' : 'LECS1 bundle accepted into the shielded mempool'}
          </div>
          {f.sendState.txid ? (
            <div className="mt-1 break-all font-mono text-[10px]" data-testid="shielded-send-txid">
              txid <bdi dir="ltr">{f.sendState.txid}</bdi>
            </div>
          ) : null}
          <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-fg3">
            <span>{f.sendState.bundleBytes ?? 404} B LECS1</span>
            {f.sendState.changeLem ? <span>{fa ? 'باقی‌مانده' : 'change'} {lemText(f.sendState.changeLem)} LEC</span> : null}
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
      title={fa ? 'استخر محرمانه — BN254 Groth16 (LECS1)' : 'Shielded pool — BN254 Groth16 (LECS1)'}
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
                ? 'در v1 هر اکشن یک value_balance عمومی دارد؛ مبلغ انتقال خالص روی زنجیره دیده می‌شود'
                : 'In v1 every action has a public value_balance; the net transfer amount is visible on-chain'
            }
            className="inline-flex items-center rounded-chip border border-warning/50 bg-warning/10 px-2 py-0.5 text-[10px] font-semibold text-warning"
          >
            {fa
              ? 'v1 explicit value_balance — مبلغ خالص انتقال در v1 روی زنجیره دیده می‌شود'
              : 'v1 explicit value_balance — net transfer amount is visible on-chain in v1'}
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
            ? 'LEC عمومی (tut…، LECT1 با امضای Ed25519) همین حالا زنده و قابل خرج است — شفاف، نه محرمانه. استخر محرمانه (LECS1، BN254 Groth16) وریفایر واقعی روی زنجیره دارد (vk2/vk8 پین‌شده) و حالا WASM پروور ark-groth16 (proving_key برای ShieldedActionCircuit<2>) داخل همین مرورگر در یک Web Worker هم‌مبدأ اثبات واقعی می‌سازد؛ pk2 فقط یک‌بار و با بررسی SHA-256 بارگیری می‌شود.'
            : 'Public LEC (tut…, LECT1 signed with Ed25519) is live and spendable now — transparent, not private. The Shielded Pool (LECS1, BN254 Groth16) has a real verifier live on-chain (pinned vk2/vk8), and the compiled ark-groth16 prover WASM (proving_key for ShieldedActionCircuit<2>) now proves in a dedicated same-origin Web Worker in this browser; the 7.5 MB pk2 is fetched once and SHA-256 pin-verified.'}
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
            ? 'پروور ark-groth16 در مرورگر فعال است: اثبات واقعی در یک Web Worker هم‌مبدأ (worker-src self، بدون blob:) انجام می‌شود؛ کلید اثبات ۷٫۵ MB فقط هنگام اولین ارسال محرمانه و با بررسی SHA-256 بارگیری و در Cache API محلی نگه داشته می‌شود (بار دوم ~۶۶ میلی‌ثانیه). هیچ اثبات ساختگی ساخته نمی‌شود.'
            : 'The ark-groth16 prover WASM is bundled in this build: real proving runs in a dedicated same-origin Web Worker (worker-src self, no blob:); the 7.5 MB proving key is lazy-fetched only on your first shielded send, verified against its SHA-256 pin and cached locally in the Cache API (~66 ms warm load). No proof is ever fabricated.'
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
                          {lemText(n.value_lem)} LEC
                        </bdi>
                        <span
                          data-testid="shielded-note-version-chip"
                          data-version={(n.note_version ?? 1) === 2 ? '2' : '1'}
                          className="rounded-chip border border-borderSubtle bg-surface2 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fg3"
                          title={
                            (n.note_version ?? 1) === 2
                              ? fa
                                ? 'یادداشت ساخته‌شده با مدار v2 — قابل آنشیلد'
                                : 'Note created on ShieldedActionCircuit v2 — Unshield ready'
                              : fa
                                ? 'یادداشت قدیمی مدار v1 — برای آنشیلد امن ارتقا بده'
                                : 'Pre-v2 note — upgrade privately before secure Unshield'
                          }
                        >
                          {(n.note_version ?? 1) === 2 ? 'v2' : 'v1 Legacy'}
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
                  Public Mint → Private Spend (testnet only)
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

export function PublicBadge({ lang }: { lang?: Lang }) {
  return (
    <span
      data-testid="public-badge"
      className="inline-flex items-center rounded-chip border border-warning/70 bg-warning/15 px-2 py-0.5 text-[10px] font-bold tracking-wide text-warning"
      title={lang === 'fa' ? 'همهٔ ورودی‌ها، کلید عمومی و خروجی‌ها روی زنجیره دیده می‌شوند' : 'Every input, spender key and output is visible on chain'}
    >
      Public — not private
    </span>
  );
}

export function PublicLecCard({
  lang,
  address,
  accountIdHex,
  account,
  accountError,
  loading = false,
  blocked,
  networkId,
  onRefresh,
}: {
  lang: Lang;
  /** The wallet's public (`tut…`) LEC address derived from its Ed25519 public key. */
  address: string;
  accountIdHex?: string;
  account: PublicAccountResponse | null;
  accountError: string | null;
  loading?: boolean;
  blocked: boolean;
  networkId?: number;
  onRefresh: () => void;
}) {
  const fa = lang === 'fa';
  const testnet = (networkId ?? 0x54) === 0x54;
  const confirmedText = account ? `${lemText(account.confirmed_lem)} LEC` : accountError ? `— (${accountError})` : '—';
  const pendingInText = account ? `${lemText(account.pending_in_lem)} LEC` : accountError ? `— (${accountError})` : '—';
  const pendingOutText = account ? `${lemText(account.pending_out_lem)} LEC` : accountError ? `— (${accountError})` : '—';
  const spendableUtxos = account ? account.utxos.filter((u) => u.spendable) : [];
  return (
    <SectionCard
      title={fa ? 'LEC عمومی (شفاف) — tut…' : 'Public LEC (transparent) — tut…'}
      subtitle={
        fa
          ? 'UTXO شفاف LECT1 روی تست‌نت — همهٔ ورودی‌ها/خروجی‌ها و کلید امضاکننده عمومی است'
          : 'LECT1 transparent UTXOs on testnet — every input, output and spender key is public'
      }
      testId="public-lec-card"
      actions={
        <>
          <PublicBadge lang={lang} />
          <Button variant="secondary" onClick={onRefresh} disabled={blocked || !address || loading} data-testid="public-refresh">
            {loading ? (fa ? 'در حال خواندن…' : 'Refreshing…') : fa ? 'به‌روزرسانی' : 'Refresh'}
          </Button>
        </>
      }
    >
      <div className="rounded-card border border-borderSubtle bg-canvas p-3">
        <div className="text-[10px] uppercase tracking-wide text-fg3">
          {fa ? 'نشانی عمومی LEC (tut…)' : 'Public LEC address (tut…)'}
        </div>
        {address ? (
          <CopyHash
            value={address}
            lang={lang}
            truncate={{ head: 14, tail: 10 }}
            testId="public-address"
            buttonTestId="public-address-copy"
            className="mt-1"
          />
        ) : (
          <p className="mt-1 text-[11px] text-fg3" data-testid="public-address-missing">
            {fa ? 'در حال مشتق‌سازی کلید عمومی Ed25519 از کیف‌پول…' : 'Deriving the public Ed25519 key from the wallet…'}
          </p>
        )}
        {accountIdHex ? (
          <div className="mt-1 text-[10px] text-fg3">
            account_id{' '}
            <bdi dir="ltr" className="font-mono text-fg2">
              {accountIdHex}
            </bdi>
          </div>
        ) : null}
        {!testnet ? (
          <p className="mt-2 text-[11px] text-warning" data-testid="public-testnet-only">
            {fa ? 'مسیر LECT1 فقط تست‌نت (شبکهٔ 0x54) است — در «شبکه» تست‌نت را انتخاب کن.' : 'The LECT1 public path is testnet-only (network 0x54) — select testnet in Network.'}
          </p>
        ) : null}
      </div>

      <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="public-confirmed-balance">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{fa ? 'تأییدشده' : 'Confirmed'}</div>
          <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
            {confirmedText}
          </bdi>
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="public-pending-in">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{fa ? 'دریافتی در انتظار' : 'Pending incoming'}</div>
          <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
            {pendingInText}
          </bdi>
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="public-pending-out">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{fa ? 'ارسالی در انتظار' : 'Pending outgoing'}</div>
          <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
            {pendingOutText}
          </bdi>
        </div>
        <div className="rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="public-spendable-utxo-count">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{fa ? 'UTXO قابل خرج' : 'Spendable UTXOs'}</div>
          <bdi dir="ltr" className="mt-0.5 block font-mono text-sm font-semibold tabular-nums text-fg">
            {account ? spendableUtxos.length : '—'}
          </bdi>
        </div>
      </div>

      {account && account.utxos.length > 0 ? (
        <div className="mt-3 space-y-1" data-testid="public-utxo-list">
          {account.utxos.slice(0, 8).map((u) => (
            <div
              key={`${u.txid}:${u.vout}`}
              className="flex flex-wrap items-center justify-between gap-2 rounded-field border border-borderSubtle bg-canvas px-2 py-1.5 text-[11px] text-fg2"
              data-testid="public-utxo-row"
            >
              <bdi dir="ltr" className="font-mono text-fg2">
                {u.txid.slice(0, 12)}…:{u.vout}
              </bdi>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {lemText(u.value_lem)} LEC
              </bdi>
              <span className="text-fg3">
                {fa ? 'بلاک ' : 'block '}
                <bdi dir="ltr" className="font-mono">
                  {u.height}
                </bdi>
              </span>
              <span className={u.spendable ? 'text-success' : 'text-warning'}>
                {u.spendable ? (fa ? 'قابل خرج' : 'spendable') : u.reserved_by ? (fa ? 'رزرو‌شده' : 'reserved') : fa ? 'غیرقابل خرج' : 'not spendable'}
              </span>
            </div>
          ))}
          {account.utxos.length > 8 ? (
            <div className="text-[10px] text-fg3">{fa ? `و ${account.utxos.length - 8} مورد دیگر` : `and ${account.utxos.length - 8} more`}</div>
          ) : null}
        </div>
      ) : null}

      {accountError ? (
        <p className="mt-2 text-[11px] text-danger" data-testid="public-account-error">
          {fa ? `خواندن حساب عمومی ناموفق بود — ${accountError}` : `Could not read the public account — ${accountError}`}
        </p>
      ) : null}

      <Banner tone="warn" className="mt-3">
        {fa
          ? 'Public — not private: موجودی و تاریخچهٔ این حساب روی زنجیره برای همه قابل خواندن است. حریم محرمانه (zu…) فاز ۸B است و به مدار BN254 Groth16 نیاز دارد.'
          : 'Public — not private: this account’s balance and history are readable by anyone on chain. Shielded privacy (zu…) is Phase 8B and requires the BN254 Groth16 circuit.'}
      </Banner>
    </SectionCard>
  );
}

function publicAmountError(parsed: Lect1AmountParse | null, fa: boolean): string | null {
  if (!parsed || parsed.ok) return null;
  switch (parsed.reason) {
    case 'empty':
      return fa ? 'مبلغ را وارد کن.' : 'Enter an amount.';
    case 'precision':
      return fa ? 'حداکثر ۸ رقم اعشار مجاز است.' : 'At most 8 decimal places.';
    case 'zero':
      return fa ? 'مبلغ باید بیشتر از صفر باشد.' : 'Amount must be greater than zero.';
    case 'overflow':
      return fa ? 'مبلغ از سقف مجاز هر خروجی بیشتر است.' : 'Amount exceeds the per-output cap.';
    default:
      return fa ? 'مبلغ نامعتبر — فقط ارقام ساده مثل 1.25.' : 'Invalid amount — plain digits like 1.25 only.';
  }
}

// ---------------------------------------------------------------------------------------------
// Phase 9 Wave 2B — Bridge: Public (tut…) → Private (Shielded BN254). Two directional tabs.
// `Shield (Public → Private)` is ACTIVE (LECT1 v1 kind=3). `Unshield (Private → Public)` stays
// LOCKED until `ShieldedActionCircuit v2` binds the recipient in the proof (no fake action).
// ---------------------------------------------------------------------------------------------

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

export function BridgeCard({
  lang,
  tab,
  onTab,
  amountText,
  onAmountText,
  onMax,
  amountCheck,
  plan,
  spendableCount,
  spendableLem,
  publicConfirmedLem,
  shieldedConfirmedLem,
  shieldedSynced,
  publicAddress,
  ownerPkHex,
  busy,
  status,
  blocked,
  networkId,
  explorerBase,
  onConfirm,
  onSyncLeaves,
  onRebroadcast,
  onClearStatus,
  noteConfirmed,
  notes,
  unshieldNoteCm,
  onUnshieldNote,
  unshieldRecipient,
  onUnshieldRecipient,
  unshieldAmount,
  onUnshieldAmount,
  unshieldPreview,
  unshieldStatus,
  unshieldBusy,
  onUnshield,
  onUpgradeLegacy,
  upgradeBusy,
  upgradeStatus,
}: BridgeCardProps) {
  const fa = lang === 'fa';
  const testnet = (networkId ?? 0x54) === 0x54;
  const amountErr = publicAmountError(amountCheck, fa);
  const previewReady = !!amountCheck?.ok && plan !== null;
  const planOk = plan !== null && plan.ok;
  const canShield = !busy && !blocked && testnet && previewReady && planOk && !!ownerPkHex && publicAddress.length > 0;
  const shieldAmount = amountCheck?.ok ? amountCheck.lem : null;
  // ---- Phase 9B — Unshield tab derived state ----
  const confirmedNotes = notes.filter((n) => n.status === 'confirmed');
  const selectedNote = unshieldNoteCm ? notes.find((n) => n.cm_hex === unshieldNoteCm) ?? null : null;
  const selectedVersion = selectedNote ? (selectedNote.note_version ?? 1) : null;
  const selectedIsLegacy = selectedVersion === 1;
  const unshieldRecipientCheck = unshieldRecipient.trim()
    ? decodeUnshieldRecipient(unshieldRecipient, networkId ?? 0x54)
    : null;
  const unshieldAmountLem = parseShieldedAmountLem(unshieldAmount);
  const unshieldAmountTooHigh =
    selectedNote && unshieldAmountLem !== null && unshieldAmountLem >= BigInt(selectedNote.value_lem);
  const unshieldPreviewReady =
    !!selectedNote &&
    !selectedIsLegacy &&
    unshieldPreview.ok &&
    !!unshieldRecipientCheck &&
    unshieldRecipientCheck.ok &&
    unshieldAmountLem !== null &&
    !unshieldAmountTooHigh;
  const canUnshield =
    !busy &&
    !blocked &&
    testnet &&
    !unshieldBusy &&
    unshieldPreviewReady;
  const unshieldStageActive =
    unshieldStatus.phase === 'downloading_pk' ||
    unshieldStatus.phase === 'preparing_witness' ||
    unshieldStatus.phase === 'proving_groth16' ||
    unshieldStatus.phase === 'submitting_lecs2' ||
    unshieldStatus.phase === 'preparing';
  const pubBefore = publicConfirmedLem;
  const pubAfter = pubBefore !== null && shieldAmount !== null && pubBefore >= shieldAmount ? pubBefore - shieldAmount : null;
  const privBefore = shieldedSynced ? shieldedConfirmedLem : null;
  const privAfterLeaf = privBefore !== null && shieldAmount !== null ? privBefore + shieldAmount : null;
  const stage: 'signing' | 'broadcasting' | 'queued' | null =
    status.phase === 'signing' || status.phase === 'broadcasting'
      ? status.phase
      : status.phase === 'queued'
        ? 'queued'
        : null;

  return (
    <SectionCard
      title={fa ? 'پل Bridge: پابلیک → پرایوت' : 'Bridge: Public → Private'}
      subtitle={
        fa
          ? 'واریز از UTXOهای شفاف tut… به یادداشت محرمانهٔ BN254 (LECT1 v1 kind=3، کارمزد ۰)'
          : 'Deposit from transparent tut… UTXOs into a private BN254 note (LECT1 v1 kind=3, fee 0)'
      }
      testId="bridge-card"
      actions={
        <>
          <span
            className="inline-flex items-center rounded-chip border border-warning/60 bg-warning/10 px-2 py-0.5 font-mono text-[10px] font-bold text-warning"
            data-testid="bridge-badge"
          >
            t→z · public in
          </span>
          {onSyncLeaves ? (
            <Button variant="secondary" onClick={onSyncLeaves} data-testid="bridge-sync-leaves">
              {fa ? 'به‌روزرسانی برگ‌ها' : 'Sync leaves'}
            </Button>
          ) : null}
        </>
      }
    >
      <div
        role="tablist"
        aria-label={fa ? 'جهت پل' : 'Bridge direction'}
        className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2"
        data-testid="bridge-tabs"
      >
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'shield'}
          onClick={() => onTab('shield')}
          data-testid="bridge-tab-shield"
          data-active={tab === 'shield' ? 'true' : 'false'}
          className={cx(
            'min-w-0 break-words rounded-field border px-3 py-2 text-start text-xs font-semibold transition',
            tab === 'shield'
              ? 'border-accent/60 bg-accent/10 text-fg'
              : 'border-borderSubtle bg-surface2/60 text-fg3 hover:text-fg',
          )}
        >
          {fa ? 'Shield (پابلیک → پرایوت)' : 'Shield (Public → Private)'}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'unshield'}
          onClick={() => onTab('unshield')}
          data-testid="bridge-tab-unshield"
          data-active={tab === 'unshield' ? 'true' : 'false'}
          className={cx(
            'min-w-0 break-words rounded-field border px-3 py-2 text-start text-xs font-semibold transition',
            tab === 'unshield'
              ? 'border-accent/60 bg-accent/10 text-fg'
              : 'border-borderSubtle bg-surface2/60 text-fg3 hover:text-fg',
          )}
        >
          {fa ? 'Unshield (پرایوت → پابلیک)' : 'Unshield (Private → Public)'}
          <span
            className="ms-1 rounded-chip border border-accent/50 bg-accent/10 px-1 py-0.5 font-mono text-[10px] font-semibold text-accent"
            data-testid="bridge-unshield-v2-badge"
          >
            v2
          </span>
        </button>
      </div>

      {tab === 'unshield' ? (
        <div
          className="rounded-card border border-borderSubtle bg-canvas p-3 text-xs leading-5 text-fg2"
          data-testid="bridge-unshield-panel"
        >
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <span className="rounded-chip border border-accent/50 bg-accent/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-accent">
              v2 · LECS2
            </span>
            <span className="font-semibold text-fg">
              {fa ? 'Unshield (پرایوت → پابلیک) — امن با مدار v2' : 'Unshield (Private → Public) — secure with circuit v2'}
            </span>
          </div>
          <p data-testid="bridge-unshield-notice">
            {fa
              ? 'خروج z→t با باندل LECS2 (۴۸۴ بایت) و ext_data_hash داخل پروف — گیرنده، مبلغ، کارمزد ۰ و ددلاین در اثبات گره خورده‌اند و رله/ماینر نمی‌تواند آن‌ها را عوض کند.'
              : 'z→t exit via a LECS2 bundle (484 B) with ext_data_hash bound inside the proof — recipient, amount, fee 0 and deadline cannot be swapped by a relayer/miner.'}
          </p>

          {/* 1) Note picker — v2 notes selectable; v1 Legacy shown calmly */}
          {confirmedNotes.length === 0 ? (
            <p className="mt-2 text-[11px] text-fg3" data-testid="unshield-no-notes">
              {fa
                ? 'هیچ یادداشت تأییدشده‌ای برای آنشیلد نیست — اول برگه‌ها را به‌روز کن یا از فاوست محرمانه بگیر.'
                : 'No confirmed note to unshield — sync shielded leaves first or request the shielded faucet.'}
            </p>
          ) : (
            <div className="mt-2 space-y-1" role="radiogroup" aria-label={fa ? 'یادداشت برای آنشیلد' : 'Note to unshield'} data-testid="unshield-note-picker">
              {confirmedNotes.map((n) => {
                const ver = (n.note_version ?? 1) === 2 ? 2 : 1;
                const sel = n.cm_hex === unshieldNoteCm;
                return (
                  <button
                    key={n.cm_hex}
                    type="button"
                    role="radio"
                    aria-checked={sel}
                    onClick={() => onUnshieldNote(n.cm_hex)}
                    data-testid="unshield-note-option"
                    data-note-version={ver}
                    data-selected={sel ? 'true' : 'false'}
                    className={cx(
                      'flex w-full flex-wrap items-center justify-between gap-2 rounded-field border px-2 py-1.5 text-start text-[11px] transition',
                      sel ? 'border-accent/60 bg-accent/10 text-fg' : 'border-borderSubtle bg-surface2/60 text-fg2 hover:text-fg',
                    )}
                  >
                    <span className="font-mono">
                      cm <bdi dir="ltr">{truncateMiddle(n.cm_hex, 10, 6)}</bdi>
                    </span>
                    <span className="flex items-center gap-2">
                      <bdi dir="ltr" className="font-mono text-fg">
                        {lemText(n.value_lem)} LEC
                      </bdi>
                      <span
                        data-testid={ver === 1 ? 'unshield-note-legacy-chip' : 'unshield-note-v2-chip'}
                        className="rounded-chip border border-borderSubtle bg-surface2 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fg3"
                      >
                        {ver === 1 ? 'v1 Legacy' : 'v2'}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {/* 2) v1 Legacy guard: calm explanation + Upgrade (v2 self-transfer) — no error, no downgrade */}
          {selectedNote && selectedIsLegacy ? (
            <div
              className="mt-2 rounded-field border border-borderSubtle bg-surface2/60 p-2.5 text-[11px] leading-5"
              data-testid="unshield-legacy-panel"
              data-note-version="1"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-chip border border-borderSubtle bg-surface2 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fg3">
                  v1 Legacy
                </span>
                <span className="font-semibold text-fg">
                  {fa ? 'این یادداشت به ارتقای v2 نیاز دارد' : 'This note needs a v2 upgrade'}
                </span>
              </div>
              <p className="mt-1" data-testid="unshield-legacy-explanation">
                {fa
                  ? 'این یادداشت روی مدار v1 ساخته شده (v1 Legacy). آنشیلد امن به یادداشت v2 نیاز دارد. می‌توانی خصوصی ارتقایش بدهی: یک self-transfer v2 آن را یادداشت v2 می‌کند — پول از آنِ تو می‌ماند.'
                  : 'This note was created on ShieldedActionCircuit v1 (v1 Legacy). Secure Unshield requires a v2 note. You can upgrade it privately: one v2 self-transfer makes it a v2 note — your funds stay yours.'}
              </p>
              <div className="mt-2">
                <Button
                  variant="secondary"
                  onClick={() => onUpgradeLegacy(selectedNote.cm_hex)}
                  disabled={busy || blocked || upgradeBusy === true}
                  data-testid="unshield-upgrade-legacy"
                >
                  {fa ? 'ارتقا به v2 (self-transfer خصوصی)' : 'Upgrade to v2 (private self-transfer)'}
                </Button>
              </div>
            </div>
          ) : null}

          {/* Upgrade (v2 self-transfer) progress stays visible even after the spent v1 note leaves the picker. */}
          {upgradeStatus && upgradeStatus.phase !== 'idle' && !(selectedNote && selectedIsLegacy) ? (
            <div className="mt-2 rounded-field border border-borderSubtle bg-canvas p-2 text-[10px] text-fg3" data-testid="unshield-upgrade-status" data-phase={upgradeStatus.phase}>
              {upgradeStatus.phase === 'queued'
                ? fa
                  ? 'ارتقا در صف mempool — یادداشت v2 پس از تأیید برگه قابل آنشیلد است.'
                  : 'Upgrade queued in mempool — the v2 note becomes unshieldable once its leaf confirms.'
                : upgradeStatus.phase === 'error' || upgradeStatus.phase === 'reconcile'
                  ? `${upgradeStatus.errorCode ?? 'E-0404'}${upgradeStatus.errorMessage ? ` — ${upgradeStatus.errorMessage}` : ''}`
                  : fa
                    ? 'در حال ساخت اثبات self-transfer v2…'
                    : 'Proving the v2 self-transfer…'}
            </div>
          ) : null}

          {/* 3) v2 Unshield form */}
          {selectedNote && !selectedIsLegacy ? (
            <>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Field
                  label={fa ? 'گیرنده (tut…)' : 'Recipient (tut…)'}
                  hint={fa ? 'آدرس شفاف ۴۶ کاراکتری tut1…' : '46-char transparent tut1… address'}
                >
                  <input
                    className={cx(inputClass, 'font-mono text-[11px]')}
                    dir="ltr"
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="tut1…"
                    value={unshieldRecipient}
                    onChange={(e) => onUnshieldRecipient(e.target.value)}
                    data-testid="unshield-recipient"
                  />
                </Field>
                <Field
                  label={fa ? 'مبلغ آنشیلد (LEC)' : 'Unshield amount (LEC)'}
                  hint={fa ? `حداکثر ۸ اعشار · یادداشت: ${formatLem(BigInt(selectedNote.value_lem))} LEC` : `Max 8 decimals · note: ${formatLem(BigInt(selectedNote.value_lem))} LEC`}
                >
                  <input
                    className={cx(inputClass, 'font-mono text-[11px]')}
                    dir="ltr"
                    inputMode="decimal"
                    autoComplete="off"
                    placeholder="1.0"
                    value={unshieldAmount}
                    onChange={(e) => onUnshieldAmount(e.target.value)}
                    data-testid="unshield-amount"
                  />
                </Field>
              </div>
              {unshieldRecipient.trim() && unshieldRecipientCheck && !unshieldRecipientCheck.ok ? (
                <p className="mt-1 text-[11px] text-danger" data-testid="unshield-recipient-error">
                  {fa
                    ? 'گیرنده باید یک آدرس شفاف tut1… همین شبکه باشد.'
                    : 'Recipient must be a transparent tut1… address on this network.'}
                </p>
              ) : null}
              {unshieldAmount.trim() && unshieldAmountLem === null ? (
                <p className="mt-1 text-[11px] text-danger" data-testid="unshield-amount-error">
                  {fa ? 'مبلغ باید عددی مثبت با حداکثر ۸ اعشار باشد.' : 'Amount must be a positive number with at most 8 decimals.'}
                </p>
              ) : null}
              {unshieldAmountTooHigh ? (
                <p className="mt-1 text-[11px] text-warning" data-testid="unshield-amount-too-high">
                  {fa
                    ? 'مبلغ باید کمتر از ارزش یادداشت باشد (باقی‌مانده به کلید ثابت خودت برمی‌گردد).'
                    : 'Amount must be less than the note value (change returns to your static key).'}
                </p>
              ) : null}

              {unshieldPreviewReady ? (
                <div className="mt-3 rounded-field border border-borderSubtle bg-surface2/60 p-2.5 text-[11px]" data-testid="unshield-preview">
                  <div className="mb-1 flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-fg">{fa ? 'پیش‌نمایش پیش از امضا' : 'Pre-sign summary'}</span>
                    <span className="rounded-chip border border-accent/50 bg-accent/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-accent">
                      ext_data_hash bound
                    </span>
                  </div>
                  <dl className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                    <div>
                      <dt className="text-fg3">{fa ? 'گیرندهٔ (tut…)' : 'Recipient (tut…)'}</dt>
                      <dd data-testid="unshield-preview-recipient" className="break-all font-mono">
                        <bdi dir="ltr">{unshieldRecipient.trim()}</bdi>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-fg3">{fa ? 'مبلغ (LEC)' : 'Amount (LEC)'}</dt>
                      <dd data-testid="unshield-preview-amount">
                        <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                          {formatLem(unshieldPreview.amountLem)} LEC
                        </bdi>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-fg3">{fa ? 'کارمزد (۰ LEC تست‌نت)' : 'Fee (0 LEC testnet)'}</dt>
                      <dd data-testid="unshield-preview-fee">
                        <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                          0 LEC
                        </bdi>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-fg3">{fa ? 'ارتفاع ددلاین (deadline_height)' : 'deadline_height'}</dt>
                      <dd data-testid="unshield-preview-deadline">
                        <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                          {formatDeadlineHeight(unshieldPreview.deadlineHeight)}
                        </bdi>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-fg3">{fa ? 'دریافت می‌کنی (مبلغ − کارمزد)' : 'You receive (amount − fee)'}</dt>
                      <dd data-testid="unshield-preview-payout">
                        <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                          {formatLem(unshieldPreview.payoutLem)} LEC
                        </bdi>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-fg3">ext_data_hash</dt>
                      <dd data-testid="unshield-preview-ext-hash" title={unshieldPreview.extDataHashHex} className="font-mono">
                        <bdi dir="ltr">0x{unshieldPreview.extDataHashHex.slice(0, 16)}…</bdi>
                      </dd>
                    </div>
                  </dl>
                  <p className="mt-2 text-[11px] leading-5 text-warning" data-testid="unshield-visible-line">
                    {fa
                      ? `روی زنجیره دیده می‌شود: مبلغ (${formatLem(unshieldPreview.amountLem)} LEC) + گیرندهٔ tut… + nullifier یادداشت.`
                      : `On-chain visible: amount (${formatLem(unshieldPreview.amountLem)} LEC) + tut… recipient + the note nullifier.`}
                  </p>
                  <p className="mt-1 text-[11px] leading-5 text-fg3" data-testid="unshield-linkability-warning">
                    {fa
                      ? 'آنشیلد مبلغ و گیرنده را آشکار می‌کند؛ بین Shield و Unshield فاصله بینداز و مبلغ‌ها را متفاوت بگیر تا پیوند کمتر شود.'
                      : 'Unshield reveals the amount and recipient; wait between Shield and Unshield and vary amounts to reduce linking.'}
                  </p>
                </div>
              ) : null}

              <div className="mt-3 flex flex-wrap items-center gap-2">
                <Button onClick={onUnshield} disabled={!canUnshield} data-testid="unshield-confirm">
                  {unshieldBusy
                    ? fa
                      ? 'در حال اثبات و ارسال…'
                      : 'Proving & submitting…'
                    : fa
                      ? 'آنشیلد کن (پرایوت → پابلیک)'
                      : 'Unshield (Private → Public)'}
                </Button>
                {!testnet ? (
                  <span className="text-[11px] text-warning">{fa ? 'فقط تست‌نت (0x54)' : 'Testnet only (0x54)'}</span>
                ) : null}
              </div>
            </>
          ) : null}

          {/* Status blocks render regardless of note selection so queued/confirmed/error stay visible
              after the spent source note drops out of the picker. */}
          {unshieldStageActive ? (
                <div
                  className="mt-2 rounded-field border border-accent/40 bg-accent/5 p-2.5 text-[11px] text-fg2"
                  data-testid="unshield-progress"
                  data-stage={unshieldStatus.phase}
                >
                  {fa ? 'در حال ساخت اثبات واقعی v2 و ارسال باندل LECS2…' : 'Building the real v2 proof and submitting the LECS2 bundle…'}
                </div>
              ) : null}

              {unshieldStatus.phase === 'queued' ? (
                <div className="mt-2 rounded-field border border-warning/40 bg-warning/5 p-2.5 text-[11px] text-fg2" data-testid="unshield-result">
                  <div className="font-semibold text-fg">
                    {fa ? 'آنشیلد در صف mempool — یادداشت باقی‌مانده pending v2' : 'Unshield queued in mempool — change note pending v2'}
                  </div>
                  {unshieldStatus.txid ? (
                    <div className="mt-1 break-all font-mono text-[10px]" data-testid="unshield-txid">
                      txid <bdi dir="ltr">{unshieldStatus.txid}</bdi>
                    </div>
                  ) : null}
                  <p className="mt-1 text-[10px] leading-4 text-fg3">
                    {fa
                      ? 'پس از استخراج بلاک، پرداخت عمومی به آدرس tut… مقصد اضافه می‌شود و یادداشت باقی‌مانده با «به‌روزرسانی برگ‌ها» تأیید می‌شود.'
                      : 'After a block confirms, the public payout appears on the recipient tut… account and “Sync leaves” confirms the v2 change note.'}
                  </p>
                </div>
              ) : null}

              {unshieldStatus.phase === 'reconcile' ? (
                <div className="mt-2 rounded-field border border-warning/50 bg-warning/5 p-2.5 text-[11px] text-fg2" role="status" data-testid="unshield-reconcile">
                  <div className="font-semibold text-fg">{fa ? 'نتیجهٔ POST نامعلوم — آشتی لازم است (بدون ارسال مجدد خودکار)' : 'POST outcome unknown — reconcile (NO auto-retry)'}</div>
                  <p className="mt-1 text-[10px] leading-4 text-fg3">
                    {fa
                      ? 'یادداشت باقی‌مانده و علامت spend_pending رمزگذاری‌شده در Vault مانده‌اند؛ با /v1/shielded/leaves بررسی کن.'
                      : 'The change note and spend_pending marker stay encrypted in the vault; reconcile via /v1/shielded/leaves.'}
                  </p>
                </div>
              ) : null}

              {unshieldStatus.phase === 'confirmed' ? (
                <div className="mt-2 rounded-field border border-success/40 bg-success/5 p-2.5 text-[11px] text-fg2" data-testid="unshield-confirmed">
                  {fa ? 'آنشیلد تأیید شد — یادداشت باقی‌ماندهٔ v2 در برگه‌ها دیده شد' : 'Unshield confirmed — the v2 change note is in the leaves'}
                </div>
              ) : null}

              {unshieldStatus.phase === 'error' ? (
                <div className="mt-2 rounded-field border border-danger/40 bg-danger/5 p-2.5 text-[11px] text-danger" role="alert" data-testid="unshield-error" data-code={unshieldStatus.errorCode ?? ''}>
                  {fa ? 'آنشیلد ناموفق: ' : 'Unshield failed: '}
                  <bdi dir="ltr" className="font-mono">
                    {unshieldStatus.errorCode ?? 'E-0404'}
                  </bdi>
                  {unshieldStatus.errorMessage ? <span className="break-all"> — {unshieldStatus.errorMessage}</span> : null}
                </div>
              ) : null}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field
              label={fa ? 'مبلغ Shield (LEC)' : 'Shield amount (LEC)'}
              hint={
                fa
                  ? `حداکثر ۸ اعشار · قابل خرج: ${formatLem(spendableLem)} LEC (${spendableCount} UTXO) · صاحب یادداشت: ${ownerPkHex ? ownerPkHex.slice(0, 12) + '…' : 'در حال آماده‌سازی'}`
                  : `Max 8 decimals · spendable: ${formatLem(spendableLem)} LEC (${spendableCount} UTXOs) · note owner: ${ownerPkHex ? ownerPkHex.slice(0, 12) + '…' : 'deriving…'}`
              }
              error={amountErr ?? undefined}
            >
              <div className="flex items-center gap-2">
                <input
                  className={inputClass}
                  dir="ltr"
                  inputMode="decimal"
                  placeholder="4.2"
                  value={amountText}
                  onChange={(e) => onAmountText(e.target.value)}
                  data-testid="bridge-amount"
                />
                {onMax ? (
                  <Button variant="secondary" onClick={onMax} disabled={spendableLem <= 0n} data-testid="bridge-max">
                    {fa ? 'حداکثر' : 'Max'}
                  </Button>
                ) : null}
              </div>
            </Field>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px] leading-5 text-fg3">
              <div className="text-fg2" data-testid="bridge-from-to">
                {fa ? 'از: پابلیک (tut…)' : 'From: Public (tut…)'}{' '}
                <span aria-hidden="true">→</span> {fa ? 'به: پرایوت (Shielded BN254)' : 'To: Private (Shielded BN254)'}
              </div>
              <div className="mt-1 break-all font-mono text-[10px] text-fg3">
                <bdi dir="ltr">{publicAddress || '—'}</bdi>
              </div>
            </div>
          </div>

          {previewReady && plan ? (
            <div
              className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs text-fg2"
              data-testid="bridge-preview"
            >
              <div className="mb-1 flex flex-wrap items-center gap-2">
                <span className="font-semibold text-fg">{fa ? 'پیش‌نمایش پیش از امضا' : 'Pre-sign preview'}</span>
                <span className="rounded-chip border border-warning/60 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">
                  Public — not private
                </span>
              </div>
              {plan.ok ? (
                <dl className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  <div>
                    <dt className="text-fg3">{fa ? 'ورودی‌ها (Σin)' : 'Inputs (Σin)'}</dt>
                    <dd>
                      <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                        {formatLem(plan.totalInLem)} LEC
                      </bdi>{' '}
                      <span className="text-fg3">({plan.selected.length} UTXO)</span>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg3">{fa ? 'مبلغ Shield' : 'Shield amount'}</dt>
                    <dd>
                      <bdi dir="ltr" className="font-mono tabular-nums text-fg" data-testid="bridge-output-after-fee">
                        {shieldAmount !== null ? formatLem(shieldAmount) : '—'} LEC
                      </bdi>{' '}
                      <span className="text-fg3">{fa ? '(پس از کارمزد ۰)' : '(after fee 0)'}</span>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg3">{fa ? 'باقی‌مانده به پابلیک (change)' : 'Change back to Public'}</dt>
                    <dd>
                      <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                        {formatLem(plan.changeLem)} LEC
                      </bdi>{' '}
                      <span className="text-fg3">
                        {plan.changeLem > 0n
                          ? fa
                            ? '(به حساب tut… خودت برمی‌گردد)'
                            : '(returns to your own tut… account)'
                          : fa
                            ? '(بدون change — کل ورودی Shield می‌شود)'
                            : '(no change — full shield)'}
                      </span>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg3">{fa ? 'کارمزد (fee)' : 'Fee'}</dt>
                    <dd>
                      <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                        0 LEC
                      </bdi>{' '}
                      <span className="text-fg3">{fa ? '(تست‌نت v1)' : '(testnet v1)'}</span>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg3">{fa ? 'موجودی پابلیک (پس از تأیید)' : 'Public balance (after confirmation)'}</dt>
                    <dd data-testid="bridge-public-after">
                      {pubBefore !== null && pubAfter !== null ? (
                        <>
                          <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                            {formatLem(pubBefore)} → {formatLem(pubAfter)}
                          </bdi>{' '}
                          <span className="text-fg3">LEC</span>
                        </>
                      ) : (
                        <span className="text-fg3">—</span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-fg3">{fa ? 'موجودی پرایوت (Shielded BN254)' : 'Private balance (Shielded BN254)'}</dt>
                    <dd data-testid="bridge-private-after">
                      {privBefore !== null && privAfterLeaf !== null ? (
                        <>
                          <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                            {formatLem(privBefore)} → {formatLem(privBefore)}
                          </bdi>{' '}
                          <span className="text-fg3">{fa ? 'تأییدشده' : 'confirmed'}</span> ·{' '}
                          <bdi dir="ltr" className="font-mono tabular-nums text-fg3">
                            +{formatLem(shieldAmount ?? 0n)}
                          </bdi>{' '}
                          <span className="text-fg3">{fa ? 'در انتظار' : 'pending'}</span> →{' '}
                          <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                            {formatLem(privAfterLeaf)}
                          </bdi>{' '}
                          <span className="text-fg3">{fa ? 'پس از برگ' : 'after leaf'}</span>
                        </>
                      ) : (
                        <span className="text-fg3">—</span>
                      )}
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="text-danger" data-testid="bridge-plan-error">
                  {plan.reason === 'too_many_inputs'
                    ? fa
                      ? 'موجودی قابل خرج در ۸ ورودی کافی نیست — منتظر تأیید UTXOها بمان.'
                      : 'Spendable funds do not fit within 8 inputs — wait for UTXOs to confirm.'
                    : plan.reason === 'insufficient'
                      ? fa
                        ? 'UTXO قابل خرج کافی نیست — اول از فاست بگیر یا منتظر تأیید بمان.'
                        : 'Insufficient spendable UTXOs — claim from the faucet or wait for confirmations.'
                      : fa
                        ? 'مبلغ نامعتبر است.'
                        : 'Invalid amount.'}
                </p>
              )}
              <p className="mt-2 text-[11px] leading-5 text-warning" data-testid="bridge-visible-line">
                {fa
                  ? 'قابل‌مشاهده روی زنجیره: مبلغ + آدرس tut…. owner_pk محرمانهٔ شما پنهان می‌ماند — برای کاهش پیوند زمانی بین Shield و Unshield فاصله بیندازید و مبالغ را متفاوت بگیرید.'
                  : 'On-chain visible: amount + tut… address. Your shielded owner_pk stays hidden — wait and vary amounts between Shield and Unshield to reduce timing link.'}
              </p>
            </div>
          ) : null}

          <p className="mt-2 text-[11px] leading-5 text-fg3" data-testid="bridge-warning">
            {fa
              ? 'این واریز عمومی است: آدرس tut…، مبلغ و زمان آن روی زنجیره دیده می‌شود. برای کاهش ردیابی، بین Shield و Unshield فاصله بیندازید و ترجیحاً از مبالغ متفاوت استفاده کنید.'
              : 'This deposit is public: your tut… address, the amount and the time are visible on-chain. To reduce tracking, wait between Shield and Unshield and preferably use different amounts.'}
          </p>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button onClick={onConfirm} disabled={!canShield} data-testid="bridge-confirm">
              {busy
                ? fa
                  ? 'در حال امضا و ارسال…'
                  : 'Signing & sending…'
                : fa
                  ? 'Shield کن (پابلیک → پرایوت)'
                  : 'Shield (Public → Private)'}
            </Button>
            {status.phase !== 'idle' && onClearStatus ? (
              <Button variant="ghost" onClick={onClearStatus} data-testid="bridge-clear">
                {fa ? 'پاک‌کردن وضعیت' : 'Clear status'}
              </Button>
            ) : null}
            {!testnet ? (
              <span className="text-[11px] text-warning">{fa ? 'فقط تست‌نت (0x54)' : 'Testnet only (0x54)'}</span>
            ) : null}
            {!ownerPkHex ? (
              <span className="text-[11px] text-warning" data-testid="bridge-owner-missing">
                {fa ? 'هویت محرمانه هنوز آماده نیست' : 'Shielded identity not derived yet'}
              </span>
            ) : null}
          </div>
          {blocked ? (
            <Banner tone="danger" className="mt-3">
              {fa ? 'مسیر فعلی مسدود است (Fail-Closed) — ارسال متوقف شد.' : 'Current route is blocked (Fail-Closed) — sending is stopped.'}
            </Banner>
          ) : null}

          {stage ? (
            <div
              className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs text-fg2"
              data-testid="bridge-progress"
              data-stage={stage}
            >
              <ol className="flex flex-wrap items-center gap-2 text-[11px]">
                <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'signing' ? 'bg-accent/15 text-accent' : 'bg-surface2 text-fg3')}>
                  {fa ? '۱) پیش‌ذخیرهٔ رمزشده + امضا' : '1) encrypted pre-save + sign'}
                </li>
                <li aria-hidden="true" className="text-fg3">→</li>
                <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'broadcasting' ? 'bg-accent/15 text-accent' : 'bg-surface2 text-fg3')}>
                  {fa ? '۲) ارسال /v1/submit (lecshield1)' : '2) POST /v1/submit (lecshield1)'}
                </li>
                <li aria-hidden="true" className="text-fg3">→</li>
                <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'queued' ? 'bg-warning/15 text-warning' : 'bg-surface2 text-fg3')}>
                  {fa ? '۳) در صف mempool' : '3) queued in mempool'}
                </li>
              </ol>
              {status.txid ? (
                <div className="mt-2 break-all font-mono text-[11px] text-fg2" data-testid="bridge-txid">
                  txid <bdi dir="ltr">{status.txid}</bdi>
                </div>
              ) : null}
              {stage === 'signing' ? (
                <p className="mt-2 text-[11px] text-fg3">
                  {fa ? 'یادداشت pending_shield رمزنگاری‌شده در والت ذخیره می‌شود، سپس امضای Ed25519 (LEC_SHIELD_V1)…' : 'Saving the pending_shield note encrypted in the vault, then signing with Ed25519 (LEC_SHIELD_V1)…'}
                </p>
              ) : null}
            </div>
          ) : null}

          {status.phase === 'queued' && !noteConfirmed ? (
            <div
              className="mt-3 rounded-card border border-warning/40 bg-warning/5 p-3 text-xs text-fg2"
              data-testid="bridge-result"
            >
              <div className="font-semibold text-fg">
                {fa ? 'واریز در صف mempool — یادداشت pending_shield' : 'Deposit queued in mempool — note is pending_shield'}
              </div>
              <p className="mt-1 text-[11px] leading-5 text-fg3" data-testid="bridge-result-status">
                {fa
                  ? 'یادداشت تا وقتی cm آن در /v1/shielded/leaves و در یک بلاک دیده نشود تأیید نمی‌شود. پس از تأیید بلاک «به‌روزرسانی برگ‌ها» را بزن.'
                  : 'The note stays pending_shield until its cm appears in /v1/shielded/leaves inside a block. Press “Sync leaves” after the block confirms.'}
              </p>
              {status.blockHeight !== null && status.blockHeight !== undefined ? (
                <div className="mt-2">
                  <a
                    href={`${explorerBase}/block/${status.blockHeight}`}
                    target="_blank"
                    rel="noreferrer"
                    className="font-semibold text-accent underline"
                    data-testid="bridge-block-link"
                  >
                    {fa ? `مشاهدهٔ بلاک ${status.blockHeight} در اکسپلورر` : `View block ${status.blockHeight} in Explorer`}
                  </a>
                </div>
              ) : null}
            </div>
          ) : null}

          {status.phase === 'reconcile' && !noteConfirmed ? (
            <div
              className="mt-3 rounded-card border border-warning/50 bg-warning/5 p-3 text-xs text-fg2"
              role="status"
              data-testid="bridge-reconcile"
            >
              <div className="font-semibold text-fg">
                {fa ? 'pending_shield · آشتی لازم است' : 'pending_shield · reconcile'}
              </div>
              <p className="mt-1 text-[11px] leading-5 text-fg3">
                {fa
                  ? 'نتیجهٔ POST نامعلوم است (قطعی/تایم‌اوت). یادداشت به‌صورت رمزنگاری‌شده با وضعیت pending_shield در والت محفوظ است و هیچ ارسال مجدد خودکاری انجام نشد. از طریق /v1/shielded/leaves و UTXOها بررسی کن؛ فقط اگر برگ پیدا نشد، صریحاً «ارسال دوباره» با همان cm را بزن.'
                  : 'POST outcome unknown (timeout/network). The note is safely stored encrypted as pending_shield and NO auto-retry was made. Reconcile via /v1/shielded/leaves + UTXOs; only if no leaf appears, explicitly “Broadcast again” with the same cm.'}
              </p>
              {status.errorCode ? (
                <div className="mt-1 text-[11px] text-danger">
                  <bdi dir="ltr" className="font-mono">
                    {status.errorCode}
                  </bdi>
                  {status.errorMessage ? <span className="break-all"> — {status.errorMessage}</span> : null}
                </div>
              ) : null}
              <div className="mt-2 flex flex-wrap items-center gap-2">
                {onRebroadcast ? (
                  <Button variant="secondary" onClick={onRebroadcast} disabled={busy || blocked} data-testid="bridge-rebroadcast">
                    {fa ? 'ارسال دوباره (همان cm)' : 'Broadcast again (same cm)'}
                  </Button>
                ) : null}
              </div>
            </div>
          ) : null}

          {noteConfirmed ? (
            <div
              className="mt-3 rounded-card border border-success/40 bg-success/5 p-3 text-xs text-fg2"
              data-testid="bridge-confirmed"
            >
              <div className="font-semibold text-fg">
                {fa ? 'یادداشت تأیید شد — برگ در NCT دیده شد' : 'Note confirmed — leaf observed in the NCT'}
              </div>
              <div className="mt-1 text-[11px] text-fg3">
                {fa ? 'leaf_index ' : 'leaf_index '}
                <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                  {noteConfirmed.leafIndex !== null ? noteConfirmed.leafIndex : '—'}
                </bdi>
                {' · '}
                {fa ? 'بلاک ' : 'block '}
                <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                  {noteConfirmed.height !== null ? noteConfirmed.height : '—'}
                </bdi>
              </div>
            </div>
          ) : null}

          {status.phase === 'error' ? (
            <div
              className="mt-3 rounded-card border border-danger/40 bg-danger/5 p-3 text-xs text-danger"
              role="alert"
              data-testid="bridge-error"
              data-code={status.errorCode ?? ''}
            >
              {fa ? 'Shield ناموفق: ' : 'Shield failed: '}
              <bdi dir="ltr" className="font-mono">
                {status.errorCode ?? 'E-0404'}
              </bdi>
              {status.errorMessage ? <span className="break-all"> — {status.errorMessage}</span> : null}
            </div>
          ) : null}
        </>
      )}
    </SectionCard>
  );
}

export function PublicSendCard({
  lang,
  recipient,
  onRecipient,
  amountText,
  onAmountText,
  recipientCheck,
  amountCheck,
  plan,
  spendableCount,
  spendableLem,
  onSend,
  busy,
  status,
  blocked,
  explorerBase,
  networkId,
  onClearStatus,
}: {
  lang: Lang;
  recipient: string;
  onRecipient: (v: string) => void;
  amountText: string;
  onAmountText: (v: string) => void;
  recipientCheck: PublicAddressCheck | null;
  amountCheck: Lect1AmountParse | null;
  plan: Lect1PlanResult | null;
  spendableCount: number;
  spendableLem: bigint;
  onSend: () => void;
  busy: boolean;
  status: PublicSendStatus;
  blocked: boolean;
  explorerBase: string;
  networkId?: number;
  onClearStatus?: () => void;
}) {
  const fa = lang === 'fa';
  const testnet = (networkId ?? 0x54) === 0x54;
  const recipientErr = recipientCheck && !recipientCheck.ok
    ? fa
      ? `نشانی tut… معتبر نیست: ${recipientCheck.reason}`
      : `Invalid tut… address: ${recipientCheck.reason}`
    : null;
  const amountErr = publicAmountError(amountCheck, fa);
  const previewReady = !!recipientCheck?.ok && !!amountCheck?.ok && plan !== null;
  const canSend = !busy && !blocked && testnet && previewReady && plan !== null && plan.ok;
  const stage: 'broadcasting' | 'queued' | 'included' | 'error' | null =
    status.phase === 'error'
      ? 'error'
      : status.phase === 'signing' || status.phase === 'broadcasting'
        ? 'broadcasting'
        : status.phase === 'queued'
          ? status.blockHeight !== null && status.blockHeight !== undefined
            ? 'included'
            : 'queued'
          : null;
  return (
    <SectionCard
      title={fa ? 'ارسال LEC عمومی (LECT1)' : 'Send Public LEC (LECT1)'}
      subtitle={
        fa
          ? 'تراکنش شفاف UTXO با امضای Ed25519 — تست‌نت، کارمزد ۰، بدون هیچ اثبات محرمانه'
          : 'Transparent UTXO transfer signed with Ed25519 — testnet, fee 0, no shielded proof'
      }
      testId="public-send-card"
      actions={<PublicBadge lang={lang} />}
    >
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field
          label={fa ? 'نشانی گیرنده (tut…)' : 'Recipient address (tut…)'}
          hint={fa ? 'آدرس شفاف تست‌نت را کامل و کوچک‌حرفی بچسبان' : 'Paste the full lowercase testnet transparent address'}
          error={recipientErr ?? undefined}
        >
          <input
            className={cx(inputClass, 'font-mono text-[12px]')}
            dir="ltr"
            spellCheck={false}
            autoComplete="off"
            placeholder="tut1…"
            value={recipient}
            onChange={(e) => onRecipient(e.target.value)}
            data-testid="public-send-recipient"
          />
        </Field>
        <Field
          label={fa ? 'مبلغ (LEC)' : 'Amount (LEC)'}
          hint={
            fa
              ? `حداکثر ۸ اعشار · قابل خرج: ${formatLem(spendableLem)} LEC (${spendableCount} UTXO)`
              : `Max 8 decimals · spendable: ${formatLem(spendableLem)} LEC (${spendableCount} UTXOs)`
          }
          error={amountErr ?? undefined}
        >
          <input
            className={inputClass}
            dir="ltr"
            inputMode="decimal"
            placeholder="10"
            value={amountText}
            onChange={(e) => onAmountText(e.target.value)}
            data-testid="public-send-amount"
          />
        </Field>
      </div>

      {previewReady && plan ? (
        <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs text-fg2" data-testid="public-send-preview">
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <span className="font-semibold text-fg">{fa ? 'پیش‌نمایش تراکنش' : 'Transaction preview'}</span>
            <PublicBadge lang={lang} />
          </div>
          {plan.ok ? (
            <dl className="grid grid-cols-1 gap-1 sm:grid-cols-2">
              <div>
                <dt className="text-fg3">{fa ? 'ورودی‌ها (Σin)' : 'Inputs (Σin)'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {formatLem(plan.totalInLem)} LEC
                  </bdi>{' '}
                  <span className="text-fg3">
                    ({plan.selected.length} UTXO)
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{fa ? 'خروجی گیرنده' : 'Recipient output'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {amountCheck?.ok ? formatLem(amountCheck.lem) : '—'} LEC
                  </bdi>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{fa ? 'باقی‌مانده به خودت (change)' : 'Change back to self'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {formatLem(plan.changeLem)} LEC
                  </bdi>{' '}
                  <span className="text-fg3">{plan.changeLem > 0n ? (fa ? '(به حساب خودت برمی‌گردد)' : '(back to your own account)') : fa ? '(بدون خروجی change)' : '(no change output)'}</span>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{fa ? 'کارمزد (fee)' : 'Fee'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    0 LEC
                  </bdi>{' '}
                  <span className="text-fg3">{fa ? '(تست‌نت v1)' : '(testnet v1)'}</span>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{fa ? 'خروجی‌ها (Σout)' : 'Outputs (Σout)'}</dt>
                <dd data-testid="public-send-sum-check">
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {formatLem(amountCheck?.ok ? amountCheck.lem + plan.changeLem : 0n)} LEC
                  </bdi>{' '}
                  <span className={amountCheck?.ok && amountCheck.lem + plan.changeLem === plan.totalInLem ? 'text-success' : 'text-danger'}>
                    {amountCheck?.ok && amountCheck.lem + plan.changeLem === plan.totalInLem ? 'Σin = Σout ✓' : 'Σin ≠ Σout'}
                  </span>
                </dd>
              </div>
              <div>
                <dt className="text-fg3">{fa ? 'خروجی‌های تراکنش' : 'Outputs'}</dt>
                <dd>
                  <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                    {1 + (plan.changeLem > 0n ? 1 : 0)}
                  </bdi>
                </dd>
              </div>
            </dl>
          ) : (
            <p className="text-danger" data-testid="public-send-plan-error">
              {plan.reason === 'too_many_inputs'
                ? fa
                  ? 'موجودی قابل خرج در ۸ ورودی کافی نیست — منتظر تأیید UTXOها بمان.'
                  : 'Spendable funds do not fit within 8 inputs — wait for UTXOs to confirm.'
                : plan.reason === 'insufficient'
                  ? fa
                    ? 'UTXO قابل خرج کافی نیست — اول از فاست بگیر یا منتظر تأیید بمان.'
                    : 'Insufficient spendable UTXOs — claim from the faucet or wait for confirmations.'
                  : fa
                    ? 'مبلغ نامعتبر است.'
                    : 'Invalid amount.'}
            </p>
          )}
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={onSend} disabled={!canSend} data-testid="public-send-button">
          {busy ? (fa ? 'در حال ارسال…' : 'Sending…') : fa ? 'ارسال LEC عمومی' : 'Send Public LEC'}
        </Button>
        {status.phase !== 'idle' && onClearStatus ? (
          <Button variant="ghost" onClick={onClearStatus} data-testid="public-send-clear">
            {fa ? 'پاک‌کردن وضعیت' : 'Clear status'}
          </Button>
        ) : null}
        {!testnet ? (
          <span className="text-[11px] text-warning">{fa ? 'فقط تست‌نت (0x54)' : 'Testnet only (0x54)'}</span>
        ) : null}
      </div>
      {blocked ? (
        <Banner tone="danger" className="mt-3">
          {fa ? 'مسیر فعلی مسدود است (Fail-Closed) — ارسال متوقف شد.' : 'Current route is blocked (Fail-Closed) — sending is stopped.'}
        </Banner>
      ) : null}

      {stage ? (
        <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3 text-xs text-fg2" data-testid="public-send-status" data-stage={stage}>
          <ol className="flex flex-wrap items-center gap-2 text-[11px]">
            <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'broadcasting' ? 'bg-accent/15 text-accent' : 'bg-surface2 text-fg3')} data-step="broadcasting">
              {fa ? 'پخش' : 'Broadcasting'}
            </li>
            <li aria-hidden="true" className="text-fg3">
              →
            </li>
            <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'queued' ? 'bg-warning/15 text-warning' : stage === 'included' ? 'bg-success/15 text-success' : 'bg-surface2 text-fg3')} data-step="queued">
              {fa ? 'در صف mempool' : 'Queued in mempool'}
            </li>
            <li aria-hidden="true" className="text-fg3">
              →
            </li>
            <li className={cx('rounded-chip px-1.5 py-0.5 font-semibold', stage === 'included' ? 'bg-success/15 text-success' : 'bg-surface2 text-fg3')} data-step="included">
              {stage === 'included' && status.blockHeight !== null && status.blockHeight !== undefined
                ? fa
                  ? `شامل‌شده در بلاک ${status.blockHeight}`
                  : `Included at block ${status.blockHeight}`
                : fa
                  ? 'شامل‌شده در بلاک —'
                  : 'Included at block —'}
            </li>
          </ol>
          {status.txid ? (
            <div className="mt-2 break-all font-mono text-[11px] text-fg2" data-testid="public-send-txid">
              txid <bdi dir="ltr">{status.txid}</bdi>
            </div>
          ) : null}
          {stage === 'included' && status.blockHeight !== null && status.blockHeight !== undefined ? (
            <div className="mt-2">
              <a
                href={`${explorerBase}/block/${status.blockHeight}`}
                target="_blank"
                rel="noreferrer"
                className="font-semibold text-accent underline"
                data-testid="public-send-block-link"
              >
                {fa ? `مشاهدهٔ بلاک ${status.blockHeight} در اکسپلورر` : `View block ${status.blockHeight} in Explorer`}
              </a>
            </div>
          ) : null}
          {stage === 'error' ? (
            <div className="mt-2 text-danger" data-testid="public-send-error">
              {fa ? 'ارسال ناموفق: ' : 'Send failed: '}
              <bdi dir="ltr" className="font-mono">
                {status.errorCode ?? 'E-0404'}
              </bdi>
              {status.errorMessage ? <span className="break-all"> — {status.errorMessage}</span> : null}
            </div>
          ) : null}
          {stage === 'broadcasting' ? (
            <p className="mt-2 text-[11px] text-fg3">{fa ? 'امضای Ed25519 و ارسال به /v1/submit…' : 'Signing with Ed25519 and posting to /v1/submit…'}</p>
          ) : null}
        </div>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Wave 6 — Unlock wallet (encrypted IndexedDB vault exists after reload)
// ---------------------------------------------------------------------------------------------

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
