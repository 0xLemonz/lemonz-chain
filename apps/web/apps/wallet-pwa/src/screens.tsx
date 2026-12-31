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
  ObservedValue,
  PrivacyImplicationsSheet,
  SectionCard,
  SyncProgressBar,
  TrustBadge,
  ViewingKeyWarningDialog,
  cx,
  formatLem,
  inputClass,
  type CloudStatusResponse,
  type FaucetBalanceResponse,
  type FaucetClaimResponse,
  type Lang,
  type OnboardingState,
  type ObservedLike,
  type PrivacyImplication,
  type ProgressLike,
  type SendEvaluation,
  type TrustState,
  type ViewingKeyExportAck,
  type VaultInfo,
  type WalletProgressLike,
  type PoisoningFinding,
  type ByocNodeValidation,
} from '@lec/core';
import { StatusPill } from '@lec/ui';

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
  onStart,
  onRestore,
  onDeferBackup,
  onGoToBackup,
  onPhraseSaved,
  onReset,
}: {
  lang: Lang;
  state: OnboardingState;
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
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={onStart} disabled={state.step === 'creating'} data-testid="create-wallet" className="w-full sm:w-auto">
            {state.step === 'creating'
              ? lang === 'fa'
                ? 'در حال ساخت…'
                : 'Creating…'
              : lang === 'fa'
                ? 'ساخت کیف‌پول (یک لمس)'
                : 'Create wallet (1 tap)'}
          </Button>
          <Button
            variant="secondary"
            onClick={() => setRestoreOpen((v) => !v)}
            disabled={state.step === 'creating'}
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
                disabled={restorePhrase.trim().length === 0}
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

// ---------------------------------------------------------------------------------------------
// Home — 4-state Observed balance + sync progress + grafting status
// ---------------------------------------------------------------------------------------------

export function BalanceCard({
  label,
  hint,
  observed,
  lang,
  tone = 'default',
  testId,
  idle = false,
}: {
  label: string;
  hint: string;
  observed: ObservedLike;
  lang: Lang;
  tone?: 'default' | 'accent';
  testId: string;
  /** P1-2: before the first Sync there is no error — show a neutral idle state, never red E-0404. */
  idle?: boolean;
}) {
  return (
    <div
      data-testid={testId}
      className={cx(
        'rounded-card border p-3',
        tone === 'accent' ? 'border-accent/50 bg-accent/5' : 'border-borderSubtle bg-surface2/60',
      )}
    >
      <div className="text-[11px] font-semibold uppercase tracking-wide text-fg3">{label}</div>
      <div className="mt-1">
        {idle ? (
          <span data-testid="observed-idle" className="inline-flex items-baseline gap-1.5 text-fg3">
            <bdi dir="ltr" className="font-mono text-xl tabular-nums">
              —
            </bdi>
            <span className="rounded-chip border border-borderSubtle bg-surface1 px-1.5 py-0.5 font-mono text-[10px] text-fg3">
              {lang === 'fa' ? 'همگام‌نشده' : 'Not synced yet'}
            </span>
          </span>
        ) : (
          <ObservedValue observed={observed} lang={lang} />
        )}
      </div>
      <p className="mt-1 text-[11px] leading-4 text-fg3">{idle ? (lang === 'fa' ? 'برای بارگذاری موجودی «همگام‌سازی» را بزن.' : 'Press Sync now to load this balance.') : hint}</p>
    </div>
  );
}

export function HomeScreen({
  lang,
  balance,
  progress,
  grafting,
  kickingIdle = false,
  trustState,
  syncing,
  syncErrorCode,
  lastHeight,
  anchorNote,
  onSync,
  onRetryTransport,
}: {
  lang: Lang;
  balance: BalanceView;
  progress: WalletProgressLike | null;
  grafting: GraftingInfo;
  /** Wave 5/6: true before the first sync (no progress, no height, no error) ⇒ neutral idle state. */
  kickingIdle?: boolean;
  trustState: TrustState;
  syncing: boolean;
  syncErrorCode: string | null;
  lastHeight: number | null;
  anchorNote: string | null;
  onSync: () => void;
  onRetryTransport: () => void;
}) {
  const blocked = trustState === 'blocked';
  return (
    <div className="space-y-4" data-testid="home-screen">
      {kickingIdle ? (
        <Banner tone="info">
          {lang === 'fa'
            ? 'هنوز همگام‌سازی نشده — «همگام‌سازی» را بزن تا موجودی محرمانه بارگذاری شود؛ هیچ عددی صفر نمایش داده نمی‌شود.'
            : 'Not synced yet — press Sync now to load your shielded balance; nothing is shown as zero.'}
        </Banner>
      ) : balance.scanComplete ? null : (
        <Banner tone="warn">
          {lang === 'fa'
            ? 'هنوز اسکن کامل نشده — مقادیر نامعلوم به‌صورت «—» با کد خطا نمایش داده می‌شوند، نه صفر.'
            : 'Scan not complete yet — unknown values are shown as “—” with an error code, never as zero.'}
        </Banner>
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <BalanceCard
          testId="balance-spendable"
          tone="accent"
          lang={lang}
          label={lang === 'fa' ? 'قابل خرج' : 'Spendable'}
          hint={
            lang === 'fa'
              ? 'FINALIZED_QC + فاصلهٔ نهایی‌سازی + لنگر معتبر (Spend-before-Sync)'
              : 'FINALIZED_QC + finality lag + valid anchor (Spend-before-Sync)'
          }
          observed={balance.spendable}
          idle={kickingIdle}
        />
        <BalanceCard
          testId="balance-pending"
          lang={lang}
          label={lang === 'fa' ? 'در انتظار' : 'Pending'}
          hint={lang === 'fa' ? 'POW_UNFINALIZED یا در انتظار QC' : 'POW_UNFINALIZED or awaiting QC'}
          observed={balance.pending}
          idle={kickingIdle}
        />
        <BalanceCard
          testId="balance-incomplete"
          lang={lang}
          label={lang === 'fa' ? 'ناقص' : 'Incomplete'}
          hint={lang === 'fa' ? 'فقط پیشوند رمزنگاری موجود بود (E-0403)' : 'Ciphertext prefix only (E-0403)'}
          observed={balance.incomplete}
          idle={kickingIdle}
        />
        <BalanceCard
          testId="balance-restricted"
          lang={lang}
          label={lang === 'fa' ? 'محدود' : 'Restricted'}
          hint={lang === 'fa' ? 'یادداشت‌های غیرقابل‌خرج فعلاً' : 'Notes not currently spendable'}
          observed={balance.restricted}
          idle={kickingIdle}
        />
      </div>

      <SectionCard
        title={lang === 'fa' ? 'همگام‌سازی محرمانه' : 'Private sync'}
        subtitle={
          lang === 'fa'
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
            {lang === 'fa' ? 'هنوز همگام‌سازی شروع نشده.' : 'Sync has not started yet.'}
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
            {lang === 'fa'
              ? 'مسیر محافظت‌شده‌ای تنظیم نشده (نود محلی / OHTTP / Tor). ارسال و همگام‌سازی متوقف است — کیف‌پول هرگز به clearnet برنمی‌گردد.'
              : 'No protected route is configured (local node / OHTTP / Tor). Sending and syncing are stopped — the wallet never falls back to clearnet.'}
          </Banner>
        ) : null}
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <Button onClick={onSync} disabled={blocked || syncing} data-testid="sync-button">
            {syncing ? (lang === 'fa' ? 'در حال همگام‌سازی…' : 'Syncing…') : lang === 'fa' ? 'همگام‌سازی' : 'Sync now'}
          </Button>
          {lastHeight !== null ? (
            <span className="text-xs text-fg3">
              {lang === 'fa' ? 'آخرین بلاک اسکن‌شده: ' : 'Last scanned block: '}
              <bdi dir="ltr" className="font-mono tabular-nums text-fg2">
                {lastHeight}
              </bdi>
            </span>
          ) : null}
        </div>
        {anchorNote ? <p className="mt-2 text-[11px] text-fg3">{anchorNote}</p> : null}
      </SectionCard>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Receive — addresses + ZIP-321 builder
// ---------------------------------------------------------------------------------------------

export function ReceiveScreen({
  lang,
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
}: {
  lang: Lang;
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
}) {
  const current = addresses[activeIndex] ?? '';
  return (
    <div className="space-y-4" data-testid="receive-screen">
      <SectionCard
        title={lang === 'fa' ? 'دریافت (آدرس محرمانه zu…)' : 'Receive (shielded zu… address)'}
        subtitle={
          lang === 'fa'
            ? `آدرس ${activeIndex + 1} از ${addresses.length} — هر آدرس جدید به دریافتی‌های قبلی قابل اتصال نیست`
            : `Address ${activeIndex + 1} of ${addresses.length} — each fresh address is unlinkable to your previous receives`
        }
        actions={
          <Button variant="secondary" onClick={onNewAddress} data-testid="new-address">
            {lang === 'fa' ? 'آدرس تازه' : 'New address'}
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
          {lang === 'fa'
            ? 'کلید مشاهده همهٔ این آدرس‌ها را می‌بیند؛ آدرس تازه فقط لینک‌پذیری عمومی را کم می‌کند.'
            : 'Your viewing key sees all of these addresses; a fresh address only reduces public linkability.'}
        </Banner>
      </SectionCard>

      <SectionCard
        title={lang === 'fa' ? 'ساخت درخواست پرداخت (ZIP-321)' : 'Payment request builder (ZIP-321)'}
        subtitle={lang === 'fa' ? 'lemonz:zu1…?amount=…&memo=…&message=…' : 'lemonz:zu1…?amount=…&memo=…&message=…'}
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label={lang === 'fa' ? 'مبلغ (LEC)' : 'Amount (LEC)'} hint={lang === 'fa' ? 'حداکثر ۸ رقم اعشار' : 'Up to 8 decimals'}>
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
          <Field label={lang === 'fa' ? 'پیام (اختیاری)' : 'Message (optional)'}>
            <input
              className={inputClass}
              placeholder={lang === 'fa' ? 'برای ناهار' : 'for lunch'}
              value={messageText}
              onChange={(e) => onMessageText(e.target.value)}
              data-testid="uri-message"
            />
          </Field>
        </div>
        <div className="mt-3">
          <Field label={lang === 'fa' ? 'memo (اختیاری، فقط آدرس محرمانه)' : 'Memo (optional, shielded only)'}>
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
          {lang === 'fa' ? 'ساخت URI' : 'Build URI'}
        </Button>
        {uriError ? <ErrorCard code={uriError} lang={lang} className="mt-3" /> : null}
        {builtUri ? (
          <div className="mt-3 rounded-card border border-borderSubtle bg-canvas p-3">
            <bdi dir="ltr" className="block break-all font-mono text-[12px] leading-5 text-fg2" data-testid="built-uri">
              {builtUri}
            </bdi>
            <div className="mt-2">
              <CopyButton value={builtUri} lang={lang} />
            </div>
          </div>
        ) : null}
      </SectionCard>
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
        title={lang === 'fa' ? 'ارسال' : 'Send'}
        subtitle={lang === 'fa' ? 'آدرس مقصد، مبلغ و memo — همه محلی اعتبارسنجی می‌شوند' : 'Destination, amount and memo — validated locally'}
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

export function FaucetCard({
  lang,
  address,
  balance,
  balanceError,
  state,
  blocked,
  onRequest,
  onRefresh,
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
// Wave 6 — Unlock wallet (encrypted IndexedDB vault exists after reload)
// ---------------------------------------------------------------------------------------------

export function UnlockWalletScreen({
  lang,
  password,
  onPassword,
  onUnlock,
  busy = false,
  errorCode,
  onResetConfirmed,
}: {
  lang: Lang;
  password: string;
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
            if (e.key === 'Enter') onUnlock(password);
          }}
          data-testid="unlock-wallet-password"
        />
      </Field>
      {errorCode ? <ErrorCard code={errorCode} lang={lang} className="mt-3" /> : null}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button onClick={() => onUnlock(password)} disabled={busy || password.length === 0} data-testid="unlock-wallet-button">
          {busy ? (fa ? 'در حال باز کردن…' : 'Unlocking…') : fa ? 'باز کردن قفل' : 'Unlock wallet'}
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
