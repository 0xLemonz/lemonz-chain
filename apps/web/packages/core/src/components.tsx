/**
 * Shared dark-first UI primitives (Blueprint §8.1 tokens, design report §6.2–6.6).
 * Uses semantic Tailwind tokens only; addresses/amounts are wrapped in
 * `<bdi dir="ltr">` with `tabular-nums`, unknown values render as `—` (never `0`).
 */
import type { ReactNode, CSSProperties, ButtonHTMLAttributes } from 'react';
import { describeError, type Lang } from './errors';
import { formatLem, tokens } from './tokens';
import { TRUST_STATES, type TrustState } from './trust';
import type { PoisoningFinding } from './address';
import {
  allConsentGiven,
  canExportViewingKey,
  requiresConsent,
  VIEWING_KEY_EXPORT_WARNING,
  VIEWING_KEY_TYPED_WORD,
  type PrivacyImplication,
  type ViewingKeyExportAck,
} from './privacy-sheet';

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

// ---------------------------------------------------------------------------------------------
// TrustBadge — 4 states: Local / Remote+OHTTP / Tor / Blocked Fail-Closed
// ---------------------------------------------------------------------------------------------

export function TrustBadge({
  state,
  compact = false,
  lang = 'en',
  onRetry,
}: {
  state: TrustState;
  compact?: boolean;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const d = TRUST_STATES[state];
  const label = lang === 'fa' ? d.labelFa : d.labelEn;
  return (
    <div
      data-testid="trust-badge"
      data-trust={state}
      role="status"
      aria-live="polite"
      title={lang === 'fa' ? d.detailFa : d.detailEn}
      className={cx(
        'inline-flex items-center gap-2 rounded-chip border px-2.5 py-1 text-xs font-medium',
        state === 'blocked'
          ? 'border-trustBlocked/60 bg-trustBlocked/10 text-trustBlocked'
          : 'border-borderSubtle bg-surface2 text-fg',
      )}
    >
      <span
        aria-hidden="true"
        className="inline-block h-2 w-2 shrink-0 rounded-full"
        style={{ backgroundColor: d.colorVar }}
      />
      <span className={compact ? 'sr-only sm:not-sr-only' : undefined}>{label}</span>
      {state === 'blocked' && onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="min-h-[28px] rounded-chip border border-trustBlocked/50 px-2 text-[11px] font-semibold text-trustBlocked hover:bg-trustBlocked/15"
        >
          {lang === 'fa' ? 'تلاش دوباره' : 'Retry'}
        </button>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Observed<T> — never show 0 on failure; show — + E-code
// ---------------------------------------------------------------------------------------------

export type ObservedLike =
  | { known: number | string | bigint }
  | { unknown: string };

export function observedFrom(raw: unknown): ObservedLike {
  if (raw && typeof raw === 'object') {
    const o = raw as Record<string, unknown>;
    if (typeof o.known === 'number' || typeof o.known === 'string') return { known: o.known };
    if (typeof o.unknown === 'string') return { unknown: o.unknown };
  }
  return { unknown: 'E-0404' };
}

export function ObservedValue({
  observed,
  lang = 'en',
  className,
  unit = 'LEC',
}: {
  observed: ObservedLike;
  lang?: Lang;
  className?: string;
  unit?: string;
}) {
  if ('unknown' in observed) {
    const d = describeError(observed.unknown, lang);
    return (
      <span
        data-testid="observed-unknown"
        data-code={observed.unknown}
        className={cx('inline-flex items-baseline gap-1.5 text-fg3', className)}
        title={lang === 'fa' ? d.fa : d.en}
      >
        <bdi dir="ltr" className="font-mono text-xl tabular-nums">
          —
        </bdi>
        <span className="rounded-chip border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning">
          {observed.unknown}
        </span>
      </span>
    );
  }
  const raw = observed.known;
  let display: string;
  if (typeof raw === 'bigint') display = formatLem(raw);
  else if (typeof raw === 'number') display = formatLem(Math.trunc(raw));
  else if (/^-?\d+$/.test(raw)) display = formatLem(BigInt(raw));
  else display = raw;
  return (
    <span className={cx('inline-flex items-baseline gap-1 text-fg', className)}>
      <bdi dir="ltr" className="font-mono text-xl font-semibold tabular-nums">
        {display}
      </bdi>
      <span className="text-xs text-fg3">{unit}</span>
    </span>
  );
}

// ---------------------------------------------------------------------------------------------
// Address display (bdi dir=ltr + tabular nums) + copy
// ---------------------------------------------------------------------------------------------

export function MonoAddress({
  value,
  full = false,
  className,
  testId,
}: {
  value: string;
  full?: boolean;
  className?: string;
  testId?: string;
}) {
  const shown = value;
  return (
    <bdi
      dir="ltr"
      data-testid={testId}
      className={cx(
        'block font-mono text-[13px] leading-5 text-fg2 tabular-nums',
        full ? 'break-all' : 'truncate',
        className,
      )}
      title={value}
    >
      {shown}
    </bdi>
  );
}

export function CopyButton({ value, lang = 'en', label }: { value: string; lang?: Lang; label?: string }) {
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      /* clipboard may be unavailable (tests) */
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={label ?? (lang === 'fa' ? 'کپی' : 'Copy')}
      className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-field border border-borderSubtle bg-surface2 px-3 text-xs font-semibold text-fg2 hover:border-borderStrong hover:text-fg"
    >
      {label ?? (lang === 'fa' ? 'کپی' : 'Copy')}
    </button>
  );
}

// ---------------------------------------------------------------------------------------------
// AddressDiff — side-by-side red character diff (Jack #311)
// ---------------------------------------------------------------------------------------------

export function AddressDiff({
  finding,
  lang = 'en',
}: {
  finding: PoisoningFinding;
  lang?: Lang;
}) {
  const cellCls = (differs: boolean) =>
    cx(
      'inline-block min-w-[0.65ch] text-center font-mono text-[13px] leading-5 tabular-nums',
      differs ? 'rounded-[2px] bg-danger/25 font-bold text-danger' : 'text-fg3',
    );
  return (
    <div
      data-testid="address-diff"
      role="alert"
      className="rounded-card border border-danger/50 bg-danger/5 p-3"
    >
      <p className="text-sm font-semibold text-danger">
        {lang === 'fa'
          ? 'هشدار: آدرس جدید شبیه آدرس قبلی است (Address Poisoning)'
          : 'Warning: this destination mimics a previously used address (Address Poisoning)'}
      </p>
      <p className="mt-1 text-xs text-fg2">
        {lang === 'fa'
          ? `پیشوند مشترک: ${finding.sharedPrefix} کاراکتر · پسوند مشترک: ${finding.sharedSuffix} کاراکتر — کاراکترهای قرمز متفاوت‌اند.`
          : `Shared prefix: ${finding.sharedPrefix} chars · shared suffix: ${finding.sharedSuffix} chars — red characters differ.`}
      </p>
      <div className="mt-3 space-y-2 overflow-x-auto">
        <div>
          <div className="mb-0.5 text-[11px] font-semibold uppercase tracking-wide text-fg3">
            {lang === 'fa' ? 'آدرس جدید (مقصد فعلی)' : 'New destination (candidate)'}
          </div>
          <bdi dir="ltr" className="block whitespace-pre-wrap break-all" data-testid="diff-candidate">
            {finding.diff.map((c, i) => (
              <span key={i} className={cellCls(c.differs)}>
                {c.candidate ?? ' '}
              </span>
            ))}
          </bdi>
        </div>
        <div>
          <div className="mb-0.5 text-[11px] font-semibold uppercase tracking-wide text-fg3">
            {lang === 'fa' ? 'آدرس قبلی (تاریخچهٔ استفاده‌شده)' : 'Previously used address'}
          </div>
          <bdi dir="ltr" className="block whitespace-pre-wrap break-all" data-testid="diff-previous">
            {finding.diff.map((c, i) => (
              <span key={i} className={cellCls(c.differs)}>
                {c.previous ?? ' '}
              </span>
            ))}
          </bdi>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Modal / Sheet
// ---------------------------------------------------------------------------------------------

export function Modal({
  open,
  title,
  onClose,
  children,
  footer,
  lang = 'en',
  testId,
}: {
  open: boolean;
  title: string;
  onClose?: () => void;
  children: ReactNode;
  footer?: ReactNode;
  lang?: Lang;
  testId?: string;
}) {
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center bg-black/70 p-0 sm:items-center sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      data-testid={testId}
    >
      <div className="flex max-h-[92vh] w-full max-w-2xl flex-col rounded-t-sheet border border-borderSubtle bg-surface1 shadow-e2 sm:rounded-sheet">
        <div className="flex items-center justify-between gap-3 border-b border-borderSubtle px-4 py-3">
          <h2 className="text-base font-semibold text-fg">{title}</h2>
          {onClose ? (
            <button
              type="button"
              onClick={onClose}
              aria-label={lang === 'fa' ? 'بستن' : 'Close'}
              className="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-field border border-borderSubtle text-fg2 hover:text-fg"
            >
              ✕
            </button>
          ) : null}
        </div>
        <div className="overflow-y-auto px-4 py-4">{children}</div>
        {footer ? (
          <div className="flex flex-col-reverse gap-2 border-t border-borderSubtle px-4 py-3 sm:flex-row sm:justify-end">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function Button({
  children,
  variant = 'primary',
  className,
  ...rest
}: {
  children: ReactNode;
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
} & ButtonHTMLAttributes<HTMLButtonElement>) {
  const base =
    'inline-flex min-h-[44px] items-center justify-center gap-2 rounded-field px-4 text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-canvas disabled:cursor-not-allowed disabled:opacity-50';
  const styles: Record<string, string> = {
    primary: 'bg-accent text-[#171516] hover:bg-[#ffb02e]',
    secondary: 'border border-borderSubtle bg-surface2 text-fg hover:border-borderStrong',
    danger: 'bg-danger text-[#171516] hover:bg-[#ff8a80]',
    ghost: 'text-fg2 hover:bg-surface2 hover:text-fg',
  };
  return (
    <button type="button" className={cx(base, styles[variant], className)} {...rest}>
      {children}
    </button>
  );
}

// ---------------------------------------------------------------------------------------------
// Privacy Implications Sheet (two-column disclosure)
// ---------------------------------------------------------------------------------------------

export function PrivacyImplicationsSheet({
  open,
  implications,
  accepted,
  onToggle,
  onClose,
  onProceed,
  lang = 'en',
  transportLabel,
}: {
  open: boolean;
  implications: readonly PrivacyImplication[];
  accepted: readonly string[];
  onToggle: (id: string, checked: boolean) => void;
  onClose: () => void;
  onProceed: () => void;
  lang?: Lang;
  transportLabel?: string;
}) {
  const needs = requiresConsent(implications);
  const ok = allConsentGiven(implications, accepted);
  return (
    <Modal
      open={open}
      title={lang === 'fa' ? 'پیامدهای حریم خصوصی این ارسال' : 'Privacy implications of this send'}
      onClose={onClose}
      lang={lang}
      testId="privacy-sheet"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {lang === 'fa' ? 'انصراف' : 'Cancel'}
          </Button>
          <Button onClick={onProceed} disabled={needs && !ok} data-testid="privacy-proceed">
            {lang === 'fa' ? 'می‌فهمم و ادامه می‌دهم' : 'I understand — continue'}
          </Button>
        </>
      }
    >
      <p className="text-xs text-fg3">
        {lang === 'fa'
          ? 'ستون چپ: آنچه روی زنجیره عمومی می‌شود. ستون راست: آنچه خصوصی می‌ماند.'
          : 'Left column: what becomes public on-chain. Right column: what stays private.'}
        {transportLabel ? ` · ${transportLabel}` : ''}
      </p>
      <div className="mt-3 space-y-3">
        {implications.map((imp) => {
          const sev = imp.severity;
          const sevCls =
            sev === 'danger'
              ? 'border-danger/60'
              : sev === 'warn'
                ? 'border-warning/50'
                : 'border-borderSubtle';
          const badgeCls =
            sev === 'danger'
              ? 'bg-danger/15 text-danger'
              : sev === 'warn'
                ? 'bg-warning/15 text-warning'
                : 'bg-info/15 text-info';
          return (
            <div
              key={imp.id}
              data-testid={`pi-${imp.id}`}
              className={cx('rounded-card border bg-surface2/60 p-3', sevCls)}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className={cx('rounded-chip px-1.5 py-0.5 font-mono text-[10px] font-semibold', badgeCls)}>
                  {imp.id}
                </span>
                <span className="text-sm font-semibold text-fg">
                  {lang === 'fa' ? imp.titleFa : imp.titleEn}
                </span>
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2" dir={lang === 'fa' ? 'rtl' : 'ltr'}>
                <div className="rounded-field border border-borderSubtle bg-canvas p-2">
                  <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-warning">
                    {lang === 'fa' ? 'عمومی می‌شود' : 'Becomes public'}
                  </div>
                  <p className="text-xs leading-5 text-fg2">
                    {lang === 'fa' ? imp.publicSideFa : imp.publicSideEn}
                  </p>
                </div>
                <div className="rounded-field border border-borderSubtle bg-canvas p-2">
                  <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-success">
                    {lang === 'fa' ? 'خصوصی می‌ماند' : 'Stays private'}
                  </div>
                  <p className="text-xs leading-5 text-fg2">
                    {lang === 'fa' ? imp.privateSideFa : imp.privateSideEn}
                  </p>
                </div>
              </div>
              {imp.consentRequired ? (
                <label className="mt-2 flex min-h-[44px] cursor-pointer items-start gap-2 text-xs text-fg2">
                  <input
                    type="checkbox"
                    checked={accepted.includes(imp.id)}
                    onChange={(e) => onToggle(imp.id, e.target.checked)}
                    className="mt-0.5 h-5 w-5 accent-[#F69C0A]"
                    data-testid={`consent-${imp.id}`}
                  />
                  <span>
                    {lang === 'fa'
                      ? 'این پیامد را خواندم و می‌پذیرم.'
                      : 'I have read and accept this implication.'}
                  </span>
                </label>
              ) : null}
            </div>
          );
        })}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------------------------------------
// Viewing Key permanence warning (Jack #311)
// ---------------------------------------------------------------------------------------------

export function ViewingKeyWarningDialog({
  open,
  ack,
  onChange,
  onClose,
  onConfirm,
  lang = 'en',
}: {
  open: boolean;
  ack: ViewingKeyExportAck;
  onChange: (ack: ViewingKeyExportAck) => void;
  onClose: () => void;
  onConfirm: () => void;
  lang?: Lang;
}) {
  const ok = canExportViewingKey(ack);
  return (
    <Modal
      open={open}
      title={lang === 'fa' ? VIEWING_KEY_EXPORT_WARNING.titleFa : VIEWING_KEY_EXPORT_WARNING.titleEn}
      onClose={onClose}
      lang={lang}
      testId="viewing-key-warning"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            {lang === 'fa' ? 'بستن' : 'Close'}
          </Button>
          <Button variant="danger" onClick={onConfirm} disabled={!ok} data-testid="viewkey-confirm">
            {lang === 'fa' ? 'کلید مشاهده را نشان بده' : 'Reveal viewing key'}
          </Button>
        </>
      }
    >
      <div className="rounded-card border border-danger/60 bg-danger/5 p-3">
        <p className="text-sm leading-6 text-fg">
          {lang === 'fa' ? VIEWING_KEY_EXPORT_WARNING.bodyFa : VIEWING_KEY_EXPORT_WARNING.bodyEn}
        </p>
      </div>
      <label className="mt-3 flex min-h-[44px] cursor-pointer items-start gap-2 text-sm text-fg2">
        <input
          type="checkbox"
          checked={ack.warningRead}
          onChange={(e) => onChange({ ...ack, warningRead: e.target.checked, confirmChecked: e.target.checked })}
          className="mt-1 h-5 w-5 accent-[#F69C0A]"
          data-testid="viewkey-warning-read"
        />
        <span>{lang === 'fa' ? VIEWING_KEY_EXPORT_WARNING.confirmLabelFa : VIEWING_KEY_EXPORT_WARNING.confirmLabelEn}</span>
      </label>
      <label className="mt-2 block text-xs text-fg3">
        {lang === 'fa'
          ? `برای تأیید، عبارت ${VIEWING_KEY_TYPED_WORD} را تایپ کن:`
          : `To confirm, type ${VIEWING_KEY_TYPED_WORD}:`}
        <input
          type="text"
          dir="ltr"
          value={ack.typedWord}
          onChange={(e) => onChange({ ...ack, typedWord: e.target.value })}
          autoComplete="off"
          spellCheck={false}
          className="mt-1 block min-h-[44px] w-full rounded-field border border-borderSubtle bg-canvas px-3 font-mono text-sm uppercase text-fg placeholder:text-fgDisabled focus:border-accent focus:outline-none"
          placeholder={VIEWING_KEY_TYPED_WORD}
          data-testid="viewkey-typed-word"
        />
      </label>
    </Modal>
  );
}

// ---------------------------------------------------------------------------------------------
// Sync progress + Subtree Grafting status
// ---------------------------------------------------------------------------------------------

export interface ProgressLike {
  height: number;
  target_height: number;
  blocks_left: number;
  pct: number;
  eta_seconds: number | null;
  show_blocks_only: boolean;
}

export function SyncProgressBar({ progress, lang = 'en' }: { progress: ProgressLike; lang?: Lang }) {
  const pct = Math.max(0, Math.min(100, progress.pct));
  return (
    <div data-testid="sync-progress">
      <div className="flex items-center justify-between text-xs text-fg2">
        <span>
          {lang === 'fa'
            ? `بلاک ${progress.height} از ${progress.target_height}`
            : `Block ${progress.height} of ${progress.target_height}`}
        </span>
        <bdi dir="ltr" className="font-mono tabular-nums text-fg">
          {pct}%
        </bdi>
      </div>
      <div
        className="mt-1.5 h-2.5 w-full overflow-hidden rounded-full bg-surface2"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
      >
        <div
          className="h-full rounded-full bg-accent transition-[width] duration-300 ease-lec-out"
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[11px] text-fg3">
        {progress.show_blocks_only ? (
          <span>{lang === 'fa' ? 'نمایش فقط بلاک‌ها (ثانیه‌های اول)' : 'Blocks only (first seconds)'}</span>
        ) : null}
        {progress.blocks_left < 100 ? (
          <span>{lang === 'fa' ? 'نزدیک پایان' : 'Almost done'}</span>
        ) : progress.eta_seconds !== null ? (
          <span>
            {lang === 'fa'
              ? `تخمین: ${Math.ceil(progress.eta_seconds / 60)} دقیقه`
              : `ETA ≈ ${Math.ceil(progress.eta_seconds / 60)} min`}
          </span>
        ) : (
          <span>{lang === 'fa' ? 'محاسبهٔ تخمین…' : 'Estimating…'}</span>
        )}
        <span>
          {lang === 'fa'
            ? `${progress.blocks_left} بلاک باقی‌مانده`
            : `${progress.blocks_left} blocks left`}
        </span>
      </div>
    </div>
  );
}

export function GraftingStatus({
  size,
  completeSubtrees,
  grafted,
  verified,
  lang = 'en',
}: {
  size: number;
  completeSubtrees: number;
  grafted: number;
  verified: number;
  lang?: Lang;
}) {
  return (
    <div
      data-testid="grafting-status"
      className="rounded-card border border-borderSubtle bg-surface2/60 p-3 text-xs text-fg2"
    >
      <div className="flex items-center justify-between">
        <span className="font-semibold text-fg">
          {lang === 'fa' ? 'پیوند زیردرخت‌ها (VERIFY_EVERY = 16)' : 'Subtree Grafting (VERIFY_EVERY = 16)'}
        </span>
        <bdi dir="ltr" className="font-mono tabular-nums text-fg3">
          {verified}/{grafted}
        </bdi>
      </div>
      <div className="mt-1.5 grid grid-cols-3 gap-2">
        <div>
          <div className="text-[10px] uppercase tracking-wide text-fg3">{lang === 'fa' ? 'اندازهٔ مرز' : 'Frontier size'}</div>
          <bdi dir="ltr" className="font-mono tabular-nums text-fg">{size.toLocaleString('en-US')}</bdi>
        </div>
        <div>
          <div className="text-[10px] uppercase tracking-wide text-fg3">{lang === 'fa' ? 'زیردرخت کامل' : 'Complete subtrees'}</div>
          <bdi dir="ltr" className="font-mono tabular-nums text-fg">{completeSubtrees}</bdi>
        </div>
        <div>
          <div className="text-[10px] uppercase tracking-wide text-fg3">{lang === 'fa' ? 'رؤسای تأییدشده' : 'Roots verified'}</div>
          <bdi dir="ltr" className="font-mono tabular-nums text-fg">
            {verified}
            <span className="text-fg3"> / {grafted}</span>
          </bdi>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// Error card + banners + layout
// ---------------------------------------------------------------------------------------------

export function ErrorCard({
  code,
  lang = 'en',
  onRetry,
  className,
}: {
  code: string;
  lang?: Lang;
  onRetry?: () => void;
  className?: string;
}) {
  const d = describeError(code, lang);
  return (
    <div data-testid="error-card" data-code={code} className={cx('rounded-card border border-danger/50 bg-danger/5 p-3', className)}>
      <div className="flex items-center gap-2">
        <span className="rounded-chip bg-danger/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-danger">
          {code}
        </span>
        <span className="text-sm font-semibold text-fg">{lang === 'fa' ? d.fa : d.en}</span>
      </div>
      <p className="mt-1 text-xs text-fg2">{lang === 'fa' ? d.actionFa : d.actionEn}</p>
      {d.retryable && onRetry ? (
        <Button variant="secondary" className="mt-2" onClick={onRetry}>
          {lang === 'fa' ? 'تلاش دوباره' : 'Retry'}
        </Button>
      ) : null}
    </div>
  );
}

export function Banner({
  tone = 'info',
  children,
  className,
}: {
  tone?: 'info' | 'warn' | 'danger' | 'success';
  children: ReactNode;
  className?: string;
}) {
  const map: Record<string, string> = {
    info: 'border-info/50 bg-info/10 text-fg',
    warn: 'border-warning/50 bg-warning/10 text-fg',
    danger: 'border-danger/50 bg-danger/10 text-fg',
    success: 'border-success/50 bg-success/10 text-fg',
  };
  return (
    <div role="note" className={cx('rounded-card border px-3 py-2 text-xs leading-5', map[tone], className)}>
      {children}
    </div>
  );
}

export function SectionCard({
  title,
  subtitle,
  actions,
  children,
  className,
  testId,
}: {
  title?: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  testId?: string;
}) {
  return (
    <section
      data-testid={testId}
      className={cx('rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2', className)}
    >
      {title ? (
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-fg">{title}</h2>
            {subtitle ? <p className="mt-0.5 text-xs text-fg3">{subtitle}</p> : null}
          </div>
          {actions}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
  id,
}: {
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
  id?: string;
}) {
  return (
    <label htmlFor={id} className="block">
      <span className="mb-1 block text-xs font-semibold text-fg2">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] text-fg3">{hint}</span> : null}
      {error ? (
        <span role="alert" className="mt-1 block text-[11px] text-danger">
          {error}
        </span>
      ) : null}
    </label>
  );
}

export const inputClass =
  'block min-h-[44px] w-full rounded-field border border-borderSubtle bg-canvas px-3 text-sm text-fg placeholder:text-fgDisabled focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent';

export function LangToggle({ lang, onChange }: { lang: Lang; onChange: (lang: Lang) => void }) {
  return (
    <button
      type="button"
      onClick={() => onChange(lang === 'en' ? 'fa' : 'en')}
      aria-label={lang === 'en' ? 'Switch to Persian (RTL)' : 'Switch to English (LTR)'}
      className="inline-flex min-h-[44px] items-center rounded-field border border-borderSubtle bg-surface2 px-3 text-xs font-semibold text-fg2 hover:text-fg"
    >
      {lang === 'en' ? 'فا' : 'EN'}
    </button>
  );
}

export interface NavItem {
  key: string;
  label: string;
  href: string;
  active?: boolean;
}

export function AppShell({
  appName,
  tagline,
  nav,
  headerRight,
  lang = 'en',
  children,
  footer,
  dir,
}: {
  appName: string;
  tagline?: string;
  nav?: NavItem[];
  headerRight?: ReactNode;
  lang?: Lang;
  children: ReactNode;
  footer?: ReactNode;
  dir?: 'ltr' | 'rtl';
}) {
  const direction = dir ?? (lang === 'fa' ? 'rtl' : 'ltr');
  return (
    <div dir={direction} className="min-h-screen bg-canvas text-fg">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-field focus:bg-accent focus:px-3 focus:py-2 focus:text-[#171516]"
      >
        {lang === 'fa' ? 'پرش به محتوا' : 'Skip to content'}
      </a>
      <header className="sticky top-0 z-40 border-b border-borderSubtle bg-canvas/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-2.5">
          <a href="/" className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className="inline-flex h-7 w-7 items-center justify-center rounded-chip bg-accent font-mono text-sm font-bold text-[#171516]"
            >
              L
            </span>
            <span className="text-sm font-bold tracking-tight text-fg">{appName}</span>
            {tagline ? <span className="hidden text-[11px] text-fg3 md:inline">{tagline}</span> : null}
          </a>
          {nav && nav.length ? (
            <nav aria-label="Main" className="order-3 flex w-full gap-1 overflow-x-auto sm:order-none sm:w-auto sm:flex-1">
              {nav.map((item) => (
                <a
                  key={item.key}
                  href={item.href}
                  aria-current={item.active ? 'page' : undefined}
                  className={cx(
                    'inline-flex min-h-[44px] shrink-0 items-center rounded-field px-3 text-xs font-semibold',
                    item.active ? 'bg-surface2 text-fg' : 'text-fg3 hover:bg-surface2 hover:text-fg',
                  )}
                >
                  {item.label}
                </a>
              ))}
            </nav>
          ) : (
            <div className="flex-1" />
          )}
          <div className="ms-auto flex items-center gap-2">{headerRight}</div>
        </div>
      </header>
      <main id="main" className="mx-auto w-full max-w-6xl px-4 py-5">
        {children}
      </main>
      <footer className="mt-10 border-t border-borderSubtle px-4 py-6 text-xs text-fg3">
        <div className="mx-auto flex max-w-6xl flex-col gap-2">
          {footer ?? (
            <p>
              Lemonz Chain (LEC) · v0.1.0 testnet · No analytics on sensitive routes ·{' '}
              {lang === 'fa' ? 'بدون کوکی و بدون ردیابی' : 'No cookies, no tracking'}
            </p>
          )}
        </div>
      </footer>
    </div>
  );
}

export function styleVar(name: string, value: string): CSSProperties {
  return { [name]: value } as CSSProperties;
}

export const designTokens = tokens;
