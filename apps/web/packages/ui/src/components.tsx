/**
 * Shared Lemonz Chain UI v2 components: LoadBadge, StatusCard, CopyHash,
 * EmptyFailClosedState, GlassCard, StatusPill, StatTile.
 *
 * SSR-safe (no window/document access during render), RTL-safe (logical properties),
 * zero raw-hex in component classes (semantic tokens only).
 */
import { useState, type ReactNode } from 'react';
import { Icon, type IconName } from './icons';
import { stripBidiControls } from './bidi';

export type UiLang = 'en' | 'fa';

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

// ---------------------------------------------------------------------------------------------
// StatusPill
// ---------------------------------------------------------------------------------------------

export type PillTone = 'neutral' | 'ok' | 'warn' | 'danger' | 'info' | 'accent' | 'violet';

const PILL_TONE: Record<PillTone, string> = {
  neutral: 'border-borderSubtle bg-surface2 text-fg2',
  ok: 'border-success/40 bg-success/10 text-success',
  warn: 'border-warning/40 bg-warning/10 text-warning',
  danger: 'border-danger/45 bg-danger/10 text-danger',
  info: 'border-info/40 bg-info/10 text-info',
  accent: 'border-accent/40 bg-accent/10 text-accent',
  violet: 'border-violet/40 bg-violet/10 text-violet',
};

export function StatusPill({
  tone = 'neutral',
  children,
  dot = false,
  className,
  testId,
}: {
  tone?: PillTone;
  children: ReactNode;
  dot?: boolean;
  className?: string;
  testId?: string;
}) {
  return (
    <span
      data-testid={testId}
      className={cx(
        'inline-flex items-center gap-1.5 rounded-pill border px-2 py-0.5 text-[11px] font-semibold',
        PILL_TONE[tone],
        className,
      )}
    >
      {dot ? <span aria-hidden="true" className="inline-block h-1.5 w-1.5 rounded-full bg-current" /> : null}
      {children}
    </span>
  );
}

// ---------------------------------------------------------------------------------------------
// GlassCard
// ---------------------------------------------------------------------------------------------

export function GlassCard({
  children,
  className,
  testId,
}: {
  children: ReactNode;
  className?: string;
  testId?: string;
}) {
  return (
    <div data-testid={testId} className={cx('glass rounded-card p-4', className)}>
      {children}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// LoadBadge — X-LEC-Load: ok | warn | limit | shed (+ X-LEC-Quota summary)
// ---------------------------------------------------------------------------------------------

export type LoadLevel = 'ok' | 'warn' | 'limit' | 'shed' | 'unknown';

export interface LoadBadgeInfo {
  level: LoadLevel;
  raw?: string | null;
  quota?: { read: number; write: number; req: number; reset: number } | null;
  failoverUrl?: string | null;
  nodeId?: string | null;
  genesis?: string | null;
}

const LOAD_STYLE: Record<LoadLevel, { cls: string; dot: string }> = {
  ok: { cls: 'border-success/45 bg-success/10 text-success', dot: 'bg-success' },
  warn: { cls: 'border-warning/50 bg-warning/10 text-warning', dot: 'bg-warning' },
  limit: { cls: 'border-danger/55 bg-danger/10 text-danger', dot: 'bg-danger' },
  shed: { cls: 'border-danger/60 bg-danger/15 text-danger', dot: 'bg-danger' },
  unknown: { cls: 'border-borderSubtle bg-surface2 text-fg3', dot: 'bg-fgDisabled' },
};

export function LoadBadge({
  info,
  lang = 'en',
  compact = false,
  className,
  testId = 'load-badge',
}: {
  info: LoadBadgeInfo | null | undefined;
  lang?: UiLang;
  compact?: boolean;
  className?: string;
  testId?: string;
}) {
  const level: LoadLevel = info?.level ?? 'unknown';
  const style = LOAD_STYLE[level];
  const q = info?.quota ?? null;
  const maxPct = q ? Math.max(q.read, q.write, q.req) : null;
  const titleParts: string[] = [];
  titleParts.push(`X-LEC-Load: ${level === 'unknown' ? '—' : level}`);
  if (q) titleParts.push(`read=${q.read}% write=${q.write}% req=${q.req}% reset=${q.reset}`);
  if (info?.nodeId) titleParts.push(`node=${info.nodeId}`);
  if (info?.failoverUrl) titleParts.push(`failover=${info.failoverUrl}`);
  const title = titleParts.join(' · ');
  const label = lang === 'fa' ? 'بار' : 'load';
  return (
    <span
      data-testid={testId}
      data-load={level}
      role="status"
      aria-live="polite"
      title={title}
      className={cx(
        'inline-flex min-h-[28px] shrink-0 items-center gap-1.5 whitespace-nowrap rounded-pill border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums',
        style.cls,
        className,
      )}
    >
      <span aria-hidden="true" className={cx('inline-block h-1.5 w-1.5 rounded-full', style.dot)} />
      <span>
        {label}: {level === 'unknown' ? '—' : level}
      </span>
      {!compact && maxPct !== null ? <span className="text-[10px] opacity-80">· {maxPct}%</span> : null}
      {!compact && info?.failoverUrl ? <span className="text-[10px] underline">failover</span> : null}
    </span>
  );
}

// ---------------------------------------------------------------------------------------------
// StatusCard
// ---------------------------------------------------------------------------------------------

export type StatusTone = 'neutral' | 'ok' | 'warn' | 'danger' | 'info' | 'accent';

const STATUS_TONE_BAR: Record<StatusTone, string> = {
  neutral: 'border-s-borderStrong',
  ok: 'border-s-success',
  warn: 'border-s-warning',
  danger: 'border-s-danger',
  info: 'border-s-info',
  accent: 'border-s-accent',
};

const STATUS_TONE_ICON: Record<StatusTone, string> = {
  neutral: 'bg-surface2 text-fg2',
  ok: 'bg-success/12 text-success',
  warn: 'bg-warning/12 text-warning',
  danger: 'bg-danger/12 text-danger',
  info: 'bg-info/12 text-info',
  accent: 'bg-accent/12 text-accent',
};

export function StatusCard({
  title,
  subtitle,
  tone = 'neutral',
  icon,
  actions,
  children,
  footer,
  testId,
  glass = false,
  className,
}: {
  title?: string;
  subtitle?: string;
  tone?: StatusTone;
  icon?: IconName;
  actions?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  testId?: string;
  glass?: boolean;
  className?: string;
}) {
  return (
    <section
      data-testid={testId}
      className={cx(
        'rounded-card border border-borderSubtle border-s-4 bg-surface1 p-4 shadow-e2',
        STATUS_TONE_BAR[tone],
        glass && 'glass',
        className,
      )}
    >
      {title ? (
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 items-start gap-2.5">
            {icon ? (
              <span
                aria-hidden="true"
                className={cx('mt-0.5 inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-field', STATUS_TONE_ICON[tone])}
              >
                <Icon name={icon} size={18} />
              </span>
            ) : null}
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-fg">{title}</h2>
              {subtitle ? <p className="mt-0.5 text-xs leading-5 text-fg3">{subtitle}</p> : null}
            </div>
          </div>
          {actions ? <div className="flex shrink-0 flex-wrap items-center gap-1.5">{actions}</div> : null}
        </div>
      ) : null}
      {children}
      {footer ? <div className="mt-3 border-t border-borderSubtle/70 pt-2.5 text-[11px] text-fg3">{footer}</div> : null}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------
// StatTile (KPI label + tabular value + hint)
// ---------------------------------------------------------------------------------------------

export function StatTile({
  label,
  value,
  hint,
  tone = 'default',
  testId,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: 'default' | 'accent' | 'warn' | 'danger';
  testId?: string;
}) {
  return (
    <div
      data-testid={testId}
      className={cx(
        'rounded-field border p-2.5',
        tone === 'accent'
          ? 'border-accent/45 bg-accent/5'
          : tone === 'warn'
            ? 'border-warning/40 bg-warning/5'
            : tone === 'danger'
              ? 'border-danger/45 bg-danger/5'
              : 'border-borderSubtle bg-canvas',
      )}
    >
      <div className="break-words text-[10px] font-semibold uppercase tracking-wide text-fg3 [overflow-wrap:anywhere]">{label}</div>
      <div className="mt-0.5 text-fg">{value}</div>
      {hint ? <div className="mt-0.5 text-[11px] leading-4 text-fg3">{hint}</div> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------------------------
// CopyHash — bidi-sanitized, tabular LTR value + copy button with feedback
// ---------------------------------------------------------------------------------------------

export function truncateMiddle(value: string, head = 10, tail = 6): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function CopyHash({
  value,
  label,
  lang = 'en',
  truncate,
  breakAll = true,
  className,
  testId = 'copy-hash',
  buttonTestId = 'copy-hash-button',
}: {
  value: string;
  label?: string;
  lang?: UiLang;
  /** `true` → 10…6 middle truncation; object → custom head/tail; false/undefined → full value. */
  truncate?: boolean | { head?: number; tail?: number };
  breakAll?: boolean;
  className?: string;
  testId?: string;
  buttonTestId?: string;
}) {
  const [copied, setCopied] = useState(false);
  const clean = stripBidiControls(typeof value === 'string' ? value : '');
  const shown =
    truncate === true
      ? truncateMiddle(clean, 10, 6)
      : truncate && typeof truncate === 'object'
        ? truncateMiddle(clean, truncate.head ?? 10, truncate.tail ?? 6)
        : clean;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(clean);
      setCopied(true);
      if (typeof setTimeout === 'function') setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard may be unavailable (tests / insecure context) */
    }
  };
  const copyLabel = label ?? (lang === 'fa' ? 'کپی' : 'Copy');
  return (
    <span data-testid={testId} className={cx('inline-flex min-w-0 max-w-full items-center gap-1.5', className)}>
      <bdi
        dir="ltr"
        className={cx('min-w-0 font-mono text-[12px] leading-5 text-fg2 tabular-nums', breakAll ? 'break-all' : 'truncate')}
        title={clean}
      >
        {shown}
      </bdi>
      <button
        type="button"
        onClick={copy}
        data-testid={buttonTestId}
        aria-label={copyLabel}
        className="inline-flex min-h-[32px] min-w-[32px] shrink-0 items-center justify-center rounded-chip border border-borderSubtle bg-surface2 px-1.5 text-fg3 transition-colors hover:border-borderStrong hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <Icon name={copied ? 'check' : 'copy'} size={14} />
      </button>
      <span role="status" aria-live="polite" className="sr-only">
        {copied ? (lang === 'fa' ? 'کپی شد' : 'Copied') : ''}
      </span>
    </span>
  );
}

// ---------------------------------------------------------------------------------------------
// EmptyFailClosedState — honest fail-closed placeholder (never invents data)
// ---------------------------------------------------------------------------------------------

export function EmptyFailClosedState({
  code,
  lang = 'en',
  title,
  description,
  actionLabel,
  onRetry,
  testId = 'empty-fail-closed',
  className,
}: {
  code: string;
  lang?: UiLang;
  title?: string;
  description?: string;
  actionLabel?: string;
  onRetry?: () => void;
  testId?: string;
  className?: string;
}) {
  const t =
    title ?? (lang === 'fa' ? 'Fail-Closed — داده‌ای نمایش داده نمی‌شود' : 'Fail-Closed — no data shown');
  const d =
    description ??
    (lang === 'fa'
      ? 'نقطهٔ پایانی در دسترس نیست. هیچ عددی ساخته نشد؛ مقادیر نامعلوم «—» می‌مانند.'
      : 'The endpoint could not be reached. Nothing was invented; unknown values stay “—”.');
  return (
    <div
      data-testid={testId}
      data-code={code}
      role="status"
      className={cx('rounded-card border border-danger/45 bg-danger/5 p-4', className)}
    >
      <div className="flex items-start gap-3">
        <span aria-hidden="true" className="mt-0.5 inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-field bg-danger/12 text-danger">
          <Icon name="shield-alert" size={20} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-fg">{t}</h3>
            <span className="rounded-chip border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning">
              {code}
            </span>
          </div>
          <p className="mt-1 text-xs leading-5 text-fg2">{d}</p>
          {onRetry ? (
            <button
              type="button"
              onClick={onRetry}
              data-testid={`${testId}-retry`}
              className="mt-3 inline-flex min-h-[44px] items-center gap-1.5 rounded-field border border-borderSubtle bg-surface2 px-3 text-xs font-semibold text-fg hover:border-borderStrong focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              <Icon name="refresh" size={15} />
              {actionLabel ?? (lang === 'fa' ? 'تلاش دوباره' : 'Retry')}
            </button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
