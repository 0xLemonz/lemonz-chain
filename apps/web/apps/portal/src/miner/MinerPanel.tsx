import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { Lang } from '@lec/core';
import { cx } from '@lec/core';
import { MinerController, type MinerControllerDeps, type MinerPreset, type MinerSnapshot } from './MinerController';

export const MINER_OFFLINE_SNAPSHOT: MinerSnapshot = {
  state: 'off',
  preset: 'off',
  pauseReason: null,
  hashes: 0,
  hashrate: 0,
  blocksAccepted: 0,
  workers: 0,
  loadLevel: 'ok',
  minerId: '',
  height: null,
};

export function formatHashrate(hps: number): string {
  if (!Number.isFinite(hps) || hps <= 0) return '0 h/s';
  if (hps >= 1_000_000) return `${(hps / 1_000_000).toFixed(2)}M h/s`;
  if (hps >= 1_000) return `${(hps / 1_000).toFixed(1)}k h/s`;
  return `${Math.round(hps)} h/s`;
}

export function pauseReasonLabel(reason: string | null, lang: Lang): string {
  if (!reason) return '';
  const fa = lang === 'fa';
  if (reason === 'hidden' || reason === 'visibility_hidden') {
    return fa ? 'تب پنهان شد — ماینر به‌طور خودکار متوقف شد' : 'Tab is hidden — mining auto-paused';
  }
  if (reason === 'offline') {
    return fa ? 'اتصال اینترنت قطع شد — ماینر متوقف شد' : 'Offline — mining paused';
  }
  if (reason.startsWith('battery')) {
    return fa ? 'شارژ باتری کم است — ماینر متوقف شد' : 'Low battery — mining paused';
  }
  if (reason.startsWith('pressure')) {
    return fa ? 'فشار سیستم زیاد است — ماینر متوقف شد' : 'System pressure is high — mining paused';
  }
  if (reason === 'load_warn') {
    return fa ? 'بار نود در هشدار (≥۶۵٪) — ماینر متوقف شد' : 'Node load is in warning (≥65%) — mining paused';
  }
  if (reason === 'load_limit') {
    return fa ? 'بار نود به سقف رسید (≥۸۵٪) — ماینر متوقف شد' : 'Node load limit reached (≥85%) — mining paused';
  }
  if (reason === 'load_unknown') {
    return fa ? 'وضعیت بار نود ناشناخته است — برای اطمینان متوقف شد' : 'Node load unknown — paused fail-closed';
  }
  if (reason === 'user_activation_required') {
    return fa ? 'شروع ماین فقط با کلیک مستقیم کاربر ممکن است' : 'Mining needs a direct user click to start';
  }
  if (reason.startsWith('pin_mismatch')) {
    return fa ? 'پین زنجیره/ورفایر ناسازگار است — ماینر متوقف شد' : 'Chain/verifier pin mismatch — mining stopped';
  }
  if (reason.startsWith('same_origin')) {
    return fa ? 'فقط روی نود رسمی همین دامنه امکان‌پذیر است' : 'Only the official node on this same origin is allowed';
  }
  if (reason.startsWith('work_') || reason.startsWith('bad_work')) {
    return fa ? 'دریافت کار از نود ناموفق بود — تلاش بعدی' : 'Fetching work failed — will retry';
  }
  return reason;
}

const STATE_LABEL: Record<MinerSnapshot['state'], { en: string; fa: string }> = {
  off: { en: 'Off', fa: 'خاموش' },
  arming: { en: 'Arming…', fa: 'در حال آماده‌سازی…' },
  mining: { en: 'Mining', fa: 'در حال ماین' },
  paused_hidden: { en: 'Paused (tab hidden)', fa: 'متوقف (تب پنهان)' },
  paused_battery: { en: 'Paused (battery)', fa: 'متوقف (باتری)' },
  paused_pressure: { en: 'Paused (pressure/load)', fa: 'متوقف (بار/فشار)' },
  paused_offline: { en: 'Paused (offline)', fa: 'متوقف (آفلاین)' },
  error: { en: 'Error', fa: 'خطا' },
};

export interface MinerPanelProps {
  lang: Lang;
  /** Test seam: inject controller deps (fetch/worker/timers) without touching globals. */
  controllerDeps?: Partial<MinerControllerDeps>;
  /** Test/demo: start from a given snapshot (SSR always renders Off). */
  initialSnapshot?: MinerSnapshot;
  /** P0-1: notify the outer card so its mode chip reflects the real miner state. */
  onSnapshot?: (snapshot: MinerSnapshot) => void;
}

/**
 * Sleek Discord-styled "ZK Eclipse" browser miner panel (blueprint §9).
 * Default **Off**; only a click on Low/Balanced starts a same-origin Web Worker.
 */
export function MinerPanel({ lang, controllerDeps, initialSnapshot, onSnapshot }: MinerPanelProps) {
  const fa = lang === 'fa';
  const [snap, setSnap] = useState<MinerSnapshot>(initialSnapshot ?? MINER_OFFLINE_SNAPSHOT);
  const controllerRef = useRef<MinerController | null>(null);
  const depsRef = useRef(controllerDeps);
  depsRef.current = controllerDeps;
  const onSnapshotRef = useRef(onSnapshot);
  onSnapshotRef.current = onSnapshot;

  useEffect(() => {
    if (typeof window === 'undefined') return;
    let ctrl: MinerController | null = null;
    try {
      ctrl = new MinerController({
        ...(depsRef.current ?? {}),
        onUpdate: (s) => {
          setSnap(s);
          depsRef.current?.onUpdate?.(s);
          onSnapshotRef.current?.(s);
        },
      });
    } catch {
      ctrl = null;
    }
    controllerRef.current = ctrl;
    return () => {
      ctrl?.dispose();
      controllerRef.current = null;
    };
  }, []);

  const selectPreset = useCallback(
    (preset: MinerPreset) => {
      const ctrl = controllerRef.current;
      if (!ctrl) return;
      if (preset === 'off') {
        ctrl.stop();
        return;
      }
      void ctrl.arm(preset);
    },
    [],
  );

  const activeIndex = useMemo(() => (snap.preset === 'low' ? 1 : snap.preset === 'balanced' ? 2 : 0), [snap.preset]);
  const presets: Array<{ id: MinerPreset; label: string }> = [
    { id: 'off', label: fa ? 'خاموش' : 'Off' },
    { id: 'low', label: 'Low' },
    { id: 'balanced', label: 'Balanced' },
  ];
  const stateLabel = STATE_LABEL[snap.state][fa ? 'fa' : 'en'];
  const mining = snap.state === 'mining';
  const paused = snap.state.startsWith('paused_');

  return (
    <div
      data-testid="miner-panel"
      data-state={snap.state}
      data-preset={snap.preset}
      className="mt-3 rounded-panel border border-borderSubtle bg-inset/70 p-3 shadow-e1"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span
              aria-hidden="true"
              className={cx(
                'inline-block h-2 w-2 rounded-full',
                mining ? 'bg-accent shadow-glow' : paused ? 'bg-warning' : snap.state === 'error' ? 'bg-danger' : 'bg-fgDisabled',
              )}
            />
            <span className="font-mono text-xs font-semibold text-fg">
              {fa ? 'ماینر مرورگر (WebWorker)' : 'Browser miner (WebWorker)'}
            </span>
            <span
              data-testid="miner-state-chip"
              className={cx(
                'max-w-full whitespace-normal break-words rounded-pill border px-2 py-0.5 text-start font-mono text-[10px] font-semibold uppercase tracking-wide',
                mining
                  ? 'border-accent/40 bg-accent/10 text-accent'
                  : paused
                    ? 'border-warning/40 bg-warning/10 text-warning'
                    : snap.state === 'error'
                      ? 'border-danger/40 bg-danger/10 text-danger'
                      : 'border-borderSubtle bg-surface2 text-fg3',
              )}
            >
              {stateLabel}
            </span>
          </div>
          <p className="mt-1 text-[11px] leading-5 text-fg3">
            {fa
              ? 'پیش‌فرض خاموش است و فقط با کلیک شما شروع می‌شود؛ تنها روی نود رسمی همین دامنه ماین می‌کند.'
              : 'Default Off, starts only when you click; it mines only against the official node on this same origin.'}
          </p>
        </div>
        <div className="flex items-center gap-1.5" role="group" aria-label={fa ? 'پریست ماینر' : 'Miner preset'}>
          {presets.map((p) => (
            <button
              key={p.id}
              type="button"
              data-testid={`miner-preset-${p.id}`}
              aria-pressed={snap.preset === p.id}
              onClick={() => selectPreset(p.id)}
              className={cx(
                'min-h-[36px] rounded-field border px-3 text-xs font-semibold transition-colors duration-fast',
                snap.preset === p.id
                  ? 'border-accent/60 bg-accent text-onAccent'
                  : 'border-borderSubtle bg-surface2 text-fg2 hover:border-borderStrong',
              )}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      <input
        type="range"
        min={0}
        max={2}
        step={1}
        value={activeIndex}
        aria-label={fa ? 'اسلایدر Off / Low / Balanced' : 'Off / Low / Balanced slider'}
        data-testid="miner-preset-slider"
        onChange={(e) => {
          const idx = Number(e.target.value);
          selectPreset(idx === 2 ? 'balanced' : idx === 1 ? 'low' : 'off');
        }}
        className="mt-3 h-1.5 w-full cursor-pointer appearance-none rounded-pill bg-surface3 accent-accent"
      />

      <div className="mt-3 grid grid-cols-1 gap-2 xs:grid-cols-3">
        <div className="min-w-0 rounded-field border border-borderSubtle bg-surface1 px-2.5 py-1.5">
          <div className="text-[10px] uppercase tracking-wide text-fg3">{fa ? 'وضعیت' : 'Status'}</div>
          <div className="min-w-0 whitespace-normal break-words font-mono text-xs font-semibold leading-tight text-fg" data-testid="miner-status">
            {stateLabel}
            {mining ? ` · ${formatHashrate(snap.hashrate)}` : ''}
          </div>
        </div>
        <div className="min-w-0 rounded-field border border-borderSubtle bg-surface1 px-2.5 py-1.5">
          <div className="text-[10px] uppercase tracking-wide text-fg3">{fa ? 'هش‌ها' : 'Hashes'}</div>
          <div className="min-w-0 break-words font-mono text-xs font-semibold leading-tight text-fg" data-testid="miner-hashes">
            {snap.hashes.toLocaleString('en-US')}
          </div>
        </div>
        <div className="min-w-0 rounded-field border border-borderSubtle bg-surface1 px-2.5 py-1.5">
          <div className="text-[10px] uppercase tracking-wide text-fg3">{fa ? 'بلاک‌ها' : 'Blocks'}</div>
          <div className="min-w-0 break-words font-mono text-xs font-semibold leading-tight text-fg" data-testid="miner-blocks">
            {snap.blocksAccepted.toLocaleString('en-US')}
          </div>
        </div>
      </div>

      {snap.pauseReason ? (
        <div
          data-testid="miner-pause-reason"
          className="mt-2 rounded-field border border-warning/40 bg-warning/10 px-2.5 py-1.5 text-[11px] leading-5 text-warning"
        >
          {pauseReasonLabel(snap.pauseReason, lang)}
        </div>
      ) : null}

      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] leading-4 text-fg3">
        <span data-testid="miner-tab-warning">
          {fa
            ? '⚠ تب را نبندید؛ با پنهان‌شدن تب خودکار توقف می‌کند.'
            : '⚠ Keep the tab open; mining auto-pauses when the tab becomes hidden.'}
        </span>
        <span data-testid="miner-cpu-note">
          {fa
            ? 'CPU این کار CPU شماست، نه سقف ۱۰ms مربوط به Cloudflare Worker.'
            : 'This uses your own CPU — unrelated to the 10 ms Cloudflare Worker CPU cap.'}
        </span>
        <span className="font-mono">preset: {snap.preset}</span>
        {snap.workers > 0 ? <span className="font-mono">workers: {snap.workers}</span> : null}
      </div>
    </div>
  );
}
