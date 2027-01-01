/**
 * Explorer — Cloud-LEC live sections (Jack #563 contract):
 *   NodeStatusCard  (/v1/status + /health + X-LEC-* diagnostics, archive halt banner)
 *   PowPanel        (/v1/pow — LWMA window, expected target, last solve dt, null-gap chart)
 *   PeersPanel      (/v1/peers — signed PeerCards, genesis/pvk pin mismatch ⇒ locked)
 *   BundleInspector (/v1/bundles/:height — LECB1 header + archive receipt, Redacted (Shielded))
 *
 * Every panel is fail-closed: unreachable ⇒ EmptyFailClosedState with the real E-code,
 * unknown ⇒ “—”, never an invented number.
 */
import type { ReactNode } from 'react';
import {
  archiveHaltReason,
  evaluatePeerCard,
  inspectBundleHex,
  shieldedLecPoolTotal,
  type BundleInspection,
  type CloudBundleAnyResponse,
  type CloudBundleResponse,
  type CloudBundleUnavailableResponse,
  type CloudHealthResponse,
  type CloudPeerCard,
  type CloudPeersResponse,
  type CloudPowResponse,
  type CloudPowWindowEntry,
  type CloudStatusResponse,
  type Lang,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
  type ValuePools,
} from '@lec/core';
import {
  Banner,
  ErrorCard,
  Field,
  SectionCard,
  cx,
  formatLem,
  inputClass,
} from '@lec/core';
import {
  CopyHash,
  EmptyFailClosedState,
  Icon,
  LoadBadge,
  StatTile,
  StatusCard,
  StatusPill,
  sanitizeLabel,
  type LoadBadgeInfo,
} from '@lec/ui';

// ---------------------------------------------------------------------------------------------
// CPU benchmark disclosure (Phase 2 measured p50 — bench/cpu-results.json, NOT live data)
// ---------------------------------------------------------------------------------------------

export const VERIFIER_BENCH_NOTE =
  'Measured Groth16 verifier latency (bench/cpu-results.json, 2026-12-30, warm p50): [2] 4.37 ms p50 · [8] 7.43 ms p50 · [2,2] 8.90 ms p50';

// ---------------------------------------------------------------------------------------------
// NodeStatusCard — /v1/status (+ /health pins)
// ---------------------------------------------------------------------------------------------

function UnknownDash({ badge = 'E-0404' }: { badge?: string }) {
  return (
    <span className="inline-flex items-baseline gap-1.5 text-fg3">
      <bdi dir="ltr" className="font-mono text-sm tabular-nums">
        —
      </bdi>
      <span className="rounded-chip border border-warning/40 bg-warning/10 px-1.5 py-0.5 font-mono text-[10px] text-warning">
        {badge}
      </span>
    </span>
  );
}

/** Legitimately-empty value (e.g. `shielded_last_height: null` while the pool is empty) —
 * a plain `—` with NO error chip. `UnknownDash` stays only for missing/failed fields. */
function PlainDash() {
  return (
    <bdi dir="ltr" className="font-mono text-sm tabular-nums text-fg3">
      —
    </bdi>
  );
}

function Mono({ children }: { children: ReactNode }) {
  return (
    <bdi dir="ltr" className="font-mono text-sm font-semibold tabular-nums text-fg">
      {children}
    </bdi>
  );
}

/** Format a `lem` count (`string | number`) as a LEC decimal string; null when missing/malformed. */
function lecFromLem(v: string | number | null | undefined): string | null {
  if (v === null || v === undefined) return null;
  try {
    const b =
      typeof v === 'number'
        ? Number.isFinite(v) && Number.isInteger(v) && v >= 0
          ? BigInt(v)
          : null
        : /^\d+$/.test(v)
          ? BigInt(v)
          : null;
    if (b === null) return null;
    return formatLem(b);
  } catch {
    return null;
  }
}

export function isPinMismatch(status: CloudStatusResponse | null, health: CloudHealthResponse | null): boolean {
  if (!status || !health) return false;
  if (status.genesis_hash && health.genesis_hash && status.genesis_hash.toLowerCase() !== health.genesis_hash.toLowerCase()) {
    return true;
  }
  if (status.pvk_sha256 && health.pvk_sha256 && status.pvk_sha256.toLowerCase() !== health.pvk_sha256.toLowerCase()) {
    return true;
  }
  return false;
}

export function NodeStatusCard({
  status,
  health,
  shieldedStatus = null,
  errorCode,
  load,
  lang = 'en',
  onRetry,
  onOpenGuide,
}: {
  status: CloudStatusResponse | null;
  health: CloudHealthResponse | null;
  /** Phase 14F (F-EX-1) — the 4 Shielded-Only cutover fields live on `/v1/shielded/status`,
   * not `/v1/status`. Fed from the already-fetched shieldedStatus (null while loading). */
  shieldedStatus?: ShieldedStatusResponse | null;
  errorCode: string | null;
  load: LoadBadgeInfo | null;
  lang?: Lang;
  onRetry?: () => void;
  onOpenGuide?: () => void;
}) {
  const halted = Boolean(status && (status.archive_halted === true || (status.sync?.halted === true && (() => {
    const r = String(status.sync?.halt_reason ?? '');
    return r === '' || /archive|conflict|prun/i.test(r);
  })())));
  const limit = load?.level === 'limit' || load?.level === 'shed';
  const degraded = status?.degraded === true;
  const tone = errorCode && !status ? 'danger' : halted ? 'danger' : degraded ? 'warn' : limit ? 'warn' : status ? 'ok' : 'neutral';
  const mismatch = isPinMismatch(status, health);
  const haltReason = archiveHaltReason(status);
  const sync = status?.sync;
  // Breaker-open diagnostics have no DO-only fields: `—` means "degraded/unavailable",
  // never a 404 E-0404 "not found".
  const dash = <UnknownDash badge={degraded ? 'degraded' : undefined} />;
  // Phase 14F (F-EX-1) — the Shielded-Only LEC tiles read the 4 cutover fields from
  // `/v1/shielded/status` (already fetched). A legacy/fixture node that echoes them on
  // `/v1/status` is still honoured as a fallback; while loading, a plain `—` is shown
  // (NEVER a false `E-0404` chip).
  const shielded = shieldedStatus ?? status;
  return (
    <StatusCard
      title={lang === 'fa' ? 'وضعیت نود Cloud-LEC (/v1/status)' : 'Cloud-LEC node status (/v1/status)'}
      subtitle={
        lang === 'fa'
          ? 'سلامت شبکه، سهمیه (X-LEC-Quota) و وضعیت آرشیو — از مسیر محافظت‌شدهٔ فعلی'
          : 'Chain health, X-LEC-Quota and archive state — over the current protected route'
      }
      tone={tone}
      icon="server"
      testId="node-status-card"
      actions={
        <>
          <LoadBadge info={load} lang={lang} compact testId="node-load-badge" />
          {status ? (
            <StatusPill tone={tone === 'ok' ? 'ok' : tone === 'danger' ? 'danger' : tone === 'warn' ? 'warn' : 'neutral'} dot testId="node-status-pill">
              {sync?.syncing ? 'sync' : halted ? 'HALTED' : degraded ? 'degraded' : status.ok ? 'ok' : 'degraded'}
            </StatusPill>
          ) : null}
        </>
      }
    >
      {errorCode && !status ? (
        <EmptyFailClosedState
          code={errorCode}
          lang={lang}
          onRetry={onRetry}
          testId="node-status-fail-closed"
          description={
            lang === 'fa'
              ? 'این ایندکسر/نود /v1/status را ارائه نمی‌دهد یا در دسترس نیست. هیچ داده‌ای ساخته نشد.'
              : 'This indexer/node does not serve /v1/status or is unreachable. Nothing was invented.'
          }
        />
      ) : (
        <>
          {halted ? (
            <div data-testid="archive-halted-banner" className="mb-3">
              <Banner tone="danger">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-chip bg-danger px-1.5 py-0.5 font-mono text-[10px] font-bold text-canvas">
                    ARCHIVE_CONFLICT
                  </span>
                  <span className="font-semibold text-fg">
                    {lang === 'fa' ? 'ARCHIVE_CONFLICT — هرس (Pruning) متوقف شد' : 'ARCHIVE_CONFLICT — Pruning Halted'}
                  </span>
                </div>
                <p className="mt-1">
                  {lang === 'fa'
                    ? 'آرشیو با یک تضاد digest متوقف شده است؛ هیچ‌چیز سبز نمایش داده نمی‌شود تا اپراتور حلش کند.'
                    : 'The archive halted on a digest conflict; nothing is shown as healthy until the operator resolves it.'}
                  {haltReason ? (
                    <>
                      {' '}
                      <bdi dir="ltr" className="font-mono text-[11px] text-danger">
                        {sanitizeLabel(haltReason, 160)}
                      </bdi>
                    </>
                  ) : null}
                </p>
                {onOpenGuide ? (
                  <button
                    type="button"
                    onClick={onOpenGuide}
                    data-testid="archive-operator-guide"
                    className="mt-1.5 inline-flex min-h-[32px] items-center gap-1 rounded-field border border-danger/50 px-2 text-[11px] font-semibold text-danger hover:bg-danger/10"
                  >
                    <Icon name="book" size={14} />
                    {lang === 'fa' ? 'راهنمای اپراتور (BYOC-DEPLOY §8)' : 'Operator guide (BYOC-DEPLOY §8)'}
                  </button>
                ) : null}
              </Banner>
            </div>
          ) : null}

          {mismatch ? (
            <div data-testid="pin-mismatch" className="mb-3">
              <Banner tone="danger">
                {lang === 'fa'
                  ? 'تطابق پین: genesis_hash یا pvk_sha256 بین /v1/status و /health یکی نیست — نود را قابل‌اعتماد ندان.'
                  : 'Pin mismatch: genesis_hash or pvk_sha256 differs between /v1/status and /health — do not trust this node.'}
              </Banner>
            </div>
          ) : null}

          {typeof status?.finality_model === 'string' && status.finality_model ? (
            <div
              className="mb-3 flex flex-wrap items-center gap-2 rounded-field border border-warning/50 bg-warning/10 px-2.5 py-1.5 text-[11px] text-fg2"
              data-testid="node-finality-model"
            >
              <span className="rounded-chip bg-warning/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">finality_model</span>
              <bdi dir="ltr" className="font-mono text-fg">
                {sanitizeLabel(status.finality_model, 96)}
              </bdi>
              {typeof status.finality_quorum === 'string' && status.finality_quorum ? (
                <span>
                  quorum{' '}
                  <bdi dir="ltr" className="font-mono">
                    {sanitizeLabel(status.finality_quorum, 16)}
                  </bdi>
                </span>
              ) : null}
              {typeof status.validator_count === 'number' ? (
                <span>
                  validators{' '}
                  <bdi dir="ltr" className="font-mono">
                    {status.validator_count}
                  </bdi>
                </span>
              ) : null}
            </div>
          ) : null}

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
            <StatTile testId="node-height" label="height" value={typeof status?.height === 'number' ? <Mono>{status.height}</Mono> : dash} />
            <StatTile
              testId="node-finalized"
              label="finalized_height"
              value={typeof status?.finalized_height === 'number' ? <Mono>{status.finalized_height}</Mono> : dash}
            />
            <StatTile testId="node-epoch" label="epoch" value={typeof status?.epoch === 'number' ? <Mono>{status.epoch}</Mono> : dash} />
            <StatTile
              testId="node-qc-phase"
              label="qc_phase"
              value={typeof status?.qc_phase === 'string' && status.qc_phase ? <Mono>{sanitizeLabel(status.qc_phase, 24)}</Mono> : dash}
            />
            <StatTile testId="node-peers" label="peers" value={typeof status?.peers === 'number' ? <Mono>{status.peers}</Mono> : dash} />
            <StatTile
              testId="node-storage"
              label="storage_backend"
              value={typeof status?.storage_backend === 'string' && status.storage_backend ? <Mono>{sanitizeLabel(status.storage_backend, 24)}</Mono> : dash}
            />
            <StatTile
              testId="node-circuit"
              label="circuit_version"
              value={typeof status?.circuit_version === 'number' ? <Mono>v{status.circuit_version}</Mono> : dash}
            />
            <StatTile
              testId="node-sync"
              label="sync"
              value={
                sync
                  ? <Mono>{sync.halted ? 'halted' : sync.syncing ? 'syncing' : 'idle'}</Mono>
                  : dash
              }
            />
          </div>

          <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5" data-testid="node-shielded-only">
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <span className="rounded-chip border border-success/60 bg-success/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-success">
                Shielded-Only LEC
              </span>
              <span className="text-[11px] text-fg3">
                {lang === 'fa'
                  ? 'یک سکهٔ خصوصی LEC — هیچ موجودی یا نشانی شفافی روی زنجیره نیست'
                  : 'one private LEC coin — no transparent balance or address exists on chain'}
              </span>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
              <StatTile
                testId="node-masp-v3-enabled"
                label="masp_v3_enabled"
                value={
                  typeof shielded?.masp_v3_enabled === 'boolean' ? (
                    <Mono>{shielded.masp_v3_enabled ? 'true' : 'false'}</Mono>
                  ) : (
                    <PlainDash />
                  )
                }
              />
              <StatTile
                testId="node-shielded-only-active"
                label="shielded_only_active"
                value={
                  typeof shielded?.shielded_only_active === 'boolean' ? (
                    <Mono>{shielded.shielded_only_active ? 'active' : 'pre-cutover'}</Mono>
                  ) : (
                    <PlainDash />
                  )
                }
              />
              <StatTile
                testId="node-shielded-only-height"
                label="shielded_only_height"
                value={
                  typeof shielded?.shielded_only_height === 'number' ? (
                    shielded.shielded_only_height > 0 ? (
                      <Mono>{shielded.shielded_only_height}</Mono>
                    ) : (
                      <Mono>pre-cutover</Mono>
                    )
                  ) : (
                    <PlainDash />
                  )
                }
              />
              <StatTile
                testId="node-shielded-pool-supply"
                label={status?.total_shielded_lec_lem !== undefined ? 'total_shielded_lec_lem' : 'shielded_pool_supply_lem'}
                hint={
                  status?.total_shielded_lec_lem !== undefined
                    ? lang === 'fa'
                      ? 'کل استخر خصوصی LEC شامل MASP v3 (مقدار قدیمی فقط v1/v2 بود)'
                      : 'MASP-inclusive total shielded LEC pool (the legacy field was v1/v2 only)'
                    : undefined
                }
                value={
                  lecFromLem(shieldedLecPoolTotal(status)) !== null ? (
                    <Mono>{lecFromLem(shieldedLecPoolTotal(status))} LEC</Mono>
                  ) : (
                    dash
                  )
                }
              />
              <StatTile
                testId="node-shielded-leaf-count"
                label="shielded_leaf_count"
                value={typeof status?.shielded_leaf_count === 'number' ? <Mono>{status.shielded_leaf_count}</Mono> : dash}
              />
              <StatTile
                testId="node-burned-public-supply"
                label="burned_public_supply_lem"
                hint={
                  lang === 'fa'
                    ? 'عرضهٔ عمومی سوخته در کات‌اور (تاریخی — هرگز به استخر خصوصی منتقل نشد)'
                    : 'historical pre-cutover burned supply (never swept into the private pool)'
                }
                value={
                  lecFromLem(shielded?.burned_public_supply_lem) !== null ? (
                    <Mono>{lecFromLem(shielded?.burned_public_supply_lem)} LEC</Mono>
                  ) : (
                    <PlainDash />
                  )
                }
              />
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">genesis_hash</div>
              {status?.genesis_hash ? (
                <CopyHash value={status.genesis_hash} lang={lang} truncate={{ head: 12, tail: 8 }} testId="node-genesis" buttonTestId="node-genesis-copy" />
              ) : dash}
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">pvk_sha256</div>
              {status?.pvk_sha256 ? (
                <CopyHash value={status.pvk_sha256} lang={lang} truncate={{ head: 12, tail: 8 }} testId="node-pvk" buttonTestId="node-pvk-copy" />
              ) : dash}
            </div>
          </div>

          {status?.quota ? (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-fg3" data-testid="node-quota">
              <span className="font-semibold text-fg2">{lang === 'fa' ? 'سهمیهٔ روز' : 'Daily quota'}</span>
              {typeof status.quota.read === 'number' ? <span>read {status.quota.read}%</span> : null}
              {typeof status.quota.write === 'number' ? <span>write {status.quota.write}%</span> : null}
              {typeof status.quota.req === 'number' ? <span>req {status.quota.req}%</span> : null}
              <span className="text-fg3">· ok &lt; 65% · warn ≥ 65% · limit ≥ 85%</span>
            </div>
          ) : null}

          {health ? (
            <p className="mt-2 text-[11px] text-fg3" data-testid="node-health-line">
              /health ok · pq_capability:{' '}
              <bdi dir="ltr" className="font-mono">
                {health.pq_capability?.supported === true ? 'supported' : health.pq_capability?.supported === false ? 'missing' : '—'}
              </bdi>{' '}
              · ts <bdi dir="ltr" className="font-mono">{health.ts ?? '—'}</bdi>
            </p>
          ) : null}

          <p className="mt-3 rounded-field border border-borderSubtle bg-canvas px-2 py-1.5 text-[11px] leading-5 text-fg3" data-testid="cpu-bench-note">
            {VERIFIER_BENCH_NOTE}
          </p>
        </>
      )}
    </StatusCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Phase 8B Wave 5 — Shielded pool panel (/v1/shielded/status + /v1/shielded/params)
// ---------------------------------------------------------------------------------------------

export const SHIELDED_SETUP_LABEL_FALLBACK = 'single-party testnet setup (NOT mainnet MPC ceremony)';

export function ShieldedPanel({
  status,
  statusError,
  params,
  paramsError,
  lang = 'en',
  onRetry,
}: {
  status: ShieldedStatusResponse | null;
  statusError: string | null;
  params: ShieldedParamsResponse | null;
  paramsError: string | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const fa = lang === 'fa';
  const setupLabel =
    typeof params?.shielded_setup_label === 'string' && params.shielded_setup_label.trim()
      ? params.shielded_setup_label.trim()
      : SHIELDED_SETUP_LABEL_FALLBACK;
  const dash = <UnknownDash />;
  const noteRoot =
    typeof status?.shielded_note_root === 'string' && /^[0-9a-fA-F]{64}$/.test(status.shielded_note_root)
      ? status.shielded_note_root
      : null;
  // Phase 8B Wave 7C-4 — live shielded-faucet supply formatted in LEC (never invented).
  // Phase 16D — prefer the MASP-inclusive `total_shielded_lec_lem` when reported.
  const supplyLemText = (() => {
    const raw = shieldedLecPoolTotal(status);
    if (typeof raw !== 'string' || !/^\d+$/.test(raw)) return null;
    try {
      return `${formatLem(BigInt(raw))} LEC`;
    } catch {
      return null;
    }
  })();
  // Phase 9 Wave 2B — Total Shielded In (t→z) formatted in LEC (real table sum).
  const totalInLemText = (() => {
    const raw = status?.total_shielded_in_lem;
    if (typeof raw !== 'string' || !/^\d+$/.test(raw)) return null;
    try {
      return `${formatLem(BigInt(raw))} LEC`;
    } catch {
      return null;
    }
  })();
  return (
    <SectionCard
      title={fa ? 'استخر محرمانه BN254 Groth16 (/v1/shielded/status)' : 'Shielded pool — BN254 Groth16 (/v1/shielded/status)'}
      subtitle={
        fa
          ? 'وضعیت زندهٔ درخت یادداشت BN254 (عمق ۳۲)، نوليفایرها، تراکنش‌ها و بلاک‌های محرمانهٔ MASP v3'
          : 'Live BN254 Poseidon1 note tree (depth 32), nullifiers, MASP v3 shielded txs and LECS3/LECM3 blocks'
      }
      testId="shielded-panel"
      actions={
        <>
          <span
            data-testid="shielded-setup-badge"
            title={
              fa
                ? 'کلیدهای پین‌شده از تنظیم تست‌نت تک‌نفره‌اند — تشریفات MPC مین‌نت نیست'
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
          <StatusPill tone={status ? 'ok' : statusError ? 'warn' : 'neutral'} dot testId="shielded-status-pill">
            {status ? (fa ? 'زنده' : 'live') : statusError ? (fa ? 'ناموجود' : 'unavailable') : fa ? 'در حال خواندن' : 'loading'}
          </StatusPill>
        </>
      }
    >
      {statusError && !status ? (
        <EmptyFailClosedState
          code={statusError}
          lang={lang}
          onRetry={onRetry}
          testId="shielded-fail-closed"
          description={
            fa
              ? 'این نود /v1/shielded/status را ارائه نمی‌دهد یا در دسترس نیست — هیچ عددی ساخته نشد.'
              : 'This node does not serve /v1/shielded/status or is unreachable — nothing was invented.'
          }
        />
      ) : !status ? (
        <p className="text-xs text-fg3">{fa ? 'در حال خواندن…' : 'Loading…'}</p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
            <StatTile
              testId="shielded-tree-size"
              label="shielded_note_tree_size"
              value={typeof status.shielded_note_tree_size === 'number' ? <Mono>{status.shielded_note_tree_size}</Mono> : dash}
            />
            <StatTile
              testId="shielded-nullifier-count"
              label="shielded_nullifier_count"
              value={typeof status.shielded_nullifier_count === 'number' ? <Mono>{status.shielded_nullifier_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-tx-count"
              label="shielded_tx_count"
              value={typeof status.shielded_tx_count === 'number' ? <Mono>{status.shielded_tx_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-block-count"
              label="shielded_block_count"
              value={typeof status.shielded_block_count === 'number' ? <Mono>{status.shielded_block_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-pending-count"
              label="shielded_pending_count"
              value={typeof status.shielded_pending_count === 'number' ? <Mono>{status.shielded_pending_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-pending-includable"
              label="shielded_pending_includable"
              value={typeof status.shielded_pending_includable === 'number' ? <Mono>{status.shielded_pending_includable}</Mono> : dash}
            />
            <StatTile
              testId="shielded-valid-anchor-count"
              label="shielded_valid_anchor_count"
              value={typeof status.shielded_valid_anchor_count === 'number' ? <Mono>{status.shielded_valid_anchor_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-circuit-version"
              label="shielded_circuit_version"
              value={typeof status.shielded_circuit_version === 'number' ? <Mono>v{status.shielded_circuit_version}</Mono> : dash}
            />
            <StatTile
              testId="shielded-domain-id"
              label="shielded_domain_id"
              value={typeof status.shielded_domain_id === 'number' ? <Mono>{status.shielded_domain_id}</Mono> : dash}
            />
            <StatTile
              testId="shielded-last-height"
              label="shielded_last_height"
              value={
                typeof status.shielded_last_height === 'number' ? (
                  <Mono>{status.shielded_last_height}</Mono>
                ) : status.shielded_last_height === null ? (
                  // Valid empty shielded pool: `null` is a real answer, not a fetch failure.
                  <PlainDash />
                ) : (
                  dash
                )
              }
            />
            <StatTile
              testId="shielded-pool-supply"
              label={status.total_shielded_lec_lem !== undefined ? 'total_shielded_lec_lem' : 'shielded_pool_supply_lem'}
              hint={
                status.total_shielded_lec_lem !== undefined
                  ? fa
                    ? 'کل استخر خصوصی LEC شامل MASP v3'
                    : 'MASP-inclusive total shielded LEC pool'
                  : undefined
              }
              value={supplyLemText !== null ? <Mono>{supplyLemText}</Mono> : dash}
            />
            <StatTile
              testId="shielded-mint-count"
              label="shielded_mint_count"
              value={typeof status.shielded_mint_count === 'number' ? <Mono>{status.shielded_mint_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-pending-mint-count"
              label="shielded_pending_mint_count"
              value={
                typeof status.shielded_pending_mint_count === 'number' ? <Mono>{status.shielded_pending_mint_count}</Mono> : dash
              }
            />
            <StatTile
              testId="shielded-leaf-count"
              label="shielded_leaf_count"
              value={typeof status.shielded_leaf_count === 'number' ? <Mono>{status.shielded_leaf_count}</Mono> : dash}
            />
            <StatTile
              testId="shielded-total-in"
              label="shielded_pool_supply_lem"
              value={totalInLemText !== null ? <Mono>{totalInLemText}</Mono> : <PlainDash />}
            />
            <StatTile
              testId="shielded-masp-v3-enabled"
              label="masp_v3_enabled"
              value={
                typeof status.masp_v3_enabled === 'boolean' ? <Mono>{status.masp_v3_enabled ? 'true' : 'false'}</Mono> : <PlainDash />
              }
            />
            <StatTile
              testId="shielded-only-active"
              label="shielded_only_active"
              value={
                typeof status.shielded_only_active === 'boolean' ? (
                  <Mono>{status.shielded_only_active ? 'active' : 'pre-cutover'}</Mono>
                ) : (
                  <PlainDash />
                )
              }
            />
            <StatTile
              testId="shielded-masp-tx-count"
              label="masp_tx_count"
              value={typeof status.masp_tx_count === 'number' ? <Mono>{status.masp_tx_count}</Mono> : <PlainDash />}
            />
            <StatTile
              testId="shielded-masp-asset-count"
              label="masp_asset_count"
              value={typeof status.masp_asset_count === 'number' ? <Mono>{status.masp_asset_count}</Mono> : <PlainDash />}
            />
            <StatTile
              testId="shielded-burned-public-supply"
              label="burned_public_supply_lem"
              value={lecFromLem(status.burned_public_supply_lem) !== null ? <Mono>{lecFromLem(status.burned_public_supply_lem)} LEC</Mono> : <PlainDash />}
            />
          </div>
          <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2.5 text-[11px]">
            <div className="text-fg3">shielded_note_root</div>
            {noteRoot ? (
              <CopyHash
                value={noteRoot}
                lang={lang}
                truncate={{ head: 12, tail: 8 }}
                testId="shielded-note-root"
                buttonTestId="shielded-note-root-copy"
              />
            ) : (
              dash
            )}
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2" data-testid="shielded-params">
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">vk2_shielded_sha256</div>
              {typeof params?.vk2_shielded_sha256 === 'string' ? (
                <CopyHash value={params.vk2_shielded_sha256} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-vk2" buttonTestId="shielded-vk2-copy" />
              ) : paramsError && !params ? (
                <span className="text-danger" data-testid="shielded-params-error">
                  {paramsError}
                </span>
              ) : (
                dash
              )}
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">vk8_shielded_sha256</div>
              {typeof params?.vk8_shielded_sha256 === 'string' ? (
                <CopyHash value={params.vk8_shielded_sha256} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-vk8" buttonTestId="shielded-vk8-copy" />
              ) : (
                dash
              )}
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">shielded_wire_magic / version / kinds</div>
              <bdi dir="ltr" className="font-mono text-fg2">
                {typeof params?.shielded_wire_magic === 'string' ? params.shielded_wire_magic : '—'} · v
                {typeof params?.shielded_wire_version === 'number' ? params.shielded_wire_version : '—'} ·{' '}
                {Array.isArray(params?.shielded_bundle_kinds) ? params.shielded_bundle_kinds.join(',') : '—'}
              </bdi>
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">empty_root_bn254</div>
              {typeof params?.empty_root_bn254 === 'string' ? (
                <CopyHash value={params.empty_root_bn254} lang={lang} truncate={{ head: 12, tail: 8 }} testId="shielded-empty-root" buttonTestId="shielded-empty-root-copy" />
              ) : (
                dash
              )}
            </div>
          </div>
          <Banner tone="info" className="mt-3">
            <span data-testid="shielded-explorer-note">
              {fa
                ? 'زنجیرهٔ Shielded-Only است و وریفایر واقعی BN254 Groth16 (MASP v3 با ۳۶٬۸۶۷ محدودیت) روی زنجیره فعال است (vk2_v3/vk_mint_v3 پین‌شده، تنظیم تست‌نت تک‌نفره — تشریفات MPC مین‌نت نیست). اثبات‌ها در مرورگر ساخته نمی‌شوند؛ هر LECS3/LECM3/LECMA1 ارسالی روی لبه با گیت v3 تأیید می‌شود.'
                : 'This is the Shielded-Only chain with the real BN254 Groth16 verifier (MASP v3, 36,867 constraints) live on-chain (pinned vk2_v3/vk_mint_v3, single-party testnet setup — NOT a mainnet MPC ceremony). Proofs are not generated in this browser; every submitted LECS3/LECM3/LECMA1 is re-verified at the edge through the v3 gate.'}
            </span>
          </Banner>
        </>
      )}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// Phase 9 Wave 2B — `Shielded Pool Turnstile` card (/v1/shielded/status + /v1/value-pools)
// Honest directional counters derived ONLY from real tracked tables (never the schedule
// projection). Green `OK · conserved` iff `turnstile_ok === true`; red `TURNSTILE VIOLATION`
// alert when `turnstile_violation === true` (pool < 0) or `turnstile_ok === false`.
// ---------------------------------------------------------------------------------------------

function parseLemSigned(v: string | number | null | undefined): bigint | null {
  if (typeof v === 'string' && /^-?\d+$/.test(v)) {
    try {
      return BigInt(v);
    } catch {
      return null;
    }
  }
  if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v);
  return null;
}

export function TurnstileCard({
  status,
  pools,
  errorCode = null,
  lang = 'en',
  onRetry,
}: {
  status: ShieldedStatusResponse | null;
  pools: ValuePools | null;
  errorCode?: string | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const fa = lang === 'fa';
  const pick = <T,>(a: T | undefined, b: T | undefined): T | undefined => (a !== undefined ? a : b);
  const totalIn = pick(status?.total_shielded_in_lem, pools?.total_shielded_in_lem);
  const faucetMinted = pick(status?.shielded_faucet_minted_lem, pools?.shielded_faucet_minted_lem);
  const totalOut = pick(status?.total_unshielded_out_lem, pools?.total_unshielded_out_lem);
  // Phase 16D — keep the legacy v1/v2 balance for the negative-conservation check, and
  // display the MASP-inclusive `total_shielded_lec_lem` when the node reports it.
  const legacyPoolBalance = pick(status?.shielded_pool_supply_lem, pools?.shielded_pool_supply_lem);
  const poolBalance = pick(status?.total_shielded_lec_lem, pools?.total_shielded_lec_lem) ?? legacyPoolBalance;
  const shieldCount = pick(status?.public_to_shielded_count, pools?.public_to_shielded_count) ?? pick(status?.shield_tx_count, pools?.shield_tx_count);
  const turnstileOk = pick(status?.turnstile_ok, pools?.turnstile_ok);
  const violationFlag = pick(status?.turnstile_violation, pools?.turnstile_violation);
  const rootV1 = pick(status?.turnstile_root_v1, pools?.turnstile_root_v1);
  const loaded = status !== null || pools !== null;

  const poolBig = parseLemSigned(legacyPoolBalance);
  const poolNegative = poolBig !== null && poolBig < 0n;
  const isViolation = violationFlag === true || poolNegative || turnstileOk === false;
  const isOk = !isViolation && turnstileOk === true;

  const lecValue = (v: string | number | undefined): string | null => {
    const b = parseLemSigned(v);
    if (b === null) return null;
    return `${b.toString().startsWith('-') ? '-' : ''}${formatLem(b < 0n ? -b : b)}`;
  };
  const tileValue = (v: string | number | undefined) => {
    const text = lecValue(v);
    return text !== null ? <Mono>{text} LEC</Mono> : <UnknownDash />;
  };

  return (
    <SectionCard
      title={fa ? 'Shielded Pool Turnstile — گردش ارزش استخر محرمانه' : 'Shielded Pool Turnstile'}
      subtitle={
        fa
          ? 'شمارنده‌های جهت‌دار واقعی از جدول‌های زنجیره (t→z / z→t) و تراز بقای ارزش — نه پیش‌بینی زمان‌بندی'
          : 'Real directional counters from on-chain tables (t→z / z→t) and value conservation — never the schedule projection'
      }
      testId="turnstile-panel"
      actions={
        <StatusPill tone={isOk ? 'ok' : isViolation ? 'danger' : 'neutral'} dot testId="turnstile-status">
          {isOk ? (fa ? 'OK · محفوظ' : 'OK · conserved') : isViolation ? 'TURNSTILE VIOLATION' : loaded ? (fa ? 'نامعلوم' : 'unknown') : fa ? 'در حال خواندن' : 'loading'}
        </StatusPill>
      }
    >
      {!loaded ? (
        <EmptyFailClosedState
          code={errorCode ?? 'E-0404'}
          lang={lang}
          onRetry={onRetry}
          testId="turnstile-fail-closed"
          description={
            fa
              ? 'وضعیت استخر محرمانه یا value-pools در دسترس نیست — هیچ عددی ساخته نشد.'
              : 'Shielded status / value-pools are unavailable — nothing was invented.'
          }
        />
      ) : (
        <>
          {isViolation ? (
            <div
              role="alert"
              data-testid="turnstile-violation"
              className="mb-3 rounded-card border border-danger/60 bg-danger/10 p-3 text-xs font-semibold leading-5 text-danger"
            >
              TURNSTILE VIOLATION — {fa
                ? 'موجودی استخر محرمانه منفی است یا ارزش کل محفوظ نمانده. به این زنجیره اعتماد نکن.'
                : 'the shielded pool balance is negative or the tracked value is not conserved. Do not trust this chain.'}
            </div>
          ) : null}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3" data-testid="turnstile-values">
            <StatTile testId="turnstile-in" label={fa ? 'کل ورودی Shield (t→z)' : 'Total Shielded In (t→z)'} value={tileValue(totalIn)} />
            <StatTile testId="turnstile-faucet-minted" label={fa ? 'Mint فاست محرمانه' : 'Faucet Shielded Minted'} value={tileValue(faucetMinted)} />
            <StatTile testId="turnstile-out" label={fa ? 'کل خروجی Unshield (z→t)' : 'Total Unshielded Out (z→t)'} value={tileValue(totalOut)} />
            <StatTile testId="turnstile-balance" label={fa ? 'موجودی فعلی استخر (in − out)' : 'Current Pool Balance (in − out)'} value={tileValue(poolBalance)} />
            <StatTile
              testId="turnstile-shield-count"
              label={fa ? 'تراکنش‌های پابلیک → پرایوت' : 'Public → Shielded Txs'}
              value={typeof shieldCount === 'number' ? <Mono>{shieldCount}</Mono> : <UnknownDash />}
            />
            <StatTile
              testId="turnstile-ok-flag"
              label="turnstile_ok"
              value={typeof turnstileOk === 'boolean' ? <Mono>{turnstileOk ? 'true' : 'false'}</Mono> : <UnknownDash />}
            />
          </div>
          <p className="mt-2 text-[11px] leading-5 text-fg3" data-testid="turnstile-formula">
            {fa
              ? 'تراز v1/v2: Faucet Shielded Minted + Total Shielded In − Total Unshielded Out = Current Pool Balance؛ با فعال بودن MASP v3 موجودی نمایش‌داده‌شده total_shielded_lec_lem (شامل استخر MASP) است.'
              : 'v1/v2 balance: Faucet Shielded Minted + Total Shielded In − Total Unshielded Out = Current Pool Balance; with MASP v3 the displayed balance is total_shielded_lec_lem (includes the MASP pool).'}
          </p>
          {typeof rootV1 === 'string' && /^[0-9a-fA-F]{64}$/.test(rootV1) ? (
            <div className="mt-2 rounded-field border border-borderSubtle bg-canvas p-2 text-[11px]">
              <div className="text-fg3">turnstile_root_v1</div>
              <CopyHash
                value={rootV1}
                lang={lang}
                truncate={{ head: 12, tail: 8 }}
                testId="turnstile-root-v1"
                buttonTestId="turnstile-root-v1-copy"
              />
            </div>
          ) : null}
        </>
      )}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// PowPanel — /v1/pow
// ---------------------------------------------------------------------------------------------

export interface PowSeriesPoint {
  height: number;
  /** seconds since previous block, or null when a gap exists (never 0-faked) */
  dtSec: number | null;
  timestamp: number;
}

/** Build the block-interval series from the LWMA window; gaps stay `null` (no interpolation). */
export function buildPowSeries(window: CloudPowWindowEntry[] | undefined): PowSeriesPoint[] {
  const w = (window ?? []).filter((e) => e && Number.isFinite(e.height) && Number.isFinite(e.timestamp));
  const sorted = [...w].sort((a, b) => a.height - b.height);
  const out: PowSeriesPoint[] = [];
  for (let i = 0; i < sorted.length; i++) {
    const cur = sorted[i]!;
    const prev = i > 0 ? sorted[i - 1]! : null;
    if (!prev) {
      out.push({ height: cur.height, dtSec: null, timestamp: cur.timestamp });
      continue;
    }
    if (cur.height !== prev.height + 1) {
      // Missing height → gap (null), then the next point is also null (no fake edge).
      out.push({ height: cur.height, dtSec: null, timestamp: cur.timestamp });
      continue;
    }
    out.push({ height: cur.height, dtSec: cur.timestamp - prev.timestamp, timestamp: cur.timestamp });
  }
  return out;
}

/** Clamp a solve interval to the protocol bounds 1..360 s (LEC-Light-PoW clamp). */
export function clampSolveDt(dtSec: number | null | undefined): number | null {
  if (dtSec === null || dtSec === undefined || !Number.isFinite(dtSec)) return null;
  return Math.min(360, Math.max(1, Math.trunc(dtSec)));
}

export function lastSolveDt(window: CloudPowWindowEntry[] | undefined): number | null {
  const series = buildPowSeries(window);
  for (let i = series.length - 1; i >= 0; i--) {
    const p = series[i]!;
    if (p.dtSec !== null) return clampSolveDt(p.dtSec);
  }
  return null;
}

function PowSparkline({ window }: { window: CloudPowWindowEntry[] | undefined }) {
  const series = buildPowSeries(window).slice(1);
  const pts = series.filter((p) => p.dtSec !== null) as Array<PowSeriesPoint & { dtSec: number }>;
  if (pts.length === 0) {
    return (
      <p className="text-[11px] text-fg3" data-testid="pow-chart-empty">
        No consecutive window samples yet — chart shows nothing rather than a fake line.
      </p>
    );
  }
  const W = 560;
  const H = 96;
  const maxDt = Math.max(60, ...pts.map((p) => clampSolveDt(p.dtSec) ?? 60));
  const stepX = pts.length > 1 ? W / (pts.length - 1) : 0;
  // Break the polyline wherever the raw series has a gap (null).
  const segments: string[] = [];
  let current: string[] = [];
  let prevHeight: number | null = null;
  for (const p of series) {
    if (p.dtSec === null) {
      if (current.length) segments.push(current.join(' '));
      current = [];
      prevHeight = null;
      continue;
    }
    const idx = pts.indexOf(p as PowSeriesPoint & { dtSec: number });
    const x = idx * stepX;
    const dt = clampSolveDt(p.dtSec) ?? 60;
    const y = H - (dt / maxDt) * (H - 8) - 4;
    if (prevHeight !== null && p.height !== prevHeight + 1 && current.length) {
      segments.push(current.join(' '));
      current = [];
    }
    current.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    prevHeight = p.height;
  }
  if (current.length) segments.push(current.join(' '));
  return (
    <svg
      role="img"
      aria-label={`Block solve interval over the last ${series.length} blocks (max ${maxDt}s)`}
      viewBox={`0 0 ${W} ${H}`}
      className="w-full"
      data-testid="pow-chart"
    >
      <line x1="0" y1={H - (60 / maxDt) * (H - 8) - 4} x2={W} y2={H - (60 / maxDt) * (H - 8) - 4} stroke="currentColor" strokeOpacity="0.25" strokeDasharray="4 4" />
      {segments.map((seg, i) => (
        <polyline key={i} points={seg} fill="none" stroke="var(--accent)" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
      ))}
    </svg>
  );
}

export function PowPanel({
  pow,
  errorCode,
  load,
  lang = 'en',
  onRetry,
}: {
  pow: CloudPowResponse | null;
  errorCode: string | null;
  load: LoadBadgeInfo | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const lastDt = lastSolveDt(pow?.window);
  const windowLen = pow?.window?.length ?? 0;
  return (
    <SectionCard
      title={lang === 'fa' ? 'داشبورد PoW / LWMA (/v1/pow)' : 'PoW / LWMA dashboard (/v1/pow)'}
      subtitle={
        lang === 'fa'
          ? 'پنجرهٔ LWMA-1، هدف مورد انتظار بلاک بعدی و فاصلهٔ حل واقعی (clamp: ۱..۳۶۰ ثانیه)'
          : 'LWMA-1 window, expected next target and real solve interval (clamped 1..360 s)'
      }
      testId="pow-panel"
      actions={<LoadBadge info={load} lang={lang} compact testId="pow-load-badge" />}
    >
      {errorCode && !pow ? (
        <div className="space-y-2">
          <ErrorCard code={errorCode} lang={lang} onRetry={onRetry} />
          <EmptyFailClosedState
            code={errorCode}
            lang={lang}
            onRetry={onRetry}
            testId="pow-fail-closed"
            description={
              lang === 'fa'
                ? 'این نقطهٔ پایانی /v1/pow را ارائه نمی‌دهد یا در دسترس نیست — هیچ دادهٔ PoW ساختگی نمایش داده نمی‌شود.'
                : 'This endpoint does not serve /v1/pow or is unreachable — no invented PoW data is shown.'
            }
          />
        </div>
      ) : !pow ? (
        <p className="text-xs text-fg3">{lang === 'fa' ? 'در حال خواندن…' : 'Loading…'}</p>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <StatTile testId="pow-next-height" label="next_height" value={pow.next_height !== undefined ? <Mono>{pow.next_height}</Mono> : <UnknownDash />} />
            <StatTile testId="pow-target-time" label="target block time" value={<Mono>60 s</Mono>} />
            <StatTile
              testId="pow-last-dt"
              label="last_solve_dt"
              value={lastDt !== null ? <Mono>{lastDt} s</Mono> : <UnknownDash />}
              hint={lang === 'fa' ? 'clamp 1..360 s' : 'clamped 1..360 s'}
            />
            <StatTile testId="pow-window-len" label="lwma window" value={<Mono>{windowLen}</Mono>} />
          </div>
          <div className="mt-2 grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">expected_target</div>
              {pow.expected_target ? (
                <CopyHash value={pow.expected_target} lang={lang} truncate={{ head: 18, tail: 10 }} testId="pow-expected-target" buttonTestId="pow-expected-target-copy" />
              ) : (
                <UnknownDash />
              )}
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">tip_target</div>
              {pow.tip_target ? (
                <CopyHash value={pow.tip_target} lang={lang} truncate={{ head: 18, tail: 10 }} testId="pow-tip-target" buttonTestId="pow-tip-target-copy" />
              ) : (
                <UnknownDash />
              )}
            </div>
          </div>
          <div className="mt-3 rounded-field border border-borderSubtle bg-canvas p-2">
            <div className="mb-1 text-[11px] text-fg3">
              {lang === 'fa' ? 'فاصلهٔ حل هر بلاک (ثانیه) — شکاف‌ها null می‌مانند' : 'Solve interval per block (s) — gaps stay null'}
            </div>
            <PowSparkline window={pow.window} />
          </div>
        </>
      )}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// PeersPanel — /v1/peers
// ---------------------------------------------------------------------------------------------

export function PeerCardRow({
  card,
  pins,
  lang = 'en',
}: {
  card: CloudPeerCard;
  pins: { genesisHash?: string | null; pvkSha256?: string | null; nowSec?: number };
  lang?: Lang;
}) {
  const verdict = evaluatePeerCard(card, pins);
  const nodeId = sanitizeLabel(card.node_id, 32);
  const operatorId = sanitizeLabel(card.operator_id, 32);
  return (
    <div
      data-testid="peer-card"
      data-peer-mismatch={verdict.mismatch ? 'true' : 'false'}
      className={cx(
        'rounded-card border p-3 text-xs',
        verdict.selectable ? 'border-borderSubtle bg-surface2/50' : 'border-danger/50 bg-danger/5',
      )}
    >
      <div className="flex flex-wrap items-center gap-2">
        <bdi dir="auto" className="font-mono text-[12px] font-semibold text-fg">
          {nodeId || '—'}
        </bdi>
        <StatusPill tone={verdict.mismatch ? 'danger' : verdict.selectable ? 'ok' : 'warn'} testId={verdict.mismatch ? 'peer-mismatch' : undefined}>
          {verdict.mismatch
            ? lang === 'fa'
              ? 'Mismatch — قفل شد'
              : 'Mismatch — locked'
            : verdict.selectable
              ? lang === 'fa'
                ? 'قابل انتخاب'
                : 'Selectable'
              : lang === 'fa'
                ? 'قابل انتخاب نیست'
                : 'Locked'}
        </StatusPill>
        {card.role ? (
          <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">{sanitizeLabel(card.role, 16)}</span>
        ) : null}
        <span className="ms-auto text-[11px] text-fg3">
          {lang === 'fa' ? 'ارتفاع' : 'height'} <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{card.height}</bdi> / finalized{' '}
          <bdi dir="ltr" className="font-mono tabular-nums text-fg2">{card.finalized_height}</bdi>
        </span>
      </div>
      <div className="mt-1.5 space-y-1 text-[11px] text-fg3">
        <div>
          url:{' '}
          {verdict.urlOk ? (
            <bdi dir="ltr" className="break-all font-mono text-fg2">
              {sanitizeLabel(card.url, 200)}
            </bdi>
          ) : (
            <span className="text-danger" data-testid="peer-url-invalid">
              {sanitizeLabel(card.url, 120)} — not https/loopback
            </span>
          )}
        </div>
        <div>
          operator: <bdi dir="auto" className="font-mono text-fg2">{operatorId || '—'}</bdi> · storage:{' '}
          <bdi dir="ltr" className="font-mono text-fg2">{sanitizeLabel(card.storage_backend, 16)}</bdi>
        </div>
        <div className="flex flex-wrap gap-1">
          {(card.capabilities ?? []).map((c) => (
            <span key={c} className="rounded-chip border border-borderSubtle bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-fg2">
              {sanitizeLabel(c, 24)}
            </span>
          ))}
        </div>
        <div>
          genesis:{' '}
          <bdi dir="ltr" className="font-mono text-fg2">
            {sanitizeLabel(card.genesis_hash, 16)}…{sanitizeLabel(card.genesis_hash, 64).slice(-8)}
          </bdi>
          {verdict.reasons.length > 0 ? <span className="ms-2 text-danger">({verdict.reasons.join('; ')})</span> : null}
        </div>
      </div>
    </div>
  );
}

export function PeersPanel({
  peers,
  pins,
  errorCode,
  lang = 'en',
  onRetry,
}: {
  peers: CloudPeersResponse | null;
  pins: { genesisHash?: string | null; pvkSha256?: string | null; nowSec?: number };
  errorCode: string | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const cards = peers?.cards ?? [];
  return (
    <SectionCard
      title={lang === 'fa' ? 'نودهای همتا و انتخاب BYOC (/v1/peers)' : 'Peers & BYOC selection (/v1/peers)'}
      subtitle={
        lang === 'fa'
          ? 'کارت‌های امضاشدهٔ PeerCard — هر کارت با genesis_hash/pvk ناهم‌خوان قفل و غیرقابل انتخاب است'
          : 'Signed PeerCards — any card whose genesis_hash/pvk pin mismatches is locked & unselectable'
      }
      testId="peers-panel"
    >
      {errorCode && !peers ? (
        <EmptyFailClosedState
          code={errorCode}
          lang={lang}
          onRetry={onRetry}
          testId="peers-fail-closed"
          description={
            lang === 'fa'
              ? 'نقطهٔ پایانی /v1/peers در دسترس نیست یا ارائه نمی‌شود.'
              : 'The /v1/peers endpoint is unreachable or not served here.'
          }
        />
      ) : !peers ? (
        <p className="text-xs text-fg3">{lang === 'fa' ? 'در حال خواندن…' : 'Loading…'}</p>
      ) : cards.length === 0 ? (
        <p className="text-xs text-fg3" data-testid="peers-empty">
          {lang === 'fa' ? 'هیچ کارت همتایی منتشر نشده است.' : 'No peer cards advertised.'}
        </p>
      ) : (
        <div className="space-y-2">
          {cards.map((card, i) => (
            <PeerCardRow key={`${card.node_id}-${i}`} card={card} pins={pins} lang={lang} />
          ))}
        </div>
      )}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// BundleInspector — /v1/bundles/:height
// ---------------------------------------------------------------------------------------------

export type BundleFetchResult =
  | { ok: true; bundle: CloudBundleResponse; inspection: BundleInspection }
  | { ok: false; code: string; notFound?: boolean }
  | { ok: false; code: string; unavailable: true; summary: CloudBundleUnavailableResponse };

export function inspectBundle(bundle: CloudBundleAnyResponse): BundleFetchResult {
  if ((bundle as CloudBundleUnavailableResponse).archive_published === false) {
    // Phase 17B — the block exists on the canonical chain but its epoch LECB1 note
    // bundle has not been published yet: keep the real SQLite block summary.
    const summary = bundle as CloudBundleUnavailableResponse;
    return { ok: false, code: 'E-0404', unavailable: true, summary };
  }
  const b = bundle as CloudBundleResponse;
  return { ok: true, bundle: b, inspection: inspectBundleHex(b.data_hex) };
}

export type BundleInspectorResultOk = { ok: true; bundle: CloudBundleResponse; inspection: BundleInspection };

export function BundleInspector({
  heightInput,
  onHeightInput,
  onFetch,
  result,
  loading = false,
  lang = 'en',
}: {
  heightInput: string;
  onHeightInput: (v: string) => void;
  onFetch: () => void;
  result: BundleFetchResult | null;
  loading?: boolean;
  lang?: Lang;
}) {
  const insp = result && result.ok ? result.inspection : null;
  const bundle = result && result.ok ? result.bundle : null;
  const unavailable = result && !result.ok && 'unavailable' in result ? result.summary : null;
  return (
    <SectionCard
      title={lang === 'fa' ? 'بازرسی باندل و رسید آرشیو (/v1/bundles/:height)' : 'Bundle & archive receipt inspector (/v1/bundles/:height)'}
      subtitle={
        lang === 'fa'
          ? 'هدر LECB1، وزن باندل، circuit_version و رسید sha256 — محتوای محرمانه Redacted (Shielded) می‌ماند'
          : 'LECB1 header, bundle weight, circuit_version and sha256 receipt — shielded payload stays Redacted (Shielded)'
      }
      testId="bundle-inspector"
    >
      <div className="flex flex-wrap items-end gap-2">
        <div className="min-w-[160px] flex-1">
          <Field label={lang === 'fa' ? 'ارتفاع بلاک' : 'Block height'}>
            <input
              className={cx(inputClass, 'font-mono')}
              dir="ltr"
              inputMode="numeric"
              placeholder="1234"
              value={heightInput}
              onChange={(e) => onHeightInput(e.target.value.replace(/[^0-9]/g, ''))}
              data-testid="bundle-height-input"
            />
          </Field>
        </div>
        <button
          type="button"
          onClick={onFetch}
          disabled={loading || heightInput.trim() === ''}
          data-testid="bundle-fetch"
          className="press-scale inline-flex min-h-[44px] items-center gap-1.5 rounded-field bg-accent px-4 text-sm font-semibold text-onAccent hover:bg-accentHover disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Icon name="search" size={16} />
          {loading ? (lang === 'fa' ? 'در حال خواندن…' : 'Fetching…') : lang === 'fa' ? 'خواندن باندل' : 'Fetch bundle'}
        </button>
      </div>

      {result && !result.ok ? (
        unavailable ? (
          <div
            data-testid="bundle-archive-unpublished"
            className="mt-3 rounded-card border border-info/40 bg-info/5 p-3 text-xs leading-5 text-fg2"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-fg">
                {lang === 'fa'
                  ? 'بلاک وجود دارد — باندل آرشیو این epoch هنوز منتشر نشده است'
                  : 'Block exists — archive bundle for this epoch has not been published yet'}
              </span>
              <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">
                {unavailable.reason}
              </span>
            </div>
            <p className="mt-1">
              {lang === 'fa'
                ? `ارتفاع ${unavailable.height} روی زنجیرهٔ کانونیک وجود دارد${unavailable.finalized ? ' و نهایی شده است' : ' است'} (نوک فعلی: ${unavailable.tip_height}). باندل LECB1 برای epoch ${unavailable.epoch} (ارتفاع‌های ${unavailable.lo_height}..${unavailable.hi_height}) هنوز در آرشیو منتشر نشده — این خطای شبکه نیست و هیچ بایتی ساخته یا حدس زده نشد.`
                : `Height ${unavailable.height} exists on the canonical chain${unavailable.finalized ? ' and is finalized' : ''} (current tip: ${unavailable.tip_height}). The LECB1 note bundle for epoch ${unavailable.epoch} (heights ${unavailable.lo_height}..${unavailable.hi_height}) has not been published to the archive yet — this is not a network outage and no bytes were invented.`}
            </p>
            <div className="mt-2 grid grid-cols-2 gap-2 sm:grid-cols-3">
              <StatTile testId="bundle-summary-height" label="height" value={<Mono>{unavailable.height}</Mono>} />
              <StatTile testId="bundle-summary-epoch" label="epoch" value={<Mono>{unavailable.epoch}</Mono>} />
              <StatTile testId="bundle-summary-range" label="epoch range" value={<Mono>{unavailable.lo_height}..{unavailable.hi_height}</Mono>} />
              <StatTile testId="bundle-summary-finalized" label="finalized" value={<Mono>{unavailable.finalized ? 'yes' : 'no'}</Mono>} />
              <StatTile testId="bundle-summary-tip" label="tip_height" value={<Mono>{unavailable.tip_height}</Mono>} />
              <StatTile testId="bundle-summary-nct" label="shielded_note_tree_size" value={<Mono>{unavailable.shielded_note_tree_size}</Mono>} />
            </div>
            <div className="mt-2">
              <CopyHash value={unavailable.block_hash} lang={lang} testId="bundle-summary-block-hash" buttonTestId="bundle-summary-block-hash-copy" />
            </div>
            <div className="mt-1 break-all font-mono text-[10px] text-fg3" data-testid="bundle-summary-body-root" dir="ltr">
              body_root {unavailable.body_root}
            </div>
          </div>
        ) : 'notFound' in result && result.notFound ? (
          <div
            data-testid="bundle-none"
            className="mt-3 rounded-card border border-info/40 bg-info/5 p-3 text-xs leading-5 text-fg2"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-fg">
                {lang === 'fa' ? 'در این ارتفاع هنوز بلاکی وجود ندارد' : 'No block at this height yet'}
              </span>
              <span className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px] text-fg3">E-0404</span>
            </div>
            <p className="mt-1">
              {lang === 'fa'
                ? 'این ارتفاع بالاتر از نوک فعلی زنجیره است، پس هنوز بلاک و باندل آرشیوی ندارد — این خطا نیست و هیچ داده‌ای ساخته نشد.'
                : 'This height is above the current chain tip, so no block or archive bundle exists yet — this is not an outage and nothing was invented.'}
            </p>
          </div>
        ) : (
          <div className="mt-3" data-testid="bundle-error">
            <ErrorCard code={result.code} lang={lang} />
            <p className="mt-1 text-[11px] text-fg3">
              {lang === 'fa'
                ? 'خواندن باندل ناموفق بود — هیچ داده‌ای ساخته نشد.'
                : 'Bundle fetch failed — nothing was invented.'}
            </p>
          </div>
        )
      ) : null}

      {result && result.ok && bundle && insp ? (
        <div className="mt-3 space-y-3" data-testid="bundle-result">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <StatTile testId="bundle-height" label="height" value={<Mono>{bundle.height}</Mono>} />
            <StatTile testId="bundle-epoch" label="epoch" value={<Mono>{bundle.epoch}</Mono>} />
            <StatTile testId="bundle-range" label="archive range" value={<Mono>{bundle.lo_height}..{bundle.hi_height}</Mono>} />
            <StatTile testId="bundle-bytes" label="byte_len" value={<Mono>{bundle.byte_len}</Mono>} />
          </div>
          <div className="rounded-field border border-borderSubtle bg-canvas p-2 text-[11px]">
            <div className="text-fg3">{lang === 'fa' ? 'رسید آرشیو (sha256)' : 'archive receipt (sha256)'}</div>
            <CopyHash value={bundle.sha256} lang={lang} testId="bundle-sha256" buttonTestId="bundle-sha256-copy" />
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4">
            <StatTile
              testId="bundle-weight"
              label="bundle_weight"
              value={<Mono>{insp.bundleWeight ?? '—'}</Mono>}
              hint={insp.kind !== null ? `kind ${insp.kind}` : undefined}
            />
            <StatTile testId="bundle-circuit" label="circuit_version" value={insp.circuitVersion !== null ? <Mono>{insp.circuitVersion}</Mono> : <UnknownDash />} />
            <StatTile testId="bundle-actions" label="actions" value={insp.actionCount !== null ? <Mono>{insp.actionCount}</Mono> : <UnknownDash />} />
            <StatTile
              testId="bundle-verified"
              label="verified"
              value={<Mono>unknown</Mono>}
              hint={lang === 'fa' ? 'در /v1/bundles امضای اثبات ارائه نمی‌شود — ادعای تأیید نمی‌کنیم' : 'not attested by /v1/bundles — no verification claim'}
            />
          </div>
          <div className="grid grid-cols-1 gap-2 text-[11px] sm:grid-cols-2">
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">
                magic / version / trailer{' '}
                <span className={insp.magicOk && insp.bundleLenOk ? 'text-success' : 'text-danger'}>
                  {insp.magicOk ? 'LECB1 ✓' : 'bad magic'} · v{insp.version ?? '—'} ·{' '}
                  {insp.bundleLenOk ? 'bundle_len ✓' : 'bundle_len ✗'}
                </span>
              </div>
              <div className="mt-1 text-fg3">anchor</div>
              {insp.anchor ? <CopyHash value={insp.anchor} lang={lang} truncate={{ head: 12, tail: 8 }} /> : <UnknownDash />}
              <div className="mt-1 text-fg3">ext_data_hash</div>
              {insp.extDataHash ? <CopyHash value={insp.extDataHash} lang={lang} truncate={{ head: 12, tail: 8 }} /> : <UnknownDash />}
            </div>
            <div className="rounded-field border border-borderSubtle bg-canvas p-2">
              <div className="text-fg3">
                proof · <bdi dir="ltr" className="font-mono">{insp.proofBytes ?? '—'} B</bdi>
              </div>
              {insp.proofPrefix ? <CopyHash value={insp.proofPrefix} lang={lang} /> : <UnknownDash />}
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span
                  data-testid="bundle-redacted"
                  className="inline-flex items-center gap-1 rounded-chip border border-violet/45 bg-violet/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet"
                >
                  <Icon name="eye" size={12} />
                  Redacted (Shielded)
                </span>
                <span className="text-fg3">
                  {lang === 'fa'
                    ? `memo رمزشده: ${insp.memoBytes ?? '—'} بایت — هرگز رمزگشایی نمی‌شود`
                    : `encrypted memo: ${insp.memoBytes ?? '—'} bytes — never decrypted here`}
                </span>
              </div>
            </div>
          </div>
          {insp.truncated ? (
            <Banner tone="warn">
              {lang === 'fa' ? 'بایت‌های باندل کوتاه‌تر از حد انتظار LECB1 هستند — فیلدهای ناموجود «—» ماندند.' : 'Bundle bytes are shorter than the LECB1 layout — missing fields stay “—”.'}
            </Banner>
          ) : null}
        </div>
      ) : null}
    </SectionCard>
  );
}

// ---------------------------------------------------------------------------------------------
// TipStrip — /v1/tip live header (Jack #563: height, hash 6+4, two finality badges, updated_at + ETag)
// ---------------------------------------------------------------------------------------------

export function relativeAge(updatedAtMs: number | null, nowMs: number): string | null {
  if (updatedAtMs === null || !Number.isFinite(updatedAtMs)) return null;
  const sec = Math.max(0, Math.round((nowMs - updatedAtMs) / 1000));
  if (sec < 60) return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  return `${Math.floor(sec / 3600)}h ago`;
}

export function TipStrip({
  tip,
  status,
  errorCode,
  lastUpdatedAt,
  etag,
  load,
  lang = 'en',
  onRetry,
}: {
  tip: { height: number; hash: string; epoch: number; finality_state: string; timestamp: number } | null;
  status: 'idle' | 'loading' | 'ok' | 'error';
  errorCode: string | null;
  lastUpdatedAt: number | null;
  etag: string | null;
  load: LoadBadgeInfo | null;
  lang?: Lang;
  onRetry?: () => void;
}) {
  const finalized = tip?.finality_state === 'FINALIZED_QC';
  const now = Date.now();
  const age = relativeAge(lastUpdatedAt, now);
  return (
    <section
      data-testid="tip-strip"
      className="rounded-card border border-borderSubtle bg-surface1 p-3 shadow-e2 sm:p-4"
    >
      {status === 'error' && !tip ? (
        <EmptyFailClosedState
          code={errorCode ?? 'E-0404'}
          lang={lang}
          onRetry={onRetry}
          testId="tip-fail-closed"
          description={
            lang === 'fa'
              ? 'نقطهٔ پایانی /v1/tip در دسترس نیست — هیچ ارتفاع یا هشی ساخته نمی‌شود.'
              : 'The /v1/tip endpoint is unreachable — no height or hash is invented.'
          }
        />
      ) : !tip ? (
        <p className="text-xs text-fg3">{lang === 'fa' ? 'در حال خواندن نوک زنجیره…' : 'Reading chain tip…'}</p>
      ) : (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <div className="flex items-baseline gap-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-wide text-fg3">{lang === 'fa' ? 'ارتفاع نوک' : 'tip height'}</span>
            <bdi dir="ltr" className="font-mono text-lg font-semibold tabular-nums text-fg">
              {tip.height}
            </bdi>
          </div>
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-[10px] font-semibold uppercase tracking-wide text-fg3">block_hash</span>
            <CopyHash
              value={tip.hash}
              lang={lang}
              truncate={{ head: 6, tail: 4 }}
              testId="tip-hash"
              buttonTestId="tip-hash-copy"
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              data-testid="tip-accepted-pow"
              className="rounded-chip border border-info/45 bg-info/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-info"
            >
              Accepted (PoW)
            </span>
            <span
              data-testid="tip-finalized-bft"
              data-finalized={finalized ? 'true' : 'false'}
              className={cx(
                'rounded-chip border px-1.5 py-0.5 font-mono text-[10px] font-semibold',
                finalized ? 'border-success/50 bg-success/10 text-success' : 'border-warning/50 bg-warning/10 text-warning',
              )}
            >
              {finalized ? 'Finalized (BFT)' : 'Finalized (BFT): pending'}
            </span>
          </div>
          <div className="ms-auto flex items-center gap-2 text-[11px] text-fg3">
            {age ? <span data-testid="tip-updated">updated {age}</span> : null}
            {etag ? (
              <span data-testid="tip-etag" className="rounded-chip border border-borderSubtle px-1.5 py-0.5 font-mono text-[10px]">
                ETag ✓
              </span>
            ) : null}
            <LoadBadge info={load} lang={lang} compact testId="tip-load-badge" />
          </div>
        </div>
      )}
    </section>
  );
}
