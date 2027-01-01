import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from 'react';
import {
  AppShell,
  Banner,
  Button,
  ErrorCard,
  Field,
  IndexerClient,
  LangToggle,
  OhttpClient,
  TransportController,
  TrustBadge,
  attachResumeRefresh,
  cx,
  decodeCompactTxLocal,
  decodeMemoHexLocal,
  explorerPath,
  fetchErrorCode,
  inputClass,
  isAbortError,
  isArchiveHalted,
  loadWasm,
  parseJson,
  pollingDecision,
  sanitizeExplorerLocation,
  setLocalDecode,
  validateByocNodeUrl,
  viewingKeyFingerprintHex,
  type CloudHealthResponse,
  type CloudPeersResponse,
  type CloudPowResponse,
  type CloudStatusResponse,
  type CompactPageResponse,
  type EdgeTelemetry,
  type ExplorerRoute,
  type FeeScheduleResponse,
  type Lang,
  type ShieldedParamsResponse,
  type ShieldedStatusResponse,
  type PoolView,
  type TipResponse,
  type TokenView,
  type MaspAssetView,
  type TransportConfig,
  type ValuePools,
} from '@lec/core';
import {
  CopyHash,
  EmptyFailClosedState,
  Icon,
  LoadBadge,
  SidebarNav,
  StatusPill,
  type AppSwitcherItem,
  type LoadBadgeInfo,
  type NavItem as UiNavItem,
} from '@lec/ui';
import {
  BlockDetailCard,
  BlockFeed,
  DisclosureVerifyPanel,
  EpochFeeScheduleCard,
  ExplorerDexCard,
  ExplorerMempoolCard,
  LocalDecodePanel,
  ValuePoolsCard,
  type DecodeKind,
  type DecodeResult,
  type LoadStatus,
} from './screens';
import {
  BundleInspector,
  NodeStatusCard,
  PeersPanel,
  PowPanel,
  ShieldedPanel,
  TipStrip,
  TurnstileCard,
  inspectBundle,
  type BundleFetchResult,
} from './cloud';
import { EXPLORER_NAV, parseExplorerRoute } from './routing';
import { MaspAssetsCard, TokensPoolsPanel } from './tokens';

export const DEFAULT_TRANSPORT: TransportConfig = { mode: 'live' };

const EXPLORER_VITE_ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env ?? {};
// Wave 5 (Agent #662): real deployed Pages origins (dead *.lemonz.example removed).
export const WALLET_URL = EXPLORER_VITE_ENV.VITE_WALLET_URL || 'https://lemonz-wallet-3kz.pages.dev';
export const PORTAL_URL = EXPLORER_VITE_ENV.VITE_PORTAL_URL || 'https://lemonz-portal-quu.pages.dev';

const POLL_BASE_MS = 15_000;

const NAV_ICONS: Record<string, UiNavItem['icon']> = {
  home: 'layers',
  tx: 'cpu',
  epoch: 'clock',
  verify: 'shield',
  tokens: 'layers',
};

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [route, setRoute] = useState<ExplorerRoute>(() => {
    try {
      sanitizeExplorerLocation(window.location, window.history);
      return parseExplorerRoute(window.location.pathname);
    } catch {
      return { name: 'home' };
    }
  });
  const [transportConfig, setTransportConfig] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [draft, setDraft] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [showSettings, setShowSettings] = useState(false);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [trustTick, setTrustTick] = useState(0);
  const [telemetry, setTelemetry] = useState<EdgeTelemetry | null>(null);
  const telemetryRef = useRef<EdgeTelemetry | null>(null);
  const [pollStopped, setPollStopped] = useState(false);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);

  const [pools, setPools] = useState<ValuePools | null>(null);
  const [poolsStatus, setPoolsStatus] = useState<LoadStatus>('idle');
  const [poolsError, setPoolsError] = useState<string | null>(null);
  const [provenance, setProvenance] = useState<'state' | 'fetch' | null>(null);

  const [tip, setTip] = useState<TipResponse | null>(null);
  const [page, setPage] = useState<CompactPageResponse | null>(null);
  const [fee, setFee] = useState<FeeScheduleResponse | null>(null);
  const [feeError, setFeeError] = useState<string | null>(null);
  const [genesisHash, setGenesisHash] = useState<string | null>(null);
  const [feedStatus, setFeedStatus] = useState<LoadStatus>('idle');
  const [feedError, setFeedError] = useState<string | null>(null);

  const [nodeStatus, setNodeStatus] = useState<CloudStatusResponse | null>(null);
  const [nodeError, setNodeError] = useState<string | null>(null);
  const [nodeHealth, setNodeHealth] = useState<CloudHealthResponse | null>(null);
  const [pow, setPow] = useState<CloudPowResponse | null>(null);
  const [powError, setPowError] = useState<string | null>(null);
  const [peers, setPeers] = useState<CloudPeersResponse | null>(null);
  const [peersError, setPeersError] = useState<string | null>(null);
  // Phase 8B Wave 5 — live shielded pool status + pinned params.
  const [shieldedStatus, setShieldedStatus] = useState<ShieldedStatusResponse | null>(null);
  const [shieldedError, setShieldedError] = useState<string | null>(null);
  const [shieldedParams, setShieldedParams] = useState<ShieldedParamsResponse | null>(null);
  const [shieldedParamsError, setShieldedParamsError] = useState<string | null>(null);
  const [bundleHeight, setBundleHeight] = useState('');
  const [bundleResult, setBundleResult] = useState<BundleFetchResult | null>(null);
  const [bundleLoading, setBundleLoading] = useState(false);
  // P1-6: header-fetch 404s stay scoped to the block detail card (never the global banner).
  const [blockDetailError, setBlockDetailError] = useState<string | null>(null);
  // Phase 10 Wave 2B — live tokens + AMM pools for the `Tokens & Pools` tab.
  const [tokensList, setTokensList] = useState<TokenView[]>([]);
  const [poolsList, setPoolsList] = useState<PoolView[]>([]);
  const [tokensStatus, setTokensStatus] = useState<LoadStatus>('idle');
  const [tokensError, setTokensError] = useState<string | null>(null);
  const [poolsListStatus, setPoolsListStatus] = useState<LoadStatus>('idle');
  const [poolsListError, setPoolsListError] = useState<string | null>(null);
  // Phase 14C — live public MASP v3 asset registry (`GET /v1/masp/assets`, turnstile only).
  const [maspAssets, setMaspAssets] = useState<MaspAssetView[]>([]);
  const [maspAssetsStatus, setMaspAssetsStatus] = useState<LoadStatus>('idle');
  const [maspAssetsError, setMaspAssetsError] = useState<string | null>(null);
  const [maspPendingCount, setMaspPendingCount] = useState<number | null>(null);

  const [decodeKind, setDecodeKind] = useState<DecodeKind>('compact-tx');
  const [decodeInput, setDecodeInput] = useState('');
  const [decodeResult, setDecodeResult] = useState<DecodeResult | null>(null);

  const [disclosureInput, setDisclosureInput] = useState('');
  const [disclosureFingerprint, setDisclosureFingerprint] = useState<string | null>(null);
  const [disclosureError, setDisclosureError] = useState<string | null>(null);
  const [wasmReady, setWasmReady] = useState(false);

  useEffect(() => {
    document.documentElement.lang = lang === 'fa' ? 'fa' : 'en';
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);

  useEffect(() => {
    loadWasm()
      .then(() => setWasmReady(true))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    setBlockDetailError(null);
  }, [route.name, route.name === 'block' ? route.height : undefined]);

  const ohttpClient: OhttpClient | null = useMemo(() => {
    if (!wasmReady) return null;
    return new OhttpClient(() => loadWasm(), { keyId: transportConfig.ohttpKeyId ?? null });
  }, [wasmReady, transportConfig.ohttpKeyId]);

  const transport = useMemo(
    () =>
      new TransportController(
        transportConfig,
        (input, init) => fetch(input, init),
        ohttpClient,
        (t) => {
          telemetryRef.current = t;
          setTelemetry((prev) => (t.load === 'unknown' && prev && t.status === null ? { ...t, load: prev.load } : t));
        },
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [transportConfig, ohttpClient, trustTick],
  );
  const trustState = transport.trustState;

  const loadInfo: LoadBadgeInfo | null = telemetry
    ? {
        level: telemetry.load,
        raw: telemetry.rawLoad,
        quota: telemetry.quota,
        failoverUrl: telemetry.failoverUrl,
        nodeId: telemetry.nodeId,
      }
    : null;
  // P2: a blocked route (E-0501) must never show a green "load: ok" contradiction.
  const liveLoadInfo: LoadBadgeInfo | null = trustState === 'blocked' ? null : loadInfo;

  const navigate = useCallback((next: ExplorerRoute) => {
    setRoute(next);
    try {
      window.history.pushState(null, '', explorerPath(next));
    } catch {
      /* ignore */
    }
  }, []);

  const clearAllFailClosed = useCallback((code: string) => {
    setPools(null);
    setTip(null);
    setPage(null);
    setFee(null);
    setFeeError(null);
    setGenesisHash(null);
    setProvenance(null);
    setPoolsStatus('error');
    setPoolsError(code);
    setFeedStatus('error');
    setFeedError(code);
    setNodeStatus(null);
    setNodeError(code);
    setNodeHealth(null);
    setPow(null);
    setPowError(code);
    setPeers(null);
    setPeersError(code);
    setShieldedStatus(null);
    setShieldedError(code);
    setShieldedParams(null);
    setShieldedParamsError(code);
    setTokensList([]);
    setPoolsList([]);
    setTokensError(code);
    setPoolsListError(code);
    setTokensStatus('error');
    setPoolsListStatus('error');
    setMaspAssets([]);
    setMaspPendingCount(null);
    setMaspAssetsError(code);
    setMaspAssetsStatus('error');
  }, []);

  const fetchAll = useCallback(async () => {
    if (!wasmReady) return;
    if (transport.trustState === 'blocked') {
      clearAllFailClosed('E-0501');
      return;
    }
    const client = new IndexerClient(transport);
    setFeedStatus('loading');

    // ---- live indexer: /v1/tip + /v1/compact + genesis --------------------------------
    try {
      const tp = await client.tip();
      setTip(tp);
      const start = Math.max(0, tp.height - 19);
      const cp = await client.compact(start, 20);
      setPage(cp);
      const genesisFromPage = cp.blocks.find((b) => b.height === 0)?.hash;
      if (tp.height === 0) {
        setGenesisHash(tp.hash);
      } else if (genesisFromPage) {
        setGenesisHash(genesisFromPage);
      } else {
        try {
          setGenesisHash((await client.header(0)).hash);
        } catch {
          setGenesisHash(null);
        }
      }
      setFeedStatus('ok');
      setFeedError(null);
    } catch (e) {
      // Tab suspend / bfcache abort (Android Chrome resume bug #8599): NEVER wipe the valid
      // tip or flash E-0404 — keep the last good state and let the resume refresh retry.
      if (isAbortError(e)) return;
      const code = fetchErrorCode(e, 'E-0404');
      setTip(null);
      setPage(null);
      setGenesisHash(null);
      setFeedStatus('error');
      setFeedError(code);
    }

    // ---- /v1/fee-schedule -------------------------------------------------------------
    try {
      setFee(await client.feeSchedule());
      setFeeError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setFee(null);
      setFeeError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Cloud-LEC: /v1/status --------------------------------------------------------
    try {
      setNodeStatus(await client.status());
      setNodeError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setNodeStatus(null);
      setNodeError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Cloud-LEC: /health (not proxied in live mode — /v1/* only) ------------------
    if (transport.trustState !== 'live') {
      try {
        setNodeHealth(await client.health());
      } catch {
        setNodeHealth(null);
      }
    } else {
      setNodeHealth(null);
    }

    // ---- Cloud-LEC: /v1/pow -----------------------------------------------------------
    try {
      setPow(await client.pow());
      setPowError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setPow(null);
      setPowError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Cloud-LEC: /v1/peers ---------------------------------------------------------
    try {
      setPeers(await client.peers());
      setPeersError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setPeers(null);
      setPeersError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Phase 8B Wave 5: /v1/shielded/status (live BN254 shielded pool) --------------
    try {
      setShieldedStatus(await client.shieldedStatus());
      setShieldedError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setShieldedStatus(null);
      setShieldedError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Phase 8B Wave 5: /v1/shielded/params (pinned vk2/vk8, domain id, setup label) -
    try {
      setShieldedParams(await client.shieldedParams());
      setShieldedParamsError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setShieldedParams(null);
      setShieldedParamsError(fetchErrorCode(e, 'E-0404'));
    }

    // ---- Phase 14C: /v1/masp/assets (public MASP v3 asset registry, turnstile only) ----
    try {
      const res = await client.maspAssets();
      setMaspAssets(Array.isArray(res.assets) ? res.assets : []);
      setMaspPendingCount(typeof res.pending_count === 'number' ? res.pending_count : null);
      setMaspAssetsError(null);
      setMaspAssetsStatus('ok');
    } catch (e) {
      if (isAbortError(e)) return;
      setMaspAssets([]);
      setMaspPendingCount(null);
      setMaspAssetsError(fetchErrorCode(e, 'E-0404'));
      setMaspAssetsStatus('error');
    }

    setLastUpdatedAt(Date.now());
  }, [transport, wasmReady, clearAllFailClosed]);

  // Poll with X-LEC-Load awareness: ok/unknown → base; warn → 2× ±20% jitter; limit/shed → stop.
  useEffect(() => {
    if (!wasmReady) return;
    if (trustState === 'blocked') {
      clearAllFailClosed('E-0501');
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const tick = async () => {
      setPollStopped(false);
      await fetchAll();
      if (cancelled) return;
      const last = telemetryRef.current;
      const dec = pollingDecision(
        last ? { level: last.load, failoverUrl: last.failoverUrl } : null,
        POLL_BASE_MS,
      );
      if (dec.stop) {
        setPollStopped(true);
        return;
      }
      timer = setTimeout(() => void tick(), dec.delayMs);
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trustState, wasmReady, fetchAll, trustTick]);

  // Tab-resume recovery (#8599): when the tab becomes visible again or is restored from
  // the bfcache, refresh cleanly once instead of leaving a suspended-abort error card.
  useEffect(() => {
    if (typeof window === 'undefined') return;
    if (trustState === 'blocked') return;
    return attachResumeRefresh(
      { win: window, doc: typeof document !== 'undefined' ? document : null },
      () => setTrustTick((t) => t + 1),
    );
  }, [trustState]);

  const handleDecode = () => {
    setDecodeResult(null);
    if (decodeKind === 'memo') {
      const r = decodeMemoHexLocal(decodeInput.trim());
      if (r.ok) setDecodeResult({ kind: 'memo', ok: true, memoText: r.text, memoBytes: r.bytes });
      else setDecodeResult({ kind: 'memo', ok: false, errorCode: r.code });
      setLocalDecode({ kind: 'memo', rawInput: decodeInput.trim() });
      return;
    }
    try {
      const parsed: unknown = JSON.parse(decodeInput);
      const r = decodeCompactTxLocal(parsed);
      if (r.ok) setDecodeResult({ kind: 'compact-tx', ok: true, tx: r.tx });
      else setDecodeResult({ kind: 'compact-tx', ok: false, errorCode: r.code });
      setLocalDecode({ kind: 'compact-tx', rawInput: decodeInput });
    } catch {
      setDecodeResult({ kind: 'compact-tx', ok: false, errorCode: 'E-0611' });
    }
  };

  const handleVerifyDisclosure = () => {
    const value = disclosureInput.trim();
    setDisclosureFingerprint(null);
    setDisclosureError(null);
    const fp = viewingKeyFingerprintHex(value);
    if (!fp) {
      setDisclosureError('E-0302');
      return;
    }
    setDisclosureFingerprint(fp);
  };

  const handleFetchBundle = async () => {
    const h = Number(bundleHeight);
    if (!Number.isSafeInteger(h) || h < 0) {
      setBundleResult({ ok: false, code: 'E-0106' });
      return;
    }
    setBundleLoading(true);
    setBundleResult(null);
    try {
      const client = new IndexerClient(transport);
      const bundle = await client.bundle(h);
      // Phase 17B — `archive_published: false` summaries become an honest
      // `unavailable` result (block exists, epoch archive not published yet).
      setBundleResult(inspectBundle(bundle));
    } catch (e) {
      const code = codeOf(e, 'E-0404');
      const status = (e as { status?: number })?.status;
      // 404 ⇒ the height is above the current tip (no block yet): show calm info.
      setBundleResult({ ok: false, code, ...(status === 404 ? { notFound: true } : {}) });
    }
    setBundleLoading(false);
  };

  const handleFetchBlockHeader = (height: number) => {
    setBlockDetailError(null);
    void (async () => {
      try {
        const h = await new IndexerClient(transport).header(height);
        setPage((p) =>
          p
            ? {
                ...p,
                blocks: [
                  ...p.blocks,
                  {
                    height: h.height,
                    hash: h.hash,
                    prev_hash: h.prev_hash ?? '',
                    timestamp: h.timestamp,
                    note_tree_size: h.note_tree_size,
                    note_root: h.note_root,
                    nullifier_tree_size: h.nullifier_tree_size,
                    nullifier_root: h.nullifier_root,
                    value_pools_root: h.value_pools_root,
                    shielded_bundle_count: h.shielded_bundle_count,
                    shielded_leaf_count: h.shielded_leaf_count,
                    shield_tx_count: h.shield_tx_count,
                    body_root: h.body_root,
                    block_id: h.block_id,
                    finality: h.finality_state ?? 'UNKNOWN',
                    txs: [],
                  },
                ],
              }
            : p,
        );
      } catch (e) {
        // Scoped to the block detail card only — never the global Fail-Closed banner.
        setBlockDetailError(codeOf(e, 'E-0404'));
      }
    })();
  };

  const handleApplyRoute = () => {
    setSettingsError(null);
    if (draft.mode === 'byoc') {
      const v = validateByocNodeUrl(draft.byocNodeUrl ?? '');
      if (!v.ok) {
        setSettingsError(v.reason === 'insecure' ? 'E-0501' : 'E-0106');
        return;
      }
      setTransportConfig({ mode: 'byoc', byocNodeUrl: v.normalized });
    } else if (draft.mode === 'tor') {
      setTransportConfig(draft);
    } else {
      setTransportConfig(draft);
    }
    setTrustTick((t) => t + 1);
  };

  const fetchTokensPools = useCallback(async () => {
    if (!wasmReady) return;
    if (transport.trustState === 'blocked') {
      setTokensError('E-0501');
      setPoolsListError('E-0501');
      setTokensStatus('error');
      setPoolsListStatus('error');
      return;
    }
    const client = new IndexerClient(transport);
    setTokensStatus('loading');
    setPoolsListStatus('loading');
    try {
      const res = await client.listTokens({ limit: 100 });
      setTokensList(Array.isArray(res.tokens) ? res.tokens : []);
      setTokensError(null);
      setTokensStatus('ok');
    } catch (e) {
      if (isAbortError(e)) return;
      setTokensList([]);
      setTokensError(fetchErrorCode(e, 'E-0404'));
      setTokensStatus('error');
    }
    try {
      const res = await client.listPools({ limit: 100 });
      setPoolsList(Array.isArray(res.pools) ? res.pools : []);
      setPoolsListError(null);
      setPoolsListStatus('ok');
    } catch (e) {
      if (isAbortError(e)) return;
      setPoolsList([]);
      setPoolsListError(fetchErrorCode(e, 'E-0404'));
      setPoolsListStatus('error');
    }
  }, [transport, wasmReady]);

  const navItems: UiNavItem[] = EXPLORER_NAV.map((n) => {
    const active = route.name === n.key || (n.key === 'home' && route.name === 'block');
    return {
      key: n.key,
      label: lang === 'fa' ? n.labelFa : n.labelEn,
      href: n.href,
      active,
      icon: NAV_ICONS[n.key] ?? 'layers',
      onSelect: () => navigate(parseExplorerRoute(n.href)),
    };
  });

  const appSwitcher: AppSwitcherItem[] = [
    { key: 'wallet', label: lang === 'fa' ? 'کیف‌پول' : 'Wallet', href: WALLET_URL, icon: 'wallet' },
    { key: 'explorer', label: lang === 'fa' ? 'اکسپلورر' : 'Explorer', href: '/', icon: 'explorer', active: true },
    { key: 'portal', label: lang === 'fa' ? 'پورتال' : 'Portal', href: PORTAL_URL, icon: 'portal' },
    { key: 'dex', label: lang === 'fa' ? 'مبدل محرمانه' : 'Shielded Swap', href: `${PORTAL_URL}/dex`, icon: 'dex' },
  ];

  const routeLabel = (() => {
    switch (route.name) {
      case 'home':
        return lang === 'fa' ? 'بلاک‌ها و استخرها' : 'Blocks & pools';
      case 'block':
        return lang === 'fa' ? `بلاک #${route.height ?? ''}` : `Block #${route.height ?? ''}`;
      case 'tx':
        return lang === 'fa' ? 'رمزگشایی محلی' : 'Local decode';
      case 'epoch':
        return lang === 'fa' ? 'دور و کارمزد' : 'Epoch & fees';
      case 'verify':
        return lang === 'fa' ? 'تأیید افشا' : 'Verify disclosure';
      case 'dex':
        return lang === 'fa' ? 'مبدل محرمانه (پورتال)' : 'Shielded Swap (Portal)';
      case 'mempool':
        return lang === 'fa' ? 'mempool خصوصی' : 'Private mempool';
      case 'tokens':
        return lang === 'fa' ? 'توکن‌ها و استخرها' : 'Tokens & Pools';
      default:
        return '';
    }
  })();

  const archiveHalted = isArchiveHalted(nodeStatus);
  const gated = trustState === 'blocked';
  const limitLoad = telemetry?.load === 'limit' || telemetry?.load === 'shed' || pollStopped;

  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="flex items-center gap-2.5 px-4 pb-3 pt-4">
        <span aria-hidden="true" className="inline-flex h-8 w-8 items-center justify-center rounded-field bg-accent/12 text-accent">
          <Icon name="layers" size={18} />
        </span>
        <div className="min-w-0">
          <div className="truncate text-[13px] font-bold text-fg">{lang === 'fa' ? 'اکسپلورر LEC' : 'LEC Explorer'}</div>
          <div className="truncate text-[11px] text-fg3">PoW + Trailing BFT</div>
        </div>
      </div>
      <div className="mx-3 mb-3 rounded-field border border-borderSubtle bg-surface1/70 p-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={trustState === 'live' ? 'warn' : trustState === 'blocked' ? 'danger' : 'ok'} dot testId="network-pill">
            {trustState === 'live'
              ? lang === 'fa'
                ? 'تست‌نت زنده'
                : 'Live Testnet'
              : trustState === 'blocked'
                ? lang === 'fa'
                  ? 'مسیر مسدود'
                  : 'Route blocked'
                : trustState === 'local'
                  ? lang === 'fa'
                    ? 'نود محلی'
                    : 'Local node'
                  : trustState === 'ohttp'
                    ? 'OHTTP'
                    : trustState === 'tor'
                      ? 'Tor'
                      : 'BYOC'}
          </StatusPill>
          <LoadBadge info={liveLoadInfo} lang={lang} compact testId="explorer-load-badge" />
        </div>
        {telemetry?.nodeId ? (
          <div className="mt-2 text-[11px] text-fg3">
            node{' '}
            <bdi dir="ltr" className="font-mono text-fg2">
              {telemetry.nodeId}
            </bdi>
          </div>
        ) : null}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-3">
        <SidebarNav items={navItems} ariaLabel={lang === 'fa' ? 'بخش‌ها' : 'Sections'} />
        <div className="mt-4 border-t border-borderSubtle/70 pt-3 text-[11px] leading-5 text-fg3">
          {lang === 'fa'
            ? 'رمزگشایی و تأیید افشا کاملاً در مرورگر شما اجرا می‌شود؛ هیچ txid یا کلید مشاهده در URL قرار نمی‌گیرد و اکسپلورر هرگز /v1/tx/{txid} را صدا نمی‌زند.'
            : 'Decode and disclosure checks run fully in your browser; no txid or viewing key ever goes in the URL, and the explorer never calls /v1/tx/{txid}.'}
        </div>
      </div>
      <div className="m-3 rounded-card border border-borderSubtle bg-surface1/70 p-3">
        <TrustBadge state={trustState} lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
        <div className="mt-2 flex items-center justify-between text-[11px] text-fg3">
          <span>v0.1.0 · LEC</span>
          <a href="#main" className="text-fg3 underline-offset-2 hover:text-fg hover:underline">
            {lang === 'fa' ? 'بالا' : 'Top'}
          </a>
        </div>
      </div>
    </div>
  );

  const contextPanel = (
    <div className="space-y-4">
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-fg">{lang === 'fa' ? 'وضعیت شبکه' : 'Network status'}</span>
          <LoadBadge info={liveLoadInfo} lang={lang} compact testId="context-load-badge" />
        </div>
        <dl className="space-y-1.5 text-[11px]">
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">tip</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {tip ? tip.height : '—'}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">finalized</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {tip ? tip.finalized_height : '—'}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">epoch</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {tip ? tip.epoch : '—'}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">archive</dt>
            <dd>
              {nodeStatus ? (
                <span className={archiveHalted ? 'font-semibold text-danger' : 'text-success'}>
                  {archiveHalted ? 'ARCHIVE_CONFLICT' : 'ok'}
                </span>
              ) : (
                <span className="text-fg3">— {nodeError ?? 'E-0404'}</span>
              )}
            </dd>
          </div>
        </dl>
        {lastUpdatedAt ? (
          <div className="mt-2 text-[10px] text-fg3">
            {lang === 'fa' ? 'آخرین به‌روزرسانی' : 'Updated'}{' '}
            <bdi dir="ltr" className="font-mono">
              {new Date(lastUpdatedAt).toLocaleTimeString('en-GB')}
            </bdi>
            {telemetry?.etag ? ' · ETag ✓' : ''}
          </div>
        ) : null}
      </div>
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3 text-[11px] leading-5 text-fg3">
        <div className="mb-1 text-xs font-semibold text-fg">{lang === 'fa' ? 'پروتکل نمایش' : 'Display protocol'}</div>
        <ul className="list-disc space-y-1 ps-4">
          <li>{lang === 'fa' ? 'مقادیر نامعلوم «—» با کد خطا می‌مانند، هرگز صفر.' : 'Unknown values stay “—” with an E-code, never zero.'}</li>
          <li>{lang === 'fa' ? 'بار ≥ ۶۵٪: فاصلهٔ تازه‌سازی ×۲ ±۲۰٪؛ بار ≥ ۸۵٪: توقف polling و Failover.' : 'Load ≥ 65%: refresh ×2 ±20%; load ≥ 85%: polling stops and failover applies.'}</li>
          <li>{lang === 'fa' ? 'محتویات محرمانه همیشه Redacted (Shielded) نمایش داده می‌شوند.' : 'Shielded contents always render as Redacted (Shielded).'}</li>
        </ul>
      </div>
    </div>
  );

  return (
    <AppShell
      appName="LEC Explorer"
      tagline={routeLabel}
      lang={lang}
      sidebar={sidebar}
      bottomNav={navItems}
      contextPanel={contextPanel}
      contextTitle={lang === 'fa' ? 'زمینه' : 'Context'}
      appSwitcher={appSwitcher}
      topbarExtra={<LoadBadge info={liveLoadInfo} lang={lang} compact testId="topbar-load-badge" />}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <Button variant="ghost" onClick={() => setShowSettings((s) => !s)} data-testid="toggle-explorer-settings">
            {lang === 'fa' ? 'مسیر' : 'Route'}
          </Button>
          <LangToggle lang={lang} onChange={setLang} />
        </>
      }
      footer={
        <p>
          LEC Explorer · no analytics on decode/verify routes · no txid/viewkey in URLs ·{' '}
          {lang === 'fa' ? 'رمزگشایی فقط در مرورگر شما' : 'decoding stays in your browser'}
        </p>
      }
    >
      {showSettings ? (
        <section className="mb-4 rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2" data-testid="explorer-settings">
          <h2 className="mb-2 text-sm font-semibold text-fg">
            {lang === 'fa' ? 'مسیر محافظت‌شده (Fail-Closed)' : 'Protected route (Fail-Closed)'}
          </h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label={lang === 'fa' ? 'حالت' : 'Mode'}>
              <select
                className={inputClass}
                value={draft.mode}
                onChange={(e) => setDraft({ ...draft, mode: e.target.value as TransportConfig['mode'] })}
                data-testid="explorer-mode"
              >
                <option value="live">{lang === 'fa' ? 'تست‌نت زنده (/v1 هم‌مبدأ)' : 'Live Testnet (/v1 same-origin)'}</option>
                <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                <option value="ohttp">OHTTP</option>
                <option value="tor">Tor</option>
                <option value="byoc">{lang === 'fa' ? 'نود BYOC (https)' : 'BYOC node (https)'}</option>
              </select>
            </Field>
            {draft.mode === 'live' ? (
              <Field label={lang === 'fa' ? 'پروکسی هم‌مبدأ' : 'Same-origin proxy'}>
                <input className={inputClass} dir="ltr" value="/v1/* → live testnet indexer" readOnly data-testid="explorer-live-endpoint" />
              </Field>
            ) : null}
            {draft.mode === 'local' ? (
              <Field label={lang === 'fa' ? 'آدرس نود محلی' : 'Local node URL'} hint="http://127.0.0.1:17101 · loopback only">
                <input
                  className={inputClass}
                  dir="ltr"
                  placeholder="http://127.0.0.1:17101"
                  value={draft.localUrl ?? ''}
                  onChange={(e) => setDraft({ ...draft, localUrl: e.target.value })}
                  data-testid="explorer-local-url"
                />
              </Field>
            ) : null}
            {draft.mode === 'byoc' ? (
              <Field
                label={lang === 'fa' ? 'آدرس نود BYOC (https)' : 'BYOC node URL (https)'}
                hint={lang === 'fa' ? 'فقط https:// (یا loopback در dev) — نود باید هم‌مبدأ درخواست بدهد' : 'https:// only (loopback allowed in dev) — the node accepts same-origin requests only'}
              >
                <input
                  className={inputClass}
                  dir="ltr"
                  placeholder="https://node.your-domain.org"
                  value={draft.byocNodeUrl ?? ''}
                  onChange={(e) => setDraft({ ...draft, byocNodeUrl: e.target.value })}
                  data-testid="explorer-byoc-url"
                />
              </Field>
            ) : null}
            {draft.mode === 'ohttp' ? (
              <>
                <Field label="Gateway URL (https)">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="https://gateway.your-domain.org"
                    value={draft.ohttpGateway ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpGateway: e.target.value })}
                    data-testid="explorer-ohttp-gateway"
                  />
                </Field>
                <Field
                  label="Relay URL (https, distinct origin)"
                  hint={lang === 'fa' ? 'بدون relay مجزا، OHTTP fail-closed است' : 'Without a distinct relay OHTTP stays fail-closed'}
                >
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="https://relay.your-domain.org"
                    value={draft.ohttpRelay ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpRelay: e.target.value })}
                    data-testid="explorer-ohttp-relay"
                  />
                </Field>
                <Field label="OHTTP config list (hex)">
                  <input
                    className={inputClass}
                    dir="ltr"
                    value={draft.ohttpConfigListHex ?? ''}
                    onChange={(e) => setDraft({ ...draft, ohttpConfigListHex: e.target.value })}
                    data-testid="explorer-ohttp-config"
                  />
                </Field>
                <Field label="Pinned key_id (optional, uint16)" hint={lang === 'fa' ? 'پین key_id — در عدم تطابق E-0510' : 'Pins the gateway key_id — mismatch fails closed E-0510'}>
                  <input
                    className={inputClass}
                    dir="ltr"
                    inputMode="numeric"
                    placeholder="e.g. 1"
                    value={draft.ohttpKeyId !== undefined ? String(draft.ohttpKeyId) : ''}
                    onChange={(e) => {
                      const v = e.target.value.replace(/[^0-9]/g, '');
                      setDraft({ ...draft, ohttpKeyId: v === '' ? undefined : Number(v) });
                    }}
                    data-testid="explorer-ohttp-keyid"
                  />
                </Field>
              </>
            ) : null}
            {draft.mode === 'tor' ? (
              <>
                <Field label="Tor proxy URL" hint={lang === 'fa' ? 'فقط loopback (http://127.0.0.1:8118) یا https://*.onion' : 'Loopback only (http://127.0.0.1:8118) or https://*.onion'}>
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="http://127.0.0.1:8118"
                    value={draft.torUrl ?? ''}
                    onChange={(e) => setDraft({ ...draft, torUrl: e.target.value })}
                    data-testid="explorer-tor-url"
                  />
                </Field>
                <label className="flex min-h-[44px] items-center gap-2 text-xs text-fg2">
                  <input
                    type="checkbox"
                    checked={draft.torAvailable ?? false}
                    onChange={(e) => setDraft({ ...draft, torAvailable: e.target.checked })}
                    className="h-5 w-5 accent-accent"
                  />
                  {lang === 'fa' ? 'Tor در دسترس است' : 'Tor reachable'}
                </label>
              </>
            ) : null}
          </div>
          {settingsError ? (
            <ErrorCard
              code={settingsError}
              lang={lang}
              className="mt-3"
              {...(settingsError === 'E-0106'
                ? {
                    title:
                      lang === 'fa'
                        ? 'آدرس نود BYOC معتبر نیست.'
                        : 'Invalid BYOC node URL.',
                    action:
                      lang === 'fa'
                        ? 'یک مبدأ https:// وارد کن (http://127.0.0.1 فقط در حالت محلی) — هیچ مسیری تغییر نکرد.'
                        : 'Use an https:// origin (loopback http://127.0.0.1 only in local dev) — no route was changed.',
                  }
                : settingsError === 'E-0501'
                  ? {
                      title:
                        lang === 'fa'
                          ? 'مسیر محافظت‌شده‌ای در دسترس نیست — انتقال Fail-Closed درخواست را متوقف کرد.'
                          : 'No protected route is available — fail-closed transport stopped the request.',
                      action:
                        lang === 'fa'
                          ? 'آدرس http:// ناامن رد شد؛ اکسپلورر هرگز به clearnet برنمی‌گردد. از https:// یا loopback 127.0.0.1 استفاده کن.'
                          : 'Insecure http:// URL rejected — the explorer never falls back to clearnet. Use https://, or loopback 127.0.0.1 in local dev.',
                    }
                  : {})}
            />
          ) : null}
          <div className="mt-3 flex items-center gap-2">
            <Button onClick={handleApplyRoute} data-testid="explorer-apply">
              {lang === 'fa' ? 'اعمال' : 'Apply route'}
            </Button>
            <TrustBadge state={trustState} lang={lang} />
          </div>
        </section>
      ) : null}

      {gated ? (
        <Banner tone="danger" className="mb-4">
          {lang === 'fa'
            ? 'هیچ مسیری تنظیم نشده (تست‌نت زنده / نود محلی / OHTTP / Tor / BYOC). اکسپلورر Fail-Closed است: بدون اتصال، «—» و کد E-0501 را نشان می‌دهد و هیچ دادهٔ ساختگی نمی‌سازد.'
            : 'No route is configured (Live Testnet / local node / OHTTP / Tor / BYOC). Fail-Closed: without a connection the explorer shows “—” and E-0501, never invented data.'}
        </Banner>
      ) : null}

      {limitLoad && !gated ? (
        <div data-testid="load-limit-banner" className="mb-4">
          <Banner tone="warn">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-chip bg-warning/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-warning">Read-Only / Failover</span>
              <span className="font-semibold text-fg">
                {lang === 'fa' ? 'بار نود ≥ ۸۵٪ — polling خودکار متوقف شد' : 'Node load ≥ 85% — automatic polling stopped'}
              </span>
            </div>
            <p className="mt-1">
              {lang === 'fa'
                ? 'داده‌های نمایش‌داده‌شده آخرین پاسخ واقعی هستند. برای ادامه، به نود failover https یا نود BYOC دیگر سوییچ کن.'
                : 'The data shown is the last real response. Switch to the https failover node or another BYOC node to continue.'}
            </p>
            {telemetry?.failoverUrl ? (
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px]">
                <span className="text-fg3">X-LEC-Failover:</span>
                <CopyHash value={telemetry.failoverUrl} lang={lang} testId="failover-url" buttonTestId="failover-url-copy" />
              </div>
            ) : null}
            <Button
              variant="secondary"
              className="mt-2"
              onClick={() => {
                setPollStopped(false);
                setTrustTick((t) => t + 1);
              }}
              data-testid="resume-polling"
            >
              {lang === 'fa' ? 'تلاش دوباره' : 'Retry now'}
            </Button>
          </Banner>
        </div>
      ) : null}

      {trustState === 'live' && wasmReady && !gated && (feedError !== null || poolsError !== null || feeError !== null) && !limitLoad ? (
        <div data-testid="live-fail-closed">
          <Banner tone="danger" className="mb-4">
            {lang === 'fa'
              ? 'نقطهٔ پایانی تست‌نت زنده خطا داد — Fail-Closed: هیچ داده‌ای ساخته نمی‌شود و کد خطای واقعی نمایش داده می‌شود.'
              : 'The Live Testnet endpoint failed — Fail-Closed: no invented data is shown; the real error code is displayed.'}
          </Banner>
        </div>
      ) : null}

      {archiveHalted ? (
        <div className="mb-4 lg:hidden">
          <Banner tone="danger">
            <span className="font-semibold">ARCHIVE_CONFLICT — Pruning Halted</span> · {lang === 'fa' ? 'نود در حالت توقف آرشیو است؛ سبز نمایش داده نمی‌شود.' : 'node archive is halted; never shown as healthy.'}
          </Banner>
        </div>
      ) : null}

      {route.name === 'home' || route.name === 'block' ? (
        <div className="space-y-4">
          <TipStrip
            tip={tip}
            status={feedStatus}
            errorCode={feedError}
            lastUpdatedAt={lastUpdatedAt}
            etag={telemetry?.etag ?? null}
            load={liveLoadInfo}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <NodeStatusCard
            status={nodeStatus}
            health={nodeHealth}
            shieldedStatus={shieldedStatus}
            errorCode={nodeError}
            load={liveLoadInfo}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <ShieldedPanel
            status={shieldedStatus}
            statusError={shieldedError}
            params={shieldedParams}
            paramsError={shieldedParamsError}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <BlockFeed
            page={page}
            tip={tip}
            genesisHash={genesisHash}
            nodeStatus={nodeStatus}
            shieldedOnlyHeight={shieldedStatus?.shielded_only_height ?? 0}
            status={feedStatus}
            errorCode={feedError}
            lang={lang}
            onSelect={(h) => navigate({ name: 'block', height: h })}
            onRetry={() => void fetchAll()}
          />
          {route.name === 'block' && route.height !== undefined ? (
            <BlockDetailCard
              height={route.height}
              block={page?.blocks.find((b) => b.height === route.height) ?? null}
              lang={lang}
              shieldedOnlyHeight={shieldedStatus?.shielded_only_height ?? 0}
              errorCode={blockDetailError}
              onFetchHeader={() => handleFetchBlockHeader(route.height!)}
            />
          ) : null}
          <PowPanel pow={pow} errorCode={powError} load={liveLoadInfo} lang={lang} onRetry={() => void fetchAll()} />
          <PeersPanel
            peers={peers}
            pins={{
              genesisHash: nodeStatus?.genesis_hash ?? nodeHealth?.genesis_hash ?? null,
              pvkSha256: nodeStatus?.pvk_sha256 ?? nodeHealth?.pvk_sha256 ?? null,
              nowSec: Math.floor(Date.now() / 1000),
            }}
            errorCode={peersError}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <BundleInspector
            heightInput={bundleHeight}
            onHeightInput={setBundleHeight}
            onFetch={() => void handleFetchBundle()}
            result={bundleResult}
            loading={bundleLoading}
            lang={lang}
          />
        </div>
      ) : null}

      {route.name === 'tx' ? (
        <LocalDecodePanel
          kind={decodeKind}
          onKind={setDecodeKind}
          input={decodeInput}
          onInput={setDecodeInput}
          onDecode={handleDecode}
          result={decodeResult}
          lang={lang}
        />
      ) : null}

      {route.name === 'epoch' ? (
        <div className="space-y-4">
          <EpochFeeScheduleCard
            tip={tip}
            fee={fee}
            status={feeError ? 'error' : poolsStatus}
            errorCode={poolsError ?? feeError ?? feedError}
            lang={lang}
            onRetry={() => void fetchAll()}
          />
          <PowPanel pow={pow} errorCode={powError} load={liveLoadInfo} lang={lang} onRetry={() => void fetchAll()} />
        </div>
      ) : null}

      {route.name === 'verify' ? (
        <DisclosureVerifyPanel
          input={disclosureInput}
          onInput={setDisclosureInput}
          onVerify={handleVerifyDisclosure}
          fingerprint={disclosureFingerprint}
          errorCode={disclosureError}
          lang={lang}
        />
      ) : null}

      {route.name === 'dex' ? <ExplorerDexCard lang={lang} portalUrl={PORTAL_URL} /> : null}

      {route.name === 'tokens' ? (
        <div className="space-y-4">
          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 text-xs text-fg2" data-testid="explorer-shielded-only-notice">
            <div className="text-sm font-semibold text-fg">
              {lang === 'fa' ? 'توکن‌های خصوصی MASP v3' : 'Private MASP v3 tokens'}
            </div>
            <p className="mt-2 leading-5 text-fg3">
              {lang === 'fa'
                ? 'زنجیره Shielded-Only است: فهرست عمومی توکن‌ها و AMM شفاف حذف شده‌اند. هر توکن خصوصی با کارخانهٔ LECMA1 در کیف‌پول ساخته می‌شود و موجودی‌ها فقط به‌صورت یادداشت‌های محرمانهٔ cm3 در استخر MASP هستند؛ فقط کل عرضه/سقف (turnstile) و رویداد ساخت دارایی عمومی است.'
                : 'The chain is Shielded-Only: the public token list and transparent AMM are removed. Private tokens are created with the LECMA1 factory in the wallet and balances exist only as private cm3 shielded notes in the MASP pool; only total/max supply (turnstile) and the asset-creation event are public.'}
            </p>
          </section>
          <MaspAssetsCard
            lang={lang}
            assets={maspAssets}
            status={maspAssetsStatus}
            errorCode={maspAssetsError}
            pendingCount={maspPendingCount}
            onRetry={() => void fetchAll()}
          />
        </div>
      ) : null}

      {route.name === 'mempool' ? <ExplorerMempoolCard lang={lang} onHome={() => navigate({ name: 'home' })} /> : null}

      {gated ? (
        <div className="mt-4">
          <EmptyFailClosedState code="E-0501" lang={lang} onRetry={() => { setShowSettings(true); }} testId="explorer-fail-closed" />
        </div>
      ) : null}

      <div className={cx('mt-6 text-center text-[11px] text-fg3')}>
        {lang === 'fa'
          ? 'هیچ تحلیلی روی مسیرهای decode و verify بارگذاری نمی‌شود.'
          : 'No analytics loads on the decode or verify routes.'}
      </div>
    </AppShell>
  );
}

function codeOf(e: unknown, fallback: string): string {
  return fetchErrorCode(e, fallback);
}

// Unused-import guards kept for tree-shaking clarity.
void parseJson;
void (null as unknown as MouseEvent);
