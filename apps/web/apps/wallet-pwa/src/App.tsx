import { useEffect, useMemo, useReducer, useRef, useState, type MouseEvent } from 'react';
import {
  AppShell,
  Banner,
  Button,
  ErrorCard,
  Field,
  IndexerClient,
  LangToggle,
  NETWORKS,
  OhttpClient,
  TransportController,
  TrustBadge,
  allConsentGiven,
  attachResumeRefresh,
  buildAndSignShieldTx,
  buildAndSignTransferTx,
  buildUri,
  anchorStatusNote,
  cx,
  decodePublicAddress,
  decodeShieldedAddress,
  hashCm3,
  derivePublicEd25519KeypairFromSeed,
  detectPrfSupport,
  detectWasmCapabilities,
  encodePublicAddress,
  evaluateSend,
  fetchErrorCode,
  formatLem,
  inputClass,
  isAbortError,
  isBn254LeafTreeCompactPage,
  lemViewToBigInt,
  loadWasm,
  observedFrom,
  parseJson,
  parseLect1AmountLem,
  parseProgress,
  parseVaultInfo,
  planLect1Transfer,
  requiresConsent,
  sanitizeExplorerLocation,
  sanitizeMemoText,
  validateByocNodeUrl,
  type ByocNodeValidation,
  type CloudStatusResponse,
  type EdgeTelemetry,
  type FaucetBalanceResponse,
  type Lang,
  type Lect1AmountParse,
  type Lect1PlanResult,
  type Lect1SpendableUtxo,
  type LecWasm,
  type MaspAssetView,
  type NetworkId,
  type OnboardingAction,
  type OnboardingState,
  type PublicAccountResponse,
  type PublicAddressCheck,
  type PublicEd25519Keypair,
  type ShieldedParamsResponse,
  type ShieldedV3ParamsResponse,
  type CreatorKeyRecord,
  type ShieldedStatusResponse,
  type ShieldedSubmitResponse,
  type ShieldedNoteRecord,
  type ShieldedLeafRow,
  type OneTimeAddressRecord,
  type TransportConfig,
  type VaultInfo,
  type ViewingKeyExportAck,
  initialOnboarding,
  onboardingReducer,
  VIEWING_KEY_TYPED_WORD,
  decryptVaultRecord,
  encodeWalletVaultBodyHex,
  encryptVaultRecord,
  normalizeRecoveryPhrase,
  openVaultRecordStore,
  parseVaultAad,
  parseWalletVaultBodyHex,
  probePrfSupport,
  recoveryWordCount,
  retireOneTimeAddress,
  validateVaultRecord,
  type EncryptedVaultRecord,
  type VaultRecordStore,
} from '@lec/core';
import {
  CopyHash,
  Icon,
  LoadBadge,
  SidebarNav,
  StatusPill,
  type AppSwitcherItem,
  type LoadBadgeInfo,
  type NavItem as UiNavItem,
} from '@lec/ui';
import {
  ByocNodeSwitcher,
  HomeScreen,
  LegacyHalo2SyncDetails,
  LiveNodeCard,
  OnboardingScreen,
  ReceiveScreen,
  ShieldedPoolCard,
  ShieldedSendCard,
  ShieldedVoucherFaucetCard,
  UnlockWalletScreen,
  VaultScreen,
  isShieldedSendBusyPhase,
  bn254ScanStateLabel,
  scanStateLabel,
  parseAssetUnits,
  LEC_ASSET_ID_HEX,
  type BalanceView,
  type BridgeShieldUiState,
  type BridgeTab,
  type BridgeUnshieldUiState,
  type BridgeUpgradeUiState,
  type FaucetUiState,
  type PublicSendStatus,
  type GraftingInfo,
  type HomeAssetSummary,
  type HomeShieldedSummary,
  type ShieldedAssetOption,
  type ShieldedFaucetUiState,
  type ShieldedFlowProps,
  type ShieldedSendUiState,
  type ShieldedSubmitUiState,
  type VoucherFaucetUiState,
} from './screens';
import { DEFAULT_WALLET_NETWORK_ID } from './network';
import {
  SHIELDED_MINT_LABEL,
  deriveShieldedIdentityFromPhrase,
  isCanonicalFrHex,
  noteCommitmentHex,
  parseShieldedAmountLem,
  type ShieldedIdentity,
} from './shielded-keys';
import { frToLeHex, leHexToFrCanonical } from './shielded-poseidon';
import {
  ShieldedWitnessError,
  buildSelfTransferWitnessV2,
  buildShieldedSpendWitness,
  buildUnshieldWitnessV2,
  createShieldNote,
  createShieldedMintNote,
  shieldedNoteCounts,
  shieldedPendingLem,
  shieldedSpendableLem,
  syncShieldedNotesWithLeaves,
} from './shielded-witness';
import {
  activeOneTimeRecord,
  buildUnshieldPreview,
  decodeUnshieldRecipient,
  defaultUnshieldDeadline,
  generateNewOneTimeAddress,
  markOwnerOneTimeUsed,
  oneTimeAddressString,
  ownerPkBelongsToWallet,
  staticShieldedAddress,
  verifyOneTimeRecordDerivation,
} from './shielded-address';
import { ShieldedProverClient, proveAndSubmitShielded } from './prover-client';
import {
  ShieldedV3WitnessError,
  assetTagOfNote,
  buildLecs3TransferWitness,
  buildLecm3FaucetWitness,
} from './shielded-v3-witness';
import { ProverError, type ProverProgress } from './prover-protocol';
import { TokensScreen, type TokenSubTab } from './tokens-screens';

export const WALLET_WALLET_URL = '/';

/** Phase 14F (F-W-1) — the sidebar account chip address: the active one-time `zuot1…`
 * address when the local book has one, else the static `zu21…` address, else `''`.
 * It NEVER returns the legacy Halo2 `zut1…` address (the Send tab rejects it). */
export function sidebarShieldedAddressOf(args: {
  otAddresses: readonly OneTimeAddressRecord[];
  ownerPkHex: string | null;
  networkId: number;
}): string {
  const activeOt = activeOneTimeRecord(args.otAddresses);
  if (activeOt) {
    try {
      return oneTimeAddressString(activeOt, args.networkId);
    } catch {
      /* fall through to the static address */
    }
  }
  return staticShieldedAddress(args.ownerPkHex, args.networkId) ?? '';
}

const WALLET_VITE_ENV = (import.meta as unknown as { env?: Record<string, string | undefined> }).env ?? {};
// Wave 5 (Agent #662): real deployed Pages origins (dead *.lemonz.example removed).
export const WALLET_EXPLORER_URL = WALLET_VITE_ENV.VITE_EXPLORER_URL || 'https://lemonz-explorer-6zt.pages.dev';
export const WALLET_PORTAL_URL = WALLET_VITE_ENV.VITE_PORTAL_URL || 'https://lemonz-portal-quu.pages.dev';

type Tab = 'home' | 'receive' | 'send' | 'tokens' | 'vault' | 'settings';
type WasmLecWallet = InstanceType<LecWasm['LecWallet']>;
type WasmLecVault = Awaited<ReturnType<LecWasm['LecVault']['create']>>;

const UNKNOWN_BALANCE: BalanceView = {
  spendable: { unknown: 'E-0404' },
  pending: { unknown: 'E-0404' },
  incomplete: { unknown: 'E-0404' },
  restricted: { unknown: 'E-0404' },
  scanComplete: false,
  noteCount: 0,
};

const EMPTY_GRAFTING: GraftingInfo = { size: 0, completeSubtrees: 0, grafted: 0, verified: 0 };

const DEFAULT_TRANSPORT: TransportConfig = { mode: 'live' };

interface SendAssetRow {
  assetIdHex: string;
  symbol: string;
  decimals: number;
  spendable: bigint;
  pending: bigint;
  noteCount: number;
  hasCreatorKey?: boolean;
  status?: 'live' | 'pending' | 'created';
  name?: string;
  totalSupply?: string;
  maxSupply?: string;
  createdHeight?: number;
  txid?: string | null;
}

/**
 * Aggregate private MASP v3 token balances (non-LEC assets) for Home / Send from local
 * notes + encrypted `creatorKeys` + the live `/v1/masp/assets` registry metadata.
 */
function aggregateAssetsFromNotes(
  notes: readonly ShieldedNoteRecord[],
  creatorKeys: readonly CreatorKeyRecord[] = [],
  maspAssets: readonly MaspAssetView[] = [],
): SendAssetRow[] {
  const map = new Map<string, SendAssetRow>();
  for (const n of notes) {
    if (n.status === 'spent') continue;
    let tag = 0n;
    try {
      tag = assetTagOfNote(n);
    } catch {
      continue;
    }
    if (tag === 0n) continue;
    const key = (n.asset_id_hex ?? '').toLowerCase();
    const cur = map.get(key) ?? {
      assetIdHex: key,
      symbol: n.asset_symbol ?? 'TOKEN',
      decimals: n.asset_decimals ?? 0,
      spendable: 0n,
      pending: 0n,
      noteCount: 0,
    };
    const v = BigInt(n.value_lem);
    if (n.status === 'confirmed') {
      cur.spendable += v;
      cur.noteCount += 1;
    } else {
      cur.pending += v;
    }
    map.set(key, cur);
  }
  // Tokens created locally (LECMA1 CREATE_ASSET) live in the encrypted creatorKeys before
  // any minted cm3 note exists — keep them visible with an honest 0 balance.
  for (const key of creatorKeys) {
    if (!key.asset_id_hex || key.asset_id_hex === LEC_ASSET_ID_HEX) continue;
    const id = key.asset_id_hex.toLowerCase();
    const existing = map.get(id);
    if (existing) {
      existing.hasCreatorKey = true;
      if ((existing.symbol === 'TOKEN' || !existing.symbol) && key.symbol && key.symbol.trim().length > 0) {
        existing.symbol = key.symbol;
      }
      continue;
    }
    const symbol = key.symbol && key.symbol.trim().length > 0 ? key.symbol : `${id.slice(0, 10)}…`;
    map.set(id, {
      assetIdHex: id,
      symbol,
      decimals: typeof key.decimals === 'number' ? key.decimals : 0,
      spendable: 0n,
      pending: 0n,
      noteCount: 0,
      hasCreatorKey: true,
    });
  }
  const registry = new Map(maspAssets.map((a) => [a.asset_id.toLowerCase(), a]));
  for (const row of map.values()) {
    const reg = registry.get(row.assetIdHex);
    if (!reg) continue;
    if ((row.symbol === 'TOKEN' || !row.symbol) && reg.symbol) row.symbol = reg.symbol;
    if (row.noteCount === 0 && row.pending === 0n && typeof reg.decimals === 'number') row.decimals = reg.decimals;
    row.name = reg.name;
    row.totalSupply = reg.total_supply;
    row.maxSupply = reg.max_supply;
    row.createdHeight = reg.created_height;
    row.txid = reg.txid;
  }
  return [...map.values()];
}

/**
 * Home directory rows: local notes + creator keys + live `/v1/masp/assets` registry.
 * Badge semantics: `live` (in registry and minted/held), `created` (in registry with 0
 * supply and no minted notes yet), `pending` (creator key exists locally but the asset
 * is not in the mined registry yet — awaiting the next block).
 */
function buildHomeAssetRows(
  notes: readonly ShieldedNoteRecord[],
  creatorKeys: readonly CreatorKeyRecord[],
  maspAssets: readonly MaspAssetView[],
  registrySynced: boolean,
): HomeAssetSummary[] {
  const rows = aggregateAssetsFromNotes(notes, creatorKeys, maspAssets);
  const registry = new Map(maspAssets.map((a) => [a.asset_id.toLowerCase(), a]));
  const seen = new Set(rows.map((r) => r.assetIdHex));
  for (const reg of maspAssets) {
    const id = reg.asset_id.toLowerCase();
    if (!id || id === LEC_ASSET_ID_HEX || seen.has(id)) continue;
    seen.add(id);
    rows.push({
      assetIdHex: id,
      symbol: reg.symbol || `${id.slice(0, 10)}…`,
      decimals: typeof reg.decimals === 'number' ? reg.decimals : 0,
      spendable: 0n,
      pending: 0n,
      noteCount: 0,
      name: reg.name,
      totalSupply: reg.total_supply,
      maxSupply: reg.max_supply,
      createdHeight: reg.created_height,
      txid: reg.txid,
    });
  }
  return rows.map((row) => {
    const reg = registry.get(row.assetIdHex);
    const hasNotes = row.noteCount > 0 || row.pending > 0n;
    let status: 'live' | 'pending' | 'created';
    if (reg) {
      status = hasNotes || BigInt(reg.total_supply || '0') > 0n ? 'live' : 'created';
    } else if (registrySynced && row.hasCreatorKey && row.noteCount === 0) {
      status = 'pending';
    } else {
      status = hasNotes ? 'live' : 'created';
    }
    return {
      assetIdHex: row.assetIdHex,
      symbol: row.symbol,
      decimals: row.decimals,
      spendable: row.spendable,
      pending: row.pending,
      noteCount: row.noteCount,
      status,
      ...(row.name !== undefined ? { name: row.name } : {}),
      ...(row.totalSupply !== undefined ? { totalSupply: row.totalSupply } : {}),
      ...(row.maxSupply !== undefined ? { maxSupply: row.maxSupply } : {}),
      ...(row.createdHeight !== undefined ? { createdHeight: row.createdHeight } : {}),
      ...(row.txid !== undefined ? { txid: row.txid } : {}),
      ...(row.hasCreatorKey ? { hasCreatorKey: true } : {}),
    };
  });
}

function isLecNote(n: ShieldedNoteRecord): boolean {
  try {
    return assetTagOfNote(n) === 0n;
  } catch {
    return false;
  }
}

/**
 * Best-effort, fire-and-forget `navigator.storage.persist()` request so mobile/Safari ITP
 * does not evict the encrypted IndexedDB vault. Never throws and never rejects — safe in
 * SSR, vitest/jsdom, and browsers without the Storage API.
 */
export function requestStoragePersistence(): void {
  try {
    const nav = (globalThis as { navigator?: { storage?: { persist?: () => Promise<boolean> } } }).navigator;
    const storage = nav?.storage;
    if (!storage || typeof storage.persist !== 'function') return;
    const res = storage.persist();
    if (res && typeof (res as Promise<boolean>).catch === 'function') {
      (res as Promise<boolean>).catch(() => {
        /* best effort — persistence is advisory */
      });
    }
  } catch {
    /* non-browser env or blocked storage — ignore */
  }
}

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [tab, setTab] = useState<Tab>(() => {
    try {
      const h = typeof window !== 'undefined' ? window.location.hash : '';
      if (h === '#swap' || h === '#tokens') return 'tokens';
    } catch {
      /* ignore */
    }
    return 'home';
  });
  const [tokenSubTab, setTokenSubTab] = useState<TokenSubTab>(() => {
    try {
      const h = typeof window !== 'undefined' ? window.location.hash : '';
      if (h === '#create-token') return 'create';
    } catch {
      /* ignore */
    }
    return 'assets';
  });
  const [networkId, setNetworkId] = useState<NetworkId>(DEFAULT_WALLET_NETWORK_ID);
  const [wasm, setWasm] = useState<LecWasm | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [caps, setCaps] = useState(() => detectWasmCapabilities());

  const [onboarding, dispatchOnboarding] = useReducer(onboardingReducer, initialOnboarding);
  const walletRef = useRef<WasmLecWallet | null>(null);
  const wasmVaultRef = useRef<WasmLecVault | null>(null);

  const [addresses, setAddresses] = useState<string[]>([]);
  const [activeIndex, setActiveIndex] = useState(0);
  // Phase 8 Wave 2B — Public LEC (`LECT1`) identity derived from the wallet phrase.
  const [publicKeypair, setPublicKeypair] = useState<PublicEd25519Keypair | null>(null);
  const [publicAccount, setPublicAccount] = useState<PublicAccountResponse | null>(null);
  const [publicAccountError, setPublicAccountError] = useState<string | null>(null);
  const [publicLoading, setPublicLoading] = useState(false);
  const [pubRecipient, setPubRecipient] = useState('');
  const [pubAmount, setPubAmount] = useState('');
  const [pubSendStatus, setPubSendStatus] = useState<PublicSendStatus>({ phase: 'idle' });
  const [pubSendBusy, setPubSendBusy] = useState(false);
  // Phase 8B Wave 5 — live Shielded pool status + params + raw LECS1 submit state.
  const [shieldedStatus, setShieldedStatus] = useState<ShieldedStatusResponse | null>(null);
  const [shieldedStatusError, setShieldedStatusError] = useState<string | null>(null);
  const [shieldedParams, setShieldedParams] = useState<ShieldedParamsResponse | null>(null);
  const [shieldedParamsError, setShieldedParamsError] = useState<string | null>(null);
  const [shieldedLoading, setShieldedLoading] = useState(false);
  const [shieldedSubmitBusy, setShieldedSubmitBusy] = useState(false);
  const [shieldedSubmitState, setShieldedSubmitState] = useState<ShieldedSubmitUiState>({ phase: 'idle' });
  const [liveNode, setLiveNode] = useState<CloudStatusResponse | null>(null);
  const [liveNodeError, setLiveNodeError] = useState<string | null>(null);
  // Phase 8 Wave 4 (P2): single-flight /v1/status refresh shared by the card Refresh button,
  // refreshPublicAccount and resume refresh — stale responses are dropped via the seq guard.
  const nodeStatusInFlightRef = useRef<Promise<void> | null>(null);
  const nodeStatusSeqRef = useRef(0);
  const [faucetBalance, setFaucetBalance] = useState<FaucetBalanceResponse | null>(null);
  const [faucetBalanceError, setFaucetBalanceError] = useState<string | null>(null);
  const [faucetState, setFaucetState] = useState<FaucetUiState>({ phase: 'idle' });
  const [balance, setBalance] = useState<BalanceView>(UNKNOWN_BALANCE);
  const [progress, setProgress] = useState<ReturnType<typeof parseProgress>>(null);
  const [grafting, setGrafting] = useState<GraftingInfo>(EMPTY_GRAFTING);
  const [lastHeight, setLastHeight] = useState<number | null>(null);
  const [anchorNote, setAnchorNote] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncErrorCode, setSyncErrorCode] = useState<string | null>(null);
  // Phase 12B F-1 — set when a live Cloud-LEC /v1/compact page is the BN254 Groth16 chain
  // (note_tree_size > 0 with zero legacy Halo2 actions): shielded leaves sync via
  // /v1/shielded/leaves and the legacy Halo2 frontier scan does not apply (no E-0403).
  const [bn254ChainTip, setBn254ChainTip] = useState<number | null>(null);

  const [transportConfig, setTransportConfig] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [draftTransport, setDraftTransport] = useState<TransportConfig>(DEFAULT_TRANSPORT);
  const [trustTick, setTrustTick] = useState(0);
  const [telemetry, setTelemetry] = useState<EdgeTelemetry | null>(null);
  const [byocInput, setByocInput] = useState('');
  const [byocAppliedKind, setByocAppliedKind] = useState<'https' | 'loopback' | null>(null);

  const [uriAmount, setUriAmount] = useState('');
  const [uriMemo, setUriMemo] = useState('');
  const [uriMessage, setUriMessage] = useState('');
  const [builtUri, setBuiltUri] = useState<string | null>(null);
  const [uriError, setUriError] = useState<string | null>(null);

  const [sendAddress, setSendAddress] = useState('');
  const [sendAmount, setSendAmount] = useState('');
  const [sendMemo, setSendMemo] = useState('');
  const [history, setHistory] = useState<string[]>([]);
  const [privacyOpen, setPrivacyOpen] = useState(false);
  const [accepted, setAccepted] = useState<string[]>([]);
  const [sendErrorCode, setSendErrorCode] = useState<string | null>(null);
  const [sendResult, setSendResult] = useState<{ txid: string; feeLem: string; changeLem: string; proofBytes: number } | null>(null);

  const [vaultInfo, setVaultInfo] = useState<VaultInfo>(parseVaultInfo(''));
  const [unlocked, setUnlocked] = useState(false);
  const [password, setPassword] = useState('');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [vaultErrorCode, setVaultErrorCode] = useState<string | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [newRecoveryPhrase, setNewRecoveryPhrase] = useState('');
  const [backupRevealed, setBackupRevealed] = useState(false);
  const [prfCredentialId, setPrfCredentialId] = useState<string | null>(null);
  const [viewKeyAck, setViewKeyAck] = useState<ViewingKeyExportAck>({ warningRead: false, confirmChecked: false, typedWord: '' });
  const [viewKeyDialogOpen, setViewKeyDialogOpen] = useState(false);
  const [viewKeyRevealed, setViewKeyRevealed] = useState(false);

  // Wave 6 — encrypted IndexedDB vault (only {version, salt, kdf_params, nonce, ciphertext, aad}).
  const vaultStoreRef = useRef<VaultRecordStore | null>(null);
  const passphraseRef = useRef<string>('');
  /** Serializes `persistEncryptedVault` calls (WASM seal + IndexedDB save are not re-entrant). */
  const persistChainRef = useRef<Promise<boolean>>(Promise.resolve(true));
  const [storedRecord, setStoredRecord] = useState<EncryptedVaultRecord | null>(null);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockBusy, setUnlockBusy] = useState(false);
  const [vaultPersisted, setVaultPersisted] = useState(false);
  const vaultStateRef = useRef({
    networkId,
    history,
    addresses,
    phrase: '',
    shieldedNotes: [] as ShieldedNoteRecord[],
    otAddresses: [] as OneTimeAddressRecord[],
    otNextIndex: 0,
    creatorKeys: [] as CreatorKeyRecord[],
  });

  // Phase 8B Wave 7C-4 — real shielded identity, encrypted notes, faucet mint + Send Shielded (LECS1).
  const [shieldedIdentity, setShieldedIdentity] = useState<ShieldedIdentity | null>(null);
  const [shieldedNotes, setShieldedNotes] = useState<ShieldedNoteRecord[]>([]);
  const shieldedNotesRef = useRef<ShieldedNoteRecord[]>([]);
  shieldedNotesRef.current = shieldedNotes;
  const [shieldedLeafSyncBusy, setShieldedLeafSyncBusy] = useState(false);
  /** True once /v1/shielded/leaves was fetched successfully for this wallet (0 notes is a real 0). */
  const [shieldedNotesSynced, setShieldedNotesSynced] = useState(false);
  const [shieldedFaucetState, setShieldedFaucetState] = useState<ShieldedFaucetUiState>({ phase: 'idle' });
  const [shieldedFaucetBusy, setShieldedFaucetBusy] = useState(false);
  const [shieldedSendRecipient, setShieldedSendRecipient] = useState('');
  const [shieldedSendAmount, setShieldedSendAmount] = useState('');
  const [shieldedSendState, setShieldedSendState] = useState<ShieldedSendUiState>({ phase: 'idle' });
  const [shieldedSendBusy, setShieldedSendBusy] = useState(false);
  const [shieldedImportText, setShieldedImportText] = useState('');
  const [shieldedImportMessage, setShieldedImportMessage] = useState<{ ok: boolean; code?: string | null; message?: string | null } | null>(null);
  const proverClientRef = useRef<ShieldedProverClient | null>(null);
  const shieldedSendTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const shieldedSendAbortedRef = useRef(false);

  // Phase 9 Wave 2B — Bridge: Shield (Public → Private) + Unshield (Circuit v2).
  const [bridgeTab, setBridgeTab] = useState<BridgeTab>('shield');
  const [bridgeAmount, setBridgeAmount] = useState('');
  const [bridgeStatus, setBridgeStatus] = useState<BridgeShieldUiState>({ phase: 'idle' });
  const [bridgeBusy, setBridgeBusy] = useState(false);

  // Phase 9B Wave 2C — local one-time/stealth address book (vault-only, encrypted).
  const [otAddresses, setOtAddresses] = useState<OneTimeAddressRecord[]>([]);
  const otAddressesRef = useRef<OneTimeAddressRecord[]>([]);
  otAddressesRef.current = otAddresses;
  const [otNextIndex, setOtNextIndex] = useState(0);
  const otNextIndexRef = useRef(0);
  otNextIndexRef.current = otNextIndex;
  // Phase 14D — one-time private-token creator authority keys (encrypted vault only).
  const [creatorKeys, setCreatorKeys] = useState<CreatorKeyRecord[]>([]);
  const creatorKeysRef = useRef<CreatorKeyRecord[]>([]);
  creatorKeysRef.current = creatorKeys;
  // Phase 14D — MASP v3 params, selected send asset, voucher faucet state.
  const [v3Params, setV3Params] = useState<ShieldedV3ParamsResponse | null>(null);
  // Phase 15 Package B — live `/v1/masp/assets` registry (fail-soft; Home still works offline).
  const [maspAssets, setMaspAssets] = useState<MaspAssetView[]>([]);
  const [maspAssetsSynced, setMaspAssetsSynced] = useState(false);
  const maspAssetsSeqRef = useRef(0);
  const maspAssetsRef = useRef<MaspAssetView[]>([]);
  maspAssetsRef.current = maspAssets;
  const [sendAssetIdHex, setSendAssetIdHex] = useState<string>(LEC_ASSET_ID_HEX);
  const [voucherFaucetState, setVoucherFaucetState] = useState<VoucherFaucetUiState>({ phase: 'idle' });
  const [voucherFaucetBusy, setVoucherFaucetBusy] = useState(false);
  const [oneTimeBusy, setOneTimeBusy] = useState(false);
  const [oneTimeMessage, setOneTimeMessage] = useState<{ ok: boolean; code?: string | null; message?: string | null } | null>(null);
  const otAutoKeyRef = useRef<string | null>(null);
  const otReconcileInFlightRef = useRef(false);
  // Phase 9B Wave 2C — live Unshield (z→t) + v1 Legacy Upgrade state.
  const [unshieldNoteCm, setUnshieldNoteCm] = useState<string | null>(null);
  const [unshieldRecipient, setUnshieldRecipient] = useState('');
  const [unshieldAmount, setUnshieldAmount] = useState('');
  const [unshieldStatus, setUnshieldStatus] = useState<BridgeUnshieldUiState>({ phase: 'idle' });
  const [unshieldBusy, setUnshieldBusy] = useState(false);
  const [upgradeStatus, setUpgradeStatus] = useState<BridgeUpgradeUiState | null>(null);
  const [upgradeBusy, setUpgradeBusy] = useState(false);

  vaultStateRef.current = {
    networkId,
    history,
    addresses,
    phrase: onboarding.recoveryPhrase || newRecoveryPhrase,
    shieldedNotes,
    otAddresses,
    otNextIndex,
    creatorKeys,
  };

  // The wallet's public (`tut…`) LEC address is derived from its deterministic
  // Ed25519 public key (network byte 0x54 testnet; other networks encode their own hrp).
  const publicAddress = useMemo(() => {
    if (!publicKeypair) return '';
    try {
      return encodePublicAddress(publicKeypair.accountId, networkId);
    } catch {
      return '';
    }
  }, [publicKeypair, networkId]);

  // Strip any sensitive query/hash from the address bar (defense in depth).
  useEffect(() => {
    try {
      sanitizeExplorerLocation(window.location, window.history);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang === 'fa' ? 'fa' : 'en';
    document.documentElement.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }, [lang]);

  useEffect(() => {
    let cancelled = false;
    loadWasm()
      .then((w) => {
        if (cancelled) return;
        setWasm(w);
        setCaps(detectWasmCapabilities());
      })
      .catch(() => {
        if (!cancelled) setInitError('E-0611');
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const store = await openVaultRecordStore();
        if (cancelled) return;
        vaultStoreRef.current = store;
        const raw = await store.load();
        if (cancelled) return;
        if (validateVaultRecord(raw)) {
          setStoredRecord(raw);
        }
      } catch {
        /* storage unavailable — stay on onboarding */
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const ohttpClient: OhttpClient | null = useMemo(() => {
    if (!wasm) return null;
    return new OhttpClient(() => wasm, { keyId: transportConfig.ohttpKeyId ?? null });
  }, [wasm, transportConfig.ohttpKeyId]);

  const transport = useMemo(() => {
    return new TransportController(
      transportConfig,
      (input, init) => fetch(input, init),
      ohttpClient,
      (t) => setTelemetry((prev) => (t.load === 'unknown' && prev && t.status === null ? { ...t, load: prev.load } : t)),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transportConfig, ohttpClient, trustTick]);

  const trustState = transport.trustState;

  // ---- Live Testnet node status (same-origin /v1 proxy) + honest faucet balance -------
  const refreshNodeStatus = (): Promise<void> => {
    if (transport.trustState === 'blocked') {
      nodeStatusInFlightRef.current = null;
      setLiveNode(null);
      setLiveNodeError('E-0501');
      return Promise.resolve();
    }
    if (nodeStatusInFlightRef.current) return nodeStatusInFlightRef.current;
    const seq = ++nodeStatusSeqRef.current;
    const run = (async () => {
      try {
        const st = await new IndexerClient(transport).status();
        if (seq !== nodeStatusSeqRef.current) return;
        setLiveNode(st);
        setLiveNodeError(null);
      } catch (e) {
        // Tab-suspend abort: keep the last valid node status — never flash a fake error.
        if (seq !== nodeStatusSeqRef.current || isAbortError(e)) return;
        setLiveNode(null);
        setLiveNodeError(fetchErrorCode(e, 'E-0404'));
      } finally {
        if (nodeStatusSeqRef.current === seq) nodeStatusInFlightRef.current = null;
      }
    })();
    nodeStatusInFlightRef.current = run;
    return run;
  };

  useEffect(() => {
    void refreshNodeStatus();
    return () => {
      // Invalidate an in-flight response from this transport/tick; the next effect run refetches once.
      nodeStatusSeqRef.current += 1;
      nodeStatusInFlightRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transport, trustTick]);

  // Phase 14D — no public account / public faucet polling: the chain is Shielded-Only.

  /**
   * Phase 15 Package B — fail-soft `GET /v1/masp/assets` fetch. Offline / rate-limited
   * (429) / 5xx never breaks Home: the last known registry is kept and local rows stay
   * visible with honest local badges instead of a fabricated "Pending" claim.
   */
  const refreshMaspAssets = async (): Promise<void> => {
    if (transport.trustState === 'blocked') return;
    const seq = ++maspAssetsSeqRef.current;
    try {
      const res = await new IndexerClient(transport).maspAssets();
      if (maspAssetsSeqRef.current !== seq) return;
      setMaspAssets(Array.isArray(res.assets) ? res.assets : []);
      setMaspAssetsSynced(true);
    } catch (e) {
      if (maspAssetsSeqRef.current !== seq) return;
      if (!isAbortError(e)) setMaspAssetsSynced(false);
    }
  };

  // Phase 8B Wave 5 — live Shielded pool status (`/v1/shielded/status`) + pinned params (`/v1/shielded/params`).
  const refreshShielded = async (): Promise<void> => {
    if (transport.trustState === 'blocked') {
      setShieldedStatus(null);
      setShieldedStatusError('E-0501');
      setShieldedParams(null);
      setShieldedParamsError('E-0501');
      return;
    }
    setShieldedLoading(true);
    try {
      const st = await new IndexerClient(transport).shieldedStatus();
      setShieldedStatus(st);
      setShieldedStatusError(null);
    } catch (e) {
      if (!isAbortError(e)) {
        setShieldedStatus(null);
        setShieldedStatusError(fetchErrorCode(e, 'E-0404'));
      }
    }
    try {
      const p = await new IndexerClient(transport).shieldedParams();
      setShieldedParams(p);
      setShieldedParamsError(null);
    } catch (e) {
      if (!isAbortError(e)) {
        setShieldedParams(null);
        setShieldedParamsError(fetchErrorCode(e, 'E-0404'));
      }
    }
    try {
      const p3 = await new IndexerClient(transport).shieldedV3Params();
      setV3Params(p3);
    } catch {
      setV3Params(null);
    }
    await refreshMaspAssets();
    setShieldedLoading(false);
  };

  useEffect(() => {
    void refreshShielded();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [transport, trustTick]);

  const handleShieldedSubmit = async (bytes: Uint8Array) => {
    if (transport.trustState === 'blocked') {
      setShieldedSubmitState({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    setShieldedSubmitBusy(true);
    setShieldedSubmitState({ phase: 'submitting' });
    try {
      const res = await new IndexerClient(transport).submitShieldedBundle(bytes);
      setShieldedSubmitState({ phase: 'ok', response: res });
      await refreshShielded();
    } catch (e) {
      if (isAbortError(e)) {
        setShieldedSubmitBusy(false);
        return;
      }
      const err = e as { message?: string };
      setShieldedSubmitState({
        phase: 'error',
        errorCode: fetchErrorCode(e, 'E-0404'),
        errorMessage: err?.message ?? String(e),
      });
    }
    setShieldedSubmitBusy(false);
  };

  // ---- Phase 8B Wave 7C-4 — shielded identity, encrypted notes, faucet mint + Send Shielded ----

  // Deterministic BN254 shielded identity from the wallet phrase (in memory only).
  const phraseForShielded = onboarding.recoveryPhrase || newRecoveryPhrase;
  useEffect(() => {
    if (!walletReady(onboarding) || !phraseForShielded) {
      setShieldedIdentity(null);
      return;
    }
    let cancelled = false;
    deriveShieldedIdentityFromPhrase(phraseForShielded)
      .then((id) => {
        if (!cancelled) setShieldedIdentity(id);
      })
      .catch(() => {
        if (!cancelled) setShieldedIdentity(null);
      });
    return () => {
      cancelled = true;
    };
  }, [onboarding.step, phraseForShielded]);

  // Phase 9B — ensure a fresh one-time address exists when the Receive tab opens
  // (once per shielded identity; encrypted persistence only — rolled back on failure).
  useEffect(() => {
    if (tab !== 'receive') return;
    if (!walletReady(onboarding)) return;
    if (!shieldedIdentity) return;
    if (otAddressesRef.current.length > 0) return;
    if (otAutoKeyRef.current === shieldedIdentity.ownerPkHex) return;
    otAutoKeyRef.current = shieldedIdentity.ownerPkHex;
    void handleNewOneTimeAddress();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, onboarding.step, shieldedIdentity]);

  // Terminate any live prover worker + timer when the app unmounts / page hides.
  useEffect(() => {
    const dispose = () => {
      proverClientRef.current?.dispose();
      if (shieldedSendTimerRef.current) {
        clearInterval(shieldedSendTimerRef.current);
        shieldedSendTimerRef.current = null;
      }
    };
    if (typeof window !== 'undefined') window.addEventListener('pagehide', dispose);
    return () => {
      if (typeof window !== 'undefined') window.removeEventListener('pagehide', dispose);
      dispose();
    };
  }, []);

  /** Update shielded notes in memory + persist them inside the encrypted vault body. */
  const applyShieldedNotes = async (next: ShieldedNoteRecord[]): Promise<boolean> => {
    setShieldedNotes(next);
    shieldedNotesRef.current = next;
    vaultStateRef.current = { ...vaultStateRef.current, shieldedNotes: next };
    return persistEncryptedVault(undefined, next);
  };

  /** Update the local one-time address book + persist it inside the encrypted vault body. */
  const applyOneTimeAddresses = async (next: OneTimeAddressRecord[], nextIndex: number): Promise<boolean> => {
    setOtAddresses(next);
    otAddressesRef.current = next;
    setOtNextIndex(nextIndex);
    otNextIndexRef.current = nextIndex;
    vaultStateRef.current = { ...vaultStateRef.current, otAddresses: next, otNextIndex: nextIndex };
    return persistEncryptedVault();
  };

  /** Update notes + one-time address book together and persist ONCE (encrypted). */
  const applyNotesAndOneTime = async (
    nextNotes: ShieldedNoteRecord[],
    nextBook: OneTimeAddressRecord[],
    nextIndex: number,
  ): Promise<boolean> => {
    setShieldedNotes(nextNotes);
    shieldedNotesRef.current = nextNotes;
    setOtAddresses(nextBook);
    otAddressesRef.current = nextBook;
    setOtNextIndex(nextIndex);
    otNextIndexRef.current = nextIndex;
    vaultStateRef.current = {
      ...vaultStateRef.current,
      shieldedNotes: nextNotes,
      otAddresses: nextBook,
      otNextIndex: nextIndex,
    };
    return persistEncryptedVault(undefined, nextNotes);
  };

  /**
   * Phase 9B — generate + ENCRYPTED-persist a fresh one-time address (`zuot1…`).
   * Zero network calls; the encrypted vault body is the ONLY place it is stored.
   * If the encrypted save fails (no vault password) the address is rolled back and
   * never displayed.
   */
  const handleNewOneTimeAddress = async (): Promise<void> => {
    if (oneTimeBusy) return;
    const id = shieldedIdentity;
    if (!id) {
      setOneTimeMessage({ ok: false, code: 'E-0611', message: 'shielded identity not derived yet' });
      return;
    }
    setOneTimeBusy(true);
    const prevBook = otAddressesRef.current;
    const prevIndex = otNextIndexRef.current;
    try {
      // Phase 12B F-2 — retire every previous `fresh` one-time address before rotating in a
      // new one. `used` entries stay `used` (never overwritten); both `used` and `retired`
      // stay in the book + local scan set so old addresses still receive/spend funds
      // (retirement is local display policy only — it never blocks funds). The whole book
      // is persisted in ONE encrypted vault save below.
      let rotatedBook = prevBook;
      for (const r of prevBook) {
        if (r.status === 'fresh') rotatedBook = retireOneTimeAddress(rotatedBook, r.index);
      }
      const gen = generateNewOneTimeAddress({
        nkHex: id.nkHex,
        networkId,
        otAddresses: rotatedBook,
        otNextIndex: prevIndex,
        nowSec: Math.floor(Date.now() / 1000),
      });
      const persisted = await applyOneTimeAddresses(gen.otAddresses, gen.otNextIndex);
      if (!persisted) {
        setOtAddresses(prevBook);
        otAddressesRef.current = prevBook;
        setOtNextIndex(prevIndex);
        otNextIndexRef.current = prevIndex;
        vaultStateRef.current = { ...vaultStateRef.current, otAddresses: prevBook, otNextIndex: prevIndex };
        setOneTimeMessage({
          ok: false,
          code: 'E-0702',
          message: 'set a vault password first so the one-time address is saved encrypted',
        });
      } else {
        setOneTimeMessage({ ok: true });
      }
    } catch (e) {
      setOneTimeMessage({ ok: false, code: 'E-1103', message: e instanceof Error ? e.message : String(e) });
    }
    setOneTimeBusy(false);
  };

  /**
   * Phase 9B — when a confirmed note is owned by a one-time address, mark it
   * `used` (reuse → `use_count++`) and auto-rotate a fresh address if it was fresh.
   * Prior `d_i`s stay in the vault + scan set (funds always spendable).
   */
  const reconcileOneTimeOnNotes = async (notes: ShieldedNoteRecord[]): Promise<void> => {
    const id = shieldedIdentity;
    if (!id) return;
    if (otReconcileInFlightRef.current) return;
    otReconcileInFlightRef.current = true;
    try {
    let book = otAddressesRef.current;
    let nextIdx = otNextIndexRef.current;
    let bookChanged = false;
    let notesChanged = false;
    let nextNotes = notes;
    const nowSec = Math.floor(Date.now() / 1000);
    for (const n of notes) {
      if (n.status !== 'confirmed') continue;
      const rec = book.find((r) => r.owner_pk_hex.toLowerCase() === n.owner_pk_hex.toLowerCase());
      if (!rec) continue;
      if (n.ot_reconciled) continue;
      const wasFresh = rec.status === 'fresh';
      const marked = markOwnerOneTimeUsed(book, n.owner_pk_hex, n.cm_hex, nowSec);
      book = marked.otAddresses;
      bookChanged = true;
      if (wasFresh) {
        const gen = generateNewOneTimeAddress({
          nkHex: id.nkHex,
          networkId,
          otAddresses: book,
          otNextIndex: nextIdx,
          nowSec,
        });
        book = gen.otAddresses;
        nextIdx = gen.otNextIndex;
      }
      nextNotes = nextNotes.map((x) =>
        x.cm_hex === n.cm_hex
          ? {
              ...x,
              address_kind: 'one_time' as const,
              address_index: rec.index,
              note_version: (x.note_version === 3 ? 3 : 2) as 2 | 3,
              ot_reconciled: true,
            }
          : x,
      );
      notesChanged = true;
    }
    if (bookChanged || notesChanged) {
      await applyNotesAndOneTime(nextNotes, book, nextIdx);
    }
    } finally {
      otReconcileInFlightRef.current = false;
    }
  };

  // Phase 9B — when the shielded identity finishes deriving (or notes change), reconcile
  // any already-confirmed note owned by a one-time address (marks used + rotates).
  useEffect(() => {
    if (!shieldedIdentity) return;
    if (shieldedNotes.every((n) => n.status !== 'confirmed')) return;
    void reconcileOneTimeOnNotes(shieldedNotesRef.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shieldedIdentity, shieldedNotes]);

  /** Fetch ALL canonical NCT leaf pages (`GET /v1/shielded/leaves`, 512/page, bounded). */
  const fetchAllShieldedLeaves = async (): Promise<{ leaves: ShieldedLeafRow[]; noteRoot: string | null }> => {
    const client = new IndexerClient(transport);
    const all: ShieldedLeafRow[] = [];
    let noteRoot: string | null = null;
    let from = 0;
    for (let page = 0; page < 64; page++) {
      const res = await client.shieldedLeaves(from, 512);
      if (typeof res.note_root === 'string' && /^[0-9a-fA-F]{64}$/.test(res.note_root)) {
        noteRoot = res.note_root.toLowerCase();
      }
      const rows = Array.isArray(res.leaves) ? res.leaves : [];
      all.push(...rows);
      if (rows.length < 512) break;
      const last = rows[rows.length - 1];
      const nextFrom = typeof last?.leaf_index === 'number' ? last.leaf_index + 1 : from + rows.length;
      if (nextFrom <= from) break;
      from = nextFrom;
    }
    all.sort((a, b) => (a.leaf_index ?? 0) - (b.leaf_index ?? 0));
    return { leaves: all, noteRoot };
  };

  const syncShieldedLeaves = async (): Promise<{ ok: boolean; matched?: number; code?: string }> => {
    if (transport.trustState === 'blocked') return { ok: false, code: 'E-0501' };
    setShieldedLeafSyncBusy(true);
    try {
      const { leaves, noteRoot } = await fetchAllShieldedLeaves();
      const sync = syncShieldedNotesWithLeaves(shieldedNotesRef.current, leaves, noteRoot);
      if (sync.changed) await applyShieldedNotes(sync.notes);
      // Phase 9B — receipt at a one-time address ⇒ mark used + auto-rotate (local).
      await reconcileOneTimeOnNotes(shieldedNotesRef.current);
      setShieldedNotesSynced(true);
      void refreshMaspAssets();
      return { ok: true, matched: sync.matched };
    } catch (e) {
      if (isAbortError(e)) return { ok: false, code: 'E-0404' };
      return { ok: false, code: fetchErrorCode(e, 'E-0404') };
    } finally {
      setShieldedLeafSyncBusy(false);
    }
  };

  /**
   * `Request Shielded 10 LEC (Faucet)` — Client-Blind Mint.
   * CRITICAL (Suçuk #721): the note `{ rcm, rho, value, cm }` is saved ENCRYPTED in
   * IndexedDB BEFORE `POST /v1/faucet/shielded`; if that local save fails, nothing is sent.
   */
  const handleRequestShieldedFaucet = async () => {
    if (shieldedFaucetBusy) return;
    if (transport.trustState === 'blocked') {
      setShieldedFaucetState({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const id = shieldedIdentity;
    if (!id?.ownerPkHex) {
      setShieldedFaucetState({ phase: 'error', errorCode: 'E-0611', errorMessage: 'shielded identity not derived yet' });
      return;
    }
    setShieldedFaucetBusy(true);
    setShieldedFaucetState({ phase: 'requesting' });
    const note = createShieldedMintNote({ ownerPkHex: id.ownerPkHex });
    const prevNotes = shieldedNotesRef.current;
    // 1) PRE-SAVE the full note (rho/rcm/value/cm) encrypted before any network call.
    const persisted = await applyShieldedNotes([...prevNotes, note]);
    if (!persisted) {
      setShieldedNotes(prevNotes);
      shieldedNotesRef.current = prevNotes;
      vaultStateRef.current = { ...vaultStateRef.current, shieldedNotes: prevNotes };
      setShieldedFaucetState({
        phase: 'error',
        errorCode: 'E-0702',
        errorMessage: 'set a vault password first so the shielded note is saved encrypted before minting',
      });
      setShieldedFaucetBusy(false);
      return;
    }
    // 2) Only the commitment crosses the wire: { cm_hex } (NO auto-retry).
    try {
      const res = await new IndexerClient(transport).shieldedFaucetMint(note.cm_hex);
      setShieldedFaucetState({
        phase: 'ok',
        label: res.label || SHIELDED_MINT_LABEL,
        cm_hex: res.cm_hex || note.cm_hex,
        value_lem: res.value_lem || note.value_lem,
        nonce: res.nonce ?? null,
        mint_id: typeof res.mint_id === 'number' ? res.mint_id : null,
      });
      const withMint = shieldedNotesRef.current.map((n) =>
        n.cm_hex === note.cm_hex
          ? { ...n, nonce: res.nonce ?? null, mint_id: typeof res.mint_id === 'number' ? res.mint_id : null }
          : n,
      );
      await applyShieldedNotes(withMint);
    } catch (e) {
      if (!isAbortError(e)) {
        const err = e as { message?: string };
        setShieldedFaucetState({
          phase: 'error',
          errorCode: fetchErrorCode(e, 'E-0404'),
          errorMessage: err?.message ?? String(e),
        });
      }
      // The saved pending note stays in the encrypted vault — never deleted/lost.
    }
    setShieldedFaucetBusy(false);
  };

  const handleCancelShieldedSend = () => {
    // Set the abort flag (covers the pre-worker witness build) and call
    // worker.terminate() ⇒ WASM RAM freed immediately; pending promise rejects E-0501.
    shieldedSendAbortedRef.current = true;
    proverClientRef.current?.cancel();
  };

  /**
   * Phase 14D — Real `Send Shielded (LECS3 / MASP v3)`: rebuild the NCT path locally →
   * prove `LECW3` in the dedicated worker → POST the 420-byte `LECS3` bundle to
   * `/v1/submit` (application/lecs3, single attempt). Hides sender, receiver, amount
   * AND asset type. Legacy v1/v2 LEC notes spend through the `is_legacy` branch.
   */
  const handleSendShielded = async () => {
    if (shieldedSendBusy || !shieldedIdentity) return;
    if (transport.trustState === 'blocked') {
      setShieldedSendState({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const assetHex = (sendAssetIdHex || LEC_ASSET_ID_HEX).toLowerCase();
    const isLecAsset = assetHex === LEC_ASSET_ID_HEX;
    const assetRows = aggregateAssetsFromNotes(shieldedNotesRef.current, creatorKeysRef.current, maspAssetsRef.current);
    const selected = isLecAsset ? null : assetRows.find((a) => a.assetIdHex === assetHex) ?? null;
    const decimals = isLecAsset ? 8 : selected?.decimals ?? 0;
    const amount = isLecAsset ? parseShieldedAmountLem(shieldedSendAmount) : parseAssetUnits(shieldedSendAmount, decimals);
    if (amount === null || amount <= 0n) {
      setShieldedSendState({ phase: 'error', errorCode: 'E-1103', errorMessage: 'invalid amount' });
      return;
    }
    // Recipient: zuot1…/zu2… address → owner_pk, or a 64-hex canonical owner_pk.
    // Phase 14F (F-W-1) — accept BOTH v2 shielded forms: static `zu21…` and one-time `zuot1…`.
    const rawRecipient = shieldedSendRecipient.trim();
    let recipientHex = rawRecipient.toLowerCase();
    if (/^(zu21|zuot1)/i.test(rawRecipient)) {
      const lower = rawRecipient.toLowerCase();
      let dec = decodeShieldedAddress(lower, networkId);
      if (!dec.ok && dec.reason === 'wrong-network') dec = decodeShieldedAddress(lower, 0x54);
      if (!dec.ok && dec.reason === 'wrong-network') dec = decodeShieldedAddress(lower, 0x4c);
      if (!dec.ok) {
        setShieldedSendState({ phase: 'error', errorCode: dec.code, errorMessage: dec.message });
        return;
      }
      recipientHex = dec.ownerPkHex.toLowerCase();
    }
    const recipientFr = leHexToFrCanonical(recipientHex);
    if (recipientFr === null || recipientFr === 0n) {
      setShieldedSendState({ phase: 'error', errorCode: 'E-1103', errorMessage: 'recipient must be a zuot1…/zu2… address or a canonical owner_pk' });
      return;
    }
    const assetTag = isLecAsset ? 0n : assetTagOfNote({ asset_id_hex: assetHex });
    const candidates = shieldedNotesRef.current
      .filter(
        (n) =>
          n.status === 'confirmed' &&
          typeof n.leaf_index === 'number' &&
          assetTagOfNote(n) === assetTag &&
          BigInt(n.value_lem) >= amount,
      )
      .slice()
      .sort((a, b) => {
        // Prefer v3 cm3 notes; fall back to legacy v1/v2 LEC notes via is_legacy.
        const av = a.note_version === 3 ? 0 : 1;
        const bv = b.note_version === 3 ? 0 : 1;
        if (av !== bv) return av - bv;
        return BigInt(b.value_lem) > BigInt(a.value_lem) ? 1 : BigInt(b.value_lem) < BigInt(a.value_lem) ? -1 : 0;
      });
    const note = candidates[0];
    if (!note) {
      setShieldedSendState({
        phase: 'error',
        errorCode: 'E-1103',
        errorMessage: 'no single confirmed shielded note of this asset covers the amount — sync shielded leaves first',
      });
      return;
    }
    setShieldedSendBusy(true);
    shieldedSendAbortedRef.current = false;
    const start = Date.now();
    setShieldedSendState({ phase: 'preparing_witness', elapsedMs: 0, progress: null });
    if (shieldedSendTimerRef.current) clearInterval(shieldedSendTimerRef.current);
    shieldedSendTimerRef.current = setInterval(() => {
      setShieldedSendState((prev) =>
        isShieldedSendBusyPhase(prev.phase) ? { ...prev, elapsedMs: Date.now() - start } : prev,
      );
    }, 100);
    const onProgress = (p: ProverProgress) => {
      setShieldedSendState({
        phase: p.stage,
        elapsedMs: p.elapsedMs,
        progress: {
          ...(p.loaded !== undefined ? { loaded: p.loaded } : {}),
          ...(p.total !== undefined ? { total: p.total } : {}),
          ...(p.source ? { source: p.source } : {}),
          ...(p.message ? { message: p.message } : {}),
        },
      });
    };
    let witness: Uint8Array | null = null;
    try {
      // 1) Fetch the canonical leaf list and rebuild the exact depth-32 Merkle path.
      const { leaves, noteRoot } = await fetchAllShieldedLeaves();
      if (!noteRoot) throw new ShieldedV3WitnessError('E-1109', 'server did not return note_root');
      for (let i = 0; i < leaves.length; i++) {
        if (leaves[i]!.leaf_index !== i) {
          throw new ShieldedV3WitnessError('E-1109', `leaf list is not contiguous from 0 (gap at ${i})`);
        }
      }
      const built = buildLecs3TransferWitness({
        note,
        nkHex: shieldedIdentity.nkHex,
        staticOwnerPkHex: shieldedIdentity.ownerPkHex,
        otAddresses: otAddressesRef.current,
        leavesHex: leaves.map((l) => l.cm_hex.toLowerCase()),
        expectedRootHex: noteRoot,
        recipientOwnerPkHex: recipientHex,
        amountLem: amount,
      });
      witness = built.witness;
      if (shieldedSendAbortedRef.current) {
        throw new ProverError('E-0501', 'shielded proving cancelled');
      }
      // 2) Persist the pending change note (+ recipient note when sending to self) BEFORE proving.
      const prevNotes = shieldedNotesRef.current;
      const extra: ShieldedNoteRecord[] = [built.changeNote];
      const myOwnerKeys = new Set<string>([
        shieldedIdentity.ownerPkHex.toLowerCase(),
        ...otAddressesRef.current.map((r) => r.owner_pk_hex.toLowerCase()),
      ]);
      if (myOwnerKeys.has(recipientHex)) extra.push(built.recipientNote);
      const persisted = await applyShieldedNotes([...prevNotes, ...extra]);
      if (!persisted) {
        setShieldedNotes(prevNotes);
        shieldedNotesRef.current = prevNotes;
        vaultStateRef.current = { ...vaultStateRef.current, shieldedNotes: prevNotes };
        throw new ShieldedV3WitnessError('E-0702', 'set a vault password first so the output notes are saved encrypted before proving');
      }
      if (shieldedSendAbortedRef.current) {
        throw new ProverError('E-0501', 'shielded proving cancelled');
      }
      // 3) Prove in the dedicated Web Worker + submit the 420 B LECS3 (NO retry).
      if (!proverClientRef.current) proverClientRef.current = new ShieldedProverClient();
      const { response, bundle } = await proveAndSubmitShielded<ShieldedSubmitResponse>({
        client: proverClientRef.current,
        witness,
        version: 'lecs3',
        submit: (bytes) => new IndexerClient(transport).submitLecs3(bytes),
        onProgress,
      });
      witness = null; // zeroed inside proveAndSubmitShielded
      // 4) Mark the source note spent only AFTER the edge accepted the bundle.
      const spentNotes = shieldedNotesRef.current.map((n) =>
        n.cm_hex === note.cm_hex ? { ...n, status: 'spent' as const } : n,
      );
      await applyShieldedNotes(spentNotes);
      setShieldedSendState({
        phase: 'done',
        elapsedMs: Date.now() - start,
        txid: response.txid ?? null,
        bundleBytes: bundle.length,
        changeLem: built.changeLem.toString(),
        recipientPackage: {
          cm_hex: built.recipientNote.cm_hex,
          value_lem: built.recipientNote.value_lem,
          rho_hex: built.recipientNote.rho_hex,
          rcm_hex: built.recipientNote.rcm_hex,
          owner_pk_hex: built.recipientNote.owner_pk_hex,
          ...(built.recipientNote.asset_id_hex ? { asset_id_hex: built.recipientNote.asset_id_hex } : {}),
          ...(built.recipientNote.asset_symbol ? { asset_symbol: built.recipientNote.asset_symbol } : {}),
          ...(built.recipientNote.asset_decimals !== undefined ? { asset_decimals: built.recipientNote.asset_decimals } : {}),
          note_version: 3,
        },
      });
      setShieldedSendRecipient('');
      setShieldedSendAmount('');
      await refreshShielded();
    } catch (e) {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      if (e instanceof ProverError && e.code === 'E-0501') {
        setShieldedSendState({ phase: 'cancelled', elapsedMs: Date.now() - start });
      } else {
        const err = e as { message?: string };
        setShieldedSendState({
          phase: 'error',
          errorCode: fetchErrorCode(e, 'E-1103'),
          errorMessage: err?.message ?? String(e),
          elapsedMs: Date.now() - start,
        });
      }
    } finally {
      if (shieldedSendTimerRef.current) {
        clearInterval(shieldedSendTimerRef.current);
        shieldedSendTimerRef.current = null;
      }
      setShieldedSendBusy(false);
    }
  };

  /**
   * Phase 14D — **Faucet (Shielded Testnet) voucher**: `POST /v1/faucet/voucher`
   * (bearer LECM3 voucher, 10 LEC) → local `LEMW3` witness → `prove_lecm3` in the
   * worker → 388 B `LECM3` bundle → `POST /v1/submit` (`application/lecm3`, no retry).
   * The minted note is pre-saved ENCRYPTED before the proof is submitted.
   */
  const handleRequestVoucherFaucet = async () => {
    if (voucherFaucetBusy) return;
    if (transport.trustState === 'blocked') {
      setVoucherFaucetState({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const id = shieldedIdentity;
    if (!id?.ownerPkHex) {
      setVoucherFaucetState({ phase: 'error', errorCode: 'E-0611', errorMessage: 'shielded identity not derived yet' });
      return;
    }
    setVoucherFaucetBusy(true);
    setVoucherFaucetState({ phase: 'requesting' });
    let witness: Uint8Array | null = null;
    try {
      const client = new IndexerClient(transport);
      let st = liveNode;
      if (!st?.genesis_hash || !st?.chain_id) st = await client.status();
      const genesisHashHex = (st?.genesis_hash ?? '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(genesisHashHex)) {
        throw new ShieldedV3WitnessError('E-1102', 'chain genesis_hash unavailable from /v1/status');
      }
      const voucher = await client.faucetVoucher();
      const built = buildLecm3FaucetWitness({ voucher, genesisHashHex, ownerPkHex: id.ownerPkHex });
      witness = built.witness;
      // Persist the pending minted note ENCRYPTED before proving/submitting.
      const prevNotes = shieldedNotesRef.current;
      const persisted = await applyShieldedNotes([...prevNotes, built.note]);
      if (!persisted) {
        setShieldedNotes(prevNotes);
        shieldedNotesRef.current = prevNotes;
        vaultStateRef.current = { ...vaultStateRef.current, shieldedNotes: prevNotes };
        throw new ShieldedV3WitnessError('E-0702', 'set a vault password first so the minted note is saved encrypted before proving');
      }
      if (!proverClientRef.current) proverClientRef.current = new ShieldedProverClient();
      const { response } = await proveAndSubmitShielded<ShieldedSubmitResponse>({
        client: proverClientRef.current,
        witness,
        version: 'lecm3',
        submit: (bytes) => client.submitLecm3(bytes),
        onProgress: (p) => {
          setVoucherFaucetState((prev) => {
            if (prev.phase === 'error' || prev.phase === 'ok') return prev;
            return { phase: p.stage as 'downloading_pk' | 'preparing_witness' | 'proving_groth16' | 'submitting_lecm3' };
          });
        },
      });
      witness = null;
      setVoucherFaucetState({
        phase: 'ok',
        cm_hex: built.note.cm_hex,
        value_lem: built.note.value_lem,
        nonce: built.nonce,
      });
      void response;
      await refreshShielded();
    } catch (e) {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      const err = e as { message?: string };
      setVoucherFaucetState({
        phase: 'error',
        errorCode: fetchErrorCode(e, 'E-0404'),
        errorMessage: err?.message ?? String(e),
      });
    } finally {
      setVoucherFaucetBusy(false);
    }
  };

  /** Persist a MASP v3 token creator authority key inside the encrypted vault body. */
  const handleSaveCreatorKey = async (key: CreatorKeyRecord): Promise<boolean> => {
    const next = [...creatorKeysRef.current.filter((k) => k.asset_id_hex !== key.asset_id_hex), key];
    setCreatorKeys(next);
    creatorKeysRef.current = next;
    vaultStateRef.current = { ...vaultStateRef.current, creatorKeys: next };
    return persistEncryptedVault();
  };

  /** Import a recipient note package (JSON shared out-of-band by a sender). */
  const handleImportShieldedNote = () => {
    if (!shieldedIdentity) return;
    try {
      const raw = JSON.parse(shieldedImportText) as Record<string, unknown>;
      const cm_hex = String(raw.cm_hex ?? '').toLowerCase();
      const rho_hex = String(raw.rho_hex ?? '').toLowerCase();
      const rcm_hex = String(raw.rcm_hex ?? '').toLowerCase();
      const owner_pk_hex = String(raw.owner_pk_hex ?? '').toLowerCase();
      const valueStr =
        typeof raw.value_lem === 'string'
          ? raw.value_lem
          : typeof raw.value_lem === 'number'
            ? String(raw.value_lem)
            : '';
      if (!/^\d{1,20}$/.test(valueStr) || BigInt(valueStr) <= 0n) {
        throw new Error('value_lem must be a positive u64 decimal');
      }
      const value = BigInt(valueStr);
      // Phase 9B — owner_pk may be the static owner_pk (v1 Legacy note) OR any stored
      // one-time pk_d (fresh/used/retired — Suçuk #756: prior d_i stay accepted).
      const isStaticOwner = owner_pk_hex === shieldedIdentity.ownerPkHex;
      let otRec: OneTimeAddressRecord | undefined;
      if (!isStaticOwner) {
        otRec = otAddressesRef.current.find((r) => r.owner_pk_hex.toLowerCase() === owner_pk_hex);
        if (!otRec) {
          throw new Error('owner_pk does not match this wallet (neither static owner_pk nor a stored one-time pk_d)');
        }
        if (!verifyOneTimeRecordDerivation(shieldedIdentity.nkHex, otRec)) {
          throw new Error('pk_d does not re-derive as Poseidon1(TAG_DIV=0x07,[nk,d_fr])');
        }
      }
      if (!isCanonicalFrHex(rho_hex) || !isCanonicalFrHex(rcm_hex) || !isCanonicalFrHex(cm_hex)) {
        throw new Error('rho/rcm/cm must be canonical 32-byte LE BN254 Fr hex');
      }
      const isV3Pkg = raw.note_version === 3 || typeof raw.asset_id_hex === 'string';
      const pkgAssetHex = typeof raw.asset_id_hex === 'string' ? raw.asset_id_hex.toLowerCase() : '';
      if (isV3Pkg) {
        const assetFr = pkgAssetHex ? leHexToFrCanonical(pkgAssetHex) : 0n;
        if (assetFr === null) throw new Error('asset_id_hex must be a canonical 64-hex LE Fr');
        const recomputed3 = frToLeHex(hashCm3(assetFr, value, leHexToFrCanonical(owner_pk_hex)!, leHexToFrCanonical(rho_hex)!, leHexToFrCanonical(rcm_hex)!));
        if (recomputed3 !== cm_hex) {
          throw new Error('cm does not match Poseidon1(Cm3=0x11,[asset,value,owner_pk,rho,rcm])');
        }
      } else {
        const recomputed = noteCommitmentHex(value, owner_pk_hex, rho_hex, rcm_hex);
        if (recomputed !== cm_hex) {
          throw new Error('cm does not match Poseidon1(Cm,[value,owner_pk,rho,rcm])');
        }
      }
      if (shieldedNotesRef.current.some((n) => n.cm_hex === cm_hex)) {
        setShieldedImportMessage({ ok: true, message: 'note already imported' });
        return;
      }
      const imported: ShieldedNoteRecord = {
        cm_hex,
        value_lem: value.toString(),
        rho_hex,
        rcm_hex,
        owner_pk_hex,
        leaf_index: null,
        height: null,
        status: 'pending',
        created_at: Math.floor(Date.now() / 1000),
        note_version: isV3Pkg ? 3 : isStaticOwner ? 1 : 2,
        address_kind: isStaticOwner ? 'static' : 'one_time',
        ...(isV3Pkg ? { source: 'masp_tx' as const } : {}),
        ...(isV3Pkg && pkgAssetHex && pkgAssetHex !== LEC_ASSET_ID_HEX ? { asset_id_hex: pkgAssetHex } : {}),
        ...(isV3Pkg && typeof raw.asset_symbol === 'string' && raw.asset_symbol.length <= 16 ? { asset_symbol: raw.asset_symbol } : {}),
        ...(isV3Pkg && typeof raw.asset_decimals === 'number' && Number.isInteger(raw.asset_decimals) ? { asset_decimals: raw.asset_decimals } : {}),
        ...(otRec ? { address_index: otRec.index, ot_reconciled: true } : {}),
      };
      const nextNotes = [...shieldedNotesRef.current, imported];
      void (async () => {
        const ok = await applyShieldedNotes(nextNotes);
        if (!ok) {
          setShieldedImportMessage({ ok: false, code: 'E-0702', message: 'vault encryption unavailable — set a vault password first' });
          return;
        }
        let reuseMessage = '';
        if (otRec) {
          // Receipt at a one-time address ⇒ mark used (reuse → use_count++) and auto-rotate.
          const wasFresh = otRec.status === 'fresh';
          const marked = markOwnerOneTimeUsed(otAddressesRef.current, otRec.owner_pk_hex, cm_hex, Math.floor(Date.now() / 1000));
          let book = marked.otAddresses;
          let nextIdx = otNextIndexRef.current;
          if (wasFresh) {
            const gen = generateNewOneTimeAddress({
              nkHex: shieldedIdentity.nkHex,
              networkId,
              otAddresses: book,
              otNextIndex: nextIdx,
              nowSec: Math.floor(Date.now() / 1000),
            });
            book = gen.otAddresses;
            nextIdx = gen.otNextIndex;
          }
          await applyOneTimeAddresses(book, nextIdx);
          if (marked.wasReuse) reuseMessage = ' (address was already used — funds are still spendable; reuse warning shown)';
        }
        setShieldedImportMessage({ ok: true, message: `note imported${reuseMessage}` });
        setShieldedImportText('');
      })();
    } catch (e) {
      setShieldedImportMessage({ ok: false, code: 'E-1103', message: e instanceof Error ? e.message : String(e) });
    }
  };

  // Tab-resume recovery (#8599): returning to the tab refreshes node status + balances once.
  useEffect(() => {
    if (typeof window === 'undefined') return;
    return attachResumeRefresh({ win: window, doc: typeof document !== 'undefined' ? document : null }, () => {
      setTrustTick((t) => t + 1);
    });
  }, []);

  const refreshFaucetBalance = async () => {
    if (!publicAddress) {
      setFaucetBalance(null);
      setFaucetBalanceError(null);
      return;
    }
    if (transport.trustState === 'blocked') {
      setFaucetBalance(null);
      setFaucetBalanceError('E-0501');
      return;
    }
    try {
      const bal = await new IndexerClient(transport).faucetBalance(publicAddress);
      setFaucetBalance(bal);
      setFaucetBalanceError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setFaucetBalance(null);
      setFaucetBalanceError(fetchErrorCode(e, 'E-0404'));
    }
  };

  const refreshPublicAccount = async () => {
    if (!publicAddress) {
      setPublicAccount(null);
      setPublicAccountError(null);
      return;
    }
    if (transport.trustState === 'blocked') {
      setPublicAccount(null);
      setPublicAccountError('E-0501');
      return;
    }
    setPublicLoading(true);
    // P2: a confirmed block updates the public account view; refresh the node snapshot in the
    // same sweep (single-flight — joins any /v1/status request already in progress).
    const nodeRefresh = refreshNodeStatus();
    try {
      const acc = await new IndexerClient(transport).publicAccount(publicAddress);
      setPublicAccount(acc);
      setPublicAccountError(null);
    } catch (e) {
      if (isAbortError(e)) return;
      setPublicAccount(null);
      setPublicAccountError(fetchErrorCode(e, 'E-0404'));
    } finally {
      setPublicLoading(false);
    }
    await nodeRefresh;
  };

  const setupPublicIdentity = (phrase: string) => {
    const p = phrase.trim();
    if (!p) return;
    void derivePublicEd25519KeypairFromSeed(p)
      .then((kp) => setPublicKeypair(kp))
      .catch(() => setPublicKeypair(null));
  };

  const handleRequestFaucet = async () => {
    if (!publicAddress) {
      setFaucetState({
        phase: 'error',
        errorCode: 'E-0101',
        errorMessage: 'create wallet first',
        httpStatus: null,
        retryAfterSec: null,
      });
      return;
    }
    if (transport.trustState === 'blocked') {
      setFaucetState({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked', httpStatus: null, retryAfterSec: null });
      return;
    }
    setFaucetState({ phase: 'loading' });
    try {
      const claim = await new IndexerClient(transport).faucetClaim(publicAddress);
      setFaucetState({ phase: 'ok', claim });
      // Balances are NEVER updated optimistically — re-read them strictly from the server.
      await refreshFaucetBalance();
      await refreshPublicAccount();
    } catch (e) {
      if (isAbortError(e)) return;
      const err = e as { message?: string; status?: number; retryAfterSec?: number };
      setFaucetState({
        phase: 'error',
        errorCode: fetchErrorCode(e, 'E-0404'),
        errorMessage: err?.message ?? '',
        httpStatus: typeof err?.status === 'number' ? err.status : null,
        retryAfterSec: typeof err?.retryAfterSec === 'number' ? err.retryAfterSec : null,
      });
    }
  };

  // ---- Public LEC send (LECT1) — strict BigInt amount + coin selection + WebCrypto sign -----

  const pubRecipientTrim = pubRecipient.trim();
  const pubRecipientCheck: PublicAddressCheck | null = useMemo(
    () => (pubRecipientTrim.length > 0 ? decodePublicAddress(pubRecipientTrim) : null),
    [pubRecipientTrim],
  );
  const pubAmountTrim = pubAmount.trim();
  const pubAmountCheck: Lect1AmountParse | null = useMemo(
    () => (pubAmountTrim.length > 0 ? parseLect1AmountLem(pubAmountTrim) : null),
    [pubAmountTrim],
  );
  const spendableUtxos: Lect1SpendableUtxo[] = useMemo(() => {
    if (!publicAccount) return [];
    const out: Lect1SpendableUtxo[] = [];
    for (const u of publicAccount.utxos) {
      if (!u.spendable) continue;
      const v = lemViewToBigInt(u.value_lem);
      if (v === null || v <= 0n) continue;
      out.push({ txid: u.txid, vout: u.vout, valueLem: v });
    }
    return out;
  }, [publicAccount]);
  const spendableLem = useMemo(() => spendableUtxos.reduce((sum, u) => sum + u.valueLem, 0n), [spendableUtxos]);
  const pubPlan: Lect1PlanResult | null = useMemo(() => {
    if (!pubRecipientCheck?.ok || !pubAmountCheck?.ok) return null;
    return planLect1Transfer({ utxos: spendableUtxos, amountLem: pubAmountCheck.lem });
  }, [pubRecipientCheck, pubAmountCheck, spendableUtxos]);
  const pubSendBlockHeight = useMemo(() => {
    if (!pubSendStatus.txid || !publicAccount) return null;
    const utxo = publicAccount.utxos.find((u) => u.txid === pubSendStatus.txid);
    return utxo ? utxo.height : null;
  }, [pubSendStatus.txid, publicAccount]);
  const pubSendStatusView: PublicSendStatus = { ...pubSendStatus, blockHeight: pubSendBlockHeight };

  // ---- Phase 9 Wave 2B — Bridge: Shield (Public → Private), LECT1 v1 kind=3 ----------------

  const bridgeAmountCheck: Lect1AmountParse | null = useMemo(
    () => (bridgeAmount.trim().length > 0 ? parseLect1AmountLem(bridgeAmount.trim()) : null),
    [bridgeAmount],
  );
  const bridgePlan: Lect1PlanResult | null = useMemo(
    () => (bridgeAmountCheck?.ok ? planLect1Transfer({ utxos: spendableUtxos, amountLem: bridgeAmountCheck.lem }) : null),
    [bridgeAmountCheck, spendableUtxos],
  );
  const bridgeBlockHeight = useMemo(() => {
    if (!bridgeStatus.txid || !publicAccount) return null;
    const utxo = publicAccount.utxos.find((u) => u.txid === bridgeStatus.txid);
    return utxo ? utxo.height : null;
  }, [bridgeStatus.txid, publicAccount]);
  const bridgeNote = useMemo(
    () => (bridgeStatus.cmHex ? shieldedNotes.find((n) => n.cm_hex === bridgeStatus.cmHex) ?? null : null),
    [bridgeStatus.cmHex, shieldedNotes],
  );
  const bridgeNoteConfirmed = useMemo(
    () =>
      bridgeNote && bridgeNote.status === 'confirmed'
        ? { leafIndex: bridgeNote.leaf_index, height: bridgeNote.height }
        : null,
    [bridgeNote],
  );
  const bridgeStatusView: BridgeShieldUiState = {
    ...bridgeStatus,
    blockHeight: bridgeBlockHeight ?? bridgeNoteConfirmed?.height ?? null,
  };

  // ---- Phase 9B Wave 2C — Unshield (z→t) preview, note selection + status view ----
  const unshieldTipHeight =
    typeof shieldedStatus?.height === 'number'
      ? shieldedStatus.height
      : typeof liveNode?.height === 'number'
        ? liveNode.height
        : null;
  const unshieldDeadline = defaultUnshieldDeadline(unshieldTipHeight);
  const unshieldRecipientCheck = useMemo(
    () => (unshieldRecipient.trim() ? decodeUnshieldRecipient(unshieldRecipient, networkId) : null),
    [unshieldRecipient, networkId],
  );
  const unshieldAmountLem = useMemo(
    () => (unshieldAmount.trim() ? parseShieldedAmountLem(unshieldAmount) : null),
    [unshieldAmount],
  );
  const unshieldPreview = useMemo(
    () =>
      buildUnshieldPreview({
        amountLem: unshieldAmountLem,
        recipient:
          unshieldRecipientCheck && unshieldRecipientCheck.ok
            ? { ok: true, pkh32Hex: unshieldRecipientCheck.pkh32Hex }
            : unshieldRecipientCheck
              ? { ok: false, message: unshieldRecipientCheck.message }
              : null,
        deadlineHeight: unshieldDeadline,
      }),
    [unshieldAmountLem, unshieldRecipientCheck, unshieldDeadline],
  );
  // Default note selection: prefer a confirmed v2 note, else the first confirmed note.
  useEffect(() => {
    if (unshieldNoteCm && shieldedNotes.some((n) => n.cm_hex === unshieldNoteCm && n.status === 'confirmed')) return;
    const confirmed = shieldedNotes.filter((n) => n.status === 'confirmed' && !n.spend_pending);
    const pick = confirmed.find((n) => (n.note_version ?? 1) === 2) ?? confirmed[0] ?? null;
    setUnshieldNoteCm(pick ? pick.cm_hex : null);
  }, [shieldedNotes, unshieldNoteCm]);
  const unshieldChangeNote = unshieldStatus.changeCmHex
    ? shieldedNotes.find((n) => n.cm_hex === unshieldStatus.changeCmHex) ?? null
    : null;
  const unshieldStatusView: BridgeUnshieldUiState = {
    ...unshieldStatus,
    blockHeight: unshieldStatus.blockHeight ?? (unshieldChangeNote?.status === 'confirmed' ? unshieldChangeNote.height : null),
    phase:
      unshieldStatus.phase === 'queued' && unshieldChangeNote?.status === 'confirmed'
        ? 'confirmed'
        : unshieldStatus.phase,
  };

  /**
   * Phase 9B — live `Unshield (z→t)` via Circuit v2 (`LECW2` → 484 B `LECS2` exit,
   * `Content-Type: application/lecunshield2`).
   *  - v1 Legacy notes are refused here (calm guard + Upgrade path instead).
   *  - The v2 change note + `spend_pending` marker are persisted ENCRYPTED before
   *    proving/POST; a failed encrypted save ⇒ E-0702 and zero POST.
   *  - Single POST, no auto-retry; timeout keeps the pre-persisted state (reconcile).
   */
  const handleUnshieldV2 = async () => {
    if (unshieldBusy) return;
    if (transport.trustState === 'blocked') {
      setUnshieldStatus({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const id = shieldedIdentity;
    const note = shieldedNotesRef.current.find((n) => n.cm_hex === unshieldNoteCm && n.status === 'confirmed') ?? null;
    if (!id || !note) {
      setUnshieldStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'select a confirmed note first' });
      return;
    }
    if (note.note_version !== 2) {
      setUnshieldStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'Secure Unshield requires a v2 note' });
      return;
    }
    const recipient = decodeUnshieldRecipient(unshieldRecipient, networkId);
    if (!recipient.ok) {
      setUnshieldStatus({ phase: 'error', errorCode: 'E-0101', errorMessage: 'recipient must be a transparent tut1… address on this network' });
      return;
    }
    const amountLem = parseShieldedAmountLem(unshieldAmount);
    if (amountLem === null || amountLem >= BigInt(note.value_lem)) {
      setUnshieldStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'amount must be > 0 and less than the note value' });
      return;
    }
    const deadlineHeight = defaultUnshieldDeadline(unshieldTipHeight);
    setUnshieldBusy(true);
    setUnshieldStatus({ phase: 'preparing', changeCmHex: null });
    let witness: Uint8Array | null = null;
    let preNotes: ShieldedNoteRecord[] = shieldedNotesRef.current;
    let changeCm: string | null = null;
    let submitAttempted = false;
    try {
      const { leaves, noteRoot } = await fetchAllShieldedLeaves();
      if (!noteRoot) throw new ShieldedWitnessError('E-1109', 'server did not return note_root');
      for (let i = 0; i < leaves.length; i++) {
        if ((leaves[i]!.leaf_index ?? i) !== i) {
          throw new ShieldedWitnessError('E-1109', `leaf list is not contiguous from 0 (gap at ${i})`);
        }
      }
      const built = buildUnshieldWitnessV2({
        note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: otAddressesRef.current,
        leavesHex: leaves.map((l) => l.cm_hex.toLowerCase()),
        expectedRootHex: noteRoot,
        recipientAccountId: recipient.accountId,
        amountLem,
        deadlineHeight,
      });
      witness = built.witness;
      changeCm = built.changeNote.cm_hex;
      preNotes = shieldedNotesRef.current;
      const withPending = [
        ...preNotes.map((n) => (n.cm_hex === note.cm_hex ? { ...n, spend_pending: built.changeNote.cm_hex } : n)),
        built.changeNote,
      ];
      const persisted = await applyShieldedNotes(withPending);
      if (!persisted) {
        await applyShieldedNotes(preNotes);
        throw new ShieldedWitnessError('E-0702', 'set a vault password first so the change note is saved encrypted before proving');
      }
      if (!proverClientRef.current) proverClientRef.current = new ShieldedProverClient();
      const { response } = await proveAndSubmitShielded<ShieldedSubmitResponse>({
        client: proverClientRef.current,
        witness,
        version: 2,
        onProgress: (p) => setUnshieldStatus({ phase: p.stage as BridgeUnshieldUiState['phase'], changeCmHex: built.changeNote.cm_hex }),
        submit: (bytes) => {
          submitAttempted = true;
          return new IndexerClient(transport).submitShieldedV2(bytes, { mode: 'unshield' });
        },
      });
      witness = null; // zeroed inside proveAndSubmitShielded
      const txid = response.txid ?? null;
      const spentNotes = shieldedNotesRef.current.map((n) =>
        n.cm_hex === note.cm_hex ? { ...n, status: 'spent' as const, spend_pending: undefined } : n,
      );
      await applyShieldedNotes(spentNotes);
      setUnshieldStatus({ phase: 'queued', txid, changeCmHex: built.changeNote.cm_hex });
      setUnshieldAmount('');
      await refreshShielded();
      await refreshPublicAccount();
    } catch (e) {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      const err = e as { message?: string; status?: number };
      const hasHttpStatus = typeof err?.status === 'number' && err.status > 0;
      const code = fetchErrorCode(e, 'E-0404');
      const message = err?.message ?? String(e);
      if (changeCm && (!submitAttempted || hasHttpStatus)) {
        // Nothing was sent (local proof/witness failure) or the server definitively rejected it:
        // roll the pre-persisted change note + spend_pending marker back (zero orphan notes).
        const rolled = preNotes.map((n) => (n.cm_hex === note.cm_hex ? { ...n, spend_pending: undefined } : n));
        await applyShieldedNotes(rolled);
        setUnshieldStatus({ phase: 'error', txid: null, changeCmHex: null, errorCode: code, errorMessage: message });
      } else {
        // Timeout / network — outcome unknown: keep the pre-persisted state, NEVER auto-retry.
        setUnshieldStatus({ phase: 'reconcile', txid: null, changeCmHex: changeCm, errorCode: code, errorMessage: message });
      }
    }
    setUnshieldBusy(false);
  };

  /**
   * Phase 9B — one-click private Upgrade for a `v1 Legacy` note: a v2 self-transfer
   * (`LECW2` → `LECW2`→`LECS2` z→z, `Content-Type: application/lecs2`) whose output
   * note is `note_version: 2` (unshieldable once confirmed). No downgrade, no error.
   */
  const handleUpgradeLegacyV2 = async (cmHex: string) => {
    if (upgradeBusy) return;
    if (transport.trustState === 'blocked') {
      setUpgradeStatus({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const id = shieldedIdentity;
    const note = shieldedNotesRef.current.find((n) => n.cm_hex === cmHex && n.status === 'confirmed') ?? null;
    if (!id || !note) {
      setUpgradeStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'note not found or not confirmed' });
      return;
    }
    setUpgradeBusy(true);
    setUpgradeStatus({ phase: 'preparing' });
    let witness: Uint8Array | null = null;
    let preNotes: ShieldedNoteRecord[] = shieldedNotesRef.current;
    let outputCm: string | null = null;
    let submitAttempted = false;
    try {
      const { leaves, noteRoot } = await fetchAllShieldedLeaves();
      if (!noteRoot) throw new ShieldedWitnessError('E-1109', 'server did not return note_root');
      for (let i = 0; i < leaves.length; i++) {
        if ((leaves[i]!.leaf_index ?? i) !== i) {
          throw new ShieldedWitnessError('E-1109', `leaf list is not contiguous from 0 (gap at ${i})`);
        }
      }
      const built = buildSelfTransferWitnessV2({
        note,
        nkHex: id.nkHex,
        staticOwnerPkHex: id.ownerPkHex,
        otAddresses: otAddressesRef.current,
        leavesHex: leaves.map((l) => l.cm_hex.toLowerCase()),
        expectedRootHex: noteRoot,
      });
      witness = built.witness;
      outputCm = built.outputNote.cm_hex;
      preNotes = shieldedNotesRef.current;
      const withPending = [
        ...preNotes.map((n) => (n.cm_hex === note.cm_hex ? { ...n, spend_pending: built.outputNote.cm_hex } : n)),
        built.outputNote,
      ];
      const persisted = await applyShieldedNotes(withPending);
      if (!persisted) {
        await applyShieldedNotes(preNotes);
        throw new ShieldedWitnessError('E-0702', 'set a vault password first so the upgraded note is saved encrypted before proving');
      }
      if (!proverClientRef.current) proverClientRef.current = new ShieldedProverClient();
      const { response } = await proveAndSubmitShielded<ShieldedSubmitResponse>({
        client: proverClientRef.current,
        witness,
        version: 2,
        onProgress: (p) => setUpgradeStatus({ phase: p.stage as BridgeUpgradeUiState['phase'], outputCmHex: built.outputNote.cm_hex }),
        submit: (bytes) => {
          submitAttempted = true;
          return new IndexerClient(transport).submitShieldedV2(bytes, { mode: 'transfer' });
        },
      });
      witness = null;
      const spent = shieldedNotesRef.current.map((n) =>
        n.cm_hex === note.cm_hex ? { ...n, status: 'spent' as const, spend_pending: undefined } : n,
      );
      await applyShieldedNotes(spent);
      setUpgradeStatus({ phase: 'queued', txid: response.txid ?? null, outputCmHex: built.outputNote.cm_hex });
      await refreshShielded();
    } catch (e) {
      if (witness) {
        try {
          witness.fill(0);
        } catch {
          /* detached */
        }
      }
      const err = e as { message?: string; status?: number };
      const hasHttpStatus = typeof err?.status === 'number' && err.status > 0;
      const code = fetchErrorCode(e, 'E-1103');
      const message = err?.message ?? String(e);
      if (outputCm && (!submitAttempted || hasHttpStatus)) {
        const rolled = preNotes.map((n) => (n.cm_hex === note.cm_hex ? { ...n, spend_pending: undefined } : n));
        await applyShieldedNotes(rolled);
      }
      setUpgradeStatus({ phase: !submitAttempted || hasHttpStatus ? 'error' : 'reconcile', errorCode: code, errorMessage: message });
    }
    setUpgradeBusy(false);
  };

  /**
   * `Shield (Public → Private)` — LECT1 v1 kind=3 (`application/lecshield1`).
   * CRITICAL (Suçuk #721 / #741, D-20): the fresh note `{rho, rcm, owner_pk, cm}` is
   * persisted ENCRYPTED in the IndexedDB vault body with `status: 'pending_shield'`
   * BEFORE any signing / `POST /v1/submit`; if that save fails → E-0702 and ZERO POST.
   * A timeout/network error keeps the `pending_shield` note safely in the vault and
   * NEVER auto-retries (reconcile via `/v1/shielded/leaves` + UTXO scan).
   */
  const handleShieldBridge = async () => {
    if (bridgeBusy) return;
    if (!publicKeypair || !publicAddress) return;
    if (!bridgeAmountCheck?.ok) return;
    if (transport.trustState === 'blocked') {
      setBridgeStatus({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const genesis = liveNode?.genesis_hash;
    if (!genesis) {
      setBridgeStatus({ phase: 'error', errorCode: 'E-0404', errorMessage: 'node genesis not loaded yet — refresh node status first' });
      return;
    }
    const ownerPkHex = shieldedIdentity?.ownerPkHex;
    if (!ownerPkHex) {
      setBridgeStatus({ phase: 'error', errorCode: 'E-0611', errorMessage: 'shielded identity not derived yet' });
      return;
    }
    const amountLem = bridgeAmountCheck.lem;
    setBridgeBusy(true);
    setBridgeStatus({ phase: 'signing' });

    // 1) Locally derive a FRESH note and persist it ENCRYPTED as `pending_shield` BEFORE anything else.
    const note = createShieldNote({ ownerPkHex, valueLem: amountLem });
    const prevNotes = shieldedNotesRef.current;
    const persisted = await applyShieldedNotes([...prevNotes, note]);
    if (!persisted) {
      setShieldedNotes(prevNotes);
      shieldedNotesRef.current = prevNotes;
      vaultStateRef.current = { ...vaultStateRef.current, shieldedNotes: prevNotes };
      setBridgeStatus({
        phase: 'error',
        errorCode: 'E-0702',
        errorMessage: 'set a vault password first so the shielded note is saved encrypted before sending',
      });
      setBridgeBusy(false);
      return;
    }

    // 2) Build + sign the LECT1 v1 kind=3 tx locally (Ed25519 over LEC_SHIELD_V1).
    let built: Awaited<ReturnType<typeof buildAndSignShieldTx>>;
    try {
      built = await buildAndSignShieldTx({
        genesisHash: genesis,
        keypair: publicKeypair,
        utxos: spendableUtxos,
        amountLem,
        cmHex: note.cm_hex,
      });
    } catch (e) {
      // Nothing was broadcast — no tx exists, so roll the pre-saved note back.
      await applyShieldedNotes(prevNotes);
      const err = e as { message?: string };
      setBridgeStatus({ phase: 'error', errorCode: fetchErrorCode(e, 'E-1103'), errorMessage: err?.message ?? String(e) });
      setBridgeBusy(false);
      return;
    }

    // 3) Attach shield_txid to the pending_shield note and re-persist encrypted BEFORE the POST.
    const withTxid = shieldedNotesRef.current.map((n) =>
      n.cm_hex === note.cm_hex ? { ...n, shield_txid: built.txid } : n,
    );
    await applyShieldedNotes(withTxid);
    setBridgeStatus({ phase: 'broadcasting', txid: built.txid, cmHex: note.cm_hex });

    // 4) Single POST /v1/submit (Content-Type: application/lecshield1) — NO auto-retry.
    await submitShieldOnce(built.bytes, built.txid, note.cm_hex, amountLem);
    setBridgeBusy(false);
  };

  /** One single `POST /v1/submit` (application/lecshield1) — shared by Shield + explicit rebroadcast. */
  const submitShieldOnce = async (bytes: Uint8Array, localTxid: string, cmHex: string, amountLem: bigint) => {
    void amountLem;
    try {
      const res = await new IndexerClient(transport).submitShieldTx(bytes);
      setBridgeStatus({ phase: 'queued', txid: res.txid || localTxid, cmHex });
      setBridgeAmount('');
      await refreshPublicAccount();
      await refreshShielded();
    } catch (e) {
      // The pending_shield note stays safely in the encrypted vault — NEVER deleted, NEVER auto-retried.
      const err = e as { message?: string; status?: number; name?: string };
      const hasHttpStatus = typeof err?.status === 'number' && err.status > 0;
      const code = fetchErrorCode(e, 'E-0404');
      const message = err?.message ?? String(e);
      if (hasHttpStatus) {
        // Definitive server answer (4xx/5xx): keep the note as pending_shield and show the real code.
        setBridgeStatus({ phase: 'error', txid: localTxid, cmHex, errorCode: code, errorMessage: message });
      } else {
        // Timeout / network / abort — outcome unknown: reconcile, don't resend.
        setBridgeStatus({ phase: 'reconcile', txid: localTxid, cmHex, errorCode: code, errorMessage: message });
      }
    }
  };

  /**
   * Explicit user-triggered "Broadcast again" from the reconcile state: re-uses the SAME
   * `cm` / note preimage (no new note, no blind retry) and posts once.
   */
  const handleRebroadcastShield = async () => {
    if (bridgeBusy) return;
    const cmHex = bridgeStatus.cmHex;
    if (!cmHex || !publicKeypair || !publicAddress) return;
    const note = shieldedNotesRef.current.find((n) => n.cm_hex === cmHex && n.status === 'pending_shield');
    if (!note) {
      setBridgeStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'no pending_shield note found for this cm' });
      return;
    }
    if (transport.trustState === 'blocked') {
      setBridgeStatus({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const genesis = liveNode?.genesis_hash;
    if (!genesis) {
      setBridgeStatus({ phase: 'error', errorCode: 'E-0404', errorMessage: 'node genesis not loaded yet — refresh node status first' });
      return;
    }
    setBridgeBusy(true);
    let amountLem: bigint;
    try {
      amountLem = BigInt(note.value_lem);
    } catch {
      setBridgeStatus({ phase: 'error', errorCode: 'E-1103', errorMessage: 'saved note value is malformed' });
      setBridgeBusy(false);
      return;
    }
    try {
      setBridgeStatus({ phase: 'signing', txid: bridgeStatus.txid ?? null, cmHex });
      const built = await buildAndSignShieldTx({
        genesisHash: genesis,
        keypair: publicKeypair,
        utxos: spendableUtxos,
        amountLem,
        cmHex,
      });
      const withTxid = shieldedNotesRef.current.map((n) => (n.cm_hex === cmHex ? { ...n, shield_txid: built.txid } : n));
      await applyShieldedNotes(withTxid);
      setBridgeStatus({ phase: 'broadcasting', txid: built.txid, cmHex });
      await submitShieldOnce(built.bytes, built.txid, cmHex, amountLem);
    } catch (e) {
      const err = e as { message?: string };
      setBridgeStatus({ phase: 'error', txid: bridgeStatus.txid ?? null, cmHex, errorCode: fetchErrorCode(e, 'E-1103'), errorMessage: err?.message ?? String(e) });
    }
    setBridgeBusy(false);
  };

  const handlePublicSend = async () => {
    if (!publicKeypair || !publicAddress) return;
    if (!pubRecipientCheck?.ok || !pubAmountCheck?.ok) return;
    if (transport.trustState === 'blocked') {
      setPubSendStatus({ phase: 'error', errorCode: 'E-0501', errorMessage: 'transport blocked' });
      return;
    }
    const genesis = liveNode?.genesis_hash;
    if (!genesis) {
      setPubSendStatus({ phase: 'error', errorCode: 'E-0404', errorMessage: 'node genesis not loaded yet — refresh node status first' });
      return;
    }
    if (!pubPlan || !pubPlan.ok) return;
    setPubSendBusy(true);
    setPubSendStatus({ phase: 'signing' });
    try {
      const built = await buildAndSignTransferTx({
        genesisHash: genesis,
        keypair: publicKeypair,
        recipientAccountId: pubRecipientCheck.accountId,
        utxos: spendableUtxos,
        amountLem: pubAmountCheck.lem,
      });
      setPubSendStatus({ phase: 'broadcasting', txid: built.txid });
      const res = await new IndexerClient(transport).submitPublicTx(built.bytes);
      setPubSendStatus({ phase: 'queued', txid: res.txid || built.txid });
      setPubRecipient('');
      setPubAmount('');
      await refreshPublicAccount();
    } catch (e) {
      if (isAbortError(e)) {
        setPubSendBusy(false);
        return;
      }
      const err = e as { message?: string };
      setPubSendStatus({
        phase: 'error',
        errorCode: fetchErrorCode(e, 'E-0404'),
        errorMessage: err?.message ?? String(e),
      });
    }
    setPubSendBusy(false);
  };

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
  const byocValidation: ByocNodeValidation | null = byocInput.trim() ? validateByocNodeUrl(byocInput) : null;

  const handleApplyByoc = () => {
    const v = validateByocNodeUrl(byocInput);
    if (!v.ok) return;
    const next: TransportConfig =
      v.kind === 'loopback' ? { mode: 'local', localUrl: v.normalized } : { mode: 'byoc', byocNodeUrl: v.normalized };
    setTransportConfig(next);
    setDraftTransport(next);
    setByocAppliedKind(v.kind);
    setTrustTick((t) => t + 1);
  };

  const evaluation = useMemo(
    () =>
      evaluateSend({
        input: { address: sendAddress, amountText: sendAmount, memoText: sendMemo, addressReused: false },
        networkId,
        history,
        transport: trustState,
      }),
    [sendAddress, sendAmount, sendMemo, networkId, history, trustState],
  );

  const refreshVaultInfo = () => {
    const hv = wasmVaultRef.current;
    if (hv) {
      setVaultInfo(parseVaultInfo(hv.info_json()));
      setUnlocked(hv.is_unlocked());
    }
  };

  const handleCreate = async () => {
    if (!wasm) return;
    dispatchOnboarding({ type: 'create-start' } as OnboardingAction);
    try {
      const phrase = wasm.generate_recovery_phrase();
      const account = wasm.LecWallet.fromPhrase(phrase, 0, networkId, 0);
      walletRef.current = account;
      const zu0 = account.zu_address(0);
      setupPublicIdentity(phrase);
      requestStoragePersistence();
      const vaultHandle = wasm.LecVault.create(
        BigInt(Math.floor(Date.now() / 1000)),
        '',
        '',
        '',
        '',
        encodeWalletVaultBodyHex({ v: 2, network: networkId, history: [], phrase, addressCount: 1, shieldedNotes: [] }),
      );
      wasmVaultRef.current = vaultHandle;
      setShieldedNotes([]);
      shieldedNotesRef.current = [];
      setOtAddresses([]);
      otAddressesRef.current = [];
      setOtNextIndex(0);
      otNextIndexRef.current = 0;
      otAutoKeyRef.current = null;
      setUnshieldNoteCm(null);
      setUnshieldStatus({ phase: 'idle' });
      setUpgradeStatus(null);
      setShieldedNotesSynced(false);
      setAddresses([zu0]);
      setActiveIndex(0);
      setNewRecoveryPhrase(phrase);
      setBalance(UNKNOWN_BALANCE);
      setProgress(null);
      setGrafting(EMPTY_GRAFTING);
      setLastHeight(null);
      setBn254ChainTip(null);
      refreshVaultInfo();
      dispatchOnboarding({ type: 'create-ready', recoveryPhrase: phrase, accountPath: account.account_path() });
    } catch (e) {
      dispatchOnboarding({ type: 'create-failed', code: extractCode(e) });
    }
  };

  const handleRestore = async (rawPhrase: string) => {
    if (!wasm) return;
    const phrase = normalizeRecoveryPhrase(rawPhrase);
    // Validate word count + BIP-39 checksum with the WASM core before any KDF/vault work.
    if (recoveryWordCount(phrase) !== 24 || !wasm.validate_recovery_phrase(phrase)) {
      dispatchOnboarding({ type: 'create-failed', code: 'E-0904' });
      return;
    }
    dispatchOnboarding({ type: 'create-start' });
    try {
      const account = wasm.LecWallet.fromPhrase(phrase, 0, networkId, 0);
      walletRef.current = account;
      const zu0 = account.zu_address(0);
      setupPublicIdentity(phrase);
      requestStoragePersistence();
      const bodyHex = encodeWalletVaultBodyHex({ v: 2, network: networkId, history: [], phrase, addressCount: 1, shieldedNotes: [] });
      const vaultHandle = wasm.LecVault.create(
        BigInt(Math.floor(Date.now() / 1000)),
        '',
        phrase,
        '',
        '',
        bodyHex,
      );
      wasmVaultRef.current = vaultHandle;
      setShieldedNotes([]);
      shieldedNotesRef.current = [];
      setOtAddresses([]);
      otAddressesRef.current = [];
      setOtNextIndex(0);
      otNextIndexRef.current = 0;
      otAutoKeyRef.current = null;
      setUnshieldNoteCm(null);
      setUnshieldStatus({ phase: 'idle' });
      setUpgradeStatus(null);
      setShieldedNotesSynced(false);
      setAddresses([zu0]);
      setActiveIndex(0);
      setNewRecoveryPhrase(phrase);
      setBalance(UNKNOWN_BALANCE);
      setProgress(null);
      setGrafting(EMPTY_GRAFTING);
      setLastHeight(null);
      setAnchorNote(null);
      setSyncErrorCode(null);
      setBn254ChainTip(null);
      setHistory([]);
      refreshVaultInfo();
      dispatchOnboarding({ type: 'create-ready', recoveryPhrase: phrase, accountPath: account.account_path() });
      dispatchOnboarding({ type: 'backup-saved' });
    } catch (e) {
      dispatchOnboarding({ type: 'create-failed', code: extractCode(e) });
    }
  };

  const handleSync = async () => {
    if (!wasm || !walletRef.current) return;
    if (transport.trustState === 'blocked') {
      setSyncErrorCode('E-0501');
      return;
    }
    setSyncing(true);
    setSyncErrorCode(null);
    try {
      const wallet = walletRef.current;
      const client = new IndexerClient(transport);
      let start = lastHeight !== null ? lastHeight + 1 : 0;
      let page: Awaited<ReturnType<IndexerClient['compact']>>;
      try {
        page = await client.compact(start, 20);
      } catch (e) {
        if (isAbortError(e)) {
          setSyncing(false);
          return;
        }
        setSyncErrorCode(extractCode(e, 'E-0404'));
        setSyncing(false);
        return;
      }
      const maxBlock = page.blocks.length ? page.blocks[page.blocks.length - 1]!.height : start;
      const targetHeight = page.snapshot?.height ?? maxBlock;
      // Phase 12B F-1 — on the live Cloud-LEC (BN254 Groth16) chain the shielded note tree is
      // filled by BN254 mints/transfers (synced through /v1/shielded/leaves), so a compact page
      // with note_tree_size > 0 and ZERO legacy Halo2 actions has nothing for the legacy Halo2
      // frontier scan — scan_compact_page would always fail with E-0403 (IncompleteData).
      // Detect that shape, skip the legacy scan and show a calm honest BN254 status instead.
      // Any page carrying a legacy action (even a malformed/truncated one) still goes through
      // scan_compact_page below, so a real E-0403 is preserved.
      if (transport.getConfig().mode === 'live' && isBn254LeafTreeCompactPage(page.blocks)) {
        setSyncErrorCode(null);
        setBn254ChainTip(targetHeight);
        setSyncing(false);
        return;
      }
      setBn254ChainTip(null);
      const rep = parseJson<Record<string, unknown>>(wallet.scan_compact_page(JSON.stringify(page), BigInt(targetHeight)));
      if (rep.ok !== true) {
        setSyncErrorCode(typeof rep.code === 'string' ? rep.code : 'E-0404');
        setSyncing(false);
        return;
      }
      // Subtree grafting page (VERIFY_EVERY = 16; verified roots require local leaves).
      try {
        const fs0 = parseJson<Record<string, unknown>>(wallet.frontier_status_json());
        const nextSub = typeof fs0.next_subtree_index === 'number' ? fs0.next_subtree_index : 0;
        const subtrees = await client.subtrees(1, nextSub, 4);
        if (subtrees.entries.length > 0) {
          const graftRep = parseJson<Record<string, unknown>>(wallet.apply_subtrees_json(JSON.stringify(subtrees), '[]', '{}'));
          if (graftRep.ok !== true) {
            // Only a real subtree-root mismatch from the WASM frontier is E-0402.
            const graftCode = typeof graftRep.code === 'string' ? graftRep.code : 'E-0404';
            setSyncErrorCode(graftCode);
          }
        }
      } catch (e) {
        if (!isAbortError(e)) {
          const code = extractCode(e, 'E-0404');
          // Wave 5: a missing/404 route or network hiccup is NEVER a grafting mismatch;
          // only an explicit real E-0402 (VERIFY_EVERY root mismatch) is surfaced as one.
          if (code === 'E-0402') setSyncErrorCode('E-0402');
          else if (code !== 'E-0404') setSyncErrorCode(code);
        }
      }
      const fs = parseJson<Record<string, unknown>>(wallet.frontier_status_json());
      setGrafting({
        size: typeof fs.size === 'number' ? fs.size : 0,
        completeSubtrees: typeof fs.complete_subtrees === 'number' ? fs.complete_subtrees : 0,
        grafted: typeof fs.grafted === 'number' ? fs.grafted : 0,
        verified: typeof fs.verified === 'number' ? fs.verified : 0,
      });
      const newLast = typeof rep.last_height === 'number' ? rep.last_height : start;
      setLastHeight(newLast);
      setProgress(parseProgress(JSON.stringify(rep.progress ?? {})));
      const nowSec = Math.floor(Date.now() / 1000);
      const bal = parseJson<Record<string, unknown>>(wallet.balance_json(BigInt(targetHeight), BigInt(nowSec)));
      if (bal.ok === true) {
        setBalance({
          spendable: observedFrom(bal.spendable),
          pending: observedFrom(bal.pending),
          incomplete: observedFrom(bal.incomplete),
          restricted: observedFrom(bal.restricted),
          scanComplete: rep.scan_complete === true,
          noteCount: typeof bal.note_count === 'number' ? bal.note_count : 0,
        });
      }
      const anchor = parseJson<Record<string, unknown>>(wallet.anchor_before_sync_json(BigInt(targetHeight), BigInt(nowSec)));
      const finalizedHeight = typeof liveNode?.finalized_height === 'number' ? liveNode.finalized_height : null;
      setAnchorNote(
        anchorStatusNote({
          ok: anchor.ok === true,
          ...(typeof anchor.height === 'number' ? { anchorHeight: anchor.height } : {}),
          ...(typeof anchor.remaining_seconds === 'number' ? { remainingSeconds: anchor.remaining_seconds } : {}),
          scanComplete: rep.scan_complete === true,
          finalizedHeight,
          lastHeight: newLast,
          shieldedNoteTreeSize: shieldedStatus?.shielded_note_tree_size ?? null,
          lang,
        }),
      );
    } catch (e) {
      if (!isAbortError(e)) setSyncErrorCode(extractCode(e, 'E-0404'));
    }
    setSyncing(false);
  };

  // Phase 8B Wave 7A — gentle one-shot auto-sync. Once a wallet is unlocked, live WASM is
  // ready and the transport is connected (not blocked), run ONE sync so the user sees the
  // real sync progress without tapping “Sync now” on every refresh. The guard stores the
  // wallet instance that was auto-synced, so it never loops or double-fires for the same
  // unlocked wallet (a new wallet instance — create/restore/unlock — syncs once again).
  // No polling is added; the manual “Sync now” button still calls handleSync directly.
  const autoSyncedWalletRef = useRef<WasmLecWallet | null>(null);
  useEffect(() => {
    if (!walletReady(onboarding)) return;
    const wallet = walletRef.current;
    if (!wasm || !wallet) return;
    if (transport.trustState === 'blocked') return;
    if (autoSyncedWalletRef.current === wallet) return;
    autoSyncedWalletRef.current = wallet;
    void handleSync();
    // Only re-evaluated when the wallet unlocks, WASM arrives, or the transport changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [onboarding.step, wasm, transport, trustState]);

  // Phase 8B — gentle one-shot leaf sync on wallet create / unlock / restore. Fetches the
  // canonical NCT leaves ONCE per unlocked wallet (non-blocking, errors swallowed silently)
  // so confirmed Shielded BN254 notes flip pending → confirmed without a manual click.
  const autoLeafSyncedWalletRef = useRef<WasmLecWallet | null>(null);
  useEffect(() => {
    if (!walletReady(onboarding)) return;
    const wallet = walletRef.current;
    if (!wallet || !wasm) return;
    if (transport.trustState === 'blocked') return;
    if (autoLeafSyncedWalletRef.current === wallet) return;
    autoLeafSyncedWalletRef.current = wallet;
    void syncShieldedLeaves().then((res) => {
      // A transient failure does not burn the one-shot guard: a later transport refresh can retry.
      if (!res.ok && autoLeafSyncedWalletRef.current === wallet) autoLeafSyncedWalletRef.current = null;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [onboarding.step, wasm, transport, trustState]);

  const handleNewAddress = () => {
    if (!wasm || !walletRef.current) return;
    try {
      const next = addresses.length;
      const addr = walletRef.current.zu_address(next);
      setAddresses((prev) => [...prev, addr]);
      setActiveIndex(next);
      vaultStateRef.current = { ...vaultStateRef.current, addresses: [...addresses, addr] };
      void persistEncryptedVault();
    } catch {
      /* limit reached */
    }
  };

  const handleBuildUri = () => {
    const current = addresses[activeIndex];
    if (!current) return;
    setUriError(null);
    let amountLem: bigint | null = null;
    if (uriAmount.trim()) {
      try {
        const parsed = parseAmountStrict(uriAmount.trim());
        if (parsed === null) {
          setUriError('E-0106');
          setBuiltUri(null);
          return;
        }
        amountLem = parsed;
      } catch {
        setUriError('E-0106');
        return;
      }
    }
    const memo = uriMemo.trim() ? new TextEncoder().encode(uriMemo.trim()) : null;
    const res = buildUri({
      address: current,
      networkId,
      amountLem,
      memo,
      message: uriMessage.trim() || null,
    });
    if (!res.ok) {
      setUriError(res.code);
      setBuiltUri(null);
    } else {
      setBuiltUri(res.uri);
    }
  };

  const handleReview = () => {
    setSendErrorCode(null);
    setAccepted([]);
    setPrivacyOpen(true);
  };

  const handleProceed = async () => {
    if (!wasm || !walletRef.current) return;
    if (requiresConsent(evaluation.implications) && !allConsentGiven(evaluation.implications, accepted)) return;
    setPrivacyOpen(false);
    if (transport.trustState === 'blocked') {
      setSendErrorCode('E-0501');
      return;
    }
    if (evaluation.amountLem === null || !evaluation.destination.ok) return;
    const tipHeight = lastHeight ?? 0;
    const nowSec = Math.floor(Date.now() / 1000);
    const params = {
      recipient: evaluation.destination.canonical,
      amount_lem: evaluation.amountLem.toString(),
      tip_height: tipHeight,
      tip_time: nowSec,
      expiry_height: tipHeight + 20,
      change_index: addresses.length,
      memo: evaluation.memoAllowed ? sendMemo.trim() : '',
    };
    const res = parseJson<Record<string, unknown>>(
      walletRef.current.build_transfer_2_json(JSON.stringify(params)),
    );
    if (res.ok !== true) {
      setSendErrorCode(typeof res.code === 'string' ? res.code : 'E-0201');
      return;
    }
    setSendResult({
      txid: String(res.txid ?? ''),
      feeLem: String(res.fee_lem ?? '0'),
      changeLem: String(res.change_lem ?? '0'),
      proofBytes: typeof res.proof_bytes === 'number' ? res.proof_bytes : 0,
    });
    setSendErrorCode(null);
    const dest = evaluation.destination.canonical;
    const nextHistory = Array.from(new Set([...history, dest]));
    setHistory(nextHistory);
    try {
      const hv = wasmVaultRef.current;
      if (hv && hv.is_unlocked()) {
        hv.seal_body(
          encodeWalletVaultBodyHex({
            v: 2,
            network: networkId,
            history: nextHistory,
            phrase: onboarding.recoveryPhrase || newRecoveryPhrase,
            addressCount: Math.max(1, addresses.length),
            shieldedNotes: vaultStateRef.current.shieldedNotes,
            otAddresses: vaultStateRef.current.otAddresses,
            otNextIndex: vaultStateRef.current.otNextIndex,
          }),
        );
        vaultStateRef.current = { ...vaultStateRef.current, history: nextHistory };
        void persistEncryptedVault();
      }
    } catch {
      /* body seal failure is non-fatal for the preview */
    }
    setSendAddress('');
    setSendAmount('');
    setSendMemo('');
  };

  // ---- Encrypted vault persistence (Wave 6) ---------------------------------

  const persistEncryptedVault = (passphraseOverride?: string, notesOverride?: ShieldedNoteRecord[]): Promise<boolean> => {
    // Serialize vault persistence: the WASM vault handle (`seal_body`/`toBytesHex`) and the
    // IndexedDB save are not re-entrant, so overlapping saves (e.g. leaf-sync confirm →
    // one-time address rotation) must apply in call order and never race to overwrite.
    const run = async (): Promise<boolean> => {
      const hv = wasmVaultRef.current;
      const store = vaultStoreRef.current;
      if (!hv || !store) return false;
      const passphrase = passphraseOverride ?? passphraseRef.current;
      if (!passphrase) return false;
      try {
        const info = parseVaultInfo(hv.info_json());
        // Only an unlockable (password-wrapped) vault can be encrypted under a passphrase.
        if (!info.wraps.includes('password')) return false;
        if (hv.is_unlocked()) {
          const snap = vaultStateRef.current;
          const phrase = snap.phrase || onboarding.recoveryPhrase || newRecoveryPhrase;
          hv.seal_body(
            encodeWalletVaultBodyHex({
              v: 2,
              network: snap.networkId,
              history: snap.history,
              phrase,
              addressCount: Math.max(1, snap.addresses.length),
              shieldedNotes: notesOverride ?? snap.shieldedNotes,
              otAddresses: snap.otAddresses,
              otNextIndex: snap.otNextIndex,
              creatorKeys: snap.creatorKeys,
            }),
          );
        }
        const vaultHex = hv.toBytesHex();
        const record = await encryptVaultRecord(vaultHex, passphrase, vaultStateRef.current.networkId);
        await store.save(record);
        setStoredRecord(record);
        setVaultPersisted(true);
        requestStoragePersistence();
        return true;
      } catch {
        return false;
      }
    };
    const next = persistChainRef.current.then(run, run);
    persistChainRef.current = next;
    return next;
  };

  const handleUnlockStored = async (rawPassphrase: string) => {
    if (!wasm || !storedRecord) return;
    const passphrase = rawPassphrase;
    if (!passphrase) {
      setUnlockError('E-0701');
      return;
    }
    setUnlockBusy(true);
    setUnlockError(null);
    try {
      let vaultHex: string;
      try {
        vaultHex = await decryptVaultRecord(storedRecord, passphrase);
      } catch (e) {
        // Wrong passphrase: local fail-closed error ONLY — the stored record is never deleted.
        setUnlockError(extractCode(e, 'E-0701'));
        return;
      }
      let hv: WasmLecVault;
      try {
        hv = wasm.LecVault.fromBytesHex(vaultHex);
        hv.open_password(passphrase);
      } catch (e) {
        setUnlockError(extractCode(e, 'E-0701'));
        return;
      }
      let body: ReturnType<typeof parseWalletVaultBodyHex> = null;
      try {
        body = parseWalletVaultBodyHex(hv.decryptBodyHex());
      } catch {
        body = null;
      }
      if (!body) {
        setUnlockError('E-0702');
        return;
      }
      const aad = parseVaultAad(storedRecord.aad);
      const net = (aad?.network_id ?? body.network) as NetworkId;
      const account = wasm.LecWallet.fromPhrase(body.phrase, 0, net, 0);
      walletRef.current = account;
      wasmVaultRef.current = hv;
      passphraseRef.current = passphrase;
      setNetworkId(net);
      setupPublicIdentity(body.phrase);
      requestStoragePersistence();
      const count = Math.max(1, Math.min(64, body.addressCount || 1));
      const loadedNotes = body.shieldedNotes ?? [];
      setShieldedNotes(loadedNotes);
      shieldedNotesRef.current = loadedNotes;
      const loadedOt = body.otAddresses ?? [];
      setOtAddresses(loadedOt);
      otAddressesRef.current = loadedOt;
      const loadedOtNext = typeof body.otNextIndex === 'number' ? body.otNextIndex : 0;
      setOtNextIndex(loadedOtNext);
      otNextIndexRef.current = loadedOtNext;
      const loadedCreatorKeys = body.creatorKeys ?? [];
      setCreatorKeys(loadedCreatorKeys);
      creatorKeysRef.current = loadedCreatorKeys;
      setShieldedNotesSynced(false);
      const addrs: string[] = [];
      for (let i = 0; i < count; i++) {
        try {
          addrs.push(account.zu_address(i));
        } catch {
          break;
        }
      }
      setAddresses(addrs.length > 0 ? addrs : [account.zu_address(0)]);
      setActiveIndex(0);
      setHistory(body.history);
      setNewRecoveryPhrase(body.phrase);
      setBalance(UNKNOWN_BALANCE);
      setProgress(null);
      setGrafting(EMPTY_GRAFTING);
      setLastHeight(null);
      setAnchorNote(null);
      setSyncErrorCode(null);
      setBn254ChainTip(null);
      refreshVaultInfo();
      setVaultPersisted(true);
      setStoredRecord(null);
      setUnlockPassword('');
      dispatchOnboarding({ type: 'create-ready', recoveryPhrase: body.phrase, accountPath: account.account_path() });
      if (parseVaultInfo(hv.info_json()).wraps.includes('recovery')) {
        dispatchOnboarding({ type: 'backup-saved' });
      }
    } catch (e) {
      setUnlockError(extractCode(e, 'E-0701'));
    } finally {
      setUnlockBusy(false);
    }
  };

  const resetLocalVault = async () => {
    try {
      await vaultStoreRef.current?.clear();
    } catch {
      /* ignore */
    }
    passphraseRef.current = '';
    walletRef.current = null;
    wasmVaultRef.current = null;
    setStoredRecord(null);
    setVaultPersisted(false);
    setUnlockPassword('');
    setUnlockError(null);
    setPassphraseCleanup();
    setAddresses([]);
    setPublicKeypair(null);
    setPublicAccount(null);
    setPublicAccountError(null);
    setPublicLoading(false);
    setPubRecipient('');
    setPubAmount('');
    setPubSendStatus({ phase: 'idle' });
    setPubSendBusy(false);
    setBalance(UNKNOWN_BALANCE);
    setProgress(null);
    setGrafting(EMPTY_GRAFTING);
    setLastHeight(null);
    setAnchorNote(null);
    setSyncErrorCode(null);
    setBn254ChainTip(null);
    setHistory([]);
    setNewRecoveryPhrase('');
    setRecoveryInput('');
    setPassword('');
    setShieldedIdentity(null);
    setShieldedNotes([]);
    shieldedNotesRef.current = [];
    setOtAddresses([]);
    otAddressesRef.current = [];
    setOtNextIndex(0);
    otNextIndexRef.current = 0;
    setCreatorKeys([]);
    creatorKeysRef.current = [];
    setMaspAssets([]);
    setMaspAssetsSynced(false);
    setVoucherFaucetState({ phase: 'idle' });
    otAutoKeyRef.current = null;
    setOneTimeMessage(null);
    setUnshieldNoteCm(null);
    setUnshieldRecipient('');
    setUnshieldAmount('');
    setUnshieldStatus({ phase: 'idle' });
    setUnshieldBusy(false);
    setUpgradeStatus(null);
    setUpgradeBusy(false);
    setShieldedNotesSynced(false);
    setShieldedFaucetState({ phase: 'idle' });
    setShieldedFaucetBusy(false);
    setShieldedSendRecipient('');
    setShieldedSendAmount('');
    setShieldedSendState({ phase: 'idle' });
    setShieldedSendBusy(false);
    setShieldedImportText('');
    setShieldedImportMessage(null);
    setBridgeTab('shield');
    setBridgeAmount('');
    setBridgeStatus({ phase: 'idle' });
    setBridgeBusy(false);
    proverClientRef.current?.dispose();
    setLiveNode(null);
    setLiveNodeError(null);
    setFaucetBalance(null);
    setFaucetBalanceError(null);
    setFaucetState({ phase: 'idle' });
    dispatchOnboarding({ type: 'reset' });
  };

  const setPassphraseCleanup = () => {
    // Zeroize any in-memory secrets on lock/reset (strings are dropped; byte buffers are
    // zeroed in vault-store encrypt/decrypt finally blocks).
    setPassword('');
    setRecoveryInput('');
    setUnlockPassword('');
  };

  // ---- Vault actions --------------------------------------------------------

  const unlockWith = (fn: (hv: WasmLecVault) => string) => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    setVaultErrorCode(null);
    let failed = false;
    try {
      const err = fn(hv);
      if (err) {
        setVaultErrorCode(err);
        failed = true;
      }
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0701'));
      failed = true;
    }
    if (!failed && hv.is_unlocked()) requestStoragePersistence();
    refreshVaultInfo();
  };

  const handleUnlockPassword = () =>
    unlockWith((hv) => {
      try {
        hv.open_password(password);
        setPassword('');
        return '';
      } catch (e) {
        return extractCode(e, 'E-0701');
      }
    });

  const handleUnlockRecovery = () =>
    unlockWith((hv) => {
      try {
        hv.open_recovery(recoveryInput.trim());
        setRecoveryInput('');
        return '';
      } catch (e) {
        return extractCode(e, 'E-0701');
      }
    });

  const handleUnlockPrf = async () => {
    if (!prfCredentialId) {
      setVaultErrorCode('E-0703');
      return;
    }
    // P2: honest immediate probe — no silent wait when PRF is unsupported.
    const support = await probePrfSupport();
    if (!support.supported) {
      setVaultErrorCode('E-0703');
      return;
    }
    try {
      const salt = new TextEncoder().encode('LEC-vault-v1-prf-salt');
      const prf = await evalPrfForCredential(prfCredentialId, salt);
      if (!prf) {
        setVaultErrorCode('E-0703');
        return;
      }
      unlockWith((hv) => {
        try {
          hv.openPrf(prf, prfCredentialId);
          return '';
        } catch (e) {
          return extractCode(e, 'E-0703');
        }
      });
    } catch {
      setVaultErrorCode('E-0703');
    }
  };

  const handleSetPassword = () => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    try {
      hv.add_password_wrap(newPassword);
      passphraseRef.current = newPassword;
      setNewPassword('');
      setVaultErrorCode(null);
      refreshVaultInfo();
      void persistEncryptedVault(passphraseRef.current);
      return;
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0702'));
    }
    refreshVaultInfo();
  };

  const handleGenerateRecovery = () => {
    const hv = wasmVaultRef.current;
    if (!hv || !wasm) return;
    try {
      const phrase = onboarding.recoveryPhrase || wasm.generate_recovery_phrase();
      hv.add_recovery_wrap(phrase);
      setNewRecoveryPhrase(phrase);
      setBackupRevealed(false);
      setVaultErrorCode(null);
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0702'));
    }
    refreshVaultInfo();
    void persistEncryptedVault();
  };

  const handleMarkBackupSaved = () => {
    const hv = wasmVaultRef.current;
    const phrase = (onboarding.recoveryPhrase || newRecoveryPhrase).trim();
    // P1-1: clicking "I saved it" (backup-saved) must actually add the recovery wrap so the
    // `recovery` chip turns ✓ and Vault policy (E-0702) can complete.
    if (hv && phrase && !parseVaultInfo(hv.info_json()).wraps.includes('recovery')) {
      try {
        hv.add_recovery_wrap(phrase);
        setVaultErrorCode(null);
        refreshVaultInfo();
        void persistEncryptedVault();
      } catch (e) {
        setVaultErrorCode(extractCode(e, 'E-0702'));
      }
    }
    setBackupRevealed(false);
    dispatchOnboarding({ type: 'backup-saved' });
    refreshVaultInfo();
  };

  const handleEnablePrf = async () => {
    const hv = wasmVaultRef.current;
    if (!hv || typeof navigator === 'undefined' || !navigator.credentials) {
      setVaultErrorCode('E-0703');
      return;
    }
    const support = await probePrfSupport();
    if (!support.supported) {
      setVaultErrorCode('E-0703');
      return;
    }
    try {
      const rpId = window.location.hostname || 'localhost';
      const cred = await createPrfForVault(rpId);
      if (!cred) {
        setVaultErrorCode('E-0703');
        return;
      }
      hv.addPrfWrap(cred.prfHex, cred.credentialId);
      setPrfCredentialId(cred.credentialId);
      setVaultErrorCode(null);
      refreshVaultInfo();
      void persistEncryptedVault();
      return;
    } catch (e) {
      setVaultErrorCode(extractCode(e, 'E-0703'));
    }
    refreshVaultInfo();
  };

  const handleLock = () => {
    const hv = wasmVaultRef.current;
    if (!hv) return;
    hv.lock();
    passphraseRef.current = '';
    setPassphraseCleanup();
    setNewPassword('');
    setVaultErrorCode(null);
    refreshVaultInfo();
  };

  const handleConfirmViewKey = () => {
    if (viewKeyAck.typedWord.trim().toUpperCase() !== VIEWING_KEY_TYPED_WORD) return;
    setViewKeyDialogOpen(false);
    setViewKeyRevealed(true);
    setViewKeyAck({ warningRead: false, confirmChecked: false, typedWord: '' });
  };

  // ---- Layout ---------------------------------------------------------------

  const ready = walletReady(onboarding);
  const lockedHint = lang === 'fa' ? 'اول کیف‌پول بساز یا بازیابی کن' : 'Create or import a wallet first';
  const navItems: UiNavItem[] = [
    { key: 'home', label: lang === 'fa' ? 'خانه' : 'Home', href: '#home', active: ready ? tab === 'home' : true, icon: 'home', onSelect: () => setTab('home') },
    { key: 'receive', label: lang === 'fa' ? 'دریافت' : 'Receive', href: '#receive', active: ready && tab === 'receive', icon: 'receive', disabled: !ready, title: ready ? undefined : lockedHint, onSelect: () => setTab('receive') },
    { key: 'send', label: lang === 'fa' ? 'ارسال' : 'Send', href: '#send', active: ready && tab === 'send', icon: 'send', disabled: !ready, title: ready ? undefined : lockedHint, onSelect: () => setTab('send') },
    { key: 'tokens', label: lang === 'fa' ? 'توکن‌ها' : 'Tokens', href: '#tokens', active: ready && tab === 'tokens', icon: 'layers', disabled: !ready, title: ready ? undefined : lockedHint, onSelect: () => { setTokenSubTab('assets'); setTab('tokens'); } },
    { key: 'vault', label: lang === 'fa' ? 'قفل و پشتیبان' : 'Vault', href: '#vault', active: ready && tab === 'vault', icon: 'vault', disabled: !ready, title: ready ? undefined : lockedHint, onSelect: () => setTab('vault') },
    { key: 'settings', label: lang === 'fa' ? 'شبکه و مسیر' : 'Network', href: '#settings', active: ready && tab === 'settings', icon: 'network', disabled: !ready, title: ready ? undefined : lockedHint, onSelect: () => setTab('settings') },
  ];

  const appSwitcher: AppSwitcherItem[] = [
    { key: 'wallet', label: lang === 'fa' ? 'کیف‌پول' : 'Wallet', href: '/', icon: 'wallet', active: true },
    { key: 'explorer', label: lang === 'fa' ? 'اکسپلورر' : 'Explorer', href: WALLET_EXPLORER_URL, icon: 'explorer' },
    { key: 'portal', label: lang === 'fa' ? 'پورتال' : 'Portal', href: WALLET_PORTAL_URL, icon: 'portal' },
    { key: 'dex', label: lang === 'fa' ? 'مبدل محرمانه' : 'Shielded Swap', href: `${WALLET_PORTAL_URL}/dex`, icon: 'dex' },
  ];

  // Phase 14F (F-W-1) — the sidebar account chip shows the active MASP v3 shielded address:
  // the active one-time `zuot1…` address when one exists, otherwise the static `zu21…` address.
  // It NEVER shows the legacy Halo2 `zut1…` address (the Send tab rejects it as a recipient).
  const sidebarShieldedAddress = sidebarShieldedAddressOf({
    otAddresses,
    ownerPkHex: shieldedIdentity?.ownerPkHex ?? null,
    networkId,
  });
  const networkName = NETWORKS[networkId].name;
  // Before the first sync ever runs there is no scan error to report — neutral idle state.
  const notSyncedYet = progress === null && lastHeight === null && syncErrorCode === null;

  // Phase 14D — Shielded-Only Home summary: ONE private LEC coin (+ MASP v3 token notes).
  // LEC sums only count LEC notes (asset tag 0); token notes are grouped separately.
  const lecNotes = shieldedNotes.filter(isLecNote);
  const tokenNotes = shieldedNotes.filter((n) => !isLecNote(n));
  const lecCounts = shieldedNoteCounts(lecNotes);
  const legacyConfirmed = lecNotes.filter((n) => n.status === 'confirmed' && n.note_version !== 3);
  const homeShielded: HomeShieldedSummary = {
    synced: shieldedNotesSynced,
    confirmedLem: shieldedSpendableLem(lecNotes),
    pendingLem: shieldedPendingLem(lecNotes),
    confirmedCount: lecCounts.confirmed,
    pendingCount: lecCounts.pending,
    legacyConfirmedCount: legacyConfirmed.length,
    legacyConfirmedLem: legacyConfirmed.reduce((sum, n) => sum + BigInt(n.value_lem), 0n),
  };
  const assetRows = aggregateAssetsFromNotes(shieldedNotes, creatorKeys, maspAssets);
  const homeAssets: HomeAssetSummary[] = buildHomeAssetRows(
    shieldedNotes,
    creatorKeys,
    maspAssets,
    maspAssetsSynced,
  );
  const sendAssets: ShieldedAssetOption[] = [
    {
      assetIdHex: LEC_ASSET_ID_HEX,
      symbol: 'LEC',
      decimals: 8,
      spendable: homeShielded.confirmedLem,
      noteCount: lecCounts.confirmed,
    },
    ...assetRows.map((a) => ({
      assetIdHex: a.assetIdHex,
      symbol: a.symbol,
      decimals: a.decimals,
      spendable: a.spendable,
      noteCount: a.noteCount,
    })),
  ];
  void tokenNotes;

  // Phase 8B → 14D — one real shielded flow shared by Home's shielded wallet card and the Send tab.
  const shieldedFlow: ShieldedFlowProps = {
    ownerPkHex: shieldedIdentity?.ownerPkHex ?? null,
    notes: shieldedNotes,
    spendableLem: shieldedSpendableLem(shieldedNotes),
    syncing: shieldedLeafSyncBusy,
    onSync: () => void syncShieldedLeaves(),
    faucetState: shieldedFaucetState,
    faucetBusy: shieldedFaucetBusy,
    onRequestFaucet: () => void handleRequestShieldedFaucet(),
    recipient: shieldedSendRecipient,
    onRecipient: (v) => {
      setShieldedSendRecipient(v);
      if (shieldedSendState.phase === 'error' || shieldedSendState.phase === 'cancelled') {
        setShieldedSendState({ phase: 'idle' });
      }
    },
    amountText: shieldedSendAmount,
    onAmountText: (v) => {
      setShieldedSendAmount(v);
      if (shieldedSendState.phase === 'error' || shieldedSendState.phase === 'cancelled') {
        setShieldedSendState({ phase: 'idle' });
      }
    },
    sendState: shieldedSendState,
    sendBusy: shieldedSendBusy,
    onSend: () => void handleSendShielded(),
    onCancelSend: handleCancelShieldedSend,
    onDismissSend: () => setShieldedSendState({ phase: 'idle' }),
    importText: shieldedImportText,
    onImportText: setShieldedImportText,
    onImportNote: handleImportShieldedNote,
    importMessage: shieldedImportMessage,
    assets: sendAssets,
    assetIdHex: sendAssetIdHex,
    onAssetIdHex: (v) => {
      setSendAssetIdHex(v);
      if (shieldedSendState.phase === 'error' || shieldedSendState.phase === 'cancelled') {
        setShieldedSendState({ phase: 'idle' });
      }
    },
  };


  const sidebar = (
    <div className="flex h-full flex-col">
      <div className="p-3">
        <div className="rounded-card border border-borderSubtle bg-surface1/80 p-3" data-testid="account-card">
          <div className="flex items-center gap-2.5">
            <span aria-hidden="true" className="inline-flex h-9 w-9 items-center justify-center rounded-field bg-accent/12 text-accent">
              <Icon name="wallet" size={19} />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-1.5">
                <span className="min-w-0 truncate text-xs font-semibold text-fg">Lemonz Wallet</span>
                <StatusPill tone={networkId === 0x4c ? 'accent' : 'info'} testId="network-pill" className="shrink-0 px-1.5 text-[10px]">
                  {networkName}
                </StatusPill>
              </div>
              {sidebarShieldedAddress ? (
                <CopyHash
                  value={sidebarShieldedAddress}
                  lang={lang}
                  truncate={{ head: 8, tail: 6 }}
                  testId="account-address"
                  buttonTestId="account-address-copy"
                  className="mt-1"
                />
              ) : (
                <div className="mt-1 text-[11px] text-fg3">{lang === 'fa' ? 'هنوز حسابی ساخته نشده' : 'No account yet'}</div>
              )}
            </div>
          </div>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-3">
        <SidebarNav items={navItems} ariaLabel={lang === 'fa' ? 'بخش‌های کیف‌پول' : 'Wallet sections'} />
      </div>
      <div className="m-3 rounded-card border border-borderSubtle bg-surface1/80 p-3">
        <TrustBadge state={trustState} lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
        <div className="mt-2 flex items-center justify-between gap-2 text-[11px] text-fg3">
          <LoadBadge info={liveLoadInfo} lang={lang} compact testId="sidebar-load-badge" />
          <span>v0.1.0</span>
        </div>
      </div>
    </div>
  );

  const contextPanel = (
    <div className="space-y-4">
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3" data-testid="activity-ledger">
        <div className="mb-2 flex items-center justify-between gap-2">
          <span className="text-xs font-semibold text-fg">{lang === 'fa' ? 'دفتر فعالیت و حریم' : 'Activity & privacy ledger'}</span>
          <LoadBadge info={liveLoadInfo} lang={lang} compact testId="context-load-badge" />
        </div>
        <dl className="space-y-1.5 text-[11px]">
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">{lang === 'fa' ? 'بلاک اسکن‌شده' : 'Scanned height'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {lastHeight !== null ? lastHeight : bn254ChainTip !== null ? bn254ChainTip : '—'}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">{lang === 'fa' ? 'یادداشت‌ها' : 'Notes'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {balance.scanComplete ? balance.noteCount : '—'}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">{lang === 'fa' ? 'مقصدهای قبلی' : 'Known destinations'}</dt>
            <dd>
              <bdi dir="ltr" className="font-mono tabular-nums text-fg">
                {history.length}
              </bdi>
            </dd>
          </div>
          <div className="flex items-center justify-between gap-2">
            <dt className="text-fg3">{lang === 'fa' ? 'وضعیت اسکن' : 'Scan state'}</dt>
            <dd
              className="text-fg2"
              data-testid="scan-state"
              data-scan-source={bn254ChainTip !== null ? 'bn254-leaves' : 'legacy-halo2'}
            >
              {bn254ChainTip !== null
                ? bn254ScanStateLabel(bn254ChainTip, shieldedNotesSynced, lang)
                : scanStateLabel(balance.scanComplete, notSyncedYet, lang)}
            </dd>
          </div>
        </dl>
        {anchorNote ? <p className="mt-2 text-[11px] leading-5 text-fg3">{anchorNote}</p> : null}
      </div>
      <div className="rounded-card border border-borderSubtle bg-surface1 p-3 text-[11px] leading-5 text-fg3">
        <div className="mb-1 text-xs font-semibold text-fg">{lang === 'fa' ? 'چه چیزی از دستگاه خارج می‌شود؟' : 'What leaves this device?'}</div>
        <ul className="list-disc space-y-1 ps-4">
          <li>{lang === 'fa' ? 'همگام‌سازی فقط /v1/compact و /v1/subtrees؛ وضعیت /v1/status — هرگز /v1/tx/{txid}.' : 'Sync reads only /v1/compact and /v1/subtrees; status reads /v1/status — never /v1/tx/{txid}.'}</li>
          <li>{lang === 'fa' ? 'زنجیرهٔ Shielded-Only: خواندن /v1/shielded/status، /v1/shielded/params، /v1/shielded/v3/params و /v1/shielded/leaves؛ فاوست ووچر فقط درخواست ووچر به /v1/faucet/voucher می‌زند و باندل ۳۸۸ بایتی LECM3 (فقط cm3 خروجی) به /v1/submit می‌رود؛ اثبات Groth16 (LECW3/LECM3) در Web Worker هم‌مبدأ با پروور WASM اجرا می‌شود و باندل ۴۲۰ بایتی LECS3 به /v1/submit می‌رود — rho/rcm/nk هرگز از دستگاه خارج نمی‌شوند.' : 'Shielded-Only chain: reads /v1/shielded/status, /v1/shielded/params, /v1/shielded/v3/params and /v1/shielded/leaves; the voucher faucet only requests a voucher from /v1/faucet/voucher and posts the 388-byte LECM3 bundle (only output cm3s) to /v1/submit; Groth16 proving (LECW3/LECM3) runs in a same-origin Web Worker running the prover WASM and posts the 420-byte LECS3 bundle to /v1/submit — rho/rcm/nk never leave this device.'}</li>
          <li>{lang === 'fa' ? 'کلیدها فقط در حافظهٔ WASM همین دستگاه می‌مانند.' : 'Keys stay only in this device’s WASM memory.'}</li>
          <li>{lang === 'fa' ? 'هیچ کوکی/آنالیتیکس؛ هدرهای X-LEC-* فقط برای نمایش وضعیت خوانده می‌شوند.' : 'No cookies/analytics; X-LEC-* headers are read for status display only.'}</li>
        </ul>
      </div>
    </div>
  );


  return (
    <AppShell
      appName="Lemonz Wallet"
      tagline={walletReady(onboarding) ? `${networkName} · shielded-first · v0.1.0` : 'LEC · shielded-first · v0.1.0'}
      lang={lang}
      sidebar={sidebar}
      bottomNav={walletReady(onboarding) ? navItems : undefined}
      contextPanel={walletReady(onboarding) ? contextPanel : undefined}
      contextTitle={lang === 'fa' ? 'زمینه' : 'Context'}
      appSwitcher={appSwitcher}
      topbarExtra={<LoadBadge info={liveLoadInfo} lang={lang} compact testId="wallet-load-badge" />}
      headerRight={
        <>
          <TrustBadge state={trustState} compact lang={lang} onRetry={() => { transport.retry(); setTrustTick((t) => t + 1); }} />
          <LangToggle lang={lang} onChange={setLang} />
        </>
      }
      footer={
        <p>
          Lemonz Wallet (LEC) · WASM core {wasm ? `v${wasm.lec_wasm_version()}` : 'loading…'} ·{' '}
          {caps.threads === 'multi-thread' ? 'multi-thread' : 'single-thread fallback'} · memory cap{' '}
          {Math.round(caps.memoryCapBytes / (1024 * 1024))} MB · no analytics
        </p>
      }
    >
      {initError ? <ErrorCard code={initError} lang={lang} /> : null}

      {!walletReady(onboarding) && storedRecord ? (
        <UnlockWalletScreen
          lang={lang}
          password={unlockPassword}
          wasmReady={wasm !== null}
          onPassword={setUnlockPassword}
          onUnlock={(p) => void handleUnlockStored(p)}
          busy={unlockBusy}
          errorCode={unlockError}
          onResetConfirmed={() => void resetLocalVault()}
        />
      ) : !walletReady(onboarding) ? (
        <OnboardingScreen
          lang={lang}
          state={onboarding}
          wasmReady={wasm !== null}
          onStart={handleCreate}
          onRestore={(phrase) => void handleRestore(phrase)}
          onDeferBackup={() => dispatchOnboarding({ type: 'defer-backup' })}
          onGoToBackup={() => setTab('vault')}
          onPhraseSaved={() => dispatchOnboarding({ type: 'backup-saved' })}
          onReset={() => void resetLocalVault()}
        />
      ) : null}

      {onboarding.step === 'ready' && onboarding.backupDeferred && tab !== 'vault' ? (
        <Banner tone="warn" className="mb-4">
          {lang === 'fa'
            ? 'پشتیبان‌گیری به تعویق افتاد — در بخش «قفل و پشتیبان» عبارت بازیابی و رمز را تنظیم کن.'
            : 'Backup deferred — add a recovery phrase and password in the Vault tab.'}{' '}
          <button type="button" className="font-semibold underline" onClick={() => setTab('vault')}>
            {lang === 'fa' ? 'رفتن به Vault' : 'Open Vault'}
          </button>
        </Banner>
      ) : null}

      {walletReady(onboarding) && tab === 'home' ? (
        <div className="space-y-4">
          <HomeScreen lang={lang} shielded={homeShielded} assets={homeAssets} />
          <LiveNodeCard
            lang={lang}
            trustState={trustState}
            node={liveNode}
            error={liveNodeError}
            onRefresh={() => {
              void refreshNodeStatus();
            }}
          />
          <ShieldedVoucherFaucetCard
            lang={lang}
            state={voucherFaucetState}
            busy={voucherFaucetBusy}
            blocked={trustState === 'blocked'}
            onRequest={() => void handleRequestVoucherFaucet()}
            onDismiss={() => setVoucherFaucetState({ phase: 'idle' })}
          />
          <ShieldedPoolCard
            lang={lang}
            status={shieldedStatus}
            statusError={shieldedStatusError}
            params={shieldedParams}
            paramsError={shieldedParamsError}
            loading={shieldedLoading}
            blocked={trustState === 'blocked'}
            onRefresh={() => void refreshShielded()}
            onSubmit={(bytes) => void handleShieldedSubmit(bytes)}
            submitBusy={shieldedSubmitBusy}
            submitState={shieldedSubmitState}
            onClearSubmitState={() => setShieldedSubmitState({ phase: 'idle' })}
            flow={shieldedFlow}
          />
          <LegacyHalo2SyncDetails
            lang={lang}
            progress={progress}
            grafting={grafting}
            kickingIdle={notSyncedYet && bn254ChainTip === null}
            bn254Tip={bn254ChainTip}
            trustState={trustState}
            syncing={syncing}
            syncErrorCode={syncErrorCode}
            lastHeight={lastHeight}
            anchorNote={anchorNote}
            onSync={handleSync}
            onRetryTransport={() => {
              transport.retry();
              setTrustTick((t) => t + 1);
            }}
          />
        </div>
      ) : null}

      {walletReady(onboarding) && tab === 'receive' ? (
        <ReceiveScreen
          lang={lang}
          shieldedOwnerPkHex={shieldedIdentity?.ownerPkHex ?? null}
          addresses={addresses}
          activeIndex={activeIndex}
          onActiveIndex={setActiveIndex}
          onNewAddress={handleNewAddress}
          amountText={uriAmount}
          onAmountText={setUriAmount}
          memoText={uriMemo}
          onMemoText={(v) => setUriMemo(sanitizeMemoText(v))}
          messageText={uriMessage}
          onMessageText={(v) => setUriMessage(sanitizeMemoText(v, 256))}
          builtUri={builtUri}
          onBuildUri={handleBuildUri}
          uriError={uriError}
          oneTimeAddresses={otAddresses}
          onNewOneTimeAddress={() => void handleNewOneTimeAddress()}
          oneTimeBusy={oneTimeBusy}
          oneTimeMessage={oneTimeMessage}
          networkId={networkId}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'send' ? (
        <div className="space-y-4" data-testid="send-tab">
          <ShieldedSendCard lang={lang} flow={shieldedFlow} blocked={trustState === 'blocked'} />
        </div>
      ) : null}

      {walletReady(onboarding) && tab === 'tokens' ? (
        <TokensScreen
          lang={lang}
          transport={transport}
          liveNode={liveNode}
          notes={shieldedNotes}
          shieldedIdentity={shieldedIdentity ? { nkHex: shieldedIdentity.nkHex, ownerPkHex: shieldedIdentity.ownerPkHex } : null}
          otAddresses={otAddresses}
          creatorKeys={creatorKeys}
          maspAssets={maspAssetsSynced ? maspAssets : undefined}
          onApplyNotes={applyShieldedNotes}
          onSaveCreatorKey={handleSaveCreatorKey}
          onFetchLeaves={fetchAllShieldedLeaves}
          onStatusRefresh={() => void refreshShielded()}
          blocked={trustState === 'blocked'}
          initialSubTab={tokenSubTab}
          networkId={networkId}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'vault' ? (
        <VaultScreen
          lang={lang}
          info={vaultInfo}
          password={password}
          onPassword={setPassword}
          onUnlockPassword={handleUnlockPassword}
          recovery={recoveryInput}
          onRecovery={setRecoveryInput}
          onUnlockRecovery={handleUnlockRecovery}
          prfSupported={caps.webAuthnPrfAvailable}
          onUnlockPrf={handleUnlockPrf}
          newPassword={newPassword}
          onNewPassword={setNewPassword}
          onSetPassword={handleSetPassword}
          newRecoveryPhrase={newRecoveryPhrase}
          onGenerateRecovery={handleGenerateRecovery}
          backupRevealed={backupRevealed}
          onRevealBackup={() => setBackupRevealed(true)}
          onMarkBackupSaved={handleMarkBackupSaved}
          onEnablePrf={handleEnablePrf}
          onLock={handleLock}
          vaultErrorCode={vaultErrorCode}
          viewKeyAck={viewKeyAck}
          onViewKeyAck={setViewKeyAck}
          viewKeyDialogOpen={viewKeyDialogOpen}
          onOpenViewKeyDialog={() => {
            setViewKeyAck({ warningRead: false, confirmChecked: false, typedWord: '' });
            setViewKeyDialogOpen(true);
          }}
          onCloseViewKeyDialog={() => setViewKeyDialogOpen(false)}
          onConfirmViewKey={handleConfirmViewKey}
          viewKeyRevealed={viewKeyRevealed}
          persisted={vaultPersisted}
        />
      ) : null}

      {walletReady(onboarding) && tab === 'settings' ? (
        <div className="space-y-4" data-testid="settings-screen">
          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2">
            <h2 className="mb-3 text-sm font-semibold text-fg">
              {lang === 'fa' ? 'شبکه' : 'Network'}
            </h2>
            <Field label={lang === 'fa' ? 'شبکه' : 'Network'}>
              <select
                className={inputClass}
                value={networkId}
                onChange={(e) => setNetworkId(Number(e.target.value) as NetworkId)}
                data-testid="network-select"
              >
                <option value={0x4c}>mainnet (zu)</option>
                <option value={0x54}>testnet (zut)</option>
                <option value={0x44}>devnet (zud)</option>
                <option value={0x52}>regtest (zur)</option>
              </select>
            </Field>
          </section>

          <ByocNodeSwitcher
            lang={lang}
            value={byocInput}
            onChange={(v) => {
              setByocInput(v);
              setByocAppliedKind(null);
            }}
            onApply={handleApplyByoc}
            validation={byocValidation}
            appliedKind={byocAppliedKind}
          />

          <section className="rounded-card border border-borderSubtle bg-surface1 p-4 shadow-e2">
            <h2 className="mb-1 text-sm font-semibold text-fg">
              {lang === 'fa' ? 'مسیر محافظت‌شده (Fail-Closed)' : 'Protected route (Fail-Closed)'}
            </h2>
            <p className="mb-3 text-xs text-fg3">
              {lang === 'fa'
                ? 'تست‌نت زنده دادهٔ عمومی /v1/* را از پروکسی هم‌مبدأ همین سایت می‌خواند (فقط‌خواندنی + فاست تست‌نت). هیچ fallback به clearnet وجود ندارد؛ برای حریم کامل OHTTP (gateway و relay با منشأ https مجزا) یا Tor (فقط loopback/.onion) یا نود BYOC/محلی را انتخاب کن.'
                : 'Live Testnet reads public /v1/* data through this site’s same-origin proxy (read-only testnet data + faucet). There is no clearnet fallback: OHTTP requires an https gateway AND a distinct https relay, Tor is loopback (or https .onion) only, and BYOC/local verify directly.'}
            </p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={lang === 'fa' ? 'حالت' : 'Mode'}>
                <select
                  className={inputClass}
                  value={draftTransport.mode}
                  onChange={(e) =>
                    setDraftTransport({ ...draftTransport, mode: e.target.value as TransportConfig['mode'] })
                  }
                  data-testid="transport-mode"
                >
                  <option value="live">{lang === 'fa' ? 'تست‌نت زنده (/v1 هم‌مبدأ)' : 'Live Testnet (/v1 same-origin)'}</option>
                  <option value="local">{lang === 'fa' ? 'نود محلی (127.0.0.1)' : 'Local node (127.0.0.1)'}</option>
                  <option value="ohttp">{lang === 'fa' ? 'OHTTP (سرور ریموت محافظت‌شده)' : 'OHTTP (remote protected server)'}</option>
                  <option value="tor">Tor</option>
                  <option value="byoc">{lang === 'fa' ? 'نود BYOC (https)' : 'BYOC node (https)'}</option>
                </select>
              </Field>
              {draftTransport.mode === 'live' ? (
                <Field
                  label={lang === 'fa' ? 'پروکسی هم‌مبدأ (تست‌نت زنده)' : 'Same-origin proxy (Live Testnet)'}
                  hint={
                    lang === 'fa'
                      ? 'خواندن /v1/* از ایندکسر و فاست تست‌نت؛ برای حریم کامل OHTTP/BYOC را انتخاب کن'
                      : 'Reads /v1/* from the testnet indexer + faucet; switch to OHTTP/BYOC anytime for full privacy'
                  }
                >
                  <input className={inputClass} dir="ltr" value="/v1/* → lec-edge (Live Testnet)" readOnly data-testid="wallet-live-endpoint" />
                </Field>
              ) : null}
              {draftTransport.mode === 'local' ? (
                <Field label={lang === 'fa' ? 'آدرس نود محلی' : 'Local node URL'} hint="http://127.0.0.1:17101">
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="http://127.0.0.1:17101"
                    value={draftTransport.localUrl ?? ''}
                    onChange={(e) => setDraftTransport({ ...draftTransport, localUrl: e.target.value })}
                    data-testid="local-url"
                  />
                </Field>
              ) : null}
              {draftTransport.mode === 'byoc' ? (
                <Field label={lang === 'fa' ? 'آدرس نود BYOC (https)' : 'BYOC node URL (https)'}>
                  <input
                    className={inputClass}
                    dir="ltr"
                    placeholder="https://node.your-domain.org"
                    value={draftTransport.byocNodeUrl ?? ''}
                    onChange={(e) => setDraftTransport({ ...draftTransport, byocNodeUrl: e.target.value })}
                    data-testid="byoc-url"
                  />
                </Field>
              ) : null}
              {draftTransport.mode === 'ohttp' ? (
                <>
                  <Field label={lang === 'fa' ? 'نشانی Gateway (https)' : 'Gateway URL (https)'}>
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="https://gateway.your-domain.org"
                      value={draftTransport.ohttpGateway ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpGateway: e.target.value })}
                      data-testid="ohttp-gateway"
                    />
                  </Field>
                  <Field
                    label={lang === 'fa' ? 'نشانی Relay (https، منشأ مجزا — الزامی)' : 'Relay URL (https, distinct origin — required)'}
                  >
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="https://relay.your-domain.org"
                      value={draftTransport.ohttpRelay ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpRelay: e.target.value })}
                      data-testid="ohttp-relay"
                    />
                  </Field>
                  <Field
                    label={lang === 'fa' ? 'لیست کلید OHTTP (hex)' : 'OHTTP config list (hex)'}
                    hint={lang === 'fa' ? 'از /ohttp-config یا مانیفست امضاشده' : 'From /ohttp-config or the signed manifest'}
                  >
                    <input
                      className={inputClass}
                      dir="ltr"
                      value={draftTransport.ohttpConfigListHex ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, ohttpConfigListHex: e.target.value })}
                      data-testid="ohttp-config"
                    />
                  </Field>
                  <Field
                    label={lang === 'fa' ? 'پین key_id (اختیاری)' : 'Pinned key_id (optional)'}
                    hint={lang === 'fa' ? 'عدم تطابق ⇒ E-0510' : 'mismatch ⇒ E-0510'}
                  >
                    <input
                      className={inputClass}
                      dir="ltr"
                      inputMode="numeric"
                      value={draftTransport.ohttpKeyId !== undefined ? String(draftTransport.ohttpKeyId) : ''}
                      onChange={(e) => {
                        const v = e.target.value.replace(/[^0-9]/g, '');
                        setDraftTransport({ ...draftTransport, ohttpKeyId: v === '' ? undefined : Number(v) });
                      }}
                      data-testid="ohttp-keyid"
                    />
                  </Field>
                </>
              ) : null}
              {draftTransport.mode === 'tor' ? (
                <>
                  <Field label={lang === 'fa' ? 'نشانی پروکسی Tor (loopback)' : 'Tor proxy/sidecar URL (loopback)'}>
                    <input
                      className={inputClass}
                      dir="ltr"
                      placeholder="http://127.0.0.1:8118"
                      value={draftTransport.torUrl ?? ''}
                      onChange={(e) => setDraftTransport({ ...draftTransport, torUrl: e.target.value })}
                      data-testid="tor-url"
                    />
                  </Field>
                  <Field label={lang === 'fa' ? 'Tor در دسترس است؟' : 'Tor reachable?'}>
                    <input
                      type="checkbox"
                      className="mt-3 h-5 w-5 accent-accent"
                      checked={draftTransport.torAvailable ?? false}
                      onChange={(e) => setDraftTransport({ ...draftTransport, torAvailable: e.target.checked })}
                      data-testid="tor-available"
                    />
                  </Field>
                </>
              ) : null}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <Button
                onClick={() => {
                  if (draftTransport.mode === 'byoc') {
                    const v = validateByocNodeUrl(draftTransport.byocNodeUrl ?? '');
                    if (!v.ok) return;
                    setTransportConfig(v.kind === 'loopback' ? { mode: 'local', localUrl: v.normalized } : { mode: 'byoc', byocNodeUrl: v.normalized });
                  } else {
                    setTransportConfig(draftTransport);
                  }
                  setTrustTick((t) => t + 1);
                }}
                data-testid="apply-transport"
              >
                {lang === 'fa' ? 'اعمال' : 'Apply route'}
              </Button>
              <TrustBadge state={trustState} lang={lang} />
              <LoadBadge info={liveLoadInfo} lang={lang} testId="settings-load-badge" />
            </div>
          </section>
        </div>
      ) : null}
    </AppShell>
  );
}



function walletReady(state: OnboardingState): boolean {
  return state.step === 'ready';
}

function extractCode(e: unknown, fallback = 'E-0611'): string {
  const err = e as Error & { code?: string };
  if (err?.code && /^E-\d{4}$/.test(err.code)) return err.code;
  const m = /E-\d{4}/.exec(err?.message ?? '');
  return m ? m[0] : fallback;
}

function hexOfUtf8(text: string): string {
  return Array.from(new TextEncoder().encode(text))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function parseAmountStrict(text: string): bigint | null {
  if (!/^\d+(\.\d{1,8})?$/.test(text)) return null;
  const [w = '', f = ''] = text.split('.');
  const whole = BigInt(w);
  const frac = f ? BigInt(f.padEnd(8, '0')) : 0n;
  const v = whole * 100_000_000n + frac;
  return v > 0n ? v : null;
}

async function createPrfForVault(rpId: string): Promise<{ credentialId: string; prfHex: string } | null> {
  try {
    if (!detectPrfSupport().supported) return null;
    const cred = (await navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: 'Lemonz Wallet' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: `mahdi@${rpId}`, displayName: 'Lemonz Wallet' },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
        extensions: { prf: { eval: { first: new TextEncoder().encode('LEC-vault-v1-prf-salt') } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };
    const first = ext.prf?.results?.first;
    if (!first) return null;
    const idBytes = new Uint8Array(cred.rawId);
    const credentialId = Array.from(idBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const prfHex = Array.from(new Uint8Array(first))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return { credentialId, prfHex };
  } catch {
    return null;
  }
}

async function evalPrfForCredential(credentialIdHex: string, salt: Uint8Array): Promise<string | null> {
  try {
    const id = new Uint8Array(credentialIdHex.length / 2);
    for (let i = 0; i < id.length; i++) id[i] = parseInt(credentialIdHex.slice(i * 2, i * 2 + 2), 16);
    const cred = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: salt } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!cred) return null;
    const ext = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } };
    const first = ext.prf?.results?.first;
    if (!first) return null;
    return Array.from(new Uint8Array(first))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

