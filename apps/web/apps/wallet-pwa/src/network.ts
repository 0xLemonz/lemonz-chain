import type { NetworkId } from '@lec/core';

/**
 * Default address-network byte for newly created 1-tap wallets.
 *
 * The wallet's default mode is **Live Testnet** (`lec-edge`), so new wallets MUST
 * generate testnet addresses (`zut…` shielded / `tut…` compact transparent). The
 * testnet faucet rejects mainnet-network-id (`0x4c` → `zu…`/`tu…`) addresses
 * fail-closed (Jack #653), so defaulting to `0x4c` would break the out-of-the-box
 * faucet claim flow. Only testnet has a live backend (lec-edge); mainnet/devnet/regtest
 * are address-format previews only (no live node or faucet) and are disabled in Settings.
 */
export const DEFAULT_WALLET_NETWORK_ID: NetworkId = 0x54;

export interface WalletNetworkOption {
  id: NetworkId;
  label: string;
  /** True only for testnet — the single network with a live backend. */
  live: boolean;
}

export const WALLET_NETWORK_OPTIONS: readonly WalletNetworkOption[] = [
  { id: 0x4c, label: 'mainnet (zu)', live: false },
  { id: 0x54, label: 'testnet (zut)', live: true },
  { id: 0x44, label: 'devnet (zud)', live: false },
  { id: 0x52, label: 'regtest (zur)', live: false },
];

/** True when `id` has a live backend (only testnet today). */
export function isLiveWalletNetwork(id: number): boolean {
  return WALLET_NETWORK_OPTIONS.some((o) => o.id === id && o.live);
}

/** Honest option label: non-live networks are marked as not live yet. */
export function walletNetworkOptionLabel(opt: WalletNetworkOption, lang: 'en' | 'fa' = 'en'): string {
  if (opt.live) return opt.label;
  return `${opt.label} — ${lang === 'fa' ? 'هنوز زنده نیست' : 'not live yet'}`;
}
