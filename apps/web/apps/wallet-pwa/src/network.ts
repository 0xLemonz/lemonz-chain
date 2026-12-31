import type { NetworkId } from '@lec/core';

/**
 * Default address-network byte for newly created 1-tap wallets.
 *
 * The wallet's default mode is **Live Testnet** (`lec-edge`), so new wallets MUST
 * generate testnet addresses (`zut…` shielded / `tut…` compact transparent). The
 * testnet faucet rejects mainnet-network-id (`0x4c` → `zu…`/`tu…`) addresses
 * fail-closed (Jack #653), so defaulting to `0x4c` would break the out-of-the-box
 * faucet claim flow. Users can still switch to mainnet/devnet/regtest in Settings.
 */
export const DEFAULT_WALLET_NETWORK_ID: NetworkId = 0x54;
