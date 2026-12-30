#![forbid(unsafe_code)]
//! `lec-wallet-core` — Lemonz Chain (LEC) wallet core (Blueprint §7.5, §8.2, Phase E).
//!
//! * [`keypath`] — ZIP-32 hardened-only derivation (`m/32'/19525'/account'/child'`),
//!   `zu...` / `tu...` address generation.
//! * [`address`] — actionable `zu`/`tu`/network/pool-crossing errors, **Address
//!   Poisoning** prefix/suffix red-diff detection, viewing-key export warning.
//! * [`uri`] — strict ZIP-321 (`lec-uri`) build/parse.
//! * [`viewtag`] — 1-byte view tag fast trial decryption (`Observed` — never `0`).
//! * [`frontier`] — NCT frontier with **Subtree Grafting** (`VERIFY_EVERY=16`,
//!   `ensure!` on mismatch) and **Spend-before-Sync** witnesses.
//! * [`balance`] — 4-state `Observed` balance (`Spendable/Pending/Incomplete/Restricted`)
//!   with `FINALIZED_QC` vs `POW_UNFINALIZED` tracking.
//! * [`anchor`] — Spend-before-Sync anchor selection with `AW-M-02`.
//! * [`sync`] — compact-block scanner, `/v1/compact` + `/v1/subtrees` JSON codecs and
//!   the strict privacy allowlist (never `/v1/tx/{txid}`).
//! * [`mnemonic`] — BIP-39 24-word recovery phrase + PBKDF2-HMAC-SHA512 seed.
//! * [`vault`] — WebAuthn PRF multi-wrap DEK vault (Argon2id + recovery + PRF).
//! * [`tx`] — 2-Action (`k = 13`) shielded transaction builder + local verifier.
//! * [`support`] — `SupportDataGenerator` scrubbed diagnostics.

pub mod address;
pub mod anchor;
pub mod balance;
pub mod error;
pub mod frontier;
pub mod keypath;
pub mod mnemonic;
pub mod support;
pub mod sync;
pub mod tx;
pub mod uri;
pub mod vault;
pub mod viewtag;

pub use address::{
    check_address_poisoning, validate_destination, validate_shielded_destination, AddressPoisoning,
    Destination, DiffChar, PoolCrossing, VIEWING_KEY_EXPORT_WARNING,
};
pub use balance::{
    compute_balance, BalanceContext, BalanceView, NoteBucket, WalletFinality, WalletNote,
};
pub use error::{Observed, WalletError};
pub use frontier::{
    compute_subtree_root, GraftFrontier, GraftFrontierT, GraftReport, SubtreeRootEntry,
    VERIFY_EVERY,
};
pub use keypath::{KeyPath, ViewingHandle, WalletAccount};
pub use sync::{
    assert_wallet_sync_path, compact_page_to_json, compute_progress, parse_compact_response,
    parse_subtrees_response, subtrees_to_json, CompactAction, CompactBlock, CompactPage, CompactTx,
    PrivacySyncTransport, SnapshotInfo, SyncPhase, SyncProgress, WalletScanner,
};
pub use tx::{
    build_and_verify_transfer_2, build_transfer_2, verify_transfer_local, BuiltTransfer,
    SpendableInput, TransferParams,
};
pub use vault::{VaultFile, WrapSlot, WrapType};
