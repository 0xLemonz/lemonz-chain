#![forbid(unsafe_code)]
//! `lec-pool` — Lemonz Chain Cloud Mining Pool coordinator (Android + Desktop workers).
//!
//! * Real pool coordinator wired to `lemonzd` JSON-RPC (`getblocktemplate`,
//!   `submitblock`, `sendrawtransaction`, `getinfo`, `getblock`).
//! * Pure-Rust **Equihash(144,5)** share verification (`LemonzPoW_144_5`, <1 ms) with
//!   separate share target (`share_target ≥ block_target`) and block-candidate submission.
//! * Device-bound authentication: **ECDSA P-256** (Android Keystore) or **Ed25519**,
//!   monotonic per-device nonce + ±300 s TTL window, per-device/global rate limits, and
//!   suspension of only the offending device public key (`SUSPENDED`) on replay or
//!   invalid shares.
//! * Cloud worker leases with real capacity only (`CAPACITY_REJECTED` when no real worker
//!   exists), `effective_hps_5m` derived from accepted shares, and pro-rata reward credit.
//! * **Shielded payout only (`zu…`)**: transparent `tu…` destinations are rejected
//!   (`E-0401`); up to 8 recipients are batched into one padded `ActionBundle` (8-action →
//!   `32,768 B` bucket, `ActionBundleCircuit<8>`/k=15 instance layout) with real note
//!   commitments, real hybrid note encryption, Pedersen `cv`, RedPallas action and binding
//!   signatures, exact ZIP-317 fee and a valid `AnchorRef`; submitted as a
//!   transparent→shielded shield `StateTx` via `sendrawtransaction`.
//! * 24 h payout-address change cooldown lock; `min_payout = 0.05 LEC`; signed payout
//!   receipts; `FINALIZED_QC` vs `POW_UNFINALIZED` payout tracking.
//! * Stateless HTTP API + RFC 9458 OHTTP gateway + signed dual-SPKI pin manifest
//!   (`/v1/pool/pins`, `/v1/pool/register`, `/v1/pool/lease`, `/v1/pool/status`,
//!   `/v1/pool/payout`), zero cookies, zero client-IP logging, scrubbed `WARN` logs that
//!   never contain a payout address or device token.

pub mod api;
pub mod coordinator;
pub mod device;
pub mod error;
pub mod lease;
pub mod log;
pub mod node_client;
pub mod payout;
pub mod pins;
pub mod server;
pub mod share;

pub use api::{handle_api_request, ApiResponse};
pub use coordinator::{
    now_unix, reject_secret_fields, DeviceStatus, LeaseRequest, PayoutState, PoolConfig,
    PoolCoordinator, PoolPayoutKeys, PoolStatus, RegisterDeviceRequest,
};
pub use device::{DeviceScheme, RateLimiter, SignedRequestAuth};
pub use error::PoolError;
pub use lease::{Lease, LeaseManager, LeaseStatus, WorkerPoolConfig};
pub use log::PoolLog;
pub use node_client::{NodeClient, NodeTemplate};
pub use payout::{
    build_payout_batch, validate_zu_address, BuiltPayout, PayoutBatchParams, PayoutReceipt,
    PayoutRecipient, DEFAULT_MIN_PAYOUT_LEM, MAX_BATCH_RECIPIENTS, MAX_POOL_FEE_BPS,
    PAYOUT_ADDRESS_COOLDOWN_SECONDS,
};
pub use pins::{
    parse_manifest_body, HpkeEntry, PinEntry, PinRotationManager, PinnedManifest,
    MIN_PIN_OVERLAP_SECONDS, PIN_COOLDOWN_SECONDS,
};
pub use server::PoolServer;
pub use share::{
    job_input, verify_share, verify_share_input, verify_share_timed, MiningJob, ShareSubmission,
    VerifiedShare,
};
