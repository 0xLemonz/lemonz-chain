#![forbid(unsafe_code)]
//! `lec-indexer` — Pure-Rust Lemonz Chain Indexer.
//!
//! * Syncs from `lec-node`/`lec-storage` via Direct/State (`StateBackend`) and
//!   RPC/Fetch (`FetchBackend`) with a mandatory byte-for-byte `Fetch == State` parity
//!   gate (`E-0801`).
//! * Serves `CompactBlock` (with indexed actions), directly indexed depth-16
//!   `SubtreeRoots` (`O(log n + k)`, zero N+1), `GetNullifiers`, `GetFeeSchedule` over
//!   REST and an RFC 9458 OHTTP gateway endpoint.
//! * Every block/tx response carries explicit `finality_state`
//!   (`FINALIZED_QC` vs `POW_UNFINALIZED`).
//! * Strictly stateless: no mempool/stempool data, no `Set-Cookie`, no client IP logging
//!   and no `X-Forwarded-For` echo.

pub mod error;
pub mod ingest;
pub mod model;
pub mod server;
pub mod source;
pub mod store;

pub use error::IndexError;
pub use ingest::{parity_check, validate_block_data, Indexer, ParityReport, SyncReport};
pub use model::{
    BlockRecord, CompactAction, CompactBlock, CompactTx, FinalityState, NullifierEntry, Provenance,
    SnapshotInfo, SubtreeRootEntry, TxRecord,
};
pub use server::IndexerServer;
pub use source::{BlockSource, FetchBackend, NodeRpcClient, StateBackend};
pub use store::IndexStore;
