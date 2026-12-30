#![forbid(unsafe_code)]
//! `lec-node` — Lemonz Chain Phase B full node engine.
//!
//! Ties together `lec-state` (deterministic STF + Turnstile + NCT/IMT/AnchorRing),
//! `lec-pow` (Equihash(144,5) + LWMA-1 + MTP), `lec-finality` (Trailing BFT QC, sticky
//! fork choice, bootstrap auto-sunset, slashing), `lec-storage` (crash-safe WAL +
//! atomic snapshots + reorg rollback), `lec-circuits` (Halo2 IPA verification wiring)
//! and a loopback-only authenticated JSON-RPC API.

pub mod circuit;
pub mod config;
pub mod error;
pub mod mempool;
pub mod node;
pub mod p2p;
pub mod rpc;
pub mod tx_codec;

pub use circuit::{CircuitVerifier2, CircuitVerifier8};
pub use config::{initial_target, NodeConfig};
pub use error::NodeError;
pub use node::{BlockTemplate, IndexBlockData, Node, SubmitResult};
pub use p2p::NodeNetwork;
pub use rpc::RpcServer;
