#![forbid(unsafe_code)]
//! `lec-net` — Lemonz Chain Phase C P2P network layer.
//!
//! * Real `libp2p` transport: TCP + Noise_XX + Yamux; zero plaintext fallback.
//! * Strict channel/topic isolation: `/lec/peer/v1`, `/lec/tx/v1`, `/lec/block/v1`,
//!   `/lec/finality/v1`, `/lec/encmempool/v1`, `/lec/dandelion/v1`.
//! * Strict single-frame bucket framing: exactly 16,384 B or 32,768 B (`E-0201`).
//! * Dandelion++ state machine with private stempool, 600 s epoch rotation, p=0.1
//!   fluff, k=2 non-parallel stem peers, 30 s + Uniform(0..15 s) embargo, desync
//!   exclusion at score >= 20.
//! * `addrman` nKey-seeded subnet bucketing with separate Clearnet (8 out / 24 in)
//!   and Onion/I2P (4 out) slots and private temporary bans.
//! * OHTTP (RFC 9458) + HPKE X25519/HKDF-SHA256/ChaCha20Poly1305 via `ohttp` and
//!   RFC 9292 binary HTTP, with fail-closed OHTTP/Tor transport (`E-0202`).

pub mod addrman;
pub mod codec;
pub mod dandelion;
pub mod error;
pub mod frame;
pub mod ohttp;
pub mod p2p;
pub mod transport;
pub mod wire;

pub use addrman::{AddrMan, Direction, NetGroup};
pub use dandelion::{DandelionConfig, DandelionState, OriginRoute, RelayDecision, StemEntry};
pub use error::NetError;
pub use frame::{BucketFrame, PlainFrame, WireFrame};
pub use libp2p::{Multiaddr, PeerId};
pub use ohttp::{
    derive_key_bundle, generate_key_bundle, open_http_response, seal_http_request, OhttpExchange,
    OhttpGateway, OhttpHttpRequest, OhttpHttpResponse, OhttpKeyBundle,
};
pub use p2p::{P2PConfig, P2PNode, RequestHandler};
pub use transport::{
    FailClosedTransport, HttpRelay, RelayChannel, TransportConfig, TransportMode, TransportRequest,
    TransportResponse,
};
pub use wire::{Channel, TxDedup, WireMessage, Wtxid64};
