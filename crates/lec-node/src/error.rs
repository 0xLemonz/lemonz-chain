//! Node error taxonomy with stable `E-xxxx` consensus/API codes.

use crate::mempool::MempoolError;
use core::fmt;
use lec_circuits::CircuitError;
use lec_finality::FinalityError;
use lec_pow::{EquihashError, HeaderError, LwmaError};
use lec_state::StateError;
use lec_storage::StorageError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeError {
    NotInitialized,
    AlreadyInitialized,
    InvalidConfig(&'static str),
    InvalidRequest(&'static str),
    State(StateError),
    Equihash(EquihashError),
    Lwma(LwmaError),
    Header(HeaderError),
    Finality(FinalityError),
    Storage(StorageError),
    Circuit(CircuitError),
    Mempool(MempoolError),
    Unauthorized,
    RpcBindNotLoopback,
    Io(String),
    Mock(String),
}

impl NodeError {
    pub fn code(&self) -> &'static str {
        match self {
            NodeError::State(e) => e.code(),
            NodeError::Equihash(e) => e.code(),
            NodeError::Lwma(e) => e.code(),
            NodeError::Header(e) => e.code(),
            NodeError::Finality(e) => e.code(),
            NodeError::Storage(e) => e.code(),
            NodeError::Circuit(e) => e.code(),
            NodeError::Mempool(e) => e.code(),
            NodeError::Unauthorized => "E-0901",
            NodeError::NotInitialized
            | NodeError::AlreadyInitialized
            | NodeError::InvalidConfig(_) => "E-0902",
            NodeError::InvalidRequest(_) => "E-0903",
            NodeError::RpcBindNotLoopback => "E-0904",
            NodeError::Io(_) | NodeError::Mock(_) => "E-0905",
        }
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::NotInitialized => write!(f, "E-0902: node data dir is not initialized"),
            NodeError::AlreadyInitialized => write!(f, "E-0902: node data dir already initialized"),
            NodeError::InvalidConfig(s) => write!(f, "E-0902: invalid node config: {s}"),
            NodeError::InvalidRequest(s) => write!(f, "E-0903: invalid request: {s}"),
            NodeError::State(e) => write!(f, "{e}"),
            NodeError::Equihash(e) => write!(f, "{e}"),
            NodeError::Lwma(e) => write!(f, "{e}"),
            NodeError::Header(e) => write!(f, "{e}"),
            NodeError::Finality(e) => write!(f, "{e}"),
            NodeError::Storage(e) => write!(f, "{e}"),
            NodeError::Circuit(e) => write!(f, "{e}"),
            NodeError::Mempool(e) => write!(f, "{e}"),
            NodeError::Unauthorized => write!(f, "E-0901: unauthorized local RPC request"),
            NodeError::RpcBindNotLoopback => {
                write!(f, "E-0904: local JSON-RPC must bind to loopback only")
            }
            NodeError::Io(s) => write!(f, "E-0905: I/O error: {s}"),
            NodeError::Mock(s) => write!(f, "E-0905: {s}"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<StateError> for NodeError {
    fn from(v: StateError) -> Self {
        NodeError::State(v)
    }
}
impl From<EquihashError> for NodeError {
    fn from(v: EquihashError) -> Self {
        NodeError::Equihash(v)
    }
}
impl From<LwmaError> for NodeError {
    fn from(v: LwmaError) -> Self {
        NodeError::Lwma(v)
    }
}
impl From<HeaderError> for NodeError {
    fn from(v: HeaderError) -> Self {
        NodeError::Header(v)
    }
}
impl From<FinalityError> for NodeError {
    fn from(v: FinalityError) -> Self {
        NodeError::Finality(v)
    }
}
impl From<StorageError> for NodeError {
    fn from(v: StorageError) -> Self {
        NodeError::Storage(v)
    }
}
impl From<CircuitError> for NodeError {
    fn from(v: CircuitError) -> Self {
        NodeError::Circuit(v)
    }
}
impl From<MempoolError> for NodeError {
    fn from(v: MempoolError) -> Self {
        NodeError::Mempool(v)
    }
}
