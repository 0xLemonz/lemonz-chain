//! Indexer error taxonomy. Parity mismatch / invalid block = `E-0801`.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexError {
    NotFound(String),
    InvalidArgument(String),
    /// Fetch vs State byte mismatch or invalid ingest block (`E-0801`).
    ParityMismatch {
        height: u64,
        field: &'static str,
    },
    InvalidBlock {
        height: u64,
        reason: String,
    },
    /// Source (node RPC/storage) failure (`E-0802`).
    Source(String),
    Http(String),
    Json(String),
    Ohttp(lec_net::NetError),
    Storage(String),
    Node(String),
}

impl IndexError {
    pub const fn code(&self) -> &'static str {
        match self {
            IndexError::ParityMismatch { .. } | IndexError::InvalidBlock { .. } => "E-0801",
            IndexError::NotFound(_) | IndexError::InvalidArgument(_) => "E-0903",
            IndexError::Ohttp(e) => e.code(),
            _ => "E-0802",
        }
    }
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexError::NotFound(s) => write!(f, "{}: not found: {s}", self.code()),
            IndexError::InvalidArgument(s) => write!(f, "{}: invalid argument: {s}", self.code()),
            IndexError::ParityMismatch { height, field } => write!(
                f,
                "{}: Fetch != State at height {height}: field {field}",
                self.code()
            ),
            IndexError::InvalidBlock { height, reason } => {
                write!(f, "{}: invalid block {height}: {reason}", self.code())
            }
            IndexError::Source(s) => write!(f, "{}: source: {s}", self.code()),
            IndexError::Http(s) => write!(f, "{}: HTTP: {s}", self.code()),
            IndexError::Json(s) => write!(f, "{}: JSON: {s}", self.code()),
            IndexError::Ohttp(e) => write!(f, "{e}"),
            IndexError::Storage(s) => write!(f, "{}: storage: {s}", self.code()),
            IndexError::Node(s) => write!(f, "{}: node: {s}", self.code()),
        }
    }
}

impl std::error::Error for IndexError {}

impl From<lec_net::NetError> for IndexError {
    fn from(e: lec_net::NetError) -> Self {
        IndexError::Ohttp(e)
    }
}

impl From<lec_storage::StorageError> for IndexError {
    fn from(e: lec_storage::StorageError) -> Self {
        IndexError::Storage(e.to_string())
    }
}

impl From<lec_node::NodeError> for IndexError {
    fn from(e: lec_node::NodeError) -> Self {
        IndexError::Node(e.to_string())
    }
}
