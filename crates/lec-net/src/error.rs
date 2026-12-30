//! Network error taxonomy with stable LEC codes.
//!
//! Phase C brief codes:
//! * `E-0201` — invalid single-frame bucket size / non-canonical frame encoding;
//! * `E-0202` — OHTTP/Tor fail-closed (missing config, relay/Tor unreachable, blocked);
//! * `E-0702` — protocol/channel isolation violation or peer misbehavior.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Any byte length other than 16,384 or 32,768 on a bucket channel.
    InvalidFrameSize { got: usize },
    /// Bad magic, length overflow, non-zero padding, trailing bytes.
    InvalidFrame(&'static str),
    /// Payload does not fit the selected single-frame bucket (no splitting).
    PayloadTooLarge { bucket: usize, needed: usize },
    /// Message kind not valid on this channel.
    ChannelViolation(&'static str),
    /// OHTTP/Tor/blocked transport refused to make a request (fail-closed).
    FailClosed(&'static str),
    /// OHTTP encapsulation/decapsulation failure.
    Ohttp(&'static str),
    /// Tor/Arti transport failure.
    Tor(&'static str),
    /// Dial/transport/peer error.
    Transport(String),
    /// No response / timed out.
    Timeout,
    /// Generic invalid input.
    InvalidInput(&'static str),
    /// Peer misbehaved; score/ban applied.
    Misbehavior { peer: String, points: u32 },
}

impl NetError {
    pub const fn code(&self) -> &'static str {
        match self {
            NetError::InvalidFrameSize { .. }
            | NetError::InvalidFrame(_)
            | NetError::PayloadTooLarge { .. } => "E-0201",
            NetError::ChannelViolation(_) | NetError::Misbehavior { .. } => "E-0702",
            NetError::FailClosed(_) | NetError::Ohttp(_) | NetError::Tor(_) => "E-0202",
            NetError::Transport(_) | NetError::Timeout => "E-0704",
            NetError::InvalidInput(_) => "E-0201",
        }
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::InvalidFrameSize { got } => write!(
                f,
                "{}: invalid single-frame bucket size {got} (must be exactly 16384 or 32768)",
                self.code()
            ),
            NetError::InvalidFrame(s) => write!(f, "{}: invalid frame: {s}", self.code()),
            NetError::PayloadTooLarge { bucket, needed } => write!(
                f,
                "{}: payload needs {needed} bytes, bucket {bucket} is single-frame only (split forbidden)",
                self.code()
            ),
            NetError::ChannelViolation(s) => {
                write!(f, "{}: channel isolation violation: {s}", self.code())
            }
            NetError::FailClosed(s) => write!(f, "{}: fail-closed: {s}", self.code()),
            NetError::Ohttp(s) => write!(f, "{}: OHTTP: {s}", self.code()),
            NetError::Tor(s) => write!(f, "{}: Tor: {s}", self.code()),
            NetError::Transport(s) => write!(f, "{}: transport: {s}", self.code()),
            NetError::Timeout => write!(f, "{}: timeout", self.code()),
            NetError::InvalidInput(s) => write!(f, "{}: invalid input: {s}", self.code()),
            NetError::Misbehavior { peer, points } => {
                write!(f, "{}: peer {peer} misbehavior +{points}", self.code())
            }
        }
    }
}

impl std::error::Error for NetError {}
