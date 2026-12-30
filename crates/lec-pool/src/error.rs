//! `lec-pool` error taxonomy with stable `E-xxxx` codes (Blueprint §8.1 / §8.6.4).
//!
//! Codes used by the pool:
//! * `E-0401` — payout to a transparent (`tu…`) address is forbidden (brief requirement);
//! * `E-0804` — invalid / wrong-network `zu…` payout address;
//! * `E-0701` — device signature authentication failure;
//! * `E-0805` — nonce replay / stale signed request;
//! * `E-0806` — per-device or global rate-limit/quota exceeded;
//! * `E-0802` — lease state / capacity rejection (`CAPACITY_REJECTED`);
//! * `E-0808` — invalid / stale / duplicate Equihash share;
//! * `E-0809` — payout threshold / cooldown / insufficient balance;
//! * `E-0810` — payout batch exceeds the 8-action single bundle limit;
//! * `E-0811` — expired lease / pin manifest / config;
//! * `E-0903` — malformed request; `E-0201` — encoding/bucket error;
//! * `E-0202` — fail-closed transport; `E-0905` — node RPC / internal I/O.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolError {
    /// Payout destination is a transparent `tu…/tut…/tud…/tur…` address (`E-0401`).
    TransparentPayoutRejected,
    /// Payout destination is not a valid `zu…` unified shielded address for the network.
    InvalidPayoutAddress(&'static str),
    /// Wrong network id / HRP for the pool.
    WrongNetwork,
    /// Missing or invalid device signature / authentication.
    Unauthenticated(&'static str),
    /// Signature verification failed.
    InvalidSignature,
    /// Signed request nonce was already used (replay) or timestamp out of window.
    ReplayDetected,
    /// Device or global rate limit exceeded.
    RateLimited,
    /// Per-device quota exceeded (devices / leases / share rate).
    QuotaExceeded(&'static str),
    /// Unknown device id.
    DeviceNotFound,
    /// Device public key already registered.
    DeviceAlreadyRegistered,
    /// Device is suspended (`SUSPENDED`) after replay / invalid-share violations; only that
    /// device public key is affected — other devices behind the same IP are never impacted.
    DeviceSuspended(&'static str),
    /// Lease not found.
    LeaseNotFound,
    /// No real worker capacity available (`CAPACITY_REJECTED`).
    CapacityRejected,
    /// Lease is not active (stopped / stopping / expired).
    LeaseNotActive,
    /// Illegal lease / intent state transition.
    InvalidStateTransition(&'static str),
    /// Share failed Equihash/target validation.
    InvalidShare(&'static str),
    /// Share refers to a stale/unknown job.
    StaleShare,
    /// Duplicate share (device, job, nonce) already accepted.
    DuplicateShare,
    /// Accrued balance below the payout threshold.
    PayoutBelowThreshold {
        accrued_lem: u64,
        threshold_lem: u64,
    },
    /// Payout address change is inside its 24 h cooldown window.
    PayoutAddressCooldown { effective_at: u64, now: u64 },
    /// Insufficient pool/device balance for the requested payout.
    InsufficientBalance {
        available_lem: u64,
        requested_lem: u64,
    },
    /// More than 8 payout recipients in one batch.
    BatchTooLarge,
    /// Node JSON-RPC failure.
    NodeRpc(String),
    /// Fail-closed transport (missing pins / OHTTP disabled).
    Transport(&'static str),
    /// Wire / bucket encoding error.
    Encoding(&'static str),
    /// Malformed request / missing field.
    InvalidRequest(&'static str),
    /// Expired lease / manifest / config.
    Expired(&'static str),
    /// Internal error.
    Internal(&'static str),
}

impl PoolError {
    pub const fn code(&self) -> &'static str {
        match self {
            PoolError::TransparentPayoutRejected => "E-0401",
            PoolError::InvalidPayoutAddress(_) | PoolError::WrongNetwork => "E-0804",
            PoolError::Unauthenticated(_)
            | PoolError::InvalidSignature
            | PoolError::DeviceSuspended(_) => "E-0701",
            PoolError::ReplayDetected => "E-0805",
            PoolError::RateLimited | PoolError::QuotaExceeded(_) => "E-0806",
            PoolError::DeviceNotFound | PoolError::DeviceAlreadyRegistered => "E-0803",
            PoolError::LeaseNotFound
            | PoolError::CapacityRejected
            | PoolError::LeaseNotActive
            | PoolError::InvalidStateTransition(_) => "E-0802",
            PoolError::InvalidShare(_) | PoolError::StaleShare | PoolError::DuplicateShare => {
                "E-0808"
            }
            PoolError::PayoutBelowThreshold { .. }
            | PoolError::PayoutAddressCooldown { .. }
            | PoolError::InsufficientBalance { .. } => "E-0809",
            PoolError::BatchTooLarge => "E-0810",
            PoolError::Expired(_) => "E-0811",
            PoolError::NodeRpc(_) | PoolError::Internal(_) => "E-0905",
            PoolError::Transport(_) => "E-0202",
            PoolError::Encoding(_) => "E-0201",
            PoolError::InvalidRequest(_) => "E-0903",
        }
    }

    /// Suggested HTTP status for the stateless JSON API.
    pub const fn http_status(&self) -> u16 {
        match self {
            PoolError::Unauthenticated(_) | PoolError::InvalidSignature => 401,
            PoolError::DeviceSuspended(_) => 403,
            PoolError::TransparentPayoutRejected
            | PoolError::InvalidPayoutAddress(_)
            | PoolError::WrongNetwork
            | PoolError::InvalidRequest(_)
            | PoolError::InvalidShare(_)
            | PoolError::BatchTooLarge
            | PoolError::InvalidStateTransition(_) => 400,
            PoolError::ReplayDetected | PoolError::StaleShare | PoolError::DuplicateShare => 409,
            PoolError::RateLimited | PoolError::QuotaExceeded(_) => 429,
            PoolError::DeviceNotFound | PoolError::LeaseNotFound => 404,
            PoolError::CapacityRejected
            | PoolError::LeaseNotActive
            | PoolError::PayoutBelowThreshold { .. }
            | PoolError::PayoutAddressCooldown { .. }
            | PoolError::InsufficientBalance { .. } => 422,
            PoolError::Expired(_) => 410,
            PoolError::Transport(_) => 503,
            PoolError::NodeRpc(_) | PoolError::Internal(_) => 502,
            PoolError::Encoding(_) => 413,
            PoolError::DeviceAlreadyRegistered => 409,
        }
    }
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            PoolError::TransparentPayoutRejected => write!(
                f,
                "{code}: payout to transparent (tu…) addresses is forbidden; only zu… shielded unified addresses are accepted"
            ),
            PoolError::InvalidPayoutAddress(s) => write!(f, "{code}: invalid zu payout address: {s}"),
            PoolError::WrongNetwork => write!(f, "{code}: payout address network mismatch"),
            PoolError::Unauthenticated(s) => write!(f, "{code}: unauthenticated device request: {s}"),
            PoolError::InvalidSignature => write!(f, "{code}: device signature verification failed"),
            PoolError::ReplayDetected => {
                write!(f, "{code}: replay detected (nonce reused or timestamp out of window)")
            }
            PoolError::RateLimited => write!(f, "{code}: rate limit exceeded"),
            PoolError::QuotaExceeded(s) => write!(f, "{code}: quota exceeded: {s}"),
            PoolError::DeviceNotFound => write!(f, "{code}: device not registered"),
            PoolError::DeviceAlreadyRegistered => write!(f, "{code}: device already registered"),
            PoolError::DeviceSuspended(reason) => write!(
                f,
                "{code}: SUSPENDED: device public key suspended ({reason}); other devices are unaffected"
            ),
            PoolError::LeaseNotFound => write!(f, "{code}: lease not found"),
            PoolError::CapacityRejected => {
                write!(f, "{code}: CAPACITY_REJECTED: no real worker capacity available")
            }
            PoolError::LeaseNotActive => write!(f, "{code}: lease is not active"),
            PoolError::InvalidStateTransition(s) => write!(f, "{code}: invalid state transition: {s}"),
            PoolError::InvalidShare(s) => write!(f, "{code}: invalid share: {s}"),
            PoolError::StaleShare => write!(f, "{code}: share references an unknown or stale job"),
            PoolError::DuplicateShare => write!(f, "{code}: duplicate share"),
            PoolError::PayoutBelowThreshold {
                accrued_lem,
                threshold_lem,
            } => write!(
                f,
                "{code}: accrued {} lem is below payout threshold {} lem",
                accrued_lem, threshold_lem
            ),
            PoolError::PayoutAddressCooldown { effective_at, now } => write!(
                f,
                "{code}: payout address change in 24h cooldown, effective_at {} (now {})",
                effective_at, now
            ),
            PoolError::InsufficientBalance {
                available_lem,
                requested_lem,
            } => write!(
                f,
                "{code}: insufficient balance: available {} lem, requested {} lem",
                available_lem, requested_lem
            ),
            PoolError::BatchTooLarge => {
                write!(f, "{code}: payout batch exceeds the 8-action ActionBundle limit")
            }
            PoolError::NodeRpc(s) => write!(f, "{code}: node RPC error: {s}"),
            PoolError::Transport(s) => write!(f, "{code}: transport fail-closed: {s}"),
            PoolError::Encoding(s) => write!(f, "{code}: encoding error: {s}"),
            PoolError::InvalidRequest(s) => write!(f, "{code}: invalid request: {s}"),
            PoolError::Expired(s) => write!(f, "{code}: expired: {s}"),
            PoolError::Internal(s) => write!(f, "{code}: internal error: {s}"),
        }
    }
}

impl std::error::Error for PoolError {}
