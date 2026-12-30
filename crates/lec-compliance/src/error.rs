//! `lec-compliance` error taxonomy (`E-09xx` disclosure/swap, `E-02xx` proof, `E-08xx` ASP).

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComplianceError {
    /// Malformed / unsupported disclosure or perspective.
    InvalidDisclosure(&'static str),
    /// Disclosure signature invalid (or OVK-only proof attempt).
    InvalidDisclosureSignature,
    /// All-zero / placeholder OVK presented as proof.
    ZeroOrFakeOvk,
    /// Disclosure replay (disclosure_id / nonce reused).
    DisclosureReplay,
    /// Note commitment / merkle / anchor / value check failed.
    DisclosureMismatch(&'static str),
    /// ZK-PoR statement/proof invalid.
    InvalidPor(&'static str),
    /// ZK-PoR insolvent (reserves < liabilities).
    Insolvent,
    /// ZK-PoR spent note (nullifier present in IMT).
    SpentNote,
    /// ZK-PoR nullifier is not bound to the note (CM-1: != Poseidon(Nf, nk, rho, cm)).
    NullifierMismatch,
    /// ZK-PoR statement expired / auditor nonce mismatch.
    PorExpired,
    /// Range proof invalid.
    InvalidRangeProof,
    /// ASP policy invalid (fee cap, root expiry, window …).
    InvalidPolicy(&'static str),
    /// ASP attestation invalid.
    InvalidAttestation(&'static str),
    /// ASP root expired (`AW-M-02`) or outside the 16-root window (`AW-L-01`).
    AspRootExpired,
    /// ASP root update rate-limited (1/hour, `AW-L-01`).
    AspRateLimited,
    /// Relayer fee above `MAX_RELAYER_FEE_BPS = 500` (`AW-L-03`).
    RelayerFeeTooHigh { fee_bps: u32 },
    /// Ragequit invalid (double-spend / bad label / nullifier already used).
    InvalidRagequit(&'static str),
    /// Swap state transition invalid.
    InvalidSwapTransition(&'static str),
    /// Timelock margin / bound violation.
    TimelockViolation(&'static str),
    /// Adaptor signature / DLEQ failure.
    Adaptor(&'static str),
    /// Adaptor pre-signature is bound to a different adaptor point (SW-1).
    AdaptorMismatch,
    /// Identity point supplied where a non-identity group element is required (SW-1).
    IdentityPoint,
    /// Intent state transition / commitment invalid.
    InvalidIntent(&'static str),
    /// Encoding error.
    Encoding(&'static str),
}

impl ComplianceError {
    pub const fn code(&self) -> &'static str {
        match self {
            ComplianceError::InvalidDisclosure(_)
            | ComplianceError::InvalidDisclosureSignature
            | ComplianceError::ZeroOrFakeOvk
            | ComplianceError::DisclosureReplay
            | ComplianceError::DisclosureMismatch(_) => "E-0901",
            ComplianceError::InvalidPor(_)
            | ComplianceError::Insolvent
            | ComplianceError::SpentNote
            | ComplianceError::NullifierMismatch
            | ComplianceError::PorExpired
            | ComplianceError::InvalidRangeProof => "E-0902",
            ComplianceError::InvalidPolicy(_)
            | ComplianceError::InvalidAttestation(_)
            | ComplianceError::AspRootExpired
            | ComplianceError::AspRateLimited
            | ComplianceError::RelayerFeeTooHigh { .. }
            | ComplianceError::InvalidRagequit(_) => "E-0903",
            ComplianceError::InvalidSwapTransition(_)
            | ComplianceError::TimelockViolation(_)
            | ComplianceError::Adaptor(_)
            | ComplianceError::AdaptorMismatch
            | ComplianceError::IdentityPoint
            | ComplianceError::InvalidIntent(_) => "E-0904",
            ComplianceError::Encoding(_) => "E-0201",
        }
    }
}

impl fmt::Display for ComplianceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = self.code();
        match self {
            ComplianceError::InvalidDisclosure(s) => write!(f, "{c}: invalid disclosure: {s}"),
            ComplianceError::InvalidDisclosureSignature => {
                write!(f, "{c}: disclosure signature invalid")
            }
            ComplianceError::ZeroOrFakeOvk => {
                write!(f, "{c}: all-zero/fake OVK is never accepted as audit proof")
            }
            ComplianceError::DisclosureReplay => write!(f, "{c}: disclosure replay"),
            ComplianceError::DisclosureMismatch(s) => write!(f, "{c}: disclosure mismatch: {s}"),
            ComplianceError::InvalidPor(s) => write!(f, "{c}: invalid ZK-PoR: {s}"),
            ComplianceError::Insolvent => write!(f, "{c}: reserves below liabilities"),
            ComplianceError::SpentNote => write!(f, "{c}: ZK-PoR includes a spent note"),
            ComplianceError::NullifierMismatch => {
                write!(f, "{c}: ZK-PoR nullifier is not bound to the note (nk/rho/cm)")
            }
            ComplianceError::PorExpired => {
                write!(f, "{c}: ZK-PoR statement expired / nonce mismatch")
            }
            ComplianceError::InvalidRangeProof => write!(f, "{c}: invalid range proof"),
            ComplianceError::InvalidPolicy(s) => write!(f, "{c}: invalid ASP policy: {s}"),
            ComplianceError::InvalidAttestation(s) => write!(f, "{c}: invalid attestation: {s}"),
            ComplianceError::AspRootExpired => write!(f, "{c}: ASP root expired / outside window"),
            ComplianceError::AspRateLimited => {
                write!(f, "{c}: ASP root update rate-limited (1/hour, AW-L-01)")
            }
            ComplianceError::RelayerFeeTooHigh { fee_bps } => write!(
                f,
                "{c}: relayer fee {fee_bps} bps exceeds MAX_RELAYER_FEE_BPS=500 (AW-L-03)"
            ),
            ComplianceError::InvalidRagequit(s) => write!(f, "{c}: invalid ragequit: {s}"),
            ComplianceError::InvalidSwapTransition(s) => {
                write!(f, "{c}: invalid swap transition: {s}")
            }
            ComplianceError::TimelockViolation(s) => write!(f, "{c}: timelock violation: {s}"),
            ComplianceError::Adaptor(s) => write!(f, "{c}: adaptor signature: {s}"),
            ComplianceError::AdaptorMismatch => {
                write!(f, "{c}: adaptor pre-signature pubkey does not match adaptor point")
            }
            ComplianceError::IdentityPoint => {
                write!(f, "{c}: identity point is not allowed here")
            }
            ComplianceError::InvalidIntent(s) => write!(f, "{c}: invalid intent: {s}"),
            ComplianceError::Encoding(s) => write!(f, "{c}: encoding: {s}"),
        }
    }
}

impl std::error::Error for ComplianceError {}
