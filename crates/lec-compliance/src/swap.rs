//! **PTLC Atomic Swap** — Adaptor Signatures + DLEQ + safe timelock bounds + swap state
//! machine (Blueprint §9.4, off-consensus, non-custodial).
//!
//! * Adaptor signing on Pallas (RedPallas/Schnorr style): pre-signature `(R, s')` with
//!   `s'·G = R + T + e·P` where `T = t·G`; adaptation reveals `s = s' + t` under the
//!   effective nonce `R* = R + T`; the secret `t` is extractable from `(pre, sig)`.
//! * DLEQ (Chaum–Pedersen) proves the same `t` links two base points (`G` and the
//!   Pedersen `V` generator) — the cross-domain adaptor link.
//! * Safe timelock margins: `refund_delay ≥ MIN_TIMELOCK_MARGIN_BLOCKS`,
//!   counter claim closes ≥ margin before the LEC refund unlock, and
//!   **`refund_height + margin ≤ punish_height`** when a punish timeout exists.
//! * No pre-signed punish keyed by the counterparty exists in v1; no custody.
//! * State machine: `Init → TermsAgreed → LecLocked → CounterLocked → SecretRevealed →
//!   Claimed | RefundPending → Refunded | DisputedTimeout`; every transition carries the
//!   block height and is checked against the timelock bounds.

use crate::error::ComplianceError;
use lec_crypto::field::{
    fq_from_uniform_bytes, fq_to_repr, point_from_bytes, point_to_bytes, scalar_mul_base,
};
use lec_crypto::pedersen::generator_v;
use lec_crypto::redpallas;
use lec_primitives::hash;
use pasta_curves::{pallas, Fq};

/// Minimum timelock margin in blocks (12 blocks ≈ 12 minutes at 60 s/block).
pub const MIN_TIMELOCK_MARGIN_BLOCKS: u64 = 12;
/// Minimum anti-spam bond for escrow cancellation (0.01 LEC).
pub const MIN_ANTI_SPAM_BOND_LEM: u64 = 1_000_000;

const D_PTLC_MSG: &str = "LEC-ptlc-v1-msg";
const D_PTLC_SECRET: &str = "LEC-ptlc-v1-secret";
const D_PTLC_DLEQ: &str = "LEC-ptlc-v1-dleq";

fn generator_g() -> pallas::Point {
    scalar_mul_base(Fq::from(1u64))
}

fn msg_hash(message: &[u8]) -> [u8; 32] {
    hash::domain_hash(D_PTLC_MSG, &[message])
}

fn challenge2(a: &[u8], b: &[u8], c: &[u8]) -> Fq {
    let h1 = hash::domain_hash(D_PTLC_DLEQ, &[b"ch-1", a, b, c]);
    let h2 = hash::domain_hash(D_PTLC_DLEQ, &[b"ch-2", a, b, c]);
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fq_from_uniform_bytes(&wide)
}

fn fq_of(bytes: &[u8]) -> Result<Fq, ComplianceError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ComplianceError::Adaptor("scalar length"))?;
    lec_crypto::field::fq_from_repr(&arr)
        .map_err(|_| ComplianceError::Adaptor("non-canonical scalar"))
}

/// Adaptor (pre-)signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptorPreSignature {
    /// Nonce point `R` (32 B compressed).
    pub r: [u8; 32],
    /// `s' = r + e·x` where `e = H(R* , P, m)` and `R* = R + T`.
    pub s_prime: [u8; 32],
    /// Adaptor public point `T = t·G`.
    pub adaptor_pubkey: [u8; 32],
    /// Signer public key `P = x·G`.
    pub pubkey: [u8; 32],
    /// Message digest bound into the pre-signature.
    pub msg_hash: [u8; 32],
}

/// Completed adaptor signature `(R*, s)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptorSignature {
    pub r_effective: [u8; 32],
    pub s: [u8; 32],
}

fn pre_e(
    r: &pallas::Point,
    t_point: &pallas::Point,
    p_bytes: &[u8; 32],
    msg_hash: &[u8; 32],
) -> Fq {
    let r_eff = *r + *t_point;
    redpallas::challenge(&point_to_bytes(&r_eff), p_bytes, msg_hash)
}

/// Create an adaptor pre-signature for `secret` with fresh `nonce`.
pub fn pre_sign(
    secret: Fq,
    nonce: Fq,
    adaptor_point: &pallas::Point,
    message: &[u8],
) -> AdaptorPreSignature {
    let p = scalar_mul_base(secret);
    let p_bytes = point_to_bytes(&p);
    let r = scalar_mul_base(nonce);
    let mh = msg_hash(message);
    let e = pre_e(&r, adaptor_point, &p_bytes, &mh);
    let s_prime = nonce + e * secret;
    AdaptorPreSignature {
        r: point_to_bytes(&r),
        s_prime: fq_to_repr(s_prime),
        adaptor_pubkey: point_to_bytes(adaptor_point),
        pubkey: p_bytes,
        msg_hash: mh,
    }
}

/// Verify a pre-signature with detailed errors (SW-1).
///
/// The pre-signature's own `adaptor_pubkey` MUST equal the expected `adaptor_point`
/// (previously it was ignored and only the function argument entered the challenge, so a
/// verified pre-signature could later be adapted with an attacker-chosen point).
pub fn verify_pre_signature_checked(
    pre: &AdaptorPreSignature,
    adaptor_point: &pallas::Point,
    pubkey: &[u8; 32],
    message: &[u8],
) -> Result<(), ComplianceError> {
    if pre.pubkey != *pubkey || pre.msg_hash != msg_hash(message) {
        return Err(ComplianceError::Adaptor("pubkey/message mismatch"));
    }
    // SW-1: adaptor_pubkey must be the exact expected adaptor point.
    if pre.adaptor_pubkey != point_to_bytes(adaptor_point) {
        return Err(ComplianceError::AdaptorMismatch);
    }
    let Ok(r) = point_from_bytes(&pre.r) else {
        return Err(ComplianceError::Adaptor("bad R"));
    };
    let Ok(p) = point_from_bytes(pubkey) else {
        return Err(ComplianceError::Adaptor("bad pubkey"));
    };
    let Ok(t_pt) = point_from_bytes(&pre.adaptor_pubkey) else {
        return Err(ComplianceError::Adaptor("bad adaptor pubkey"));
    };
    let Ok(s_prime) = fq_of(&pre.s_prime) else {
        return Err(ComplianceError::Adaptor("bad s'"));
    };
    if crate::swap::is_identity_point(adaptor_point)
        || crate::swap::is_identity_point(&r)
        || crate::swap::is_identity_point(&p)
        || crate::swap::is_identity_point(&t_pt)
    {
        return Err(ComplianceError::IdentityPoint);
    }
    // Pre-signature verifies as s'·G == R + e·P where e folds in the adaptor point T.
    let e = pre_e(&r, adaptor_point, pubkey, &pre.msg_hash);
    if scalar_mul_base(s_prime) == r + p * e {
        Ok(())
    } else {
        Err(ComplianceError::Adaptor("pre-signature equation failed"))
    }
}

/// Verify a pre-signature: `s'·G == R + e·P` with `pre.adaptor_pubkey == adaptor_point`.
pub fn verify_pre_signature(
    pre: &AdaptorPreSignature,
    adaptor_point: &pallas::Point,
    pubkey: &[u8; 32],
    message: &[u8],
) -> bool {
    verify_pre_signature_checked(pre, adaptor_point, pubkey, message).is_ok()
}

/// True if a Pallas point is the identity element (encoded as all-zero coordinates (0,0)).
pub(crate) fn is_identity_point(p: &pallas::Point) -> bool {
    use group::Group as _;
    *p == pallas::Point::identity() || point_to_bytes(p) == [0u8; 32]
}

/// Adapt a pre-signature with the secret `t` → completed signature `(R*, s = s' + t)`.
pub fn adapt(
    pre: &AdaptorPreSignature,
    secret_t: Fq,
    message: &[u8],
) -> Result<AdaptorSignature, ComplianceError> {
    if pre.msg_hash != msg_hash(message) {
        return Err(ComplianceError::Adaptor("message mismatch"));
    }
    let r = point_from_bytes(&pre.r).map_err(|_| ComplianceError::Adaptor("bad R"))?;
    let t_point =
        point_from_bytes(&pre.adaptor_pubkey).map_err(|_| ComplianceError::Adaptor("bad T"))?;
    if scalar_mul_base(secret_t) != t_point {
        return Err(ComplianceError::Adaptor(
            "secret does not match adaptor point",
        ));
    }
    let s_prime = fq_of(&pre.s_prime)?;
    let s = s_prime + secret_t;
    Ok(AdaptorSignature {
        r_effective: point_to_bytes(&(r + t_point)),
        s: fq_to_repr(s),
    })
}

/// Verify a completed adaptive signature `(R*, s)` under `pubkey` and `message`.
pub fn verify_signature(sig: &AdaptorSignature, pubkey: &[u8; 32], message: &[u8]) -> bool {
    let Ok(p) = point_from_bytes(pubkey) else {
        return false;
    };
    let Ok(r_eff) = point_from_bytes(&sig.r_effective) else {
        return false;
    };
    let Ok(s) = fq_of(&sig.s) else {
        return false;
    };
    let e = redpallas::challenge(&sig.r_effective, pubkey, &msg_hash(message));
    scalar_mul_base(s) == r_eff + p * e
}

/// Extract the adaptor secret `t = s − s'` and check `t·G == T` **and** that the
/// completed signature's `r_effective` is exactly `R + T` (SW-1c).
///
/// Without the `r_effective` binding a forged `(R*, s)` with the correct scalar
/// difference but an arbitrary nonce point would be accepted as a completed signature.
pub fn extract_adaptor_secret(
    pre: &AdaptorPreSignature,
    sig: &AdaptorSignature,
) -> Result<Fq, ComplianceError> {
    let s = fq_of(&sig.s)?;
    let s_prime = fq_of(&pre.s_prime)?;
    let r = point_from_bytes(&pre.r).map_err(|_| ComplianceError::Adaptor("bad R"))?;
    let t_point =
        point_from_bytes(&pre.adaptor_pubkey).map_err(|_| ComplianceError::Adaptor("bad T"))?;
    if is_identity_point(&r) || is_identity_point(&t_point) {
        return Err(ComplianceError::IdentityPoint);
    }
    let t = s - s_prime;
    if scalar_mul_base(t) != t_point {
        return Err(ComplianceError::Adaptor(
            "extracted secret does not match adaptor point",
        ));
    }
    if sig.r_effective != point_to_bytes(&(r + t_point)) {
        return Err(ComplianceError::Adaptor(
            "r_effective does not match R + T",
        ));
    }
    Ok(t)
}

/// `secret_hash = BLAKE3("LEC-ptlc-v1-secret" || scalar_bytes)`.
pub fn secret_hash(secret: Fq) -> [u8; 32] {
    hash::domain_hash(D_PTLC_SECRET, &[&fq_to_repr(secret)])
}

/// Check a revealed secret against `secret_hash`.
pub fn check_secret(secret: Fq, expected_hash: &[u8; 32]) -> bool {
    &secret_hash(secret) == expected_hash
}

/// Chaum–Pedersen DLEQ proof that the same `t` relates `T1 = t·base1` and `T2 = t·base2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqProof {
    pub t1: [u8; 32],
    pub t2: [u8; 32],
    pub a1: [u8; 32],
    pub a2: [u8; 32],
    pub z: [u8; 32],
}

impl DleqProof {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        for part in [&self.t1, &self.t2, &self.a1, &self.a2, &self.z] {
            out.extend_from_slice(part);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ComplianceError> {
        if bytes.len() != 160 {
            return Err(ComplianceError::Adaptor("DLEQ proof length"));
        }
        let take = |i: usize| -> [u8; 32] { bytes[i * 32..(i + 1) * 32].try_into().unwrap() };
        Ok(DleqProof {
            t1: take(0),
            t2: take(1),
            a1: take(2),
            a2: take(3),
            z: take(4),
        })
    }
}

fn dleq_challenge(base1: &[u8; 32], base2: &[u8; 32], p: &DleqProof) -> Fq {
    // 6 × 32-byte fields = 192 bytes (exact; no reallocation).
    let mut data = Vec::with_capacity(192);
    data.extend_from_slice(base1);
    data.extend_from_slice(base2);
    data.extend_from_slice(&p.t1);
    data.extend_from_slice(&p.t2);
    data.extend_from_slice(&p.a1);
    data.extend_from_slice(&p.a2);
    challenge2(b"LEC-ptlc-dleq", &data, &[])
}

/// Prove DLEQ for `secret` with nonce `r` over `(base1, base2)`.
pub fn dleq_prove(secret: Fq, r: Fq, base1: &pallas::Point, base2: &pallas::Point) -> DleqProof {
    let t1 = *base1 * secret;
    let t2 = *base2 * secret;
    let a1 = *base1 * r;
    let a2 = *base2 * r;
    let mut p = DleqProof {
        t1: point_to_bytes(&t1),
        t2: point_to_bytes(&t2),
        a1: point_to_bytes(&a1),
        a2: point_to_bytes(&a2),
        z: [0u8; 32],
    };
    let c = dleq_challenge(&point_to_bytes(base1), &point_to_bytes(base2), &p);
    let z = r + c * secret;
    p.z = fq_to_repr(z);
    p
}

/// Verify a DLEQ proof with detailed errors (SW-1): `z·base1 == A1 + c·T1` and
/// `z·base2 == A2 + c·T2`, rejecting identity on ALL six points (base1/base2/t1/t2/a1/a2).
pub fn dleq_verify_checked(
    base1: &pallas::Point,
    base2: &pallas::Point,
    p: &DleqProof,
) -> Result<(), ComplianceError> {
    if is_identity_point(base1) || is_identity_point(base2) {
        return Err(ComplianceError::IdentityPoint);
    }
    // A DLEQ statement over the same base twice is degenerate: the second equation adds
    // no cross-domain binding and a proof over `(G, G)` would satisfy both equations
    // trivially. Require two distinct generators.
    if base1 == base2 {
        return Err(ComplianceError::Adaptor("DLEQ base points must be distinct"));
    }
    let (Ok(t1), Ok(t2), Ok(a1), Ok(a2), Ok(z)) = (
        point_from_bytes(&p.t1),
        point_from_bytes(&p.t2),
        point_from_bytes(&p.a1),
        point_from_bytes(&p.a2),
        fq_of(&p.z),
    ) else {
        return Err(ComplianceError::Adaptor("DLEQ decode failure"));
    };
    if is_identity_point(&t1)
        || is_identity_point(&t2)
        || is_identity_point(&a1)
        || is_identity_point(&a2)
    {
        return Err(ComplianceError::IdentityPoint);
    }
    let b1 = point_to_bytes(base1);
    let b2 = point_to_bytes(base2);
    let c = dleq_challenge(&b1, &b2, p);
    if *base1 * z == a1 + t1 * c && *base2 * z == a2 + t2 * c {
        Ok(())
    } else {
        Err(ComplianceError::Adaptor("DLEQ equation failed"))
    }
}

/// Verify a DLEQ proof: `z·base1 == A1 + c·T1` and `z·base2 == A2 + c·T2`.
pub fn dleq_verify(base1: &pallas::Point, base2: &pallas::Point, p: &DleqProof) -> bool {
    dleq_verify_checked(base1, base2, p).is_ok()
}

/// Convenience: adaptor point `T = t·G` on LEC Pallas.
pub fn adaptor_point(secret_t: Fq) -> pallas::Point {
    scalar_mul_base(secret_t)
}

/// Second DLEQ base point (Pedersen `V` generator) — the cross-domain link.
pub fn dleq_base2() -> pallas::Point {
    generator_v()
}

/// DLEQ base point 1 (Pallas base `G`).
pub fn dleq_base1() -> pallas::Point {
    generator_g()
}

// ---------------------------------------------------------------------------------------------
// Swap escrow note & timelock bounds
// ---------------------------------------------------------------------------------------------

/// Internal swap escrow note (Blueprint §9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapEscrowNote {
    pub swap_id: [u8; 32],
    pub secret_hash: [u8; 32],
    pub claim_key: [u8; 32],
    pub refund_key: [u8; 32],
    pub timeout_height: u64,
    pub refund_delay_blocks: u64,
    pub amount_lem: u64,
    pub counter_chain_id: u32,
    pub anti_spam_bond_lem: u64,
}

impl SwapEscrowNote {
    /// Height at which the LEC refund unlocks.
    pub const fn refund_height(&self) -> u64 {
        self.timeout_height.saturating_add(self.refund_delay_blocks)
    }

    /// Validate timelock bounds and anti-spam deposit.
    ///
    /// * `refund_delay_blocks ≥ MIN_TIMELOCK_MARGIN_BLOCKS`
    /// * `counter_timeout_height + margin ≤ refund_height` (counter claim closes before LEC refund)
    /// * `refund_height + margin ≤ punish_height` (**refund < punish**) when punish exists
    pub fn validate(
        &self,
        current_height: u64,
        counter_timeout_height: Option<u64>,
        punish_height: Option<u64>,
    ) -> Result<(), ComplianceError> {
        if self.amount_lem == 0 {
            return Err(ComplianceError::TimelockViolation("zero amount"));
        }
        if self.anti_spam_bond_lem < MIN_ANTI_SPAM_BOND_LEM {
            return Err(ComplianceError::TimelockViolation(
                "anti-spam bond below minimum",
            ));
        }
        if self.secret_hash.iter().all(|b| *b == 0)
            || self.claim_key.iter().all(|b| *b == 0)
            || self.refund_key.iter().all(|b| *b == 0)
        {
            return Err(ComplianceError::TimelockViolation("zero key/hash"));
        }
        if self.counter_chain_id == 0 {
            return Err(ComplianceError::TimelockViolation("zero counter chain id"));
        }
        if self.timeout_height <= current_height {
            return Err(ComplianceError::TimelockViolation(
                "timeout_height not in the future",
            ));
        }
        if self.refund_delay_blocks < MIN_TIMELOCK_MARGIN_BLOCKS {
            return Err(ComplianceError::TimelockViolation(
                "refund_delay below MIN_TIMELOCK_MARGIN_BLOCKS",
            ));
        }
        let refund_height = self.refund_height();
        if let Some(ct) = counter_timeout_height {
            if ct.saturating_add(MIN_TIMELOCK_MARGIN_BLOCKS) > refund_height {
                return Err(ComplianceError::TimelockViolation(
                    "counter timeout must close ≥ margin before refund",
                ));
            }
        }
        if let Some(ph) = punish_height {
            if refund_height.saturating_add(MIN_TIMELOCK_MARGIN_BLOCKS) > ph {
                return Err(ComplianceError::TimelockViolation(
                    "refund_height + margin must be ≤ punish_height (refund < punish)",
                ));
            }
            if let Some(ct) = counter_timeout_height {
                if ct.saturating_add(MIN_TIMELOCK_MARGIN_BLOCKS) > ph {
                    return Err(ComplianceError::TimelockViolation(
                        "counter timeout + margin must be ≤ punish_height",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Cancelling before `refund_height` forfeits the anti-spam bond; afterwards it is returned.
    pub const fn bond_forfeit_lem(&self, cancel_height: u64) -> u64 {
        if cancel_height < self.refund_height() {
            self.anti_spam_bond_lem
        } else {
            0
        }
    }
}

/// Swap state machine states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapState {
    Init,
    TermsAgreed,
    LecLocked,
    CounterLocked,
    SecretRevealed,
    Claimed,
    RefundPending,
    Refunded,
    DisputedTimeout,
}

impl SwapState {
    pub const fn as_str(self) -> &'static str {
        match self {
            SwapState::Init => "Init",
            SwapState::TermsAgreed => "TermsAgreed",
            SwapState::LecLocked => "LecLocked",
            SwapState::CounterLocked => "CounterLocked",
            SwapState::SecretRevealed => "SecretRevealed",
            SwapState::Claimed => "Claimed",
            SwapState::RefundPending => "RefundPending",
            SwapState::Refunded => "Refunded",
            SwapState::DisputedTimeout => "DisputedTimeout",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            SwapState::Claimed | SwapState::Refunded | SwapState::DisputedTimeout
        )
    }
}

/// Swap events (each carries the block height / chain evidence).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapEvent {
    AgreeTerms,
    LockLec { height: u64 },
    LockCounter { height: u64, chain_id: u32 },
    RevealSecret { secret: Fq, height: u64 },
    Claim { height: u64 },
    BeginRefund { height: u64 },
    CompleteRefund { height: u64 },
    DisputeTimeout { height: u64 },
}

/// PTLC swap state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapMachine {
    pub note: SwapEscrowNote,
    pub state: SwapState,
    pub secret_revealed: bool,
    pub counter_height: Option<u64>,
    pub last_height: u64,
}

impl SwapMachine {
    pub fn new(
        note: SwapEscrowNote,
        current_height: u64,
        counter_timeout_height: Option<u64>,
        punish_height: Option<u64>,
    ) -> Result<Self, ComplianceError> {
        note.validate(current_height, counter_timeout_height, punish_height)?;
        Ok(SwapMachine {
            note,
            state: SwapState::Init,
            secret_revealed: false,
            counter_height: None,
            last_height: current_height,
        })
    }

    /// Advance the state machine with an event. Every transition is validated.
    pub fn advance(&mut self, ev: SwapEvent) -> Result<SwapState, ComplianceError> {
        if self.state.is_terminal() {
            return Err(ComplianceError::InvalidSwapTransition("terminal state"));
        }
        let next = match (&self.state, ev) {
            (SwapState::Init, SwapEvent::AgreeTerms) => SwapState::TermsAgreed,
            (SwapState::TermsAgreed, SwapEvent::LockLec { height }) => {
                if height > self.note.timeout_height {
                    return Err(ComplianceError::TimelockViolation("LEC lock after timeout"));
                }
                self.last_height = height;
                SwapState::LecLocked
            }
            (SwapState::LecLocked, SwapEvent::LockCounter { height, chain_id }) => {
                if chain_id != self.note.counter_chain_id {
                    return Err(ComplianceError::InvalidSwapTransition("counter chain id"));
                }
                if height > self.note.timeout_height {
                    return Err(ComplianceError::TimelockViolation(
                        "counter lock after timeout",
                    ));
                }
                self.counter_height = Some(height);
                SwapState::CounterLocked
            }
            (SwapState::CounterLocked, SwapEvent::RevealSecret { secret, height }) => {
                if height >= self.note.refund_height() {
                    return Err(ComplianceError::TimelockViolation(
                        "secret reveal after refund unlock",
                    ));
                }
                if !check_secret(secret, &self.note.secret_hash) {
                    return Err(ComplianceError::InvalidSwapTransition(
                        "secret hash mismatch",
                    ));
                }
                self.secret_revealed = true;
                self.last_height = height;
                SwapState::SecretRevealed
            }
            (SwapState::SecretRevealed, SwapEvent::Claim { height }) => {
                if height > self.note.refund_height() {
                    return Err(ComplianceError::TimelockViolation(
                        "claim after refund height",
                    ));
                }
                self.last_height = height;
                SwapState::Claimed
            }
            (
                SwapState::LecLocked | SwapState::CounterLocked,
                SwapEvent::BeginRefund { height },
            ) => {
                if height < self.note.refund_height() {
                    return Err(ComplianceError::TimelockViolation(
                        "refund before refund_height",
                    ));
                }
                self.last_height = height;
                SwapState::RefundPending
            }
            (SwapState::RefundPending, SwapEvent::CompleteRefund { height }) => {
                if height < self.note.refund_height() {
                    return Err(ComplianceError::TimelockViolation(
                        "refund before refund_height",
                    ));
                }
                self.last_height = height;
                SwapState::Refunded
            }
            (
                SwapState::LecLocked | SwapState::CounterLocked | SwapState::RefundPending,
                SwapEvent::DisputeTimeout { height },
            ) => {
                if height
                    <= self
                        .note
                        .refund_height()
                        .saturating_add(MIN_TIMELOCK_MARGIN_BLOCKS)
                {
                    return Err(ComplianceError::TimelockViolation(
                        "dispute only after refund_height + margin",
                    ));
                }
                self.last_height = height;
                SwapState::DisputedTimeout
            }
            _ => {
                return Err(ComplianceError::InvalidSwapTransition(
                    "illegal swap transition",
                ))
            }
        };
        self.state = next;
        Ok(next)
    }

    /// Complete a claim by extracting the adaptor secret from the counterparty's
    /// adaptive signature, verifying it matches `secret_hash`.
    pub fn claim_with_adaptor(
        &mut self,
        pre: &AdaptorPreSignature,
        sig: &AdaptorSignature,
        height: u64,
    ) -> Result<Fq, ComplianceError> {
        let secret = extract_adaptor_secret(pre, sig)?;
        if !check_secret(secret, &self.note.secret_hash) {
            return Err(ComplianceError::Adaptor(
                "extracted secret != escrow secret_hash",
            ));
        }
        self.advance(SwapEvent::RevealSecret { secret, height })?;
        self.advance(SwapEvent::Claim { height })?;
        Ok(secret)
    }
}

/// Complete an adaptor flow end-to-end (helper for integrators/tests): pre-sign with
/// adaptor `t`, adapt, verify and extract `t`. Returns `(pre, sig, extracted)`.
pub fn adaptor_roundtrip(
    signer_secret: Fq,
    signer_nonce: Fq,
    adaptor_secret: Fq,
    message: &[u8],
) -> Result<(AdaptorPreSignature, AdaptorSignature, Fq), ComplianceError> {
    let t_point = adaptor_point(adaptor_secret);
    let pre = pre_sign(signer_secret, signer_nonce, &t_point, message);
    let pk = point_to_bytes(&scalar_mul_base(signer_secret));
    if !verify_pre_signature(&pre, &t_point, &pk, message) {
        return Err(ComplianceError::Adaptor(
            "pre-signature verification failed",
        ));
    }
    let sig = adapt(&pre, adaptor_secret, message)?;
    if !verify_signature(&sig, &pk, message) {
        return Err(ComplianceError::Adaptor(
            "adaptive signature verification failed",
        ));
    }
    let extracted = extract_adaptor_secret(&pre, &sig)?;
    Ok((pre, sig, extracted))
}
