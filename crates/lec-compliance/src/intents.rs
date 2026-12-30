//! **Shielded Intents** — dual-relayer escrow state machine (Blueprint §9.5, off-consensus).
//!
//! * `intent_commit = BLAKE3(D_INTENT || nf || secret_hash || claim_key || refund_key ||
//!   asset_in || min_out || dest_chain || fee_lem || expiry_height || nonce)`; `nf` and
//!   ownership stay hidden until reveal.
//! * `secret_hash` prevents front-running; the user reveals the secret through the
//!   destination relayer in the same transaction that claims the destination note; the
//!   solver settles on the source with the same secret.
//! * **Dual relayer**: the source and destination sides must be served by two distinct
//!   relayer/solver ids (a single solver seeing both sides links them); if the ids are
//!   equal the intent is rejected. Each quote must respect `MAX_RELAYER_FEE_BPS = 500`
//!   (`AW-L-03`) and be unexpired.
//! * Honest leakage notes are exposed by [`leakage_warnings`] — there is no
//!   "privacy in flight" claim.

use crate::error::ComplianceError;
use crate::swap::check_secret;
use lec_primitives::hash;
use pasta_curves::Fq;

/// Intent schema version.
pub const INTENT_VERSION: u16 = 1;
/// Maximum relayer fee in bps (`AW-L-03`).
pub const MAX_INTENT_FEE_BPS: u32 = 500;
const D_INTENT: &str = "LEC-v1-intent";

/// Shielded intent envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentEnvelope {
    pub version: u16,
    pub intent_commit: [u8; 32],
    pub secret_hash: [u8; 32],
    pub claim_key: [u8; 32],
    pub refund_key: [u8; 32],
    pub asset_in: [u8; 8],
    pub min_out: u64,
    pub dest_chain: u32,
    pub fee_lem: u64,
    pub expiry_height: u64,
    pub nonce: [u8; 32],
}

impl IntentEnvelope {
    /// `intent_commit = BLAKE3(D_INTENT || nf || fields…)`.
    pub fn compute_commit(nf: &[u8; 32], e: &IntentEnvelope) -> [u8; 32] {
        hash::domain_hash(
            D_INTENT,
            &[
                &e.version.to_le_bytes(),
                nf,
                &e.secret_hash,
                &e.claim_key,
                &e.refund_key,
                &e.asset_in,
                &e.min_out.to_le_bytes(),
                &e.dest_chain.to_le_bytes(),
                &e.fee_lem.to_le_bytes(),
                &e.expiry_height.to_le_bytes(),
                &e.nonce,
            ],
        )
    }

    /// Build an envelope from the hidden nullifier `nf` and terms.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        nf: &[u8; 32],
        secret_hash: [u8; 32],
        claim_key: [u8; 32],
        refund_key: [u8; 32],
        asset_in: [u8; 8],
        min_out: u64,
        dest_chain: u32,
        fee_lem: u64,
        expiry_height: u64,
        nonce: [u8; 32],
    ) -> Result<Self, ComplianceError> {
        if secret_hash.iter().all(|b| *b == 0)
            || claim_key.iter().all(|b| *b == 0)
            || refund_key.iter().all(|b| *b == 0)
        {
            return Err(ComplianceError::InvalidIntent("zero secret_hash/key"));
        }
        if min_out == 0 || dest_chain == 0 || expiry_height == 0 {
            return Err(ComplianceError::InvalidIntent("zero term"));
        }
        let mut e = IntentEnvelope {
            version: INTENT_VERSION,
            intent_commit: [0u8; 32],
            secret_hash,
            claim_key,
            refund_key,
            asset_in,
            min_out,
            dest_chain,
            fee_lem,
            expiry_height,
            nonce,
        };
        e.intent_commit = Self::compute_commit(nf, &e);
        Ok(e)
    }

    pub fn verify_commit(&self, nf: &[u8; 32]) -> bool {
        Self::compute_commit(nf, self) == self.intent_commit
    }

    /// Canonical public encoding (the `nf` is never part of it).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"LECINT01");
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.intent_commit);
        out.extend_from_slice(&self.secret_hash);
        out.extend_from_slice(&self.claim_key);
        out.extend_from_slice(&self.refund_key);
        out.extend_from_slice(&self.asset_in);
        out.extend_from_slice(&self.min_out.to_le_bytes());
        out.extend_from_slice(&self.dest_chain.to_le_bytes());
        out.extend_from_slice(&self.fee_lem.to_le_bytes());
        out.extend_from_slice(&self.expiry_height.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }
}

/// Which side of the swap a relayer serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayerSide {
    Source = 1,
    Dest = 2,
}

/// Relayer/solver quote for one side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerQuote {
    pub relayer_id: [u8; 32],
    pub side: RelayerSide,
    pub fee_bps: u32,
    pub fee_lem: u64,
    pub expiry_height: u64,
}

impl RelayerQuote {
    pub fn validate(&self, current_height: u64) -> Result<(), ComplianceError> {
        if self.relayer_id.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidIntent("zero relayer id"));
        }
        if self.fee_bps > MAX_INTENT_FEE_BPS {
            return Err(ComplianceError::RelayerFeeTooHigh {
                fee_bps: self.fee_bps,
            });
        }
        if self.expiry_height <= current_height {
            return Err(ComplianceError::InvalidIntent("relayer quote expired"));
        }
        Ok(())
    }
}

/// Intent state machine states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntentState {
    Created,
    SourceEscrowed,
    DestEscrowed,
    SecretRevealed,
    SettledSource,
    SettledDest,
    Completed,
    Cancelled,
    Expired,
}

impl IntentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            IntentState::Created => "Created",
            IntentState::SourceEscrowed => "SourceEscrowed",
            IntentState::DestEscrowed => "DestEscrowed",
            IntentState::SecretRevealed => "SecretRevealed",
            IntentState::SettledSource => "SettledSource",
            IntentState::SettledDest => "SettledDest",
            IntentState::Completed => "Completed",
            IntentState::Cancelled => "Cancelled",
            IntentState::Expired => "Expired",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            IntentState::Completed | IntentState::Cancelled | IntentState::Expired
        )
    }
}

/// Intent events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntentEvent {
    EscrowSource { height: u64 },
    EscrowDest { height: u64 },
    RevealSecret { secret: Fq, height: u64 },
    SettleSource { height: u64 },
    SettleDest { height: u64 },
    Cancel { height: u64 },
    Expire { height: u64 },
}

/// Dual-relayer intent escrow state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentEscrow {
    pub envelope: IntentEnvelope,
    pub state: IntentState,
    pub source_relayer: RelayerQuote,
    pub dest_relayer: RelayerQuote,
    pub source_escrow_height: Option<u64>,
    pub dest_escrow_height: Option<u64>,
    pub secret_revealed_at: Option<u64>,
    pub settled_source_height: Option<u64>,
    pub settled_dest_height: Option<u64>,
    pub cancelled_at: Option<u64>,
}

impl IntentEscrow {
    /// Create the escrow with **two independent** relayer quotes (source ≠ dest).
    pub fn create(
        envelope: IntentEnvelope,
        source_relayer: RelayerQuote,
        dest_relayer: RelayerQuote,
        current_height: u64,
    ) -> Result<Self, ComplianceError> {
        if envelope.version != INTENT_VERSION {
            return Err(ComplianceError::InvalidIntent("unsupported version"));
        }
        if envelope.expiry_height <= current_height {
            return Err(ComplianceError::InvalidIntent("intent already expired"));
        }
        if source_relayer.side != RelayerSide::Source || dest_relayer.side != RelayerSide::Dest {
            return Err(ComplianceError::InvalidIntent("relayer side mismatch"));
        }
        // Dual-relayer separation: one solver must never see both sides.
        if source_relayer.relayer_id == dest_relayer.relayer_id {
            return Err(ComplianceError::InvalidIntent(
                "source and destination relayers must be distinct (dual-relayer)",
            ));
        }
        source_relayer.validate(current_height)?;
        dest_relayer.validate(current_height)?;
        Ok(IntentEscrow {
            envelope,
            state: IntentState::Created,
            source_relayer,
            dest_relayer,
            source_escrow_height: None,
            dest_escrow_height: None,
            secret_revealed_at: None,
            settled_source_height: None,
            settled_dest_height: None,
            cancelled_at: None,
        })
    }

    /// Advance the intent state machine (each transition is height/expiry validated).
    pub fn advance(&mut self, ev: IntentEvent) -> Result<IntentState, ComplianceError> {
        if self.state.is_terminal() {
            return Err(ComplianceError::InvalidIntent("terminal intent state"));
        }
        // Global expiry rule.
        let ev_height = match &ev {
            IntentEvent::EscrowSource { height }
            | IntentEvent::EscrowDest { height }
            | IntentEvent::RevealSecret { height, .. }
            | IntentEvent::SettleSource { height }
            | IntentEvent::SettleDest { height }
            | IntentEvent::Cancel { height }
            | IntentEvent::Expire { height } => *height,
        };
        if matches!(ev, IntentEvent::Expire { .. }) && ev_height < self.envelope.expiry_height {
            return Err(ComplianceError::InvalidIntent("expiry not reached"));
        }
        let next = match (&self.state, ev) {
            (IntentState::Created, IntentEvent::EscrowSource { height }) => {
                if height >= self.envelope.expiry_height {
                    return Err(ComplianceError::InvalidIntent("escrow after expiry"));
                }
                self.source_escrow_height = Some(height);
                IntentState::SourceEscrowed
            }
            (IntentState::SourceEscrowed, IntentEvent::EscrowDest { height }) => {
                if height >= self.envelope.expiry_height {
                    return Err(ComplianceError::InvalidIntent("escrow after expiry"));
                }
                self.dest_escrow_height = Some(height);
                IntentState::DestEscrowed
            }
            (IntentState::DestEscrowed, IntentEvent::RevealSecret { secret, height }) => {
                if height >= self.envelope.expiry_height {
                    return Err(ComplianceError::InvalidIntent("reveal after expiry"));
                }
                if !check_secret(secret, &self.envelope.secret_hash) {
                    return Err(ComplianceError::InvalidIntent("secret hash mismatch"));
                }
                self.secret_revealed_at = Some(height);
                IntentState::SecretRevealed
            }
            (IntentState::SecretRevealed, IntentEvent::SettleSource { height }) => {
                self.settled_source_height = Some(height);
                IntentState::SettledSource
            }
            (IntentState::SecretRevealed, IntentEvent::SettleDest { height }) => {
                self.settled_dest_height = Some(height);
                IntentState::SettledDest
            }
            (IntentState::SettledSource, IntentEvent::SettleDest { height }) => {
                self.settled_dest_height = Some(height);
                IntentState::Completed
            }
            (IntentState::SettledDest, IntentEvent::SettleSource { height }) => {
                self.settled_source_height = Some(height);
                IntentState::Completed
            }
            (IntentState::Created, IntentEvent::Cancel { height }) => {
                if height >= self.envelope.expiry_height {
                    return Err(ComplianceError::InvalidIntent("cancel after expiry"));
                }
                self.cancelled_at = Some(height);
                IntentState::Cancelled
            }
            (_, IntentEvent::Expire { height }) => {
                if height < self.envelope.expiry_height {
                    return Err(ComplianceError::InvalidIntent("expiry not reached"));
                }
                IntentState::Expired
            }
            _ => return Err(ComplianceError::InvalidIntent("illegal intent transition")),
        };
        self.state = next;
        Ok(next)
    }

    /// True when both source and destination settlements completed.
    pub fn is_fully_settled(&self) -> bool {
        self.state == IntentState::Completed
    }
}

/// Honest leakage warnings that MUST be surfaced in the UI (no "privacy in flight" claim).
pub fn leakage_warnings() -> Vec<&'static str> {
    vec![
        "PI-INTENT-SECRET-HASH: secret_hash is public until the secret is revealed",
        "PI-INTENT-DENOM: use fixed denomination buckets so amounts do not correlate",
        "PI-INTENT-TIMING: apply randomized claim/broadcast delay and batch through the relayer",
        "PI-INTENT-RELAYER: use separate relayers/solvers for each side (dual-relayer)",
        "PI-INTENT-CORRELATION: amounts, timing, chain ids and message lengths can still correlate; no privacy-in-flight guarantee",
    ]
}
