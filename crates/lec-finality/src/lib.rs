#![forbid(unsafe_code)]
//! `lec-finality` — Lemonz Chain `LEC-Crosslink` Trailing BFT Finality Gadget
//! (Blueprint §5.1, §5.3, D-05 + team Phase B negative-test checklist #298–#300).
//!
//! * `Epoch = 60` blocks, `M = 64` equal-weight validators (`B_val = 2,500 LEC`),
//!   `QUORUM = floor(2n/3)+1` (43/64), `signer_bitmap: u64`, trailing depth `>= 2`.
//! * Validator consensus signatures use RedPallas (Pallas, 64-byte signatures). A QC
//!   carries the exact per-signer signatures plus a binding BLAKE3 aggregate transcript
//!   `aggregate_sig`; verification checks every signature against its bitmap slot.
//! * Sticky fork choice: a heavier PoW chain that conflicts with the latest finality QC
//!   is deterministically rejected; only descendants of the finalized checkpoint win.
//! * Genesis bootstrap auto-sunset: epoch `< 720` uses the 7 genesis bootstrap keys with
//!   `>= 5/7` quorum and routes the 20% BFT subsidy share to the Lockbox. At epoch 720,
//!   handoff requires `>= 4` bonded validators (`B_val` each); otherwise the bootstrap
//!   period auto-extends by 120 epochs. After handoff, bootstrap keys are permanently
//!   rejected as bootstrap authorities.
//! * `SlashTx` for double-vote / surround equivocation: full `B_val` bond split 50%
//!   reporter `tu` + 50% Lockbox, no silent burn.

pub mod bootstrap;
pub mod finality;
pub mod fork;
pub mod slash;
pub mod snapshot;
pub mod validator;

pub use bootstrap::{
    BootstrapPolicy, HandoffOutcome, ValidatorRewardDestination, BOOTSTRAP_EXTENSION_EPOCHS,
    BOOTSTRAP_QUORUM, BOOTSTRAP_VALIDATOR_COUNT, HANDOFF_MIN_BONDED_VALIDATORS,
};
pub use finality::{
    assemble_certificate, checkpoint_eligible_for_vote, checkpoint_height, quorum_for_active,
    verify_certificate, FinalityBook, FinalityCheckpoint, FinalityError, FinalityVote,
    QuorumCertificate, ValidatorSignature, VotePhase, FINALITY_LAG_BLOCKS, FINALITY_VOTE_DOMAIN,
    QC_DOMAIN,
};
pub use fork::{sticky_fork_choice, ChainHead, ForkChoice, StickyRejection};
pub use slash::{verify_equivocation, EquivocationKind, SlashEvidence, SlashTx};
pub use snapshot::{decode_finality_book, encode_finality_book};
pub use validator::{
    ValidatorCandidate, ValidatorMember, ValidatorSigner, ValidatorSnapshot, VALIDATOR_COMMITTEE_M,
    VALIDATOR_QUORUM_FULL,
};
