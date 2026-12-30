//! Genesis bootstrap auto-sunset policy (Blueprint §5.3 + Steering #298).
//!
//! * Epochs `0..bootstrap_end_epoch` use the 7 genesis bootstrap validators, quorum `>= 5/7`.
//! * During bootstrap, the 20% BFT subsidy share is routed to the Lockbox (zero personal
//!   validator reward).
//! * At the end epoch (initially 720), handoff happens only if at least 4 bonded validators
//!   (each `bond >= B_val = 2,500 LEC`) exist. Otherwise the bootstrap period automatically
//!   extends by 120 epochs.
//! * Once handed off, bootstrap keys are permanently rejected as bootstrap authorities.

use core::fmt;
use lec_primitives::constants::{
    BOOTSTRAP_EPOCHS, BOOTSTRAP_VALIDATORS, EPOCH_BLOCKS, QUORUM_VOTES,
};

/// Number of genesis bootstrap keys (7).
pub const BOOTSTRAP_VALIDATOR_COUNT: usize = BOOTSTRAP_VALIDATORS as usize;
/// Bootstrap quorum: `floor(2*7/3)+1 = 5`.
pub const BOOTSTRAP_QUORUM: u32 = BOOTSTRAP_VALIDATOR_COUNT as u32 * 2 / 3 + 1;
/// Auto-extension step in epochs.
pub const BOOTSTRAP_EXTENSION_EPOCHS: u32 = 120;
/// Minimum bonded validators required for handoff (strict negative-test rule).
pub const HANDOFF_MIN_BONDED_VALIDATORS: usize = 4;

/// Where the 20% BFT subsidy share goes in an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatorRewardDestination {
    /// Bootstrap: route the 20% share to the Lockbox (zero personal reward).
    Lockbox,
    /// Post-handoff: validators receive pro-rata shares of the epoch reward pool.
    Validators,
}

/// Result of the auto-sunset handoff check at an epoch boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffOutcome {
    /// Still inside the active bootstrap window.
    StillBootstrap,
    /// Handoff succeeded: normal bonded 64-validator committee takes over permanently.
    HandedOff,
    /// Fewer than 4 bonded validators: bootstrap extended to `new_end_epoch`.
    Extended { new_end_epoch: u32 },
}

/// Error / rejected transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    /// Genesis bootstrap key list must contain exactly 7 distinct keys.
    InvalidGenesisKeys(usize),
    /// Handoff attempted before the current bootstrap end epoch.
    TooEarly { epoch: u32, end_epoch: u32 },
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BootstrapError::InvalidGenesisKeys(n) => {
                write!(f, "bootstrap requires exactly 7 distinct keys, got {n}")
            }
            BootstrapError::TooEarly { epoch, end_epoch } => {
                write!(
                    f,
                    "bootstrap handoff at epoch {epoch} before end epoch {end_epoch}"
                )
            }
        }
    }
}

impl std::error::Error for BootstrapError {}

/// Mutable bootstrap state persisted by the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapPolicy {
    pub genesis_keys: Vec<[u8; 32]>,
    /// First epoch at which normal bonded validators may take over.
    pub bootstrap_end_epoch: u32,
    /// Handoff is permanent once true.
    pub handed_off: bool,
    /// Last epoch at which `evaluate_handoff` ran.
    pub last_evaluated_epoch: Option<u32>,
}

impl BootstrapPolicy {
    /// New policy with the default 720-epoch bootstrap window.
    pub fn new(genesis_keys: Vec<[u8; 32]>) -> Result<Self, BootstrapError> {
        if genesis_keys.len() != BOOTSTRAP_VALIDATOR_COUNT {
            return Err(BootstrapError::InvalidGenesisKeys(genesis_keys.len()));
        }
        let mut unique = genesis_keys.clone();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() != BOOTSTRAP_VALIDATOR_COUNT {
            return Err(BootstrapError::InvalidGenesisKeys(unique.len()));
        }
        Ok(BootstrapPolicy {
            genesis_keys,
            bootstrap_end_epoch: BOOTSTRAP_EPOCHS,
            handed_off: false,
            last_evaluated_epoch: None,
        })
    }

    /// Default-epoch checkpoint height for `epoch` (epoch 0 is genesis at height 0).
    pub fn checkpoint_height(epoch: u32) -> u64 {
        epoch as u64 * EPOCH_BLOCKS
    }

    /// True when `epoch` is still using bootstrap finality.
    pub fn is_bootstrap_epoch(&self, epoch: u32) -> bool {
        !self.handed_off && epoch < self.bootstrap_end_epoch
    }

    /// Reward destination for the 20% BFT subsidy share at `epoch`.
    pub fn reward_destination(&self, epoch: u32) -> ValidatorRewardDestination {
        if self.is_bootstrap_epoch(epoch) {
            ValidatorRewardDestination::Lockbox
        } else {
            ValidatorRewardDestination::Validators
        }
    }

    /// True if `key` is one of the 7 genesis bootstrap keys (regardless of epoch).
    pub fn is_genesis_bootstrap_key(&self, key: &[u8; 32]) -> bool {
        self.genesis_keys.iter().any(|k| k == key)
    }

    /// Authorize a key as a bootstrap authority at `epoch`. Permanently false after
    /// handoff, even for the original genesis keys.
    pub fn bootstrap_vote_authorized(&self, key: &[u8; 32], epoch: u32) -> bool {
        self.is_bootstrap_epoch(epoch) && self.is_genesis_bootstrap_key(key)
    }

    /// Quorum for an epoch: bootstrap epochs require `>= 5/7`; normal epochs use
    /// `floor(2 * n_active / 3) + 1` (capped at `QUORUM_VOTES` for 64 full validators).
    pub fn quorum_for(&self, epoch: u32, active_count: usize) -> u32 {
        if self.is_bootstrap_epoch(epoch) {
            BOOTSTRAP_QUORUM
        } else if active_count == 0 {
            QUORUM_VOTES
        } else {
            (2 * active_count as u32) / 3 + 1
        }
    }

    /// Run the auto-sunset check at `epoch` with the number of **bonded** validators
    /// (`bond >= B_val`, non-tombstoned, activation satisfied).
    pub fn evaluate_handoff(&mut self, epoch: u32, bonded_validators: usize) -> HandoffOutcome {
        if self.handed_off {
            return HandoffOutcome::HandedOff;
        }
        if epoch < self.bootstrap_end_epoch {
            self.last_evaluated_epoch = Some(epoch);
            return HandoffOutcome::StillBootstrap;
        }
        self.last_evaluated_epoch = Some(epoch);
        if bonded_validators >= HANDOFF_MIN_BONDED_VALIDATORS {
            self.handed_off = true;
            HandoffOutcome::HandedOff
        } else {
            self.bootstrap_end_epoch = self
                .bootstrap_end_epoch
                .saturating_add(BOOTSTRAP_EXTENSION_EPOCHS);
            HandoffOutcome::Extended {
                new_end_epoch: self.bootstrap_end_epoch,
            }
        }
    }

    /// Explicit handoff (rejected before the end epoch). This is a convenience wrapper
    /// around `evaluate_handoff` with the bond rule enforced.
    pub fn try_handoff(
        &mut self,
        epoch: u32,
        bonded_validators: usize,
    ) -> Result<HandoffOutcome, BootstrapError> {
        if self.handed_off {
            return Ok(HandoffOutcome::HandedOff);
        }
        if epoch < self.bootstrap_end_epoch {
            return Err(BootstrapError::TooEarly {
                epoch,
                end_epoch: self.bootstrap_end_epoch,
            });
        }
        Ok(self.evaluate_handoff(epoch, bonded_validators))
    }
}

/// Validate the bootstrap params themselves (compile-time sanity helper).
pub const fn bootstrap_constants_ok() -> bool {
    BOOTSTRAP_QUORUM == 5 && BOOTSTRAP_VALIDATOR_COUNT == 7 && BOOTSTRAP_EXTENSION_EPOCHS == 120
}
