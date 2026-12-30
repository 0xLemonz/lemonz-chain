//! Anchor selection for **Spend-before-Sync** (Blueprint §7.5 step 4, §4.4 `AW-M-02`).
//!
//! A note can be spent while the compact-block scan is still behind the tip as long as
//! the wallet has a valid Merkle frontier at a recent anchor: within the 1,440-block
//! window **and** at most 24 h old (`AW-M-02`). After 24 h offline the wallet must
//! refresh its frontier before spending (`E-0604`).

use crate::error::WalletError;
use crate::frontier::GraftFrontier;
use lec_primitives::constants::{
    ANCHOR_FUTURE_SKEW_SECONDS, ANCHOR_MAX_AGE_SECONDS, ANCHOR_WINDOW_BLOCKS,
};
use lec_state::anchor::{anchor_window_checks, AnchorRef};

/// Build an [`AnchorRef`] from the wallet's current frontier at scan height `scan_height`
/// with block time `scan_block_time`, and check it against the tip's height/time.
///
/// This is the Spend-before-Sync gate: `scan_height` may be **below** `tip_height`
/// (scan ongoing) — only the 1,440-block window and 24 h `AW-M-02` age are enforced.
pub fn spend_anchor_before_sync(
    frontier: &GraftFrontier,
    scan_height: u64,
    scan_block_time: u64,
    tip_height: u64,
    tip_time: u64,
) -> Result<AnchorRef, WalletError> {
    if frontier.size() == 0 {
        return Err(WalletError::AnchorInvalid(
            "frontier is empty — sync at least one block first",
        ));
    }
    let anchor = AnchorRef {
        root: frontier.root(),
        height: scan_height,
        block_time: scan_block_time,
    };
    anchor_window_checks(&anchor, tip_height, tip_time)
        .map_err(|e| WalletError::AnchorInvalid(anchor_err(e)))?;
    Ok(anchor)
}

/// Validate a previously selected anchor against the tip and optional frontier root.
pub fn validate_spend_anchor(
    anchor: &AnchorRef,
    frontier: Option<&GraftFrontier>,
    tip_height: u64,
    tip_time: u64,
) -> Result<(), WalletError> {
    anchor_window_checks(anchor, tip_height, tip_time)
        .map_err(|e| WalletError::AnchorInvalid(anchor_err(e)))?;
    if let Some(f) = frontier {
        if f.root() != anchor.root {
            return Err(WalletError::AnchorInvalid(
                "anchor root does not match the local frontier root",
            ));
        }
    }
    Ok(())
}

fn anchor_err(e: lec_state::StateError) -> &'static str {
    match e {
        lec_state::StateError::AnchorInvalid(s) => s,
        _ => "anchor validation failed",
    }
}

/// Remaining lifetime of an anchor in seconds (`AW-M-02`) before it expires.
pub fn anchor_remaining_seconds(anchor: &AnchorRef, tip_time: u64) -> u64 {
    let age = tip_time.saturating_sub(anchor.block_time);
    ANCHOR_MAX_AGE_SECONDS.saturating_sub(age)
}

/// Whether an anchor is outside the block window or older than `ANCHOR_MAX_AGE_SECONDS`.
pub fn anchor_expired(anchor: &AnchorRef, tip_height: u64, tip_time: u64) -> bool {
    anchor.height > tip_height
        || tip_height - anchor.height > ANCHOR_WINDOW_BLOCKS
        || anchor.block_time > tip_time.saturating_add(ANCHOR_FUTURE_SKEW_SECONDS)
        || tip_time.saturating_sub(anchor.block_time) > ANCHOR_MAX_AGE_SECONDS
}
