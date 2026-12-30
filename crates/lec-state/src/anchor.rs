//! Anchor Window and `AW-M-02` (Blueprint §4.4).
//!
//! ```text
//! anchor_valid(anchor, tip):
//!   anchor.height <= tip.height
//!   tip.height - anchor.height <= ANCHOR_WINDOW_BLOCKS (1,440)
//!   anchor.block_time <= tip.time + ANCHOR_FUTURE_SKEW_SECONDS (120)
//!   tip.time - anchor.block_time <= ANCHOR_MAX_AGE_SECONDS (86,400)   // AW-M-02
//!   header_at(anchor.height, same_branch).note_root == anchor.root
//! ```
//!
//! The rolling `AnchorRing` keeps the anchors of the last 1,440-block window
//! (1,441 boundary heights inclusive) in RAM; anchors are never persisted per block in KV.

use crate::error::StateError;
use lec_primitives::constants::{
    ANCHOR_FUTURE_SKEW_SECONDS, ANCHOR_MAX_AGE_SECONDS, ANCHOR_WINDOW_BLOCKS,
};
use std::collections::VecDeque;

/// Number of anchor entries retained: the 1,440-block window has 1,441 inclusive heights.
pub const ANCHOR_RING_CAPACITY: usize = ANCHOR_WINDOW_BLOCKS as usize + 1;

/// Anchor reference carried in `TxHeader.anchor`: `(root, height, block_time)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRef {
    pub root: [u8; 32],
    pub height: u64,
    pub block_time: u64,
}

impl AnchorRef {
    pub fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        out[..32].copy_from_slice(&self.root);
        out[32..40].copy_from_slice(&self.height.to_le_bytes());
        out[40..48].copy_from_slice(&self.block_time.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, StateError> {
        if b.len() != 48 {
            return Err(StateError::AnchorInvalid("anchor encoding length"));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[..32]);
        Ok(AnchorRef {
            root,
            height: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            block_time: u64::from_le_bytes(b[40..48].try_into().unwrap()),
        })
    }
}

/// Pure window / timing checks (`AW-M-02`) without root lookup.
pub fn anchor_window_checks(
    anchor: &AnchorRef,
    tip_height: u64,
    tip_time: u64,
) -> Result<(), StateError> {
    if anchor.height > tip_height {
        return Err(StateError::AnchorInvalid("anchor height ahead of tip"));
    }
    if tip_height - anchor.height > ANCHOR_WINDOW_BLOCKS {
        return Err(StateError::AnchorInvalid(
            "anchor outside 1,440-block window",
        ));
    }
    let max_allowed_time = tip_time.saturating_add(ANCHOR_FUTURE_SKEW_SECONDS);
    if anchor.block_time > max_allowed_time {
        return Err(StateError::AnchorInvalid(
            "anchor.block_time ahead of tip time + 120s",
        ));
    }
    if tip_time > anchor.block_time && tip_time - anchor.block_time > ANCHOR_MAX_AGE_SECONDS {
        return Err(StateError::AnchorInvalid(
            "AW-M-02: anchor older than 86,400s",
        ));
    }
    Ok(())
}

/// Full `anchor_valid(anchor, tip)` with a historical note-root lookup for the same branch.
pub fn anchor_valid<F>(
    anchor: &AnchorRef,
    tip_height: u64,
    tip_time: u64,
    note_root_at: F,
) -> Result<(), StateError>
where
    F: Fn(u64) -> Option<[u8; 32]>,
{
    anchor_window_checks(anchor, tip_height, tip_time)?;
    let root =
        note_root_at(anchor.height).ok_or(StateError::AnchorInvalid("unknown anchor height"))?;
    if root != anchor.root {
        return Err(StateError::AnchorInvalid(
            "anchor root does not match historical note root",
        ));
    }
    Ok(())
}

/// Rolling in-RAM anchor ring (never persisted per block in KV).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorRing {
    entries: VecDeque<AnchorRef>,
    capacity: usize,
}

impl AnchorRing {
    /// New ring seeded with the genesis anchor.
    pub fn new(genesis: AnchorRef) -> Self {
        let mut entries = VecDeque::with_capacity(ANCHOR_RING_CAPACITY);
        entries.push_back(genesis);
        AnchorRing {
            entries,
            capacity: ANCHOR_RING_CAPACITY,
        }
    }

    /// Empty ring (for tests).
    pub fn empty() -> Self {
        AnchorRing {
            entries: VecDeque::with_capacity(ANCHOR_RING_CAPACITY),
            capacity: ANCHOR_RING_CAPACITY,
        }
    }

    /// Push a new anchor; evicts the oldest entry once over capacity.
    pub fn push(&mut self, anchor: AnchorRef) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(anchor);
    }

    /// Latest (tip) anchor.
    pub fn latest(&self) -> Option<AnchorRef> {
        self.entries.back().copied()
    }

    /// Anchor at a given height, if retained.
    pub fn anchor_at(&self, height: u64) -> Option<AnchorRef> {
        self.entries
            .iter()
            .rev()
            .find(|a| a.height == height)
            .copied()
    }

    /// Oldest retained anchor.
    pub fn oldest(&self) -> Option<AnchorRef> {
        self.entries.front().copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Retained entries oldest→newest (snapshot/export).
    pub fn entries(&self) -> Vec<AnchorRef> {
        self.entries.iter().copied().collect()
    }

    /// Rebuild an AnchorRing from ordered entries. At most `ANCHOR_RING_CAPACITY` entries
    /// are retained (oldest are dropped first); the returned ring uses the canonical
    /// fixed capacity.
    pub fn from_entries(mut entries: Vec<AnchorRef>) -> Self {
        if entries.len() > ANCHOR_RING_CAPACITY {
            let drop_n = entries.len() - ANCHOR_RING_CAPACITY;
            entries.drain(0..drop_n);
        }
        AnchorRing {
            entries: entries.into_iter().collect(),
            capacity: ANCHOR_RING_CAPACITY,
        }
    }

    /// Snapshot bytes for persistent storage (AnchorRing section).
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 + self.entries.len() * 48);
        out.extend_from_slice(b"LECANC1\0");
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for a in &self.entries {
            out.extend_from_slice(&a.to_bytes());
        }
        out
    }

    /// Decode an `AnchorRing` snapshot section.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() < 12 || &bytes[..8] != b"LECANC1\0" {
            return Err(StateError::InvalidHeader("bad anchor snapshot magic"));
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        if count > ANCHOR_RING_CAPACITY {
            return Err(StateError::InvalidHeader(
                "anchor snapshot exceeds capacity",
            ));
        }
        if bytes.len() != 12 + count * 48 {
            return Err(StateError::InvalidHeader("anchor snapshot length mismatch"));
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let start = 12 + i * 48;
            entries.push(AnchorRef::from_bytes(&bytes[start..start + 48])?);
        }
        Ok(AnchorRing::from_entries(entries))
    }

    /// Validate an anchor against the ring and tip: window, `AW-M-02`, and retained values.
    pub fn validate(
        &self,
        anchor: &AnchorRef,
        tip_height: u64,
        tip_time: u64,
    ) -> Result<(), StateError> {
        anchor_window_checks(anchor, tip_height, tip_time)?;
        let stored = self
            .anchor_at(anchor.height)
            .ok_or(StateError::AnchorInvalid(
                "anchor height not retained in ring",
            ))?;
        if stored.root != anchor.root || stored.block_time != anchor.block_time {
            return Err(StateError::AnchorInvalid(
                "anchor does not match retained anchor at height",
            ));
        }
        Ok(())
    }
}
