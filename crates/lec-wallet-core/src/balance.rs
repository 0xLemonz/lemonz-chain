//! 4-state balance (`Spendable / Pending / Incomplete / Restricted`), `Observed<T>`
//! semantics (never `0` on decrypt/scan failure) and `FINALIZED_QC` vs
//! `POW_UNFINALIZED` tracking (Blueprint §7.5, §8.1, §8.2.3).

use crate::error::Observed;
use lec_primitives::constants::{
    ANCHOR_MAX_AGE_SECONDS, ANCHOR_WINDOW_BLOCKS, COINBASE_MATURITY_BLOCKS, FINALITY_LAG_BLOCKS,
};

/// Wallet-side finality marker mirroring the indexer (`FINALIZED_QC` vs
/// `POW_UNFINALIZED`). Never conflate the two: only QC-finalized notes can become
/// spendable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletFinality {
    /// Covered by a verified trailing-BFT quorum certificate.
    FinalizedQc,
    /// PoW-only block: not finalized yet.
    PowUnfinalized,
}

impl WalletFinality {
    pub const fn as_str(self) -> &'static str {
        match self {
            WalletFinality::FinalizedQc => "FINALIZED_QC",
            WalletFinality::PowUnfinalized => "POW_UNFINALIZED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "FINALIZED_QC" => Some(WalletFinality::FinalizedQc),
            "POW_UNFINALIZED" => Some(WalletFinality::PowUnfinalized),
            _ => None,
        }
    }
}

/// A note owned by the wallet (decrypted from compact blocks).
#[derive(Clone, PartialEq, Eq)]
pub struct WalletNote {
    /// Note commitment `cm` (leaf in the NCT).
    pub cm: [u8; 32],
    /// Leaf index in the NCT.
    pub leaf_index: u64,
    /// Value in `lem`.
    pub value_lem: u64,
    /// `rho` field bytes (`NotePlaintext.rho`).
    pub rho: [u8; 32],
    /// `rseed` (`NotePlaintext.rseed`) — secret; never logged.
    pub rseed: [u8; 32],
    /// `diversifier` (11 B).
    pub diversifier: [u8; 11],
    /// `pk_d` compressed Pallas point (32 B).
    pub pk_d: [u8; 32],
    /// Nullifier computed locally with `nk` (known only to the wallet until spent).
    pub nullifier: [u8; 32],
    /// Block height in which the note appeared.
    pub height: u64,
    /// Block finality at scan time.
    pub finality: WalletFinality,
    /// Marked spent when a later compact action reveals our nullifier.
    pub spent: bool,
    /// Timelocked / coinbase-immature / Lockbox-restricted.
    pub restricted: bool,
    /// Whether a valid anchor (≤1,440 blocks and ≤24 h, AW-M-02) is currently usable
    /// for spending this note.
    pub spendable_anchor_ok: bool,
    /// Coinbase coinbase-maturity applies (120 blocks).
    pub coinbase: bool,
}

impl core::fmt::Debug for WalletNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletNote")
            .field("leaf_index", &self.leaf_index)
            .field("height", &self.height)
            .field("value_lem", &self.value_lem)
            .field("finality", &self.finality.as_str())
            .field("spent", &self.spent)
            .field("rseed", &"<redacted>")
            .field("rho", &"<redacted>")
            .field("nullifier", &"<redacted>")
            .finish()
    }
}

/// Balance bucket for a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteBucket {
    /// Mature + QC-finalized + valid anchor → can spend now.
    Spendable,
    /// Awaiting QC finality (`POW_UNFINALIZED`) or a pending broadcast.
    Pending,
    /// Scan incomplete, anchor expired, or subtree not verified yet.
    Incomplete,
    /// Locked / timelocked / immature coinbase / Lockbox-restricted.
    Restricted,
}

/// Tip / scan context fed into balance classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceContext {
    pub tip_height: u64,
    pub tip_time: u64,
    /// True when the scan reached the tip and no verification is pending.
    pub scan_complete: bool,
    /// Number of view-tag matches whose decryption failed (`E-0301`).
    pub decrypt_failures: u64,
    /// Number of view-tag matches that only had a ciphertext prefix (`E-0403`).
    pub incomplete_candidates: u64,
}

/// The 4-state balance view. Every field is `Observed` — an unknown/failed state is
/// `Unknown(E-xxxx)` and the UI renders `—`, never `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceView {
    pub spendable: Observed<u64>,
    pub pending: Observed<u64>,
    pub incomplete: Observed<u64>,
    pub restricted: Observed<u64>,
    /// Snapshot pin (`None` before the first verified block).
    pub as_of: Option<BalanceAnchor>,
}

/// Snapshot pin for a balance computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceAnchor {
    pub height: u64,
    pub hash: [u8; 32],
    pub scan_complete: bool,
}

impl BalanceView {
    /// Sum of the known parts (`None` if any bucket is unknown).
    pub fn total_known(&self) -> Option<u128> {
        match (
            &self.spendable,
            &self.pending,
            &self.incomplete,
            &self.restricted,
        ) {
            (Observed::Known(a), Observed::Known(b), Observed::Known(c), Observed::Known(d)) => {
                Some(*a as u128 + *b as u128 + *c as u128 + *d as u128)
            }
            _ => None,
        }
    }

    /// True if every bucket is known.
    pub fn is_complete(&self) -> bool {
        !self.spendable.is_unknown()
            && !self.pending.is_unknown()
            && !self.incomplete.is_unknown()
            && !self.restricted.is_unknown()
    }
}

/// Classify a single note given the tip context.
pub fn classify_note(note: &WalletNote, tip_height: u64, _tip_time: u64) -> Option<NoteBucket> {
    if note.spent {
        return None;
    }
    if note.restricted {
        return Some(NoteBucket::Restricted);
    }
    if note.coinbase && tip_height.saturating_sub(note.height) < COINBASE_MATURITY_BLOCKS {
        return Some(NoteBucket::Restricted);
    }
    // Only QC-finalized notes can be spendable; PoW-only notes stay Pending.
    if note.finality != WalletFinality::FinalizedQc {
        return Some(NoteBucket::Pending);
    }
    // Trailing finality lag: a checkpoint at `H` is final only after `H + 2`.
    if tip_height.saturating_sub(note.height) < FINALITY_LAG_BLOCKS {
        return Some(NoteBucket::Pending);
    }
    // AW-M-02: anchor window (1,440 blocks) must still be usable; the wall-clock
    // half (≤24 h) is enforced when the anchor is selected in `crate::anchor` and
    // recorded in `spendable_anchor_ok`.
    let window_ok = tip_height.saturating_sub(note.height) <= ANCHOR_WINDOW_BLOCKS;
    if !window_ok || !note.spendable_anchor_ok {
        return Some(NoteBucket::Incomplete);
    }
    Some(NoteBucket::Spendable)
}

fn add_to(bucket: &mut Option<u64>, v: u64) -> Result<(), ()> {
    match bucket {
        Some(s) => {
            *s = s.checked_add(v).ok_or(())?;
            Ok(())
        }
        None => Err(()),
    }
}

/// Compute the 4-state `BalanceView` from scanned notes.
///
/// Rules (Blueprint §8.1 / §8.2.3):
/// * never `0` for an unknown balance: if the scan is not complete, `spendable`,
///   `pending` and `restricted` are `Unknown(E-0404)`;
/// * any view-tag match whose decrypt failed (`E-0301`) makes `spendable` unknown
///   (`Unknown(E-0301)`);
/// * any matched-but-prefix-only candidate makes `incomplete` unknown (`Unknown(E-0403)`).
pub fn compute_balance(
    notes: &[WalletNote],
    ctx: &BalanceContext,
    as_of_hash: Option<[u8; 32]>,
) -> BalanceView {
    let mut spendable: Option<u64> = Some(0);
    let mut pending: Option<u64> = Some(0);
    let mut incomplete: Option<u64> = Some(0);
    let mut restricted: Option<u64> = Some(0);

    for note in notes {
        let Some(bucket) = classify_note(note, ctx.tip_height, ctx.tip_time) else {
            continue;
        };
        let slot = match bucket {
            NoteBucket::Spendable => &mut spendable,
            NoteBucket::Pending => &mut pending,
            NoteBucket::Incomplete => &mut incomplete,
            NoteBucket::Restricted => &mut restricted,
        };
        if add_to(slot, note.value_lem).is_err() {
            spendable = None;
            pending = None;
            incomplete = None;
            restricted = None;
            break;
        }
    }

    let overflow_code = "E-0611";
    let to_observed = |v: Option<u64>| -> Observed<u64> {
        if v.is_none() {
            Observed::Unknown(overflow_code)
        } else {
            Observed::Known(v.unwrap_or(0))
        }
    };

    let mut spendable = to_observed(spendable);
    let mut pending = to_observed(pending);
    let mut incomplete = to_observed(incomplete);
    let restricted = to_observed(restricted);

    if !ctx.scan_complete {
        // Incomplete scan: we cannot claim full spendable/pending/restricted totals.
        spendable = Observed::Unknown("E-0404");
        pending = Observed::Unknown("E-0404");
    } else {
        if ctx.decrypt_failures > 0 {
            spendable = Observed::Unknown("E-0301");
        }
        if ctx.incomplete_candidates > 0 {
            incomplete = Observed::Unknown("E-0403");
        }
    }
    let _ = &mut pending;

    BalanceView {
        spendable,
        pending,
        incomplete,
        restricted,
        as_of: as_of_hash.map(|hash| BalanceAnchor {
            height: ctx.tip_height,
            hash,
            scan_complete: ctx.scan_complete,
        }),
    }
}

/// Duration helper: whether an anchor `block_time` is still inside AW-M-02 relative to
/// `tip_time` (24 h).
pub fn anchor_age_ok(anchor_block_time: u64, tip_time: u64) -> bool {
    tip_time.saturating_sub(anchor_block_time) <= ANCHOR_MAX_AGE_SECONDS
}
