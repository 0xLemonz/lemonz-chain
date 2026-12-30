//! Address handling: actionable errors for `zu...` vs `tu...` / wrong network / pool
//! crossing (Bob #313), **Address Poisoning** detection (Jack #311) and the permanent
//! viewing-key export warning (Jack #311).

use crate::error::WalletError;
use core::fmt;
use lec_primitives::address::{Address, AddressError, TransparentAddress, UnifiedAddress};
use lec_primitives::constants::Network;

/// Destination kind for a send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Shielded unified address (`zu...`) — memo allowed, privacy default.
    Shielded(UnifiedAddress),
    /// Transparent address (`tu...`) — no memo (`E-0103`), links on-chain history.
    Transparent(TransparentAddress),
}

impl Destination {
    pub fn is_shielded(&self) -> bool {
        matches!(self, Destination::Shielded(_))
    }

    pub fn is_transparent(&self) -> bool {
        matches!(self, Destination::Transparent(_))
    }

    /// Raw kind label for UI badges.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Destination::Shielded(_) => "shielded-zu",
            Destination::Transparent(_) => "transparent-tu",
        }
    }
}

/// Human HRP split (`hrp1payload`). Returns `(hrp, hrp_offset_to_payload)`.
fn split_hrp(s: &str) -> Option<(&str, usize)> {
    let sep = s.rfind('1')?;
    if sep == 0 || sep + 7 > s.len() {
        return None;
    }
    let hrp = &s[..sep];
    if !hrp.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    Some((hrp, sep + 1))
}

fn is_transparent_hrp(hrp: &str) -> bool {
    matches!(hrp, "tu" | "tut" | "tud" | "tur")
}

fn is_shielded_hrp(hrp: &str) -> bool {
    matches!(hrp, "zu" | "zut" | "zud" | "zur")
}

/// Validate a send destination and return a clear, actionable error distinguishing
/// transparent `tu...`, shielded `zu...`, wrong network and checksum failures.
pub fn validate_destination(s: &str, network: Network) -> Result<Destination, WalletError> {
    if s.is_empty() {
        return Err(WalletError::InvalidAddress("address is empty"));
    }
    if s.len() > 4_096 {
        return Err(WalletError::InvalidAddress(
            "address is longer than 4,096 chars",
        ));
    }
    if !s.is_ascii() {
        return Err(WalletError::InvalidAddress(
            "address contains non-ASCII characters — copy it again as plain text",
        ));
    }
    if s.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(WalletError::InvalidAddress(
            "address contains whitespace — remove spaces/newlines and retry",
        ));
    }
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(WalletError::InvalidAddress(
            "bech32m addresses must be lowercase — do not mix upper and lower case",
        ));
    }
    let Some((hrp, _payload_off)) = split_hrp(s) else {
        return Err(WalletError::InvalidAddress(
            "not a Lemonz address (missing the bech32m '1' separator)",
        ));
    };
    if is_transparent_hrp(hrp) {
        // Wrong network transparent address is reported as network mismatch, not kind.
        if hrp != network.tu_hrp() {
            return Err(WalletError::InvalidAddress(
                "transparent address belongs to a different network (e.g. tut… on mainnet) — switch network or paste the matching tu… address",
            ));
        }
        return match TransparentAddress::parse(s, network) {
            Ok(t) => Ok(Destination::Transparent(t)),
            Err(AddressError::InvalidChecksum) => Err(WalletError::InvalidAddress(
                "transparent tu… address checksum failed — a character was likely mistyped",
            )),
            Err(AddressError::WrongNetwork) => Err(WalletError::InvalidAddress(
                "transparent address belongs to a different network — use the tu… address of this network",
            )),
            Err(_) => Err(WalletError::InvalidAddress(
                "transparent tu… address is malformed (bad payload) — recopy it from the sender",
            )),
        };
    }
    if is_shielded_hrp(hrp) {
        if hrp != network.zu_hrp() {
            return Err(WalletError::InvalidAddress(
                "shielded address belongs to a different network (e.g. zut… on mainnet) — switch network or paste the matching zu… address",
            ));
        }
        return match UnifiedAddress::parse(s, network) {
            Ok(u) => Ok(Destination::Shielded(u)),
            Err(AddressError::InvalidChecksum) => Err(WalletError::InvalidAddress(
                "shielded zu… address checksum failed — a character was likely mistyped",
            )),
            Err(AddressError::WrongNetwork) => Err(WalletError::InvalidAddress(
                "shielded address belongs to a different network — use the zu… address of this network",
            )),
            Err(AddressError::InvalidReceivers(why)) => Err(WalletError::InvalidAddress(
                if why.contains("receiver") {
                    "shielded zu… address is incomplete — it needs Orchard + PQ receivers; recopy the full address"
                } else {
                    "shielded zu… address is malformed — recopy the full address"
                },
            )),
            Err(_) => Err(WalletError::InvalidAddress(
                "shielded zu… address is malformed — recopy the full address",
            )),
        };
    }
    if is_transparent_hrp(hrp) || matches!(hrp, "bc" | "tb" | "bc1" | "bitcoincash") {
        return Err(WalletError::InvalidAddress(
            "this is not a Lemonz address — Lemonz uses zu… (shielded) or tu… (transparent)",
        ));
    }
    Err(WalletError::InvalidAddress(
        "unknown address prefix — Lemonz addresses start with zu… (shielded) or tu… (transparent)",
    ))
}

/// Destination validation for shielded-only flows (e.g. DEX intents / payouts):
/// a transparent `tu…` address is rejected with an actionable pool-crossing message.
pub fn validate_shielded_destination(
    s: &str,
    network: Network,
) -> Result<UnifiedAddress, WalletError> {
    match validate_destination(s, network) {
        Ok(Destination::Shielded(u)) => Ok(u),
        Ok(Destination::Transparent(_)) => Err(WalletError::InvalidAddress(
            "a transparent tu… address cannot be used here — paste the recipient's shielded zu… address",
        )),
        Err(e) => Err(e),
    }
}

/// Destination-to-destination pool crossing classification (for the Privacy Sheet
/// `PI-POOL-CROSS` notice and send review).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolCrossing {
    /// Shielded input → shielded output (default, no crossing).
    ShieldedToShielded,
    /// Transparent input → shielded output (a shield event).
    TransparentToShielded,
    /// Shielded input → transparent output (an unshield event).
    ShieldedToTransparent,
    /// Transparent → transparent.
    TransparentToTransparent,
}

impl PoolCrossing {
    pub fn classify(input_is_shielded: bool, dest: &Destination) -> Self {
        match (input_is_shielded, dest.is_shielded()) {
            (true, true) => PoolCrossing::ShieldedToShielded,
            (false, true) => PoolCrossing::TransparentToShielded,
            (true, false) => PoolCrossing::ShieldedToTransparent,
            (false, false) => PoolCrossing::TransparentToTransparent,
        }
    }

    /// True when a transaction crosses the transparent/shielded boundary.
    pub fn crosses_pools(self) -> bool {
        !matches!(
            self,
            PoolCrossing::ShieldedToShielded | PoolCrossing::TransparentToTransparent
        )
    }
}

/// The permanent warning shown before exporting `FVK`, `IVK` or a ZIP-311 disclosure
/// (Jack #311): viewing access cannot be revoked once disclosed.
pub const VIEWING_KEY_EXPORT_WARNING: &str = "Viewing access cannot be revoked. Anyone holding this viewing key or disclosure can see every past and future incoming amount, counterparty and memo linked to the account. Export only to someone you trust, and never paste it into a website or URL.";

/// One aligned character comparison cell for the red-diff UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiffChar {
    /// Character shown on the candidate (new) address column.
    pub candidate: Option<char>,
    /// Character shown on the previous (history) address column.
    pub previous: Option<char>,
    /// `true` → the two columns differ at this position (render in red).
    pub differs: bool,
}

/// Address Poisoning finding: a new destination that mimics a previously used address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressPoisoning {
    /// Previous address that the candidate mimics.
    pub previous: String,
    /// Candidate address that shares the prefix/suffix.
    pub candidate: String,
    /// Number of shared leading characters after the bech32m separator.
    pub shared_prefix: usize,
    /// Number of shared trailing characters.
    pub shared_suffix: usize,
    /// Total payload length (after separator).
    pub payload_len: usize,
    /// Aligned per-character comparison (side-by-side diff; mismatches are red).
    pub diff: Vec<DiffChar>,
    /// Short human explanation (`fa`/`en` keys are mapped in the UI).
    pub reason: &'static str,
}

impl AddressPoisoning {
    /// Build the side-by-side red diff rows (candidate vs previous).
    pub fn side_by_side(&self) -> Vec<DiffChar> {
        self.diff.clone()
    }

    /// Characters in the candidate that differ from the previous address.
    pub fn differing_positions(&self) -> Vec<usize> {
        self.diff
            .iter()
            .enumerate()
            .filter_map(|(i, d)| if d.differs { Some(i) } else { None })
            .collect()
    }
}

/// Split an address into `(prefix_before_payload, payload)`.
fn payload_of(s: &str) -> (&str, &str) {
    match s.rfind('1') {
        Some(i) if i < s.len() => (&s[..=i], &s[i + 1..]),
        _ => ("", s),
    }
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

fn common_suffix(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// Check whether `candidate` is an address-poisoning lookalike of any address in
/// `history` (previously used destinations). Returns the best match, if any.
///
/// Note that every `zu` address of the same network shares a short constant payload
/// header (version / network / TLV tag) and every sibling address of one account
/// shares the PQ-receiver suffix, so the thresholds look for a **vanity prefix**:
/// * at least 10 leading **and** 6 trailing payload characters, or
/// * at least 14 leading payload characters,
///
/// while not being identical to the historical address. The finding carries the full
/// side-by-side red diff so the user sees every differing character.
pub fn check_address_poisoning(candidate: &str, history: &[String]) -> Option<AddressPoisoning> {
    let (cand_hdr, cand_pay) = payload_of(candidate);
    let mut best: Option<AddressPoisoning> = None;
    for prev in history {
        if prev == candidate {
            continue;
        }
        let (prev_hdr, prev_pay) = payload_of(prev);
        if cand_hdr != prev_hdr {
            continue;
        }
        let cp = common_prefix(cand_pay.as_bytes(), prev_pay.as_bytes());
        let cs = common_suffix(cand_pay.as_bytes(), prev_pay.as_bytes());
        // Do not let prefix and suffix overlap on very short payloads.
        let min_len = cand_pay.len().min(prev_pay.len());
        if cp + cs > min_len {
            continue;
        }
        let flagged = (cp >= 10 && cs >= 6) || cp >= 14;
        if !flagged {
            continue;
        }
        let reason = if cp >= 10 && cs >= 6 {
            "shares both prefix and suffix with a previously used address"
        } else {
            "shares a long prefix with a previously used address"
        };
        let diff = build_diff(candidate, prev);
        let candidate_finding = AddressPoisoning {
            previous: prev.clone(),
            candidate: candidate.to_string(),
            shared_prefix: cp,
            shared_suffix: cs,
            payload_len: min_len,
            diff,
            reason,
        };
        // Prefer the strongest match (largest prefix+suffix).
        let replace = match &best {
            None => true,
            Some(b) => {
                candidate_finding.shared_prefix + candidate_finding.shared_suffix
                    > b.shared_prefix + b.shared_suffix
            }
        };
        if replace {
            best = Some(candidate_finding);
        }
    }
    best
}

fn build_diff(candidate: &str, previous: &str) -> Vec<DiffChar> {
    let c: Vec<char> = candidate.chars().collect();
    let p: Vec<char> = previous.chars().collect();
    let n = c.len().max(p.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let cc = c.get(i).copied();
        let pc = p.get(i).copied();
        out.push(DiffChar {
            candidate: cc,
            previous: pc,
            differs: cc != pc,
        });
    }
    out
}

/// Format a short middle-truncated display form (visual aid only — always verify the
/// full address before sending).
pub fn middle_truncated(addr: &str, head: usize, tail: usize) -> String {
    let chars: Vec<char> = addr.chars().collect();
    if chars.len() <= head + tail + 3 {
        return addr.to_string();
    }
    let h: String = chars[..head].iter().collect();
    let t: String = chars[chars.len() - tail..].iter().collect();
    format!("{h}…{t}")
}

/// Strict parse of any Lemonz address (for explorer/search etc.), returning the
/// partial-error text when invalid.
pub fn parse_any(s: &str, network: Network) -> Result<Address, WalletError> {
    match validate_destination(s, network) {
        Ok(Destination::Shielded(u)) => Ok(Address::Unified(u)),
        Ok(Destination::Transparent(t)) => Ok(Address::Transparent(t)),
        Err(e) => Err(e),
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Destination::Shielded(u) => write!(f, "zu(net={})", u.network_id),
            Destination::Transparent(t) => write!(f, "tu(net={})", t.network_id),
        }
    }
}
