//! Canonical binary **`LECW2`** v2 witness parser/encoder (K = 2) and secret wiping
//! (blueprint §2.4).
//!
//! ```text
//! "LECW2"(5) | ver u8=1 | kind u8=2 | reserved u16=0
//!   | fee_lem u64 LE | unshield_amount_lem u64 LE | deadline_height u64 LE
//!   | recipient_pkh_32[32]                        // account_id[20] ‖ 0^12 ; 0^32 for z->z
//!   | K × ActionWitnessV2                          // K = 2; 1,301 B each
//! Header = 65 B; total = 65 + 2 × 1,301 = 2,667 B.
//!
//! ActionWitnessV2 (1,301 B):
//!   flags u8   bit0 = is_dummy, bit1 = is_static, bits 2..7 = 0
//!   anchor[32]
//!   value_in u64 LE | value_out u64 LE
//!   rcm_in[32] | owner_pk_in[32] | nk[32] | rho[32]
//!   merkle_path[32][32] | merkle_index u32 LE
//!   rcm_out[32] | owner_pk_out[32]
//!   d[32]                                        // canonical Fr; 0 when is_static or dummy
//! ```
//!
//! Canonical rules enforced by [`parse_lecw2_k2`]:
//! * exact length 2,667 B, magic, `ver == 1`, `kind == 2`, `reserved == 0`, flags bits 2..7 zero;
//! * every 32-byte word is a canonical `Fr < q`; u64 fields little-endian;
//! * testnet `fee_lem == 0` (`FEE_NONZERO`);
//! * `unshield_amount_lem > 0` ⇒ `recipient_pkh_32[20..32] == 0^12` and `[0..20] ≠ 0^20`;
//!   `unshield_amount_lem == 0` ⇒ `recipient_pkh_32 == 0^32`;
//! * **dummy** (`bit0=1`): `value_in=0, rcm_in=0, owner_pk_in=0, nk=0, rho=0, path=0,
//!   index=0, is_static=0, d=0`; `value_out` allowed `0` or `> 0`;
//! * **static spend** (`bit0=0, bit1=1`): `value_in > 0`, `nk ≠ 0`, `d = 0`;
//! * **diversified spend** (`bit0=0, bit1=0`): `value_in > 0`, `nk ≠ 0`, `d ≠ 0`;
//! * `Σ (value_in − value_out) == unshield_amount_lem` (`VALUE_BALANCE`) — the
//!   action_kind is derived (`amount > 0 ? 0x01 : 0x00`), never carried.

use crate::fr_to_le_bytes;
use crate::merkle::MERKLE_DEPTH;
use crate::prover::parse_public_input;
use crate::v2::circuit::ActionWitnessV2;
use ark_ff::Zero;
use ark_ff::PrimeField;
use std::fmt;

/// Magic bytes of the canonical v2 witness encoding.
pub const LECW2_MAGIC: &[u8; 5] = b"LECW2";
/// Witness format version.
pub const LECW2_VERSION: u8 = 1;
/// Bundle kind bound into the witness (K = 2 actions).
pub const LECW2_KIND_K2: u8 = 2;
/// Fixed header size: magic(5) + ver(1) + kind(1) + reserved(2) + fee(8) + amount(8)
/// + deadline(8) + recipient_pkh_32(32) = 65.
pub const LECW2_HEADER_BYTES: usize = 65;
/// Fixed size of one `ActionWitnessV2`: `1 + 32 + 8 + 8 + 32*4 + 32*32 + 4 + 32 + 32 + 32 = 1,301`.
pub const LECW2_ACTION_BYTES: usize = 1 + 32 + 8 + 8 + 32 * 4 + 32 * MERKLE_DEPTH + 4 + 32 + 32 + 32;
/// Exact byte length of a K = 2 v2 witness: `65 + 2 × 1,301 = 2,667`.
pub const LECW2_K2_BYTES: usize = LECW2_HEADER_BYTES + 2 * LECW2_ACTION_BYTES;

const _: () = assert!(LECW2_ACTION_BYTES == 1_301);
const _: () = assert!(LECW2_K2_BYTES == 2_667);

/// Fail-closed `LECW2` witness error (`kind` is the stable machine tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lecw2Error {
    /// Stable kind (`WITNESS_INVALID`, `VALUE_BALANCE`, `FEE_NONZERO`).
    pub kind: &'static str,
    /// Human-readable detail (never secret witness material).
    pub detail: String,
}

impl Lecw2Error {
    /// Build an error from a kind and detail.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Lecw2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Lecw2Error {}

fn invalid(detail: impl Into<String>) -> Lecw2Error {
    Lecw2Error::new("WITNESS_INVALID", detail)
}

/// Parsed K = 2 v2 witness: header exit fields + the two circuit action witnesses.
#[derive(Clone, Debug)]
pub struct ParsedWitnessV2 {
    /// Public fee in lemoni (testnet: must be 0).
    pub fee_lem: u64,
    /// Gross unshield amount in lemoni (`0` for z→z).
    pub unshield_amount_lem: u64,
    /// Absolute deadline height (`0` = no deadline).
    pub deadline_height: u64,
    /// `account_id[20] ‖ 0^12` (0^32 for z→z).
    pub recipient_pkh_32: [u8; 32],
    /// The two v2 action witnesses (index 0, 1).
    pub actions: [ActionWitnessV2; 2],
}

impl ParsedWitnessV2 {
    /// Derived `action_kind` (`0x01` unshield / `0x00` shielded transfer).
    pub fn action_kind(&self) -> u8 {
        if self.unshield_amount_lem > 0 {
            crate::v2::prover::ACTION_KIND_UNSHIELD
        } else {
            crate::v2::prover::ACTION_KIND_SHIELDED_TRANSFER
        }
    }

    /// Overwrite every private witness field with zeros (best-effort zeroize).
    pub fn wipe(&mut self) {
        for action in self.actions.iter_mut() {
            wipe_action_witness_v2(action);
        }
        wipe_bytes(&mut self.recipient_pkh_32);
        self.fee_lem = 0;
        self.unshield_amount_lem = 0;
        self.deadline_height = 0;
    }
}

/// Volatile-zero a byte slice.
pub fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: valid exclusive reference for the duration of the write.
        unsafe { core::ptr::write_volatile(b as *mut u8, 0u8) };
    }
}

/// Overwrite one `Fr` with zeros using volatile writes.
pub fn wipe_fr_v2(value: &mut ark_bn254::Fr) {
    // SAFETY: `Fr` is a plain fixed-size limb array; all-zero limbs are the canonical 0.
    unsafe {
        let ptr = (value as *mut ark_bn254::Fr).cast::<u8>();
        for i in 0..core::mem::size_of::<ark_bn254::Fr>() {
            core::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
}

/// Wipe the private fields of one v2 action witness (claimed public inputs are kept —
/// they are public anyway).
pub fn wipe_action_witness_v2(action: &mut ActionWitnessV2) {
    wipe_fr_v2(&mut action.value_in);
    wipe_fr_v2(&mut action.value_out);
    wipe_fr_v2(&mut action.rcm_in);
    wipe_fr_v2(&mut action.owner_pk_in);
    wipe_fr_v2(&mut action.rho);
    wipe_fr_v2(&mut action.nk);
    wipe_fr_v2(&mut action.d);
    for node in action.merkle_path.iter_mut() {
        wipe_fr_v2(node);
    }
    wipe_fr_v2(&mut action.rcm_out);
    wipe_fr_v2(&mut action.owner_pk_out);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize, label: &str) -> Result<&'a [u8], Lecw2Error> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid(format!("{label}: length overflow")))?;
        if end > self.bytes.len() {
            return Err(invalid(format!(
                "{label}: truncated witness at byte {}",
                self.pos
            )));
        }
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self, label: &str) -> Result<u8, Lecw2Error> {
        Ok(self.take(1, label)?[0])
    }

    fn u16(&mut self, label: &str) -> Result<u16, Lecw2Error> {
        let b = self.take(2, label)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, label: &str) -> Result<u32, Lecw2Error> {
        let b = self.take(4, label)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, label: &str) -> Result<u64, Lecw2Error> {
        let b = self.take(8, label)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    fn fr(&mut self, label: &str) -> Result<ark_bn254::Fr, Lecw2Error> {
        let b = self.take(32, label)?;
        parse_public_input(b).ok_or_else(|| {
            invalid(format!(
                "{label}: not a canonical BN254 Fr element (< q required)"
            ))
        })
    }
}

fn parse_action_v2(r: &mut Reader<'_>, index: usize) -> Result<ActionWitnessV2, Lecw2Error> {
    let at = |field: &str| format!("action[{index}].{field}");
    let flags = r.u8(&at("flags"))?;
    if flags & !0x03 != 0 {
        return Err(invalid(format!(
            "{}: reserved flag bits 2..7 must be 0, got 0x{flags:02x}",
            at("flags")
        )));
    }
    let is_dummy = flags & 0x01 != 0;
    let is_static = flags & 0x02 != 0;
    let anchor = r.fr(&at("anchor"))?;
    let value_in = r.u64(&at("value_in"))?;
    let value_out = r.u64(&at("value_out"))?;
    let rcm_in = r.fr(&at("rcm_in"))?;
    let owner_pk_in = r.fr(&at("owner_pk_in"))?;
    let nk = r.fr(&at("nk"))?;
    let rho = r.fr(&at("rho"))?;
    let mut merkle_path = [ark_bn254::Fr::zero(); MERKLE_DEPTH];
    for (level, slot) in merkle_path.iter_mut().enumerate() {
        *slot = r.fr(&at(&format!("merkle_path[{level}]")))?;
    }
    let merkle_index = r.u32(&at("merkle_index"))?;
    let rcm_out = r.fr(&at("rcm_out"))?;
    let owner_pk_out = r.fr(&at("owner_pk_out"))?;
    let d = r.fr(&at("d"))?;

    if is_dummy {
        let path_zero = merkle_path.iter().all(|node| node.is_zero());
        if value_in != 0
            || !rcm_in.is_zero()
            || !owner_pk_in.is_zero()
            || !nk.is_zero()
            || !rho.is_zero()
            || !path_zero
            || merkle_index != 0
            || is_static
            || !d.is_zero()
        {
            return Err(invalid(format!(
                "action[{index}]: dummy action must zero value_in, rcm_in, owner_pk_in, nk, rho, merkle_path, merkle_index, is_static and d"
            )));
        }
        Ok(ActionWitnessV2::dummy(anchor, value_out, rcm_out, owner_pk_out))
    } else {
        if value_in == 0 {
            return Err(invalid(format!(
                "action[{index}]: non-dummy action requires value_in > 0"
            )));
        }
        if nk.is_zero() {
            return Err(invalid(format!("action[{index}]: nk must be non-zero")));
        }
        if is_static && !d.is_zero() {
            return Err(invalid(format!(
                "action[{index}]: static spend requires d = 0"
            )));
        }
        if !is_static && d.is_zero() {
            return Err(invalid(format!(
                "action[{index}]: diversified spend requires d != 0"
            )));
        }
        let mut w = ActionWitnessV2::spend_static(
            anchor,
            value_in,
            rcm_in,
            owner_pk_in,
            nk,
            rho,
            merkle_path,
            merkle_index,
            value_out,
            rcm_out,
            owner_pk_out,
        );
        w.is_static = is_static;
        w.d = d;
        Ok(w)
    }
}

/// Parse and validate a canonical K = 2 `LECW2` witness (2,667 B).
///
/// The input slice is only read; callers that own a copy of the bytes should zeroize
/// it after this returns (the wasm export does).
pub fn parse_lecw2_k2(bytes: &[u8]) -> Result<ParsedWitnessV2, Lecw2Error> {
    if bytes.len() != LECW2_K2_BYTES {
        return Err(invalid(format!(
            "LECW2 K=2 witness must be exactly {LECW2_K2_BYTES} B, got {} B",
            bytes.len()
        )));
    }
    if &bytes[0..5] != LECW2_MAGIC {
        return Err(invalid("invalid LECW2 magic (expected \"LECW2\")"));
    }
    let mut r = Reader::new(bytes);
    let _magic = r.take(5, "magic")?;
    let version = r.u8("version")?;
    if version != LECW2_VERSION {
        return Err(invalid(format!(
            "LECW2 version {version} != supported {LECW2_VERSION}"
        )));
    }
    let kind = r.u8("kind")?;
    if kind != LECW2_KIND_K2 {
        return Err(invalid(format!(
            "LECW2 kind {kind} != K=2 ({LECW2_KIND_K2}); only K=2 is supported"
        )));
    }
    let reserved = r.u16("reserved")?;
    if reserved != 0 {
        return Err(invalid(format!(
            "LECW2 reserved u16 must be 0, got {reserved}"
        )));
    }
    let fee_lem = r.u64("fee_lem")?;
    let unshield_amount_lem = r.u64("unshield_amount_lem")?;
    let deadline_height = r.u64("deadline_height")?;
    let mut recipient_pkh_32 = [0u8; 32];
    recipient_pkh_32.copy_from_slice(r.take(32, "recipient_pkh_32")?);

    let a0 = parse_action_v2(&mut r, 0)?;
    let a1 = parse_action_v2(&mut r, 1)?;
    debug_assert_eq!(r.pos, bytes.len());

    if fee_lem != 0 {
        return Err(Lecw2Error::new(
            "FEE_NONZERO",
            format!("testnet LECW2 fee_lem must be 0, got {fee_lem}"),
        ));
    }
    if unshield_amount_lem > 0 {
        if recipient_pkh_32[20..32].iter().any(|&b| b != 0) {
            return Err(invalid("recipient_pkh_32[20..32] must be 0^12 for an exit"));
        }
        if recipient_pkh_32[..20].iter().all(|&b| b == 0) {
            return Err(invalid("recipient_pkh_32[0..20] must be non-zero for an exit"));
        }
    } else if recipient_pkh_32.iter().any(|&b| b != 0) {
        return Err(invalid(
            "z→z witness (unshield_amount_lem == 0) requires recipient_pkh_32 = 0^32",
        ));
    }

    // Σ (value_in − value_out) == unshield_amount_lem (integer signed sum).
    let to_u64 = |v: &ark_bn254::Fr| -> u64 { v.into_bigint().0[0] };
    let sum: i128 = (to_u64(&a0.value_in) as i128 - to_u64(&a0.value_out) as i128)
        + (to_u64(&a1.value_in) as i128 - to_u64(&a1.value_out) as i128);
    if sum != unshield_amount_lem as i128 {
        return Err(Lecw2Error::new(
            "VALUE_BALANCE",
            format!("Σ (value_in − value_out) = {sum} != unshield_amount_lem {unshield_amount_lem}"),
        ));
    }

    Ok(ParsedWitnessV2 {
        fee_lem,
        unshield_amount_lem,
        deadline_height,
        recipient_pkh_32,
        actions: [a0, a1],
    })
}

fn push_fr(out: &mut Vec<u8>, value: &ark_bn254::Fr) {
    out.extend_from_slice(&fr_to_le_bytes(value));
}

fn push_fr_as_u64(out: &mut Vec<u8>, value: &ark_bn254::Fr) {
    let bytes = fr_to_le_bytes(value);
    debug_assert!(
        bytes[8..].iter().all(|b| *b == 0),
        "value field does not fit in u64"
    );
    out.extend_from_slice(&bytes[..8]);
}

/// Serialize a K = 2 v2 witness into the canonical `LECW2` layout (2,667 B) — the
/// exact inverse of [`parse_lecw2_k2`]. Test/fixture helper: assumes value fields fit
/// in `u64` and dummies already carry zeroed unused fields.
pub fn encode_lecw2_k2(
    fee_lem: u64,
    unshield_amount_lem: u64,
    deadline_height: u64,
    recipient_pkh_32: &[u8; 32],
    actions: &[ActionWitnessV2; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LECW2_K2_BYTES);
    out.extend_from_slice(LECW2_MAGIC);
    out.push(LECW2_VERSION);
    out.push(LECW2_KIND_K2);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&fee_lem.to_le_bytes());
    out.extend_from_slice(&unshield_amount_lem.to_le_bytes());
    out.extend_from_slice(&deadline_height.to_le_bytes());
    out.extend_from_slice(recipient_pkh_32);
    for action in actions {
        let mut flags = 0u8;
        if action.is_dummy {
            flags |= 0x01;
        }
        if !action.is_dummy && action.is_static {
            flags |= 0x02;
        }
        out.push(flags);
        push_fr(&mut out, &action.anchor);
        push_fr_as_u64(&mut out, &action.value_in);
        push_fr_as_u64(&mut out, &action.value_out);
        push_fr(&mut out, &action.rcm_in);
        push_fr(&mut out, &action.owner_pk_in);
        push_fr(&mut out, &action.nk);
        push_fr(&mut out, &action.rho);
        for node in action.merkle_path.iter() {
            push_fr(&mut out, node);
        }
        out.extend_from_slice(&action.merkle_index.to_le_bytes());
        push_fr(&mut out, &action.rcm_out);
        push_fr(&mut out, &action.owner_pk_out);
        push_fr(&mut out, &action.d);
    }
    debug_assert_eq!(out.len(), LECW2_K2_BYTES);
    out
}
