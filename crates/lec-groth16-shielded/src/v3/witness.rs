//! Canonical binary **`LECW3` / `LECW3F` / `LEMW3`** witness codecs (blueprint §3.8,
//! Phase 14B).
//!
//! ## `LECW3` — v3 action witness (K = 2), 2,795 B
//!
//! ```text
//! "LECW3"(5) | ver u8=1 | kind u8=2 | reserved u16=0
//!   | fee_lem u64le | pool_out u64le | deadline_height u64le
//!   | asset_id[32]                  // 0^32 for TRANSFER; LE32(tag) for BURN
//!   | 2 × ActionWitnessV3           // 1,365 B each
//! Header = 65 B; total = 65 + 2×1,365 = 2,795 B.
//!
//! ActionWitnessV3 (1,365 B):
//!   flags u8      bit0 is_dummy · bit1 is_static · bit2 is_legacy · bits3..7 = 0
//!   anchor[32]
//!   asset_in[32]  canonical Fr (0 for dummy / legacy)
//!   value_in u64le | value_out u64le
//!   rcm_in[32] | owner_pk_in[32] | nk[32] | rho[32]
//!   merkle_path[32][32]            // level 0 = leaf level
//!   merkle_index u32le
//!   rcm_out[32] | owner_pk_out[32] | asset_out[32]
//!   d[32]                          // canonical Fr; 0 when static or dummy
//! ```
//!
//! `action_kind` is derived: `pool_out == 0` ⇒ **TRANSFER** (`0x00`, constant null
//! `ext_data_hash_v3`); `pool_out > 0` ⇒ **BURN** (`0x01`, `ext_data_hash_v3(0x01,
//! asset_id, pool_out, 0, deadline)`).
//!
//! ## `LECW3F` — fee-burn witness (`LECMA1 CREATE_ASSET`), 2,859 B
//!
//! The blueprint §3.8 `LECW3` header carries no create context, yet the 5 LEC
//! **FEE_BURN** (`0x02`) `ext_data_hash` is `feeExt(create_digest, asset_id,
//! icon_sha256)` (§3.7 / D-13). This additive extension keeps `LECW3` byte-identical
//! and adds a distinct magic:
//!
//! ```text
//! "LECW3F"(6) | ver u8=1 | kind u8=2 | reserved u8=0
//!   | fee_lem u64le | pool_out u64le | deadline_height u64le
//!   | create_digest[32] | created_asset_id[32] | icon_sha256[32]
//!   | 2 × ActionWitnessV3           // 1,365 B each
//! Header = 129 B; total = 129 + 2×1,365 = 2,859 B.
//! ```
//! Rules: `pool_out == FEE_BURN_LEM (500,000,000)`, wire asset id is fixed `0^32`
//! (the burned asset is native LEC), all action asset tags are 0, and
//! `ext_data_hash = feeExt(create_digest, created_asset_id, icon_sha256)` (D-13).
//!
//! ## `LEMW3` — `MintNoteCircuit` faucet voucher witness, 368 B
//!
//! ```text
//! "LEMW3"(5) | ver u8=1 | kind u8=2 | reserved u8=0
//!   | pool_in u64le | asset_id[32] | genesis_hash[32] | auth_digest[32]
//!   | nonce u64le | expiry_height u64le | faucet_pk[32] | voucher_sig[64]
//!   | out0 value u64le | out0 owner_pk[32] | out0 rcm[32]
//!   | out1 value u64le | out1 owner_pk[32] | out1 rcm[32]
//! ```
//! `auth_digest` = `voucher_digest_v3(genesis_hash, nonce, pool_in, expiry_height)`
//! for the standalone 388 B `LECM3` faucet mint (enforced by the prover).

use crate::fr_to_le_bytes;
use crate::merkle::MERKLE_DEPTH;
use crate::prover::parse_public_input;
use crate::v3::circuit::ActionWitnessV3;
use crate::v3::ext::{
    compute_ext_data_hash_v3, compute_fee_ext_hash_v3, ext_data_hash_burn_v3,
    ext_data_hash_transfer_v3, ACTION_KIND_BURN, ACTION_KIND_FEE_BURN,
    ACTION_KIND_TRANSFER, FEE_BURN_LEM,
};
use crate::v3::mint::MintOutputWitness;
use ark_bn254::Fr;
use ark_ff::{PrimeField, Zero};
use std::fmt;

/// Magic of the canonical K = 2 v3 action witness.
pub const LECW3_MAGIC: &[u8; 5] = b"LECW3";
/// Witness format version 1.
pub const LECW3_VERSION: u8 = 1;
/// Bundle kind byte (K = 2 canonical).
pub const LECW3_KIND_K2: u8 = 2;
/// Header size of `LECW3`: magic(5)+ver(1)+kind(1)+reserved(2)+fee(8)+pool_out(8)+
/// deadline(8)+asset_id(32) = 65.
pub const LECW3_HEADER_BYTES: usize = 65;
/// One v3 action witness: 1 + 32×10 + 1024 + 4 + 16 = 1,365 B.
pub const LECW3_ACTION_BYTES: usize = 1 + 32 * 10 + 32 * MERKLE_DEPTH + 4 + 16;
/// Exact K = 2 `LECW3` size: 65 + 2×1,365 = 2,795 B.
pub const LECW3_K2_BYTES: usize = LECW3_HEADER_BYTES + 2 * LECW3_ACTION_BYTES;

/// Magic of the fee-burn witness extension.
pub const LECW3F_MAGIC: &[u8; 6] = b"LECW3F";
/// Header size of `LECW3F`: 6+1+1+1+8+8+8+32+32+32 = 129.
pub const LECW3F_HEADER_BYTES: usize = 6 + 1 + 1 + 1 + 8 + 8 + 8 + 32 + 32 + 32;
/// Exact K = 2 `LECW3F` size: 129 + 2×1,365 = 2,859 B.
pub const LECW3F_K2_BYTES: usize = LECW3F_HEADER_BYTES + 2 * LECW3_ACTION_BYTES;

/// Magic of the mint witness.
pub const LEMW3_MAGIC: &[u8; 5] = b"LEMW3";
/// Version of the mint witness.
pub const LEMW3_VERSION: u8 = 1;
/// Kind byte (2 outputs).
pub const LEMW3_KIND_K2: u8 = 2;
/// Exact `LEMW3` size: 8 + 8 + 96 + 16 + 32 + 64 + 2×72 = 368 B.
pub const LEMW3_BYTES: usize = 8 + 8 + 32 * 3 + 8 + 8 + 32 + 64 + 2 * 72;

const _: () = assert!(LECW3_ACTION_BYTES == 1_365);
const _: () = assert!(LECW3_HEADER_BYTES == 65);
const _: () = assert!(LECW3_K2_BYTES == 2_795);
const _: () = assert!(LECW3F_HEADER_BYTES == 129);
const _: () = assert!(LECW3F_K2_BYTES == 2_859);
const _: () = assert!(LEMW3_BYTES == 368);

/// Fail-closed witness error (`kind` is the stable machine tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lecw3Error {
    /// Stable kind (`WITNESS_INVALID`, `VALUE_BALANCE`, `FEE_NONZERO`, …).
    pub kind: &'static str,
    /// Human-readable detail (never secret witness material).
    pub detail: String,
}

impl Lecw3Error {
    /// Build an error.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Lecw3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Lecw3Error {}

fn invalid(detail: impl Into<String>) -> Lecw3Error {
    Lecw3Error::new("WITNESS_INVALID", detail)
}

/// Parsed v3 action witness (K = 2) with the canonical `ext_data_hash_v3` computed.
#[derive(Clone, Debug)]
pub struct ParsedWitnessV3 {
    pub action_kind: u8,
    /// Public fee (testnet: `0`).
    pub fee_lem: u64,
    /// Public value leaving the pool (`0` for TRANSFER).
    pub pool_out: u64,
    /// Deadline height (`0` = none).
    pub deadline_height: u64,
    /// Canonical 32-byte asset id (`0^32` for TRANSFER / FEE_BURN).
    pub asset_id: [u8; 32],
    /// `boundary_asset_tag = le32ToFr(asset_id)` (`0` for TRANSFER / FEE_BURN).
    pub boundary_asset_tag: Fr,
    /// Private bundle witness `asset_common` (derived: boundary tag, or 0 for transfer).
    pub asset_common: Fr,
    /// Canonical `ext_data_hash_v3` bound by the proof.
    pub ext_data_hash: Fr,
    /// Fee-burn context `(create_digest, created_asset_id, icon_sha256)` (`Some`
    /// only for `LECW3F`).
    pub fee_context: Option<([u8; 32], [u8; 32], [u8; 32])>,
    /// The two circuit action witnesses.
    pub actions: [ActionWitnessV3; 2],
}

impl ParsedWitnessV3 {
    /// Overwrite every private witness field with volatile zeros.
    pub fn wipe(&mut self) {
        for action in self.actions.iter_mut() {
            wipe_action_witness_v3(action);
        }
        self.fee_context = None;
    }
}

/// Volatile-zero a byte slice.
pub fn wipe_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: valid exclusive reference for the duration of the write.
        unsafe { core::ptr::write_volatile(b as *mut u8, 0u8) };
    }
}

/// Overwrite one `Fr` with volatile zero stores.
pub fn wipe_fr_v3(value: &mut Fr) {
    // SAFETY: `Fr` is a plain fixed-size limb array; all-zero limbs are the canonical 0.
    unsafe {
        let ptr = (value as *mut Fr).cast::<u8>();
        for i in 0..core::mem::size_of::<Fr>() {
            core::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
}

/// Wipe the private fields of one v3 action witness (public inputs kept).
pub fn wipe_action_witness_v3(action: &mut ActionWitnessV3) {
    wipe_fr_v3(&mut action.asset_in);
    wipe_fr_v3(&mut action.value_in);
    wipe_fr_v3(&mut action.rcm_in);
    wipe_fr_v3(&mut action.owner_pk_in);
    wipe_fr_v3(&mut action.rho);
    wipe_fr_v3(&mut action.nk);
    wipe_fr_v3(&mut action.d);
    for node in action.merkle_path.iter_mut() {
        wipe_fr_v3(node);
    }
    wipe_fr_v3(&mut action.value_out);
    wipe_fr_v3(&mut action.rcm_out);
    wipe_fr_v3(&mut action.owner_pk_out);
    wipe_fr_v3(&mut action.asset_out);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize, label: &str) -> Result<&'a [u8], Lecw3Error> {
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

    fn u8(&mut self, label: &str) -> Result<u8, Lecw3Error> {
        Ok(self.take(1, label)?[0])
    }

    fn u16(&mut self, label: &str) -> Result<u16, Lecw3Error> {
        let b = self.take(2, label)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, label: &str) -> Result<u32, Lecw3Error> {
        let b = self.take(4, label)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, label: &str) -> Result<u64, Lecw3Error> {
        let b = self.take(8, label)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    fn word32(&mut self, label: &str) -> Result<[u8; 32], Lecw3Error> {
        let b = self.take(32, label)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn fr(&mut self, label: &str) -> Result<Fr, Lecw3Error> {
        let b = self.take(32, label)?;
        parse_public_input(b).ok_or_else(|| {
            invalid(format!(
                "{label}: not a canonical BN254 Fr element (< q required)"
            ))
        })
    }
}

fn parse_action_v3(r: &mut Reader<'_>, index: usize) -> Result<ActionWitnessV3, Lecw3Error> {
    let at = |field: &str| format!("action[{index}].{field}");
    let flags = r.u8(&at("flags"))?;
    if flags & !0x07 != 0 {
        return Err(invalid(format!(
            "{}: reserved flag bits 3..7 must be 0, got 0x{flags:02x}",
            at("flags")
        )));
    }
    let is_dummy = flags & 0x01 != 0;
    let is_static = flags & 0x02 != 0;
    let is_legacy = flags & 0x04 != 0;
    let anchor = r.fr(&at("anchor"))?;
    let asset_in = r.fr(&at("asset_in"))?;
    let value_in = r.u64(&at("value_in"))?;
    let value_out = r.u64(&at("value_out"))?;
    let rcm_in = r.fr(&at("rcm_in"))?;
    let owner_pk_in = r.fr(&at("owner_pk_in"))?;
    let nk = r.fr(&at("nk"))?;
    let rho = r.fr(&at("rho"))?;
    let mut merkle_path = [Fr::zero(); MERKLE_DEPTH];
    for (level, slot) in merkle_path.iter_mut().enumerate() {
        *slot = r.fr(&at(&format!("merkle_path[{level}]")))?;
    }
    let merkle_index = r.u32(&at("merkle_index"))?;
    let rcm_out = r.fr(&at("rcm_out"))?;
    let owner_pk_out = r.fr(&at("owner_pk_out"))?;
    let asset_out = r.fr(&at("asset_out"))?;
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
            || is_legacy
            || !d.is_zero()
            || !asset_in.is_zero()
        {
            return Err(invalid(format!(
                "action[{index}]: dummy action must zero value_in, rcm_in, owner_pk_in, nk, rho, merkle_path, merkle_index, is_static, is_legacy, d and asset_in"
            )));
        }
        let mut w = ActionWitnessV3::dummy(
            anchor,
            asset_out,
            value_out,
            rcm_out,
            owner_pk_out,
        );
        // Keep the exact claimed value (u64 -> Fr already exact).
        w.value_out = Fr::from(value_out);
        Ok(w)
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
        if is_legacy && !asset_in.is_zero() {
            return Err(invalid(format!(
                "action[{index}]: legacy spend requires asset_in = 0 (LEC only)"
            )));
        }
        Ok(ActionWitnessV3::from_raw_parts(
            anchor,
            false,
            is_static,
            is_legacy,
            asset_in,
            Fr::from(value_in),
            rcm_in,
            owner_pk_in,
            rho,
            nk,
            d,
            merkle_path,
            merkle_index,
            Fr::from(value_out),
            rcm_out,
            owner_pk_out,
            asset_out,
        ))
    }
}

fn validate_action_assets(
    actions: &[ActionWitnessV3; 2],
    asset_common: Fr,
) -> Result<(), Lecw3Error> {
    for (i, a) in actions.iter().enumerate() {
        if a.is_dummy {
            if !a.asset_in.is_zero() {
                return Err(invalid(format!(
                    "action[{i}]: dummy asset_in must be 0"
                )));
            }
            if a.asset_out != asset_common {
                return Err(Lecw3Error::new(
                    "ASSET_MISMATCH",
                    format!("action[{i}]: dummy asset_out != bundle asset_common"),
                ));
            }
        } else {
            if a.asset_in != asset_common {
                return Err(Lecw3Error::new(
                    "ASSET_MISMATCH",
                    format!("action[{i}]: asset_in != bundle asset_common"),
                ));
            }
            if a.asset_out != asset_common {
                return Err(Lecw3Error::new(
                    "ASSET_MISMATCH",
                    format!("action[{i}]: asset_out != bundle asset_common"),
                ));
            }
        }
    }
    Ok(())
}

/// Validate actions against a fixed `asset_common` (BURN / FEE_BURN), or — for a
/// TRANSFER where the asset is hidden from the wire — derive `asset_common` from the
/// actions themselves (`asset_in == asset_out` on every non-dummy action, all real
/// actions sharing one asset; dummy `asset_out` must equal that same asset).
fn validate_or_derive_asset_common(
    actions: &[ActionWitnessV3; 2],
    fixed_common: Option<Fr>,
) -> Result<Fr, Lecw3Error> {
    if let Some(common) = fixed_common {
        validate_action_assets(actions, common)?;
        return Ok(common);
    }
    // Non-dummy actions must carry asset_in == asset_out.
    let mut derived: Option<Fr> = None;
    for (i, a) in actions.iter().enumerate() {
        if !a.is_dummy {
            if a.asset_in != a.asset_out {
                return Err(Lecw3Error::new(
                    "ASSET_MISMATCH",
                    format!("action[{i}]: asset_in != asset_out"),
                ));
            }
            match derived {
                None => derived = Some(a.asset_in),
                Some(c) if c != a.asset_in => {
                    return Err(Lecw3Error::new(
                        "ASSET_MISMATCH",
                        format!("action[{i}]: mixed assets across bundle actions"),
                    ));
                }
                _ => {}
            }
        }
    }
    let common = derived.unwrap_or_else(|| actions[0].asset_out);
    validate_action_assets(actions, common)?;
    Ok(common)
}

fn check_value_sum(actions: &[ActionWitnessV3; 2], pool_out: u64) -> Result<(), Lecw3Error> {
    let to_u64 = |v: &Fr| -> u64 { v.into_bigint().0[0] };
    let sum: i128 = (to_u64(&actions[0].value_in) as i128
        - to_u64(&actions[0].value_out) as i128)
        + (to_u64(&actions[1].value_in) as i128 - to_u64(&actions[1].value_out) as i128);
    if sum != pool_out as i128 {
        return Err(Lecw3Error::new(
            "VALUE_BALANCE",
            format!("Σ (value_in − value_out) = {sum} != pool_out {pool_out}"),
        ));
    }
    Ok(())
}

/// Parse and validate a canonical K = 2 `LECW3` action witness (2,795 B).
///
/// Derives `action_kind` (TRANSFER / BURN) and the canonical `ext_data_hash_v3`.
pub fn parse_lecw3_k2(bytes: &[u8]) -> Result<ParsedWitnessV3, Lecw3Error> {
    if bytes.len() != LECW3_K2_BYTES {
        return Err(invalid(format!(
            "LECW3 K=2 witness must be exactly {LECW3_K2_BYTES} B, got {} B",
            bytes.len()
        )));
    }
    if &bytes[0..5] != LECW3_MAGIC {
        return Err(invalid("invalid LECW3 magic (expected \"LECW3\")"));
    }
    let mut r = Reader::new(bytes);
    let _magic = r.take(5, "magic")?;
    let version = r.u8("version")?;
    if version != LECW3_VERSION {
        return Err(invalid(format!(
            "LECW3 version {version} != supported {LECW3_VERSION}"
        )));
    }
    let kind = r.u8("kind")?;
    if kind != LECW3_KIND_K2 {
        return Err(invalid(format!(
            "LECW3 kind {kind} != K=2 ({LECW3_KIND_K2}); only K=2 is supported"
        )));
    }
    let reserved = r.u16("reserved")?;
    if reserved != 0 {
        return Err(invalid(format!("LECW3 reserved u16 must be 0, got {reserved}")));
    }
    let fee_lem = r.u64("fee_lem")?;
    let pool_out = r.u64("pool_out")?;
    let deadline_height = r.u64("deadline_height")?;
    let asset_id = r.word32("asset_id")?;
    let asset_tag = parse_public_input(&asset_id).ok_or_else(|| {
        invalid("asset_id: not a canonical BN254 Fr element (< q required)")
    })?;

    let a0 = parse_action_v3(&mut r, 0)?;
    let a1 = parse_action_v3(&mut r, 1)?;
    debug_assert_eq!(r.pos, bytes.len());
    let actions = [a0, a1];

    if fee_lem != 0 {
        return Err(Lecw3Error::new(
            "FEE_NONZERO",
            format!("testnet LECW3 fee_lem must be 0, got {fee_lem}"),
        ));
    }

    let (action_kind, boundary_asset_tag, asset_common, ext_data_hash) = if pool_out == 0 {
        if asset_tag != Fr::zero() {
            return Err(Lecw3Error::new(
                "ASSET_ID_INVALID",
                "TRANSFER witness (pool_out == 0) requires asset_id == 0^32",
            ));
        }
        if deadline_height != 0 {
            return Err(invalid(
                "TRANSFER witness (pool_out == 0) requires deadline_height == 0",
            ));
        }
        // Asset is hidden on the wire: derive the shared private asset from the actions.
        let common = validate_or_derive_asset_common(&actions, None)?;
        (
            ACTION_KIND_TRANSFER,
            Fr::zero(),
            common,
            ext_data_hash_transfer_v3(),
        )
    } else {
        let ext = ext_data_hash_burn_v3(&asset_id, pool_out, deadline_height);
        validate_action_assets(&actions, asset_tag)?;
        (ACTION_KIND_BURN, asset_tag, asset_tag, ext)
    };

    check_value_sum(&actions, pool_out)?;

    Ok(ParsedWitnessV3 {
        action_kind,
        fee_lem,
        pool_out,
        deadline_height,
        asset_id,
        boundary_asset_tag,
        asset_common,
        ext_data_hash,
        fee_context: None,
        actions,
    })
}

/// Parse and validate a canonical K = 2 `LECW3F` fee-burn witness (2,859 B).
pub fn parse_lecw3_fee_k2(bytes: &[u8]) -> Result<ParsedWitnessV3, Lecw3Error> {
    if bytes.len() != LECW3F_K2_BYTES {
        return Err(invalid(format!(
            "LECW3F K=2 witness must be exactly {LECW3F_K2_BYTES} B, got {} B",
            bytes.len()
        )));
    }
    if &bytes[0..6] != LECW3F_MAGIC {
        return Err(invalid("invalid LECW3F magic (expected \"LECW3F\")"));
    }
    let mut r = Reader::new(bytes);
    let _magic = r.take(6, "magic")?;
    let version = r.u8("version")?;
    if version != LECW3_VERSION {
        return Err(invalid(format!(
            "LECW3F version {version} != supported {LECW3_VERSION}"
        )));
    }
    let kind = r.u8("kind")?;
    if kind != LECW3_KIND_K2 {
        return Err(invalid(format!(
            "LECW3F kind {kind} != K=2 ({LECW3_KIND_K2})"
        )));
    }
    let reserved = r.u8("reserved")?;
    if reserved != 0 {
        return Err(invalid(format!(
            "LECW3F reserved byte must be 0, got {reserved}"
        )));
    }
    let fee_lem = r.u64("fee_lem")?;
    let pool_out = r.u64("pool_out")?;
    let deadline_height = r.u64("deadline_height")?;
    let create_digest = r.word32("create_digest")?;
    let created_asset_id = r.word32("created_asset_id")?;
    let icon_sha256 = r.word32("icon_sha256")?;
    if parse_public_input(&created_asset_id).is_none() {
        return Err(invalid(
            "created_asset_id: not a canonical BN254 Fr element (< q required)",
        ));
    }

    let a0 = parse_action_v3(&mut r, 0)?;
    let a1 = parse_action_v3(&mut r, 1)?;
    debug_assert_eq!(r.pos, bytes.len());
    let actions = [a0, a1];

    if fee_lem != 0 {
        return Err(Lecw3Error::new(
            "FEE_NONZERO",
            format!("testnet LECW3F fee_lem must be 0, got {fee_lem}"),
        ));
    }
    if pool_out != FEE_BURN_LEM {
        return Err(Lecw3Error::new(
            "VALUE_BALANCE",
            format!("FEE_BURN witness requires pool_out == {FEE_BURN_LEM}, got {pool_out}"),
        ));
    }
    if created_asset_id.iter().all(|&b| b == 0) {
        return Err(Lecw3Error::new(
            "ASSET_ID_INVALID",
            "created_asset_id must be non-zero (0 is reserved for native LEC)",
        ));
    }
    let asset_id = [0u8; 32];
    let ext_data_hash =
        compute_fee_ext_hash_v3(&create_digest, &created_asset_id, &icon_sha256);
    validate_action_assets(&actions, Fr::zero())?;
    check_value_sum(&actions, pool_out)?;

    Ok(ParsedWitnessV3 {
        action_kind: ACTION_KIND_FEE_BURN,
        fee_lem,
        pool_out,
        deadline_height,
        asset_id,
        boundary_asset_tag: Fr::zero(),
        asset_common: Fr::zero(),
        ext_data_hash,
        fee_context: Some((create_digest, created_asset_id, icon_sha256)),
        actions,
    })
}

/// Parse a v3 action witness, auto-detecting `LECW3` (2,795 B) vs `LECW3F` (2,859 B).
pub fn parse_lecw3_any(bytes: &[u8]) -> Result<ParsedWitnessV3, Lecw3Error> {
    if bytes.len() == LECW3F_K2_BYTES && bytes.starts_with(LECW3F_MAGIC) {
        parse_lecw3_fee_k2(bytes)
    } else {
        parse_lecw3_k2(bytes)
    }
}

fn push_fr(out: &mut Vec<u8>, value: &Fr) {
    out.extend_from_slice(&fr_to_le_bytes(value));
}

fn push_action_v3(out: &mut Vec<u8>, action: &ActionWitnessV3) {
    let mut flags = 0u8;
    if action.is_dummy {
        flags |= 0x01;
    }
    if !action.is_dummy && action.is_static {
        flags |= 0x02;
    }
    if !action.is_dummy && action.is_legacy {
        flags |= 0x04;
    }
    out.push(flags);
    push_fr(out, &action.anchor);
    push_fr(out, &action.asset_in);
    out.extend_from_slice(&value_as_u64(&action.value_in).to_le_bytes());
    out.extend_from_slice(&value_as_u64(&action.value_out).to_le_bytes());
    push_fr(out, &action.rcm_in);
    push_fr(out, &action.owner_pk_in);
    push_fr(out, &action.nk);
    push_fr(out, &action.rho);
    for node in action.merkle_path.iter() {
        push_fr(out, node);
    }
    out.extend_from_slice(&action.merkle_index.to_le_bytes());
    push_fr(out, &action.rcm_out);
    push_fr(out, &action.owner_pk_out);
    push_fr(out, &action.asset_out);
    push_fr(out, &action.d);
}

fn value_as_u64(value: &Fr) -> u64 {
    let bytes = fr_to_le_bytes(value);
    debug_assert!(bytes[8..].iter().all(|b| *b == 0), "value does not fit u64");
    u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))
}

/// Serialize a K = 2 `LECW3` witness (2,795 B) — exact inverse of [`parse_lecw3_k2`].
/// `fee_lem` is always 0 on the testnet; `pool_out == 0` encodes a TRANSFER, else BURN.
pub fn encode_lecw3_k2(
    pool_out: u64,
    deadline_height: u64,
    asset_id: &[u8; 32],
    actions: &[ActionWitnessV3; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LECW3_K2_BYTES);
    out.extend_from_slice(LECW3_MAGIC);
    out.push(LECW3_VERSION);
    out.push(LECW3_KIND_K2);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // fee_lem = 0
    out.extend_from_slice(&pool_out.to_le_bytes());
    out.extend_from_slice(&deadline_height.to_le_bytes());
    out.extend_from_slice(asset_id);
    for action in actions {
        push_action_v3(&mut out, action);
    }
    debug_assert_eq!(out.len(), LECW3_K2_BYTES);
    out
}

/// Serialize a K = 2 `LECW3F` fee-burn witness (2,859 B).
pub fn encode_lecw3_fee_k2(
    deadline_height: u64,
    create_digest: &[u8; 32],
    created_asset_id: &[u8; 32],
    icon_sha256: &[u8; 32],
    actions: &[ActionWitnessV3; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LECW3F_K2_BYTES);
    out.extend_from_slice(LECW3F_MAGIC);
    out.push(LECW3_VERSION);
    out.push(LECW3_KIND_K2);
    out.push(0u8); // reserved
    out.extend_from_slice(&0u64.to_le_bytes()); // fee_lem
    out.extend_from_slice(&FEE_BURN_LEM.to_le_bytes());
    out.extend_from_slice(&deadline_height.to_le_bytes());
    out.extend_from_slice(create_digest);
    out.extend_from_slice(created_asset_id);
    out.extend_from_slice(icon_sha256);
    for action in actions {
        push_action_v3(&mut out, action);
    }
    debug_assert_eq!(out.len(), LECW3F_K2_BYTES);
    out
}

/// Parsed `LEMW3` mint witness (368 B).
#[derive(Clone, Debug)]
pub struct ParsedMintWitness {
    /// Total minted amount (`u64 > 0`).
    pub pool_in: u64,
    /// Canonical 32-byte asset id (`0^32` = LEC).
    pub asset_id: [u8; 32],
    /// Canonical `asset_tag = le32ToFr(asset_id)`.
    pub asset_tag: Fr,
    /// Chain genesis hash bound into `ext_mint`.
    pub genesis_hash: [u8; 32],
    /// Authorization digest (`voucher_digest_v3` for the faucet).
    pub auth_digest: [u8; 32],
    /// Faucet voucher nonce (copied into `LECM3`).
    pub nonce: u64,
    /// Faucet voucher expiry height (copied into `LECM3`).
    pub expiry_height: u64,
    /// Faucet Ed25519 public key (copied into `LECM3`).
    pub faucet_pk: [u8; 32],
    /// Faucet Ed25519 signature over `SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\0" ‖ voucher_digest)`.
    pub voucher_sig: [u8; 64],
    /// The two minted output note witnesses.
    pub outputs: [MintOutputWitness; 2],
}

impl ParsedMintWitness {
    /// Wipe the secret output witnesses (owner keys, amounts, randomness).
    pub fn wipe(&mut self) {
        for out in self.outputs.iter_mut() {
            wipe_fr_v3(&mut out.value);
            wipe_fr_v3(&mut out.owner_pk);
            wipe_fr_v3(&mut out.rcm);
        }
        self.auth_digest = [0u8; 32];
    }
}

/// Parse a canonical `LEMW3` mint witness (368 B).
pub fn parse_lemw3(bytes: &[u8]) -> Result<ParsedMintWitness, Lecw3Error> {
    if bytes.len() != LEMW3_BYTES {
        return Err(invalid(format!(
            "LEMW3 witness must be exactly {LEMW3_BYTES} B, got {} B",
            bytes.len()
        )));
    }
    if &bytes[0..5] != LEMW3_MAGIC {
        return Err(invalid("invalid LEMW3 magic (expected \"LEMW3\")"));
    }
    let mut r = Reader::new(bytes);
    let _magic = r.take(5, "magic")?;
    let version = r.u8("version")?;
    if version != LEMW3_VERSION {
        return Err(invalid(format!(
            "LEMW3 version {version} != supported {LEMW3_VERSION}"
        )));
    }
    let kind = r.u8("kind")?;
    if kind != LEMW3_KIND_K2 {
        return Err(invalid(format!(
            "LEMW3 kind {kind} != {LEMW3_KIND_K2} (two outputs)"
        )));
    }
    let reserved = r.u8("reserved")?;
    if reserved != 0 {
        return Err(invalid(format!("LEMW3 reserved byte must be 0, got {reserved}")));
    }
    let pool_in = r.u64("pool_in")?;
    let asset_id = r.word32("asset_id")?;
    let asset_tag = parse_public_input(&asset_id).ok_or_else(|| {
        invalid("asset_id: not a canonical BN254 Fr element (< q required)")
    })?;
    let genesis_hash = r.word32("genesis_hash")?;
    let auth_digest = r.word32("auth_digest")?;
    let nonce = r.u64("nonce")?;
    let expiry_height = r.u64("expiry_height")?;
    let faucet_pk = r.word32("faucet_pk")?;
    let voucher_sig_raw = r.take(64, "voucher_sig")?;
    let mut voucher_sig = [0u8; 64];
    voucher_sig.copy_from_slice(voucher_sig_raw);
    debug_assert_eq!(r.pos, bytes.len() - 144);

    let mut outputs = Vec::with_capacity(2);
    for i in 0..2 {
        let value = r.u64(&format!("out{i}.value"))?;
        let owner_pk = r.fr(&format!("out{i}.owner_pk"))?;
        let rcm = r.fr(&format!("out{i}.rcm"))?;
        outputs.push(MintOutputWitness {
            value: Fr::from(value),
            owner_pk,
            rcm,
        });
    }
    debug_assert_eq!(r.pos, bytes.len());

    if pool_in == 0 {
        return Err(Lecw3Error::new(
            "VALUE_BALANCE",
            "LEMW3 pool_in must be > 0",
        ));
    }
    let v0 = outputs[0].value.into_bigint().0[0];
    let v1 = outputs[1].value.into_bigint().0[0];
    if (v0 as u128 + v1 as u128) != pool_in as u128 {
        return Err(Lecw3Error::new(
            "VALUE_BALANCE",
            format!("out0.value + out1.value = {} != pool_in {pool_in}", v0 as u128 + v1 as u128),
        ));
    }
    let outputs: [MintOutputWitness; 2] = outputs
        .try_into()
        .unwrap_or_else(|_| unreachable!("two outputs pushed"));

    Ok(ParsedMintWitness {
        pool_in,
        asset_id,
        asset_tag,
        genesis_hash,
        auth_digest,
        nonce,
        expiry_height,
        faucet_pk,
        voucher_sig,
        outputs,
    })
}

/// Serialize a `LEMW3` mint witness (368 B).
#[allow(clippy::too_many_arguments)]
pub fn encode_lemw3(
    pool_in: u64,
    asset_id: &[u8; 32],
    genesis_hash: &[u8; 32],
    auth_digest: &[u8; 32],
    nonce: u64,
    expiry_height: u64,
    faucet_pk: &[u8; 32],
    voucher_sig: &[u8; 64],
    outputs: &[MintOutputWitness; 2],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LEMW3_BYTES);
    out.extend_from_slice(LEMW3_MAGIC);
    out.push(LEMW3_VERSION);
    out.push(LEMW3_KIND_K2);
    out.push(0u8);
    out.extend_from_slice(&pool_in.to_le_bytes());
    out.extend_from_slice(asset_id);
    out.extend_from_slice(genesis_hash);
    out.extend_from_slice(auth_digest);
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&expiry_height.to_le_bytes());
    out.extend_from_slice(faucet_pk);
    out.extend_from_slice(voucher_sig);
    for o in outputs {
        out.extend_from_slice(&value_as_u64(&o.value).to_le_bytes());
        push_fr(&mut out, &o.owner_pk);
        push_fr(&mut out, &o.rcm);
    }
    debug_assert_eq!(out.len(), LEMW3_BYTES);
    out
}

/// Re-export for callers building a burn/transfer witness with an explicit kind.
pub fn ext_hash_for_witness(kind: u8, asset_id: &[u8; 32], pool_out: u64, deadline: u64) -> Fr {
    match kind {
        ACTION_KIND_TRANSFER => ext_data_hash_transfer_v3(),
        ACTION_KIND_BURN => ext_data_hash_burn_v3(asset_id, pool_out, deadline),
        _ => compute_ext_data_hash_v3(1, 0x54, kind, asset_id, pool_out, 0, deadline),
    }
}
