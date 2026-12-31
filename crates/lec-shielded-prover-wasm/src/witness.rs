//! Canonical binary **`LECW1`** shielded witness parser (K = 2) and secret wiping.
//!
//! Layout (little-endian throughout; every 32-byte field is a canonical BN254 `Fr`
//! encoded LE and rejected if `>= q` via `Fr::from_bigint`, never
//! `from_le_bytes_mod_order`):
//!
//! ```text
//! "LECW1" (5) | ver u8 = 1 | kind u8 = 2 | reserved u16 = 0 | fee_lem u64 LE
//!   | K x ActionWitness        (K = 2, total = 17 + 2 * 1,269 = 2,555 B)
//!
//! ActionWitness (1,269 B):
//!   flags u8 (bit0 = is_dummy; bits1..7 must be 0)
//!   anchor[32]
//!   value_in  u64 LE
//!   value_out u64 LE
//!   rcm_in[32] | owner_pk_in[32] | nk[32] | rho[32]
//!   merkle_path[32][32]      (level 0 = leaf level ... 31 = root level)
//!   merkle_index u32 LE
//!   rcm_out[32] | owner_pk_out[32]
//! ```
//!
//! Canonical rules enforced here:
//! * exact length (2,555 B), magic, `ver == 1`, `kind == 2`, `reserved == 0`;
//! * `flags` bits 1..7 are zero;
//! * every 32-byte word is a canonical `Fr < q`;
//! * a dummy action (`flags & 1 == 1`) must carry **zeroed unused witness fields**
//!   (`value_in`, `rcm_in`, `owner_pk_in`, `nk`, `rho`, `merkle_path`, `merkle_index`);
//!   its `anchor`, `value_out`, `rcm_out`, `owner_pk_out` are used as supplied.

use crate::error::{e1113, ProverError};
use ark_bn254::Fr;
use ark_ff::Zero;
use lec_groth16_shielded::{fr_to_le_bytes, parse_public_input, ActionWitness, MERKLE_DEPTH};

/// Magic bytes of the canonical witness encoding.
pub const LECW1_MAGIC: &[u8; 5] = b"LECW1";
/// Witness format version.
pub const LECW1_VERSION: u8 = 1;
/// Bundle kind bound into the witness (K = 2 actions).
pub const LECW1_KIND_K2: u8 = 2;
/// Fixed header size: magic(5) + ver(1) + kind(1) + reserved(2) + fee(8).
pub const LECW1_HEADER_BYTES: usize = 17;
/// Fixed size of one `ActionWitness`.
pub const LECW1_ACTION_BYTES: usize = 1 + 32 + 8 + 8 + 32 * 4 + 32 * MERKLE_DEPTH + 4 + 32 + 32; // 1,269
/// Exact byte length of a K = 2 witness: `17 + 2 * 1,269 = 2,555`.
pub const LECW1_K2_BYTES: usize = LECW1_HEADER_BYTES + 2 * LECW1_ACTION_BYTES;

const _: () = assert!(LECW1_ACTION_BYTES == 1_269);
const _: () = assert!(LECW1_K2_BYTES == 2_555);

/// Parsed K = 2 witness: public fee plus the two circuit action witnesses.
pub struct ParsedWitness {
    /// Public fee in lemoni (must equal `Σ value_balance mod q`).
    pub fee_lem: u64,
    /// The two action witnesses (index 0, 1).
    pub actions: [ActionWitness; 2],
}

impl ParsedWitness {
    /// Overwrite every private witness field with zero bytes (best-effort zeroize).
    pub fn wipe(&mut self) {
        for action in self.actions.iter_mut() {
            wipe_action_witness(action);
        }
        self.fee_lem = 0;
    }
}

/// Overwrite one `Fr` with zeros using volatile writes.
///
/// `ark_bn254::Fr` is a fixed-size `[u64; 4]` limb array; all-zero limbs are the
/// canonical field element `0`. Volatile stores keep the compiler from eliding the
/// wipe as a dead store.
pub fn wipe_fr(value: &mut Fr) {
    // SAFETY: `Fr` is a plain fixed-size limb array (`Fp<MontBackend<..>, 4>`);
    // overwriting its bytes with zero yields the canonical `0` element, and we hold
    // an exclusive reference for the duration of the write.
    unsafe {
        let ptr = (value as *mut Fr).cast::<u8>();
        for i in 0..core::mem::size_of::<Fr>() {
            core::ptr::write_volatile(ptr.add(i), 0u8);
        }
    }
}

/// Wipe the private fields of one action witness (public inputs are kept).
pub fn wipe_action_witness(action: &mut ActionWitness) {
    wipe_fr(&mut action.value_in);
    wipe_fr(&mut action.value_out);
    wipe_fr(&mut action.rcm_in);
    wipe_fr(&mut action.owner_pk_in);
    wipe_fr(&mut action.rho);
    wipe_fr(&mut action.nk);
    for node in action.merkle_path.iter_mut() {
        wipe_fr(node);
    }
    wipe_fr(&mut action.rcm_out);
    wipe_fr(&mut action.owner_pk_out);
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize, label: &str) -> Result<&'a [u8], ProverError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| e1113("WITNESS_INVALID", format!("{label}: length overflow")))?;
        if end > self.bytes.len() {
            return Err(e1113(
                "WITNESS_INVALID",
                format!("{label}: truncated witness at byte {}", self.pos),
            ));
        }
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self, label: &str) -> Result<u8, ProverError> {
        Ok(self.take(1, label)?[0])
    }

    fn u16(&mut self, label: &str) -> Result<u16, ProverError> {
        let b = self.take(2, label)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, label: &str) -> Result<u32, ProverError> {
        let b = self.take(4, label)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, label: &str) -> Result<u64, ProverError> {
        let b = self.take(8, label)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// Read one canonical 32-byte little-endian `Fr` (`< q`; `from_bigint`).
    fn fr(&mut self, label: &str) -> Result<Fr, ProverError> {
        let b = self.take(32, label)?;
        parse_public_input(b).ok_or_else(|| {
            e1113(
                "WITNESS_INVALID",
                format!("{label}: not a canonical BN254 Fr element (< q required)"),
            )
        })
    }
}

fn parse_action(
    r: &mut Reader<'_>,
    index: usize,
) -> Result<ActionWitness, ProverError> {
    let at = |field: &str| format!("action[{index}].{field}");
    let flags = r.u8(&at("flags"))?;
    if flags & !0x01 != 0 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("{}: reserved flag bits must be 0, got 0x{flags:02x}", at("flags")),
        ));
    }
    let is_dummy = flags & 0x01 != 0;
    let anchor = r.fr(&at("anchor"))?;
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

    if is_dummy {
        let path_zero = merkle_path.iter().all(|node| node.is_zero());
        if value_in != 0
            || !rcm_in.is_zero()
            || !owner_pk_in.is_zero()
            || !nk.is_zero()
            || !rho.is_zero()
            || !path_zero
            || merkle_index != 0
        {
            return Err(e1113(
                "WITNESS_INVALID",
                format!(
                    "action[{index}]: dummy action must zero value_in, rcm_in, owner_pk_in, nk, rho, merkle_path and merkle_index"
                ),
            ));
        }
        Ok(ActionWitness::dummy(anchor, value_out, rcm_out, owner_pk_out))
    } else {
        Ok(ActionWitness::spend(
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
        ))
    }
}

/// Parse and validate a canonical K = 2 `LECW1` witness (2,555 B).
///
/// The input slice is only read; callers that own a copy of the bytes should
/// zeroize it after this returns (the wasm export does).
pub fn parse_lecw1_k2(bytes: &[u8]) -> Result<ParsedWitness, ProverError> {
    if bytes.len() != LECW1_K2_BYTES {
        return Err(e1113(
            "WITNESS_INVALID",
            format!(
                "LECW1 K=2 witness must be exactly {LECW1_K2_BYTES} B, got {} B",
                bytes.len()
            ),
        ));
    }
    if &bytes[0..5] != LECW1_MAGIC {
        return Err(e1113(
            "WITNESS_INVALID",
            "invalid LECW1 magic (expected \"LECW1\")",
        ));
    }
    let mut r = Reader::new(bytes);
    let _magic = r.take(5, "magic")?;
    let version = r.u8("version")?;
    if version != LECW1_VERSION {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECW1 version {version} != supported {LECW1_VERSION}"),
        ));
    }
    let kind = r.u8("kind")?;
    if kind != LECW1_KIND_K2 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECW1 kind {kind} != K=2 ({LECW1_KIND_K2}); only K=2 is supported"),
        ));
    }
    let reserved = r.u16("reserved")?;
    if reserved != 0 {
        return Err(e1113(
            "WITNESS_INVALID",
            format!("LECW1 reserved u16 must be 0, got {reserved}"),
        ));
    }
    let fee_lem = r.u64("fee_lem")?;
    let a0 = parse_action(&mut r, 0)?;
    let a1 = parse_action(&mut r, 1)?;
    debug_assert_eq!(r.pos, bytes.len());
    Ok(ParsedWitness {
        fee_lem,
        actions: [a0, a1],
    })
}

fn push_fr(out: &mut Vec<u8>, value: &Fr) {
    out.extend_from_slice(&fr_to_le_bytes(value));
}

fn push_fr_as_u64(out: &mut Vec<u8>, value: &Fr) {
    let bytes = fr_to_le_bytes(value);
    debug_assert!(
        bytes[8..].iter().all(|b| *b == 0),
        "value field does not fit in u64"
    );
    out.extend_from_slice(&bytes[..8]);
}

/// Serialize a K = 2 [`ActionWitness`] pair into the canonical `LECW1` layout
/// (2,555 B) — the exact inverse of [`parse_lecw1_k2`]. Test/fixture helper: it
/// assumes `value_in`/`value_out` fit in `u64` and dummies already carry zeroed
/// unused fields (as produced by [`ActionWitness::dummy`]).
pub fn encode_lecw1_k2(fee_lem: u64, actions: &[ActionWitness; 2]) -> Vec<u8> {
    let mut out = Vec::with_capacity(LECW1_K2_BYTES);
    out.extend_from_slice(LECW1_MAGIC);
    out.push(LECW1_VERSION);
    out.push(LECW1_KIND_K2);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&fee_lem.to_le_bytes());
    for action in actions {
        out.push(u8::from(action.is_dummy));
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
    }
    debug_assert_eq!(out.len(), LECW1_K2_BYTES);
    out
}
