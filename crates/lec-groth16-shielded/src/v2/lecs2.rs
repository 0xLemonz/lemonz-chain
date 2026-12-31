//! **`LECS2` wire** (Phase 9B circuit v2): canonical K = 2 (484 B) / K = 8 (1,252 B)
//! shielded bundle carrying the `ext_data_hash`-bound exit fields.
//!
//! ```text
//! off          size     field
//! 0            5        magic "LECS2"
//! 5            1        wire_version = 1
//! 6            1        bundle_kind K ∈ {2, 8}
//! 7            1        flags = 0 (must be 0)
//! 8            8        fee_lem u64 LE                 (testnet: must be 0)
//! 16           128      proof (compressed BN254 Groth16 a|b|c)
//! 144          128·K    actions: [anchor(32) | nf(32) | cm_out(32) | value_balance(32)]
//! 144+128K     32       ext_data_hash (253-bit, canonical Fr LE; top 3 bits zero)
//! 176+128K     32       recipient_pkh_32 (account_id[20] ‖ 0^12 ; 0^32 for z->z)
//! 208+128K     8        unshield_amount_lem u64 LE     (gross exit; 0 for z->z)
//! 216+128K     8        deadline_height u64 LE         (0 = no deadline)
//! 224+128K     4        total_len u32 LE == total byte length
//! ```
//!
//! `action_kind` is **derived** (`unshield_amount_lem > 0 ? 0x01 : 0x00`) and never
//! on the wire. Public inputs are `4K + 2` words: `[domain_id_v2, actions…, ext_data_hash]`.
//! `txid = SHA-256("LECS2_TXID_V1" ‖ raw)`.
//!
//! The policy checks mirror `checkShieldedV2Policy` (blueprint Appendix B):
//! canonical `Fr < q` for every word, domain `5,505,026`, signed-64 H-1 per action
//! with `Σ vb_signed == unshield_amount_lem`, canonical exit / z→z tuple rules,
//! testnet `fee_lem == 0`, `ext_data_hash == recomputed`. Deadline expiry is
//! height-dependent and is enforced by the caller **before** Groth16 (blueprint
//! §3.5 / D-23).

use crate::prover::parse_public_input;
use crate::v2::circuit::domain_id_v2;
use crate::v2::prover::{ext_data_hash_for_bundle_v2, ACTION_KIND_SHIELDED_TRANSFER, ACTION_KIND_UNSHIELD};
use ark_bn254::Fr;
use ark_ff::{BigInteger, BigInteger256, PrimeField, Zero};
use sha2::{Digest, Sha256};
use std::fmt;

/// `LECS2` magic bytes.
pub const LECS2_MAGIC: &[u8; 5] = b"LECS2";
/// Wire version byte.
pub const LECS2_WIRE_VERSION: u8 = 1;
/// Fixed header: magic(5) + version(1) + kind(1) + flags(1) + fee(8).
pub const LECS2_HEADER_BYTES: usize = 16;
/// Compressed BN254 Groth16 proof size.
pub const LECS2_PROOF_BYTES: usize = 128;
/// Per-action public input block.
pub const LECS2_ACTION_BYTES: usize = 128;
/// Trailing exit metadata: ext_data_hash(32) + recipient_pkh_32(32) + amount(8) + deadline(8).
pub const LECS2_EXIT_META_BYTES: usize = 80;
/// Trailer `u32 LE total_len`.
pub const LECS2_TRAILER_BYTES: usize = 4;
/// Exact canonical K = 2 bundle size: `16 + 128 + 2·128 + 80 + 4 = 484`.
pub const LECS2_K2_BYTES: usize = 484;
/// Exact canonical K = 8 bundle size: `16 + 128 + 8·128 + 80 + 4 = 1,252`.
pub const LECS2_K8_BYTES: usize = 1_252;
/// Maximum legal `LECS2` bundle length (K = 8).
pub const LECS2_MAX_BUNDLE_BYTES: usize = LECS2_K8_BYTES;
/// `LECS2` txid domain separation label.
pub const LECS2_TXID_DOMAIN: &[u8] = b"LECS2_TXID_V1";
/// Maximum supply on the LEC testnet (`21,000,000 LEC × 10^8 lemoni`).
pub const LECS2_MAX_SUPPLY_LEM: u64 = 21_000_000 * 100_000_000;

const _: () = assert!(LECS2_HEADER_BYTES + LECS2_PROOF_BYTES + 2 * LECS2_ACTION_BYTES + LECS2_EXIT_META_BYTES + LECS2_TRAILER_BYTES == LECS2_K2_BYTES);
const _: () = assert!(LECS2_HEADER_BYTES + LECS2_PROOF_BYTES + 8 * LECS2_ACTION_BYTES + LECS2_EXIT_META_BYTES + LECS2_TRAILER_BYTES == LECS2_K8_BYTES);

/// Fail-closed `LECS2` parse / policy error (`kind` is the stable machine tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lecs2Error {
    /// Stable machine-readable kind (`WITNESS_INVALID`, `NON_CANONICAL`,
    /// `DOMAIN_ID`, `VALUE_BALANCE`, `FEE_NONZERO`, `RECIPIENT_INVALID`,
    /// `EXT_DATA_MISMATCH`, …).
    pub kind: &'static str,
    /// Human-readable detail (public fields only — never secret witness data).
    pub detail: String,
}

impl Lecs2Error {
    /// Build an error from a kind and detail.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Lecs2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Lecs2Error {}

/// One action's public inputs from a `LECS2` bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lecs2ActionPublic {
    /// NCT anchor.
    pub anchor: Fr,
    /// Nullifier (`0` iff dummy).
    pub nf: Fr,
    /// Output note commitment.
    pub cm_out: Fr,
    /// `value_in − value_out` (canonical Fr mod q).
    pub value_balance: Fr,
}

/// Strictly parsed `LECS2` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLecs2 {
    /// Bundle kind `K` (`2` or `8`).
    pub kind: u8,
    /// Action weight (`= K`).
    pub action_weight: usize,
    /// Public fee from the header (testnet policy requires `0`).
    pub fee_lem: u64,
    /// Compressed proof bytes (128).
    pub proof: [u8; LECS2_PROOF_BYTES],
    /// The `K` actions.
    pub actions: Vec<Lecs2ActionPublic>,
    /// Public input `4K + 1`: the masked 253-bit `ext_data_hash`.
    pub ext_data_hash: Fr,
    /// Raw 32-byte `recipient_pkh_32` (account_id[20] ‖ 0^12; zero for z→z).
    pub recipient_pkh_32: [u8; 32],
    /// Gross exit amount (`0` for z→z).
    pub unshield_amount_lem: u64,
    /// Absolute deadline height (`0` = no deadline).
    pub deadline_height: u64,
    /// Derived `action_kind` (`0x01` unshield / `0x00` shielded transfer).
    pub action_kind: u8,
    /// The `4K + 2` canonical public inputs: `[domain_id_v2, actions…, ext_data_hash]`.
    pub public_inputs: Vec<Fr>,
}

/// `LECS2` txid: `SHA-256("LECS2_TXID_V1" ‖ raw)`.
pub fn compute_lecs2_txid(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    Digest::update(&mut h, LECS2_TXID_DOMAIN);
    Digest::update(&mut h, raw);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn canonical_kind(kind: u8) -> Option<usize> {
    match kind {
        2 => Some(2),
        8 => Some(8),
        _ => None,
    }
}

fn expected_len(k: usize) -> usize {
    LECS2_HEADER_BYTES + LECS2_PROOF_BYTES + k * LECS2_ACTION_BYTES + LECS2_EXIT_META_BYTES + LECS2_TRAILER_BYTES
}

/// Encode a canonical `LECS2` bundle from the circuit's public inputs (`4K + 2` words:
/// `[domain_id_v2, (anchor, nf, cm_out, value_balance)×K, ext_data_hash]`) plus the exit
/// fields. 484 B for K = 2, 1,252 B for K = 8.
pub fn encode_lecs2(
    fee_lem: u64,
    proof_bytes: &[u8],
    public_inputs: &[Fr],
    recipient_pkh_32: &[u8; 32],
    unshield_amount_lem: u64,
    deadline_height: u64,
) -> Result<Vec<u8>, Lecs2Error> {
    if proof_bytes.len() != LECS2_PROOF_BYTES {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("proof must be {LECS2_PROOF_BYTES} B, got {}", proof_bytes.len()),
        ));
    }
    if public_inputs.len() < 2 || (public_inputs.len() - 2) % 4 != 0 {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!(
                "LECS2 needs 4K+2 public inputs, got {} (not ≡ 2 mod 4)",
                public_inputs.len()
            ),
        ));
    }
    let k = (public_inputs.len() - 2) / 4;
    let kind = k as u8;
    if canonical_kind(kind) != Some(k) {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("unsupported LECS2 bundle kind K={k} (only 2 and 8)"),
        ));
    }
    if public_inputs[0] != domain_id_v2() {
        return Err(Lecs2Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet v2 domain id 5,505,026",
        ));
    }
    let ext = public_inputs[public_inputs.len() - 1];
    let ext_bytes = crate::fr_to_le_bytes(&ext);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs2Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)",
        ));
    }
    let mut out = Vec::with_capacity(expected_len(k));
    out.extend_from_slice(LECS2_MAGIC);
    out.push(LECS2_WIRE_VERSION);
    out.push(kind);
    out.push(0); // flags
    out.extend_from_slice(&fee_lem.to_le_bytes());
    out.extend_from_slice(proof_bytes);
    for input in public_inputs.iter().take(1 + 4 * k).skip(1) {
        out.extend_from_slice(&crate::fr_to_le_bytes(input));
    }
    out.extend_from_slice(&ext_bytes);
    out.extend_from_slice(recipient_pkh_32);
    out.extend_from_slice(&unshield_amount_lem.to_le_bytes());
    out.extend_from_slice(&deadline_height.to_le_bytes());
    out.extend_from_slice(&(expected_len(k) as u32).to_le_bytes());
    debug_assert_eq!(out.len(), expected_len(k));
    Ok(out)
}

/// Strictly parse a `LECS2` bundle (484 B K=2 / 1,252 B K=8): magic, versions, kind,
/// flags, trailing `total_len`, canonical `Fr < q` words, `ext_data_hash < 2^253`.
/// Does **not** run the policy checks — call [`check_lecs2_policy`].
pub fn parse_lecs2(bytes: &[u8]) -> Result<ParsedLecs2, Lecs2Error> {
    if bytes.len() < LECS2_HEADER_BYTES + LECS2_PROOF_BYTES {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 bundle too short ({} B)", bytes.len()),
        ));
    }
    if &bytes[0..5] != LECS2_MAGIC {
        return Err(Lecs2Error::new("WITNESS_INVALID", "invalid LECS2 magic"));
    }
    if bytes[5] != LECS2_WIRE_VERSION {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 wire version {} != {LECS2_WIRE_VERSION}", bytes[5]),
        ));
    }
    let kind = bytes[6];
    let Some(k) = canonical_kind(kind) else {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 bundle kind {kind} not in {{2, 8}}"),
        ));
    };
    if bytes[7] != 0 {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 flags byte must be 0, got {}", bytes[7]),
        ));
    }
    let want = expected_len(k);
    if bytes.len() != want {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 K={k} bundle must be exactly {want} B, got {} B", bytes.len()),
        ));
    }
    let declared = u32::from_le_bytes([
        bytes[want - 4],
        bytes[want - 3],
        bytes[want - 2],
        bytes[want - 1],
    ]);
    if declared as usize != want {
        return Err(Lecs2Error::new(
            "WITNESS_INVALID",
            format!("LECS2 total_len trailer {declared} != {want}"),
        ));
    }
    let fee_lem = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let mut proof = [0u8; LECS2_PROOF_BYTES];
    proof.copy_from_slice(&bytes[LECS2_HEADER_BYTES..LECS2_HEADER_BYTES + LECS2_PROOF_BYTES]);

    let actions_start = LECS2_HEADER_BYTES + LECS2_PROOF_BYTES;
    let actions_end = actions_start + k * LECS2_ACTION_BYTES;
    let mut actions = Vec::with_capacity(k);
    for i in 0..k {
        let base = actions_start + i * LECS2_ACTION_BYTES;
        let mut words = [Fr::zero(); 4];
        for (w, word) in words.iter_mut().enumerate() {
            let off = base + w * 32;
            *word = parse_public_input(&bytes[off..off + 32]).ok_or_else(|| {
                Lecs2Error::new(
                    "NON_CANONICAL",
                    format!("action[{i}] word {w} is not a canonical BN254 Fr (< q)"),
                )
            })?;
        }
        actions.push(Lecs2ActionPublic {
            anchor: words[0],
            nf: words[1],
            cm_out: words[2],
            value_balance: words[3],
        });
    }
    let ext_off = actions_end;
    let ext_bytes: [u8; 32] = bytes[ext_off..ext_off + 32].try_into().expect("32 bytes");
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs2Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)",
        ));
    }
    let ext_data_hash = parse_public_input(&ext_bytes).ok_or_else(|| {
        Lecs2Error::new("NON_CANONICAL", "ext_data_hash is not a canonical BN254 Fr (< q)")
    })?;
    let pkh_off = ext_off + 32;
    let recipient_pkh_32: [u8; 32] = bytes[pkh_off..pkh_off + 32].try_into().expect("32 bytes");
    let amt_off = pkh_off + 32;
    let unshield_amount_lem = u64::from_le_bytes(bytes[amt_off..amt_off + 8].try_into().expect("8 bytes"));
    let dl_off = amt_off + 8;
    let deadline_height = u64::from_le_bytes(bytes[dl_off..dl_off + 8].try_into().expect("8 bytes"));

    let mut public_inputs = Vec::with_capacity(4 * k + 2);
    public_inputs.push(domain_id_v2());
    for a in &actions {
        public_inputs.push(a.anchor);
        public_inputs.push(a.nf);
        public_inputs.push(a.cm_out);
        public_inputs.push(a.value_balance);
    }
    public_inputs.push(ext_data_hash);
    let action_kind = if unshield_amount_lem > 0 {
        ACTION_KIND_UNSHIELD
    } else {
        ACTION_KIND_SHIELDED_TRANSFER
    };
    Ok(ParsedLecs2 {
        kind,
        action_weight: k,
        fee_lem,
        proof,
        actions,
        ext_data_hash,
        recipient_pkh_32,
        unshield_amount_lem,
        deadline_height,
        action_kind,
        public_inputs,
    })
}

/// Re-interpret a canonical `Fr` as the signed-64 `value_balance` of H-1: values in the
/// upper half of the field are `v − q` (negative). Returns `None` when the magnitude
/// does not fit in signed 64 bits.
pub fn value_balance_signed_64(v: &Fr) -> Option<i128> {
    const fn modulus() -> BigInteger256 {
        // BN254 Fr modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617
        // little-endian 64-bit limbs:
        BigInteger256::new([
            0x43e1f593f0000001,
            0x2833e84879b97091,
            0xb85045b68181585d,
            0x30644e72e131a029,
        ])
    }
    let m = modulus();
    debug_assert_eq!(m, Fr::MODULUS);
    let v_big = v.into_bigint();
    // half = (q - 1) / 2
    let mut half = m;
    half.sub_with_borrow(&BigInteger256::one());
    let half = half.divide_by_2_round_down();
    let to_u64 = |b: BigInteger256| -> Option<u64> {
        if b.0[1] == 0 && b.0[2] == 0 && b.0[3] == 0 {
            Some(b.0[0])
        } else {
            None
        }
    };
    if v_big <= half {
        let mag = to_u64(v_big)?;
        if mag > i64::MAX as u64 {
            return None;
        }
        Some(mag as i128)
    } else {
        let mut mag = m;
        mag.sub_with_borrow(&v_big);
        let mag_u = to_u64(mag)?;
        if mag_u > (1u64 << 63) {
            return None;
        }
        Some(-(mag_u as i128))
    }
}

/// `checkShieldedV2Policy` (blueprint Appendix B) over a strictly parsed bundle:
///
/// 1. public inputs canonical `< q`, `public_inputs[0] == domain_id_v2()`, `ext < 2^253`;
/// 2. signed-64 H-1 per action, `Σ vb_signed == unshield_amount_lem`;
/// 3. exit rules: `amount == 0 ⇒ pkh == 0^32 ∧ fee == 0 ∧ deadline == 0`;
///    `amount > 0 ⇒ pkh[20..32] == 0^12 ∧ pkh[0..20] ≠ 0^20 ∧ fee ≤ amount ∧
///    amount − fee ≥ 1 ∧ amount ≤ MAX_SUPPLY_LEM`;
/// 4. `fee_lem == 0` on the testnet;
/// 5. `action_kind` derived from `amount > 0`;
/// 6. `ext_data_hash == recomputed` (Jack `#755` canonical order).
///
/// Deadline expiry (`deadline != 0 && current_height > deadline`) is height-dependent
/// and enforced by the caller **before** any Groth16 verification.
pub fn check_lecs2_policy(parsed: &ParsedLecs2) -> Result<(), Lecs2Error> {
    if parsed.public_inputs.len() != 4 * parsed.action_weight + 2 {
        return Err(Lecs2Error::new("WITNESS_INVALID", "public input count != 4K+2"));
    }
    if parsed.public_inputs[0] != domain_id_v2() {
        return Err(Lecs2Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet v2 domain id 5,505,026",
        ));
    }
    let ext_bytes = crate::fr_to_le_bytes(&parsed.ext_data_hash);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs2Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253",
        ));
    }

    // H-1 signed-64 sum == unshield_amount_lem.
    let mut sum: i128 = 0;
    for (i, a) in parsed.actions.iter().enumerate() {
        let Some(s) = value_balance_signed_64(&a.value_balance) else {
            return Err(Lecs2Error::new(
                "VALUE_BALANCE",
                format!("action[{i}].value_balance does not fit in signed 64 bits"),
            ));
        };
        sum += s;
    }
    if sum != parsed.unshield_amount_lem as i128 {
        return Err(Lecs2Error::new(
            "VALUE_BALANCE",
            format!(
                "Σ value_balance (signed) = {sum} != unshield_amount_lem {}",
                parsed.unshield_amount_lem
            ),
        ));
    }

    if parsed.fee_lem != 0 {
        return Err(Lecs2Error::new(
            "FEE_NONZERO",
            format!("testnet LECS2 fee_lem must be 0, got {}", parsed.fee_lem),
        ));
    }

    let pkh = &parsed.recipient_pkh_32;
    if parsed.unshield_amount_lem == 0 {
        // Canonical z→z null exit: 0^32, 0, 0, 0.
        if pkh.iter().any(|&b| b != 0) || parsed.fee_lem != 0 || parsed.deadline_height != 0 {
            return Err(Lecs2Error::new(
                "RECIPIENT_INVALID",
                "z→z bundle requires recipient_pkh_32 = 0^32, fee = 0, deadline = 0",
            ));
        }
    } else {
        if pkh[20..32].iter().any(|&b| b != 0) {
            return Err(Lecs2Error::new(
                "RECIPIENT_INVALID",
                "recipient_pkh_32[20..32] must be 0^12",
            ));
        }
        if pkh[..20].iter().all(|&b| b == 0) {
            return Err(Lecs2Error::new(
                "RECIPIENT_INVALID",
                "recipient_pkh_32[0..20] must be non-zero",
            ));
        }
        if parsed.fee_lem > parsed.unshield_amount_lem
            || parsed.unshield_amount_lem - parsed.fee_lem < 1
        {
            return Err(Lecs2Error::new(
                "VALUE_BALANCE",
                "fee must be ≤ amount and payout (amount − fee) ≥ 1",
            ));
        }
        if parsed.unshield_amount_lem > LECS2_MAX_SUPPLY_LEM {
            return Err(Lecs2Error::new(
                "VALUE_BALANCE",
                "unshield_amount_lem exceeds MAX_SUPPLY_LEM",
            ));
        }
    }

    let expected_ext = ext_data_hash_for_bundle_v2(
        parsed.unshield_amount_lem,
        parsed.fee_lem,
        parsed.deadline_height,
        pkh,
    );
    if parsed.ext_data_hash != expected_ext {
        return Err(Lecs2Error::new(
            "EXT_DATA_MISMATCH",
            "wire ext_data_hash != recomputed SHA-256(\"LEC_EXT_DATA_V2\" ‖ fields) & (2^253−1)",
        ));
    }
    Ok(())
}

/// Non-zero nullifiers of the bundle (dummy actions contribute none).
pub fn spend_nullifiers(parsed: &ParsedLecs2) -> Vec<Fr> {
    parsed
        .actions
        .iter()
        .filter(|a| !a.nf.is_zero())
        .map(|a| a.nf)
        .collect()
}
