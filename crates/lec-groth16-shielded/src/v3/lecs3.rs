//! **`LECS3` wire** (Phase 14B MASP v3): canonical 420-byte K = 2 shielded bundle.
//!
//! ```text
//! off   size  field
//! 0     5     magic "LECS3"
//! 5     1     wire_version = 1
//! 6     1     bundle_kind = 2 (only)
//! 7     1     flags = 0 (must be 0)
//! 8     8     fee_lem u64le (testnet: must be 0)
//! 16    128   proof (compressed BN254 Groth16 a|b|c)
//! 144   96    action 0: anchor[32] | nf[32] | cm_out[32]
//! 240   96    action 1: anchor[32] | nf[32] | cm_out[32]
//! 336   32    asset_id[32]        (0^32 for TRANSFER/FEE_BURN; LE32(tag) for BURN)
//! 368   8     pool_out u64le
//! 376   8     deadline_height u64le
//! 384   32    ext_data_hash_v3[32] (top 3 bits of byte 31 zero)
//! 416   4     total_len u32le == 420
//! ```
//!
//! Public inputs (10 words assembled by the parser):
//! `[domain_v3, a0.anchor, a0.nf, a0.cm_out, a1.anchor, a1.nf, a1.cm_out,
//! le32ToFr(asset_id), pool_out, ext_data_hash]`.
//!
//! `txid = SHA-256("LECS3_TXID_V1" ‖ raw)`.
//!
//! Policy (`check_lecs3_policy`, standalone wire):
//! * **TRANSFER** (`pool_out == 0`): `asset_id == 0^32`, `fee == 0`, `deadline == 0`,
//!   `ext == ext_data_hash_v3(0x00, 0^32, 0, 0, 0)` (constant null hash).
//! * **BURN** (`pool_out > 0`): `fee == 0`, `ext == ext_data_hash_v3(0x01, asset_id,
//!   pool_out, 0, deadline)`.
//! * A **FEE_BURN** shape (`pool_out == 500,000,000`, `asset_id == 0^32`) is **not**
//!   accepted standalone (`FEE_BURN_REQUIRES_CREATE`); it is only valid inside
//!   `LECMA1 CREATE_ASSET`, checked by [`check_lecs3_fee_burn_policy`] against
//!   `feeExt(create_digest, asset_id, icon_sha256)`.

use crate::prover::parse_public_input;
use crate::v3::circuit::domain_id_v3;
use crate::v3::ext::{
    compute_fee_ext_hash_v3, ext_data_hash_burn_v3, ext_data_hash_transfer_v3,
    is_canonical_fr_word, ACTION_KIND_BURN, ACTION_KIND_TRANSFER,
    FEE_BURN_LEM,
};
use ark_bn254::Fr;
use ark_ff::Zero;
use sha2::{Digest, Sha256};
use std::fmt;

/// `LECS3` magic bytes.
pub const LECS3_MAGIC: &[u8; 5] = b"LECS3";
/// Wire version byte.
pub const LECS3_WIRE_VERSION: u8 = 1;
/// Bundle kind byte (K = 2 canonical).
pub const LECS3_KIND_K2: u8 = 2;
/// Fixed header: magic(5) + version(1) + kind(1) + flags(1) + fee(8) = 16.
pub const LECS3_HEADER_BYTES: usize = 16;
/// Compressed BN254 Groth16 proof size (128 B).
pub const LECS3_PROOF_BYTES: usize = 128;
/// Per-action public input block: anchor(32) + nf(32) + cm_out(32) = 96 B.
pub const LECS3_ACTION_BYTES: usize = 96;
/// Trailer block: asset_id(32) + pool_out(8) + deadline(8) + ext(32) + total_len(4) = 84.
pub const LECS3_TRAILER_BYTES: usize = 32 + 8 + 8 + 32 + 4;
/// Exact canonical K = 2 bundle size: `16 + 128 + 2·96 + 84 = 420`.
pub const LECS3_K2_BYTES: usize = 420;
/// Maximum accepted `LECS3` payload (blueprint D-32: `LECS3 ≤ 512 B`).
pub const LECS3_MAX_BUNDLE_BYTES: usize = 512;
/// `LECS3` txid domain separation label.
pub const LECS3_TXID_DOMAIN: &[u8] = b"LECS3_TXID_V1";
/// Maximum supply bound (`21,000,000 LEC × 10^8 lemoni`).
pub const LECS3_MAX_SUPPLY_LEM: u64 = crate::v3::ext::LECS3_MAX_SUPPLY_LEM;

const _: () = assert!(LECS3_HEADER_BYTES + LECS3_PROOF_BYTES + 2 * LECS3_ACTION_BYTES + LECS3_TRAILER_BYTES == LECS3_K2_BYTES);

/// Fail-closed `LECS3` parse / policy error (`kind` is the stable machine tag).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lecs3Error {
    /// Stable machine-readable kind (`WIRE_LEN_INVALID`, `NON_CANONICAL`,
    /// `DOMAIN_ID`, `FEE_NONZERO`, `ASSET_ID_INVALID`, `EXT_DATA_MISMATCH`,
    /// `VALUE_BALANCE`, `FEE_BURN_REQUIRES_CREATE`, …).
    pub kind: &'static str,
    /// Human-readable detail (public fields only).
    pub detail: String,
}

impl Lecs3Error {
    /// Build an error from a kind and detail.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Lecs3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Lecs3Error {}

/// One action's public inputs from a `LECS3` bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lecs3ActionPublic {
    /// NCT anchor (or current root for a dummy action).
    pub anchor: Fr,
    /// Nullifier (`0` iff dummy).
    pub nf: Fr,
    /// Output note commitment `cm3`.
    pub cm_out: Fr,
}

/// Classification of a structurally valid `LECS3` bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lecs3Kind {
    /// `0x00` shielded → shielded transfer (`pool_out == 0`, constant null ext hash).
    Transfer,
    /// `0x01` burn (`pool_out > 0`, asset revealed, `ext_data_hash_v3(0x01, …)`).
    Burn,
    /// `0x02` fee-burn shape (`pool_out == 500,000,000`, `asset_id == 0^32`) — only
    /// valid inside `LECMA1 CREATE_ASSET` with `ext == feeExt(create_digest, …)`.
    FeeBurnShape,
}

/// Strictly parsed `LECS3` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLecs3 {
    /// Bundle kind (always 2).
    pub kind: u8,
    /// Public fee from the header (testnet policy requires 0).
    pub fee_lem: u64,
    /// Compressed proof bytes (128).
    pub proof: [u8; LECS3_PROOF_BYTES],
    /// The two actions.
    pub actions: [Lecs3ActionPublic; 2],
    /// Raw 32-byte `asset_id`.
    pub asset_id: [u8; 32],
    /// Canonical `asset_tag = le32ToFr(asset_id)`.
    pub asset_tag: Fr,
    /// Public value leaving the pool.
    pub pool_out: u64,
    /// Absolute deadline height (`0` = none).
    pub deadline_height: u64,
    /// Public input 9: masked 253-bit `ext_data_hash_v3`.
    pub ext_data_hash: Fr,
    /// Derived `action_kind`: `0x00` if `pool_out == 0`, else `0x01`.
    pub action_kind: u8,
    /// The `10` canonical public inputs.
    pub public_inputs: Vec<Fr>,
}

/// `LECS3` txid: `SHA-256("LECS3_TXID_V1" ‖ raw)`.
pub fn compute_lecs3_txid(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    Digest::update(&mut h, LECS3_TXID_DOMAIN);
    Digest::update(&mut h, raw);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn canonical_word(bytes: &[u8], label: &str) -> Result<Fr, Lecs3Error> {
    parse_public_input(bytes).ok_or_else(|| {
        Lecs3Error::new(
            "NON_CANONICAL",
            format!("{label} is not a canonical BN254 Fr (< q)"),
        )
    })
}

/// Strictly parse a 420-byte `LECS3` bundle (magic, versions, kind, flags, trailer,
/// canonical `Fr < q` words, `ext_data_hash < 2^253`). Does **not** run policy —
/// call [`check_lecs3_policy`] / [`check_lecs3_fee_burn_policy`].
pub fn parse_lecs3(bytes: &[u8]) -> Result<ParsedLecs3, Lecs3Error> {
    if bytes.len() != LECS3_K2_BYTES {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!(
                "LECS3 K=2 bundle must be exactly {LECS3_K2_BYTES} B, got {} B",
                bytes.len()
            ),
        ));
    }
    if &bytes[0..5] != LECS3_MAGIC {
        return Err(Lecs3Error::new("WIRE_LEN_INVALID", "invalid LECS3 magic"));
    }
    if bytes[5] != LECS3_WIRE_VERSION {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECS3 wire version {} != {LECS3_WIRE_VERSION}", bytes[5]),
        ));
    }
    if bytes[6] != LECS3_KIND_K2 {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECS3 bundle kind {} != 2", bytes[6]),
        ));
    }
    if bytes[7] != 0 {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECS3 flags byte must be 0, got {}", bytes[7]),
        ));
    }
    let declared = u32::from_le_bytes(bytes[416..420].try_into().expect("4 bytes"));
    if declared as usize != LECS3_K2_BYTES {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECS3 total_len trailer {declared} != {LECS3_K2_BYTES}"),
        ));
    }
    let fee_lem = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let mut proof = [0u8; LECS3_PROOF_BYTES];
    proof.copy_from_slice(&bytes[LECS3_HEADER_BYTES..LECS3_HEADER_BYTES + LECS3_PROOF_BYTES]);

    let mut actions = [Lecs3ActionPublic {
        anchor: Fr::zero(),
        nf: Fr::zero(),
        cm_out: Fr::zero(),
    }; 2];
    for (i, action) in actions.iter_mut().enumerate() {
        let base = 144 + i * LECS3_ACTION_BYTES;
        action.anchor = canonical_word(&bytes[base..base + 32], &format!("action[{i}].anchor"))?;
        action.nf = canonical_word(&bytes[base + 32..base + 64], &format!("action[{i}].nf"))?;
        action.cm_out =
            canonical_word(&bytes[base + 64..base + 96], &format!("action[{i}].cm_out"))?;
    }
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bytes[336..368]);
    if !is_canonical_fr_word(&asset_id) {
        return Err(Lecs3Error::new(
            "NON_CANONICAL",
            "asset_id is not a canonical BN254 Fr (< q)",
        ));
    }
    let asset_tag = parse_public_input(&asset_id).expect("canonical checked");
    let pool_out = u64::from_le_bytes(bytes[368..376].try_into().expect("8 bytes"));
    let deadline_height = u64::from_le_bytes(bytes[376..384].try_into().expect("8 bytes"));
    let ext_bytes = &bytes[384..416];
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs3Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)",
        ));
    }
    let ext_data_hash = canonical_word(ext_bytes, "ext_data_hash")?;

    let public_inputs = vec![
        domain_id_v3(),
        actions[0].anchor,
        actions[0].nf,
        actions[0].cm_out,
        actions[1].anchor,
        actions[1].nf,
        actions[1].cm_out,
        asset_tag,
        Fr::from(pool_out),
        ext_data_hash,
    ];

    let action_kind = if pool_out == 0 {
        ACTION_KIND_TRANSFER
    } else {
        ACTION_KIND_BURN
    };

    Ok(ParsedLecs3 {
        kind: LECS3_KIND_K2,
        fee_lem,
        proof,
        actions,
        asset_id,
        asset_tag,
        pool_out,
        deadline_height,
        ext_data_hash,
        action_kind,
        public_inputs,
    })
}

/// Encode a canonical 420-byte `LECS3` bundle from the proof and the 10 circuit public
/// inputs `[domain_v3, (anchor, nf, cm_out)×2, boundary_asset_tag, pool_out,
/// ext_data_hash]` plus the 32-byte `asset_id` (`LE32(boundary_asset_tag)`) and
/// `deadline_height`.
pub fn encode_lecs3(
    fee_lem: u64,
    proof_bytes: &[u8],
    public_inputs: &[Fr],
    asset_id: &[u8; 32],
    deadline_height: u64,
) -> Result<Vec<u8>, Lecs3Error> {
    if proof_bytes.len() != LECS3_PROOF_BYTES {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!("proof must be {LECS3_PROOF_BYTES} B, got {}", proof_bytes.len()),
        ));
    }
    if public_inputs.len() != 10 {
        return Err(Lecs3Error::new(
            "WIRE_LEN_INVALID",
            format!(
                "LECS3 K=2 needs 10 public inputs, got {}",
                public_inputs.len()
            ),
        ));
    }
    if public_inputs[0] != domain_id_v3() {
        return Err(Lecs3Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet v3 domain id 5,505,027",
        ));
    }
    let asset_tag = parse_public_input(asset_id).ok_or_else(|| {
        Lecs3Error::new(
            "NON_CANONICAL",
            "asset_id is not a canonical BN254 Fr (< q)",
        )
    })?;
    if public_inputs[7] != asset_tag {
        return Err(Lecs3Error::new(
            "ASSET_ID_INVALID",
            "boundary_asset_tag public input != le32ToFr(asset_id)",
        ));
    }
    let pool_bytes = crate::fr_to_le_bytes(&public_inputs[8]);
    if pool_bytes[8..].iter().any(|&b| b != 0) {
        return Err(Lecs3Error::new(
            "VALUE_BALANCE",
            "pool_out public input does not fit in u64",
        ));
    }
    let pool_out = u64::from_le_bytes(pool_bytes[..8].try_into().expect("8 bytes"));
    let ext_bytes = crate::fr_to_le_bytes(&public_inputs[9]);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs3Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253 (top 3 bits of byte 31 zero)",
        ));
    }
    let mut out = Vec::with_capacity(LECS3_K2_BYTES);
    out.extend_from_slice(LECS3_MAGIC);
    out.push(LECS3_WIRE_VERSION);
    out.push(LECS3_KIND_K2);
    out.push(0); // flags
    out.extend_from_slice(&fee_lem.to_le_bytes());
    out.extend_from_slice(proof_bytes);
    for input in public_inputs.iter().take(7).skip(1) {
        out.extend_from_slice(&crate::fr_to_le_bytes(input));
    }
    out.extend_from_slice(asset_id);
    out.extend_from_slice(&pool_out.to_le_bytes());
    out.extend_from_slice(&deadline_height.to_le_bytes());
    out.extend_from_slice(&ext_bytes);
    out.extend_from_slice(&(LECS3_K2_BYTES as u32).to_le_bytes());
    debug_assert_eq!(out.len(), LECS3_K2_BYTES);
    Ok(out)
}

/// Classify a structurally parsed `LECS3` bundle and enforce its canonical policy
/// shape. Never mutates.
///
/// * `Transfer` — `pool_out == 0`, `asset_id == 0^32`, `deadline == 0`, `ext` = null.
/// * `Burn` — `pool_out > 0`, `ext == ext_data_hash_v3(0x01, asset_id, pool_out, 0,
///   deadline)`.
/// * `FeeBurnShape` — `pool_out == 500,000,000`, `asset_id == 0^32`, any masked
///   `ext` (the `feeExt` create binding is checked separately by
///   [`check_lecs3_fee_burn_policy`]).
pub fn classify_lecs3(parsed: &ParsedLecs3) -> Result<Lecs3Kind, Lecs3Error> {
    if parsed.public_inputs.len() != 10 || parsed.public_inputs[0] != domain_id_v3() {
        return Err(Lecs3Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet v3 domain id 5,505,027",
        ));
    }
    if parsed.fee_lem != 0 {
        return Err(Lecs3Error::new(
            "FEE_NONZERO",
            format!("testnet LECS3 fee_lem must be 0, got {}", parsed.fee_lem),
        ));
    }
    let ext_bytes = crate::fr_to_le_bytes(&parsed.ext_data_hash);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecs3Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253",
        ));
    }
    if parsed.pool_out == 0 {
        if parsed.asset_id.iter().any(|&b| b != 0) {
            return Err(Lecs3Error::new(
                "ASSET_ID_INVALID",
                "TRANSFER requires asset_id == 0^32 (asset is hidden)",
            ));
        }
        if parsed.deadline_height != 0 {
            return Err(Lecs3Error::new(
                "DEADLINE_INVALID",
                "TRANSFER requires deadline_height == 0",
            ));
        }
        if parsed.ext_data_hash != ext_data_hash_transfer_v3() {
            return Err(Lecs3Error::new(
                "EXT_DATA_MISMATCH",
                "TRANSFER requires the constant null ext_data_hash",
            ));
        }
        return Ok(Lecs3Kind::Transfer);
    }
    if parsed.pool_out > LECS3_MAX_SUPPLY_LEM {
        return Err(Lecs3Error::new(
            "VALUE_BALANCE",
            "pool_out exceeds MAX_SUPPLY_LEM",
        ));
    }
    let expected_burn = ext_data_hash_burn_v3(&parsed.asset_id, parsed.pool_out, parsed.deadline_height);
    if parsed.ext_data_hash == expected_burn {
        return Ok(Lecs3Kind::Burn);
    }
    if parsed.pool_out == FEE_BURN_LEM && parsed.asset_id.iter().all(|&b| b == 0) {
        return Ok(Lecs3Kind::FeeBurnShape);
    }
    Err(Lecs3Error::new(
        "EXT_DATA_MISMATCH",
        "wire ext_data_hash != recomputed ext_data_hash_v3(0x01, asset_id, pool_out, 0, deadline)",
    ))
}

/// `checkShieldedV3Policy` for a **standalone** `LECS3` bundle: TRANSFER or BURN
/// only. A FEE_BURN-shaped bundle is rejected here (`FEE_BURN_REQUIRES_CREATE`).
///
/// Deadline expiry (`deadline != 0 && current_height > deadline`) is height-dependent
/// and enforced by the caller **before** Groth16 verification.
pub fn check_lecs3_policy(parsed: &ParsedLecs3) -> Result<Lecs3Kind, Lecs3Error> {
    match classify_lecs3(parsed)? {
        Lecs3Kind::Transfer => Ok(Lecs3Kind::Transfer),
        Lecs3Kind::Burn => Ok(Lecs3Kind::Burn),
        Lecs3Kind::FeeBurnShape => Err(Lecs3Error::new(
            "FEE_BURN_REQUIRES_CREATE",
            "kind 0x02 FEE_BURN is only valid as the fee bundle inside LECMA1 CREATE_ASSET",
        )),
    }
}

/// Policy for the 5 LEC **fee bundle** embedded in `LECMA1 CREATE_ASSET`:
/// `pool_out == FEE_BURN_LEM`, wire `asset_id == 0^32` (the burned asset is LEC),
/// `fee == 0`, and `ext_data_hash == feeExt(create_digest, created_asset_id,
/// icon_sha256)` (D-13 — the binding commits to the newly created token's asset id).
pub fn check_lecs3_fee_burn_policy(
    parsed: &ParsedLecs3,
    create_digest: &[u8; 32],
    created_asset_id: &[u8; 32],
    icon_sha256: &[u8; 32],
) -> Result<(), Lecs3Error> {
    if parsed.public_inputs.len() != 10 || parsed.public_inputs[0] != domain_id_v3() {
        return Err(Lecs3Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet v3 domain id 5,505,027",
        ));
    }
    if parsed.fee_lem != 0 {
        return Err(Lecs3Error::new(
            "FEE_NONZERO",
            format!("testnet LECS3 fee_lem must be 0, got {}", parsed.fee_lem),
        ));
    }
    if parsed.pool_out != FEE_BURN_LEM {
        return Err(Lecs3Error::new(
            "VALUE_BALANCE",
            format!(
                "FEE_BURN requires pool_out == {FEE_BURN_LEM}, got {}",
                parsed.pool_out
            ),
        ));
    }
    if parsed.asset_id.iter().any(|&b| b != 0) {
        return Err(Lecs3Error::new(
            "ASSET_ID_INVALID",
            "FEE_BURN requires asset_id == 0^32 (native LEC)",
        ));
    }
    if created_asset_id.iter().all(|&b| b == 0) {
        return Err(Lecs3Error::new(
            "ASSET_ID_INVALID",
            "created_asset_id == 0 is reserved for native LEC (MASP-34)",
        ));
    }
    let expected = compute_fee_ext_hash_v3(create_digest, created_asset_id, icon_sha256);
    if parsed.ext_data_hash != expected {
        return Err(Lecs3Error::new(
            "EXT_DATA_MISMATCH",
            "FEE_BURN ext_data_hash != feeExt(create_digest, created_asset_id, icon_sha256)",
        ));
    }
    Ok(())
}

/// Non-zero nullifiers of the bundle (dummy actions contribute none).
pub fn spend_nullifiers(parsed: &ParsedLecs3) -> Vec<Fr> {
    parsed
        .actions
        .iter()
        .filter(|a| !a.nf.is_zero())
        .map(|a| a.nf)
        .collect()
}

/// `action_kind` name for logs/tests.
pub fn action_kind_name(kind: u8) -> &'static str {
    match kind {
        ACTION_KIND_TRANSFER => "TRANSFER",
        ACTION_KIND_BURN => "BURN",
        _ => "UNKNOWN",
    }
}

/// Helper for tests: true iff `ext` is a masked 253-bit `Fr` (top 3 bits zero).
pub fn ext_is_masked(fr: &Fr) -> bool {
    let bytes = crate::fr_to_le_bytes(fr);
    bytes[31] & 0xE0 == 0
}
