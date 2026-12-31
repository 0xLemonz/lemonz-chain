//! **`LECM3` wire** (Phase 14B): canonical 388-byte standalone faucet-voucher mint
//! bundle carrying a `MintNoteCircuit` proof (domain `0x540004`).
//!
//! ```text
//! 0    5   "LECM3"
//! 5    1   wire_version = 1
//! 6    1   kind = 2
//! 7    1   flags = 0
//! 8    8   pool_in u64le (= SHIELDED_FAUCET_DRIP_LEM = 1,000,000,000)
//! 16   128 proof
//! 144  32  cm_out_0
//! 176  32  cm_out_1
//! 208  32  asset_id[32]          (must be 0^32 for the faucet voucher mint)
//! 240  32  ext_data_hash[32]
//! 272  8   nonce u64le
//! 280  8   expiry_height u64le
//! 288  32  faucet_pk[32]
//! 320  64  voucher_sig[64]       (Ed25519 over SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\0" ‖ voucher_digest))
//! 384  4   total_len u32le == 388
//! ```
//!
//! Public inputs (6): `[domain_mint, le32ToFr(asset_id), pool_in, ext_data_hash,
//! cm_out_0, cm_out_1]`.
//!
//! Policy (`check_lecm3_faucet_policy`): `asset_id == 0^32`, `pool_in == drip`,
//! `voucher_digest = SHA-256("LEC_FAUCET_VOUCHER_V3" ‖ 1 ‖ 0x54 ‖ 0x54 ‖ genesis_hash ‖
//! u64le(nonce) ‖ u64le(value_lem) ‖ u64le(expiry_height))`,
//! `ext_data_hash == ext_mint(genesis_hash, voucher_digest, asset_id, pool_in)`.
//! Voucher-Ed25519-signature verification, nonce replay protection and height-expiry
//! are enforced by the caller (edge/DO) — the Rust codec carries
//! [`voucher_sign_message_v3`] so the digest is shared.

use crate::prover::parse_public_input;
use crate::v3::ext::{
    compute_mint_ext_hash_v3, is_canonical_fr_word, voucher_digest_v3, SHIELDED_FAUCET_DRIP_LEM,
};
use crate::v3::mint::domain_id_mint;
use ark_bn254::Fr;
use sha2::{Digest, Sha256};
use std::fmt;

/// `LECM3` magic bytes.
pub const LECM3_MAGIC: &[u8; 5] = b"LECM3";
/// Wire version byte.
pub const LECM3_WIRE_VERSION: u8 = 1;
/// Bundle kind byte (two outputs).
pub const LECM3_KIND_K2: u8 = 2;
/// Exact canonical size: `388 B`.
pub const LECM3_BYTES: usize = 388;
/// Compressed proof size.
pub const LECM3_PROOF_BYTES: usize = 128;
/// Payload cap (`LECM3 ≤ 512 B`, D-32).
pub const LECM3_MAX_BUNDLE_BYTES: usize = 512;
/// `LECM3` txid domain.
pub const LECM3_TXID_DOMAIN: &[u8] = b"LECM3_TXID_V1";
/// Domain of the faucet voucher signature preimage (NUL-terminated ASCII, 27 B).
pub const FAUCET_VOUCHER_SIGN_DOMAIN_V3: &[u8] = b"LEC_FAUCET_VOUCHER_SIGN_V3\0";
/// Faucet drip (10 LEC) — canonical standalone `LECM3` value.
pub const LECM3_FAUCET_DRIP_LEM: u64 = SHIELDED_FAUCET_DRIP_LEM;

const _: () = assert!(LECM3_BYTES == 388);

/// Fail-closed `LECM3` parse / policy error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lecm3Error {
    /// Stable kind.
    pub kind: &'static str,
    /// Human-readable detail.
    pub detail: String,
}

impl Lecm3Error {
    /// Build an error.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Lecm3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for Lecm3Error {}

/// Strictly parsed `LECM3` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLecm3 {
    /// Compressed proof bytes (128).
    pub proof: [u8; LECM3_PROOF_BYTES],
    /// `pool_in` (u64): total minted amount.
    pub pool_in: u64,
    /// The two output `cm3` commitments.
    pub cm_out: [Fr; 2],
    /// Raw 32-byte `asset_id`.
    pub asset_id: [u8; 32],
    /// Canonical `asset_tag = le32ToFr(asset_id)` (boundary_asset_tag public input).
    pub asset_tag: Fr,
    /// Public input 3: masked 253-bit `ext_data_hash`.
    pub ext_data_hash: Fr,
    /// Faucet voucher nonce.
    pub nonce: u64,
    /// Faucet voucher expiry height (`0` = none).
    pub expiry_height: u64,
    /// Faucet Ed25519 public key.
    pub faucet_pk: [u8; 32],
    /// Faucet Ed25519 signature.
    pub voucher_sig: [u8; 64],
    /// The `6` canonical public inputs `[domain_mint, asset_tag, pool_in, ext,
    /// cm_out_0, cm_out_1]`.
    pub public_inputs: Vec<Fr>,
}

/// `SHA-256("LEC_FAUCET_VOUCHER_SIGN_V3\0" ‖ voucher_digest)` — the 32-byte message
/// signed by the faucet Ed25519 key.
pub fn voucher_sign_message_v3(voucher_digest: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    Digest::update(&mut h, FAUCET_VOUCHER_SIGN_DOMAIN_V3);
    Digest::update(&mut h, voucher_digest);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// `LECM3` txid: `SHA-256("LECM3_TXID_V1" ‖ raw)`.
pub fn compute_lecm3_txid(raw: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    Digest::update(&mut h, LECM3_TXID_DOMAIN);
    Digest::update(&mut h, raw);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Strictly parse a 388-byte `LECM3` bundle. Does **not** run policy.
pub fn parse_lecm3(bytes: &[u8]) -> Result<ParsedLecm3, Lecm3Error> {
    if bytes.len() != LECM3_BYTES {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 bundle must be exactly {LECM3_BYTES} B, got {} B", bytes.len()),
        ));
    }
    if &bytes[0..5] != LECM3_MAGIC {
        return Err(Lecm3Error::new("WIRE_LEN_INVALID", "invalid LECM3 magic"));
    }
    if bytes[5] != LECM3_WIRE_VERSION {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 wire version {} != {LECM3_WIRE_VERSION}", bytes[5]),
        ));
    }
    if bytes[6] != LECM3_KIND_K2 {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 kind {} != 2", bytes[6]),
        ));
    }
    if bytes[7] != 0 {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 flags byte must be 0, got {}", bytes[7]),
        ));
    }
    let declared = u32::from_le_bytes(bytes[384..388].try_into().expect("4 bytes"));
    if declared as usize != LECM3_BYTES {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 total_len trailer {declared} != {LECM3_BYTES}"),
        ));
    }
    let pool_in = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let mut proof = [0u8; LECM3_PROOF_BYTES];
    proof.copy_from_slice(&bytes[16..144]);
    let cm0 = parse_public_input(&bytes[144..176]).ok_or_else(|| {
        Lecm3Error::new("NON_CANONICAL", "cm_out_0 is not a canonical BN254 Fr (< q)")
    })?;
    let cm1 = parse_public_input(&bytes[176..208]).ok_or_else(|| {
        Lecm3Error::new("NON_CANONICAL", "cm_out_1 is not a canonical BN254 Fr (< q)")
    })?;
    let mut asset_id = [0u8; 32];
    asset_id.copy_from_slice(&bytes[208..240]);
    if !is_canonical_fr_word(&asset_id) {
        return Err(Lecm3Error::new(
            "NON_CANONICAL",
            "asset_id is not a canonical BN254 Fr (< q)",
        ));
    }
    let asset_tag = parse_public_input(&asset_id).expect("canonical checked");
    let ext_bytes = &bytes[240..272];
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecm3Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253",
        ));
    }
    let ext_data_hash = parse_public_input(ext_bytes)
        .ok_or_else(|| Lecm3Error::new("NON_CANONICAL", "ext_data_hash not canonical Fr"))?;
    let nonce = u64::from_le_bytes(bytes[272..280].try_into().expect("8 bytes"));
    let expiry_height = u64::from_le_bytes(bytes[280..288].try_into().expect("8 bytes"));
    let mut faucet_pk = [0u8; 32];
    faucet_pk.copy_from_slice(&bytes[288..320]);
    let mut voucher_sig = [0u8; 64];
    voucher_sig.copy_from_slice(&bytes[320..384]);

    let public_inputs = vec![
        domain_id_mint(),
        asset_tag,
        Fr::from(pool_in),
        ext_data_hash,
        cm0,
        cm1,
    ];
    Ok(ParsedLecm3 {
        proof,
        pool_in,
        cm_out: [cm0, cm1],
        asset_id,
        asset_tag,
        ext_data_hash,
        nonce,
        expiry_height,
        faucet_pk,
        voucher_sig,
        public_inputs,
    })
}

/// Encode a canonical 388-byte `LECM3` bundle from the proof, the 6 mint public
/// inputs `[domain_mint, asset_tag, pool_in, ext, cm0, cm1]` and the voucher envelope.
pub fn encode_lecm3(
    proof_bytes: &[u8],
    public_inputs: &[Fr],
    nonce: u64,
    expiry_height: u64,
    faucet_pk: &[u8; 32],
    voucher_sig: &[u8; 64],
) -> Result<Vec<u8>, Lecm3Error> {
    if proof_bytes.len() != LECM3_PROOF_BYTES {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("proof must be {LECM3_PROOF_BYTES} B, got {}", proof_bytes.len()),
        ));
    }
    if public_inputs.len() != 6 {
        return Err(Lecm3Error::new(
            "WIRE_LEN_INVALID",
            format!("LECM3 needs 6 public inputs, got {}", public_inputs.len()),
        ));
    }
    if public_inputs[0] != domain_id_mint() {
        return Err(Lecm3Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet mint domain id 5,505,028",
        ));
    }
    let asset_tag = public_inputs[1];
    let asset_id = crate::fr_to_le_bytes(&asset_tag);
    let pool_bytes = crate::fr_to_le_bytes(&public_inputs[2]);
    if pool_bytes[8..].iter().any(|&b| b != 0) {
        return Err(Lecm3Error::new(
            "VALUE_BALANCE",
            "pool_in public input does not fit in u64",
        ));
    }
    let pool_in = u64::from_le_bytes(pool_bytes[..8].try_into().expect("8 bytes"));
    let ext_bytes = crate::fr_to_le_bytes(&public_inputs[3]);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecm3Error::new(
            "NON_CANONICAL",
            "ext_data_hash must be < 2^253",
        ));
    }
    let cm0 = crate::fr_to_le_bytes(&public_inputs[4]);
    let cm1 = crate::fr_to_le_bytes(&public_inputs[5]);

    let mut out = Vec::with_capacity(LECM3_BYTES);
    out.extend_from_slice(LECM3_MAGIC);
    out.push(LECM3_WIRE_VERSION);
    out.push(LECM3_KIND_K2);
    out.push(0);
    out.extend_from_slice(&pool_in.to_le_bytes());
    out.extend_from_slice(proof_bytes);
    out.extend_from_slice(&cm0);
    out.extend_from_slice(&cm1);
    out.extend_from_slice(&asset_id);
    out.extend_from_slice(&ext_bytes);
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&expiry_height.to_le_bytes());
    out.extend_from_slice(faucet_pk);
    out.extend_from_slice(voucher_sig);
    out.extend_from_slice(&(LECM3_BYTES as u32).to_le_bytes());
    debug_assert_eq!(out.len(), LECM3_BYTES);
    Ok(out)
}

/// Faucet voucher policy for a standalone `LECM3` bundle:
/// * domain `0x540004`; `ext_data_hash < 2^253`;
/// * `asset_id == 0^32` (native LEC); `pool_in == SHIELDED_FAUCET_DRIP_LEM`;
/// * `faucet_pk != 0^32`;
/// * `voucher_digest = voucher_digest_v3(genesis_hash, nonce, pool_in, expiry)`;
/// * `ext_data_hash == ext_mint(genesis_hash, voucher_digest, asset_id, pool_in)`.
///
/// The caller still verifies `voucher_sig` (Ed25519 over
/// [`voucher_sign_message_v3`]), checks nonce replay and `height <= expiry`.
pub fn check_lecm3_faucet_policy(
    parsed: &ParsedLecm3,
    genesis_hash: &[u8; 32],
) -> Result<(), Lecm3Error> {
    if parsed.public_inputs.len() != 6 || parsed.public_inputs[0] != domain_id_mint() {
        return Err(Lecm3Error::new(
            "DOMAIN_ID",
            "public_inputs[0] != LEC testnet mint domain id 5,505,028",
        ));
    }
    let ext_bytes = crate::fr_to_le_bytes(&parsed.ext_data_hash);
    if ext_bytes[31] & 0xE0 != 0 {
        return Err(Lecm3Error::new("NON_CANONICAL", "ext_data_hash must be < 2^253"));
    }
    if parsed.asset_id.iter().any(|&b| b != 0) {
        return Err(Lecm3Error::new(
            "ASSET_ID_INVALID",
            "faucet voucher LECM3 requires asset_id == 0^32 (native LEC)",
        ));
    }
    if parsed.pool_in != LECM3_FAUCET_DRIP_LEM {
        return Err(Lecm3Error::new(
            "VALUE_BALANCE",
            format!(
                "faucet voucher LECM3 requires pool_in == {LECM3_FAUCET_DRIP_LEM}, got {}",
                parsed.pool_in
            ),
        ));
    }
    if parsed.faucet_pk.iter().all(|&b| b == 0) {
        return Err(Lecm3Error::new(
            "WITNESS_INVALID",
            "faucet_pk must be a non-zero Ed25519 public key",
        ));
    }
    let voucher_digest =
        voucher_digest_v3(genesis_hash, parsed.nonce, parsed.pool_in, parsed.expiry_height);
    let expected_ext =
        compute_mint_ext_hash_v3(genesis_hash, &voucher_digest, &parsed.asset_id, parsed.pool_in);
    if parsed.ext_data_hash != expected_ext {
        return Err(Lecm3Error::new(
            "EXT_DATA_MISMATCH",
            "LECM3 ext_data_hash != ext_mint(genesis, voucher_digest, asset_id, pool_in)",
        ));
    }
    Ok(())
}
