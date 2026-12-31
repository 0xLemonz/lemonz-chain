//! Phase 14B **MASP v3** hash/binding helpers: `ext_data_hash_v3` (74 B preimage,
//! `action_kind` 0x00 TRANSFER / 0x01 BURN / 0x02 FEE_BURN), fee-burn binding
//! (`LEC_MASP_FEE_V3`), `MintNoteCircuit` mint binding (`LEC_MINT_V3`), faucet voucher
//! digest (`LEC_FAUCET_VOUCHER_V3`) and private asset-id derivation (`TAG_ASSET_V3`).
//!
//! Every digest that becomes a circuit public input is masked to its low **253 bits**
//! (`& (1 << 253) − 1`) so it is always a canonical `Fr < 2^253 < q`.

use crate::poseidon::{hash_asset_tag_v3, hash_lp_asset_v3};
use crate::prover::{fr_to_le_bytes, parse_public_input};
use ark_bn254::Fr;
use ark_ff::Zero;
use sha2::{Digest, Sha256};

/// `action_kind` for a shielded → shielded `z→z` transfer (`pool_out == 0`).
pub const ACTION_KIND_TRANSFER: u8 = 0x00;
/// `action_kind` for a public-amount burn (asset revealed by `boundary_asset_tag`).
pub const ACTION_KIND_BURN: u8 = 0x01;
/// `action_kind` for a 5 LEC fee burn (`LECMA1 CREATE_ASSET` only).
pub const ACTION_KIND_FEE_BURN: u8 = 0x02;

/// `ext_data_hash_v3` preimage domain (15 B, no trailing NUL).
pub const EXT_DATA_DOMAIN_V3: &[u8] = b"LEC_EXT_DATA_V3";
/// Fee-burn binding preimage domain (15 B, no trailing NUL).
pub const FEE_BURN_DOMAIN_V3: &[u8] = b"LEC_MASP_FEE_V3";
/// Mint binding preimage domain (11 B, no trailing NUL).
pub const MINT_DOMAIN_V3: &[u8] = b"LEC_MINT_V3";
/// Faucet voucher digest domain (21 B, no trailing NUL).
pub const FAUCET_VOUCHER_DOMAIN_V3: &[u8] = b"LEC_FAUCET_VOUCHER_V3";
/// `ext_data_hash_v3` keeps the low 253 bits of the SHA-256 digest (`< 2^253 < q`).
pub const EXT_DATA_HASH_BITS_V3: usize = 253;
/// Fixed LEC testnet chain id byte (also the `chain_id_len` is 1).
pub const CHAIN_ID_V3: u8 = 0x54;
/// LEC testnet network id byte.
pub const NETWORK_ID_V3: u8 = 0x54;
/// Fixed faucet voucher drip: 10 LEC = 1,000,000,000 lemoni.
pub const SHIELDED_FAUCET_DRIP_LEM: u64 = 1_000_000_000;
/// Token-creation fee burn: 5 LEC = 500,000,000 lemoni.
pub const FEE_BURN_LEM: u64 = 500_000_000;
/// Maximum supply bound reused from the v1/v2 economy (`21,000,000 LEC × 10^8`).
pub const LECS3_MAX_SUPPLY_LEM: u64 = 21_000_000 * 100_000_000;

/// Mask a 32-byte little-endian integer to its low 253 bits (canonical `Fr`).
pub fn mask253_bytes(bytes: &mut [u8; 32]) {
    bytes[31] &= 0x1F;
}

/// Interpret 32 little-endian bytes as a canonical masked-253-bit `Fr`.
pub fn mask253_fr(bytes: &[u8; 32]) -> Fr {
    let mut masked = *bytes;
    mask253_bytes(&mut masked);
    parse_public_input(&masked).expect("masked 253-bit integer is always < 2^253 < q")
}

/// 32-byte big-endian SHA-256 digest of a byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Canonical 74-byte `ext_data_hash_v3` preimage:
///
/// ```text
/// utf8("LEC_EXT_DATA_V3") ‖ u8(chain_id_len) ‖ u8(chain_id) ‖ u8(action_kind)
///   ‖ asset_id[32] ‖ u64le(pool_out) ‖ u64le(fee_lem) ‖ u64le(deadline_height)
/// ```
pub fn ext_data_preimage_v3(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    asset_id: &[u8; 32],
    pool_out: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(74);
    pre.extend_from_slice(EXT_DATA_DOMAIN_V3);
    pre.push(chain_id_len);
    pre.push(chain_id);
    pre.push(action_kind);
    pre.extend_from_slice(asset_id);
    pre.extend_from_slice(&pool_out.to_le_bytes());
    pre.extend_from_slice(&fee_lem.to_le_bytes());
    pre.extend_from_slice(&deadline_height.to_le_bytes());
    pre
}

/// Raw 32-byte SHA-256 digest of the canonical v3 preimage (before the 253-bit mask).
pub fn ext_data_digest_v3(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    asset_id: &[u8; 32],
    pool_out: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> [u8; 32] {
    let pre = ext_data_preimage_v3(
        chain_id_len,
        chain_id,
        action_kind,
        asset_id,
        pool_out,
        fee_lem,
        deadline_height,
    );
    sha256_bytes(&pre)
}

/// **Canonical `ext_data_hash_v3`:** `int_le(SHA-256(preimage)) & ((1 << 253) − 1)`.
pub fn compute_ext_data_hash_v3(
    chain_id_len: u8,
    chain_id: u8,
    action_kind: u8,
    asset_id: &[u8; 32],
    pool_out: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> Fr {
    let mut masked = ext_data_digest_v3(
        chain_id_len,
        chain_id,
        action_kind,
        asset_id,
        pool_out,
        fee_lem,
        deadline_height,
    );
    mask253_bytes(&mut masked);
    parse_public_input(&masked).expect("masked 253-bit digest is always < 2^253 < q")
}

/// Convenience for the fixed LEC testnet chain id (`chain_id_len = 1`, `0x54`).
pub fn ext_data_hash_v3(
    action_kind: u8,
    asset_id: &[u8; 32],
    pool_out: u64,
    fee_lem: u64,
    deadline_height: u64,
) -> Fr {
    compute_ext_data_hash_v3(
        1,
        CHAIN_ID_V3,
        action_kind,
        asset_id,
        pool_out,
        fee_lem,
        deadline_height,
    )
}

/// `ext_data_hash_v3` of a canonical **TRANSFER** bundle (the constant null hash
/// `a2ea8d74…4714`, §3.11).
pub fn ext_data_hash_transfer_v3() -> Fr {
    ext_data_hash_v3(ACTION_KIND_TRANSFER, &[0u8; 32], 0, 0, 0)
}

/// `ext_data_hash_v3` of a **BURN** bundle (kind `0x01`).
pub fn ext_data_hash_burn_v3(asset_id: &[u8; 32], pool_out: u64, deadline_height: u64) -> Fr {
    ext_data_hash_v3(ACTION_KIND_BURN, asset_id, pool_out, 0, deadline_height)
}

/// 111-byte `feeExt` preimage: `"LEC_MASP_FEE_V3" ‖ create_digest[32] ‖ asset_id[32] ‖
/// icon_sha256[32]`.
pub fn fee_ext_preimage_v3(
    create_digest: &[u8; 32],
    asset_id: &[u8; 32],
    icon_sha256: &[u8; 32],
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(111);
    pre.extend_from_slice(FEE_BURN_DOMAIN_V3);
    pre.extend_from_slice(create_digest);
    pre.extend_from_slice(asset_id);
    pre.extend_from_slice(icon_sha256);
    pre
}

/// Raw SHA-256 digest of the `feeExt` preimage.
pub fn fee_ext_digest_v3(
    create_digest: &[u8; 32],
    asset_id: &[u8; 32],
    icon_sha256: &[u8; 32],
) -> [u8; 32] {
    sha256_bytes(&fee_ext_preimage_v3(create_digest, asset_id, icon_sha256))
}

/// **`feeExt(create_digest, asset_id, icon_sha256)`** — `ext_data_hash_v3` of the
/// 5 LEC `FEE_BURN` bundle inside `LECMA1 CREATE_ASSET`.
pub fn compute_fee_ext_hash_v3(
    create_digest: &[u8; 32],
    asset_id: &[u8; 32],
    icon_sha256: &[u8; 32],
) -> Fr {
    let mut masked = fee_ext_digest_v3(create_digest, asset_id, icon_sha256);
    mask253_bytes(&mut masked);
    parse_public_input(&masked).expect("masked 253-bit digest is always < 2^253 < q")
}

/// 114-byte mint-binding preimage:
/// `"LEC_MINT_V3" ‖ u8(1) ‖ u8(0x54) ‖ u8(0x54) ‖ genesis_hash[32] ‖
/// auth_digest[32] ‖ asset_id[32] ‖ u64le(pool_in)`.
pub fn mint_ext_preimage_v3(
    genesis_hash: &[u8; 32],
    auth_digest: &[u8; 32],
    asset_id: &[u8; 32],
    pool_in: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(114);
    pre.extend_from_slice(MINT_DOMAIN_V3);
    pre.push(1u8);
    pre.push(CHAIN_ID_V3);
    pre.push(NETWORK_ID_V3);
    pre.extend_from_slice(genesis_hash);
    pre.extend_from_slice(auth_digest);
    pre.extend_from_slice(asset_id);
    pre.extend_from_slice(&pool_in.to_le_bytes());
    pre
}

/// Raw SHA-256 digest of the mint-binding preimage.
pub fn mint_ext_digest_v3(
    genesis_hash: &[u8; 32],
    auth_digest: &[u8; 32],
    asset_id: &[u8; 32],
    pool_in: u64,
) -> [u8; 32] {
    sha256_bytes(&mint_ext_preimage_v3(
        genesis_hash,
        auth_digest,
        asset_id,
        pool_in,
    ))
}

/// **`ext_mint(genesis_hash, auth_digest, asset_id, pool_in)`** — the public
/// `ext_data_hash` of `MintNoteCircuit` (`LECM3` faucet voucher or `LECMA1` create /
/// mint bundles). `auth_digest` is the voucher digest or the create/mint-body digest.
pub fn compute_mint_ext_hash_v3(
    genesis_hash: &[u8; 32],
    auth_digest: &[u8; 32],
    asset_id: &[u8; 32],
    pool_in: u64,
) -> Fr {
    let mut masked = mint_ext_digest_v3(genesis_hash, auth_digest, asset_id, pool_in);
    mask253_bytes(&mut masked);
    parse_public_input(&masked).expect("masked 253-bit digest is always < 2^253 < q")
}

/// 80-byte faucet voucher digest preimage:
/// `"LEC_FAUCET_VOUCHER_V3" ‖ u8(1) ‖ u8(0x54) ‖ u8(0x54) ‖ genesis_hash[32] ‖
/// u64le(nonce) ‖ u64le(value_lem) ‖ u64le(expiry_height)`.
pub fn voucher_digest_preimage_v3(
    genesis_hash: &[u8; 32],
    nonce: u64,
    value_lem: u64,
    expiry_height: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(80);
    pre.extend_from_slice(FAUCET_VOUCHER_DOMAIN_V3);
    pre.push(1u8);
    pre.push(CHAIN_ID_V3);
    pre.push(NETWORK_ID_V3);
    pre.extend_from_slice(genesis_hash);
    pre.extend_from_slice(&nonce.to_le_bytes());
    pre.extend_from_slice(&value_lem.to_le_bytes());
    pre.extend_from_slice(&expiry_height.to_le_bytes());
    pre
}

/// `voucher_digest = SHA-256("LEC_FAUCET_VOUCHER_V3" ‖ 1 ‖ 0x54 ‖ 0x54 ‖ genesis_hash ‖
/// u64le(nonce) ‖ u64le(value_lem) ‖ u64le(expiry_height))`.
pub fn voucher_digest_v3(
    genesis_hash: &[u8; 32],
    nonce: u64,
    value_lem: u64,
    expiry_height: u64,
) -> [u8; 32] {
    sha256_bytes(&voucher_digest_preimage_v3(
        genesis_hash,
        nonce,
        value_lem,
        expiry_height,
    ))
}

/// Error returned by [`derive_asset_tag_v3`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetTagError {
    /// `Poseidon1(0x12, …)` evaluated to 0, which is reserved exclusively for native
    /// LEC (`asset_id == 0^32`); the creator must re-roll `creation_salt`.
    ZeroAssetTag,
}

impl core::fmt::Display for AssetTagError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AssetTagError::ZeroAssetTag => {
                write!(f, "derived asset tag is 0 (reserved for native LEC)")
            }
        }
    }
}

impl std::error::Error for AssetTagError {}

/// Private token asset-id derivation (`#773`):
///
/// ```text
/// *_fr          = int_le(x) & (2^253 − 1)
/// asset_id_fr   = Poseidon1(0x12, [creator_ot_pk_fr, creation_salt_fr, metadata_hash_fr])
/// asset_id      = LE32(asset_id_fr)
/// ```
///
/// Rejects `asset_id_fr == 0` (reserved for native LEC, `E-1121 ASSET_ID_INVALID`).
pub fn derive_asset_tag_v3(
    creator_ot_pk: &[u8; 32],
    creation_salt: &[u8; 32],
    metadata_hash: &[u8; 32],
) -> Result<Fr, AssetTagError> {
    let pk_fr = mask253_fr(creator_ot_pk);
    let salt_fr = mask253_fr(creation_salt);
    let meta_fr = mask253_fr(metadata_hash);
    let tag = hash_asset_tag_v3(pk_fr, salt_fr, meta_fr);
    if tag.is_zero() {
        return Err(AssetTagError::ZeroAssetTag);
    }
    Ok(tag)
}

/// `asset_id = LE32(asset_tag)` — the canonical 32-byte wire identity of a token.
pub fn asset_id_from_tag(tag: Fr) -> [u8; 32] {
    fr_to_le_bytes(&tag)
}

/// Parse a canonical 32-byte `asset_id` back into its `Fr` tag (`< q`; `0` = LEC).
pub fn asset_tag_from_id(asset_id: &[u8; 32]) -> Option<Fr> {
    parse_public_input(asset_id)
}

/// Synthetic LP-share asset tag: `lp_asset_tag = Poseidon1(0x13, [asset0_tag, asset1_tag])`.
pub fn lp_asset_tag_v3(asset0_tag: Fr, asset1_tag: Fr) -> Fr {
    hash_lp_asset_v3(asset0_tag, asset1_tag)
}

/// Confirm a 32-byte word is a canonical BN254 `Fr` (`< q`).
pub fn is_canonical_fr_word(word: &[u8; 32]) -> bool {
    parse_public_input(word).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_ext_hash_vectors_match_blueprint() {
        // §3.11 golden vectors (verified independently with Node/Python SHA-256).
        let transfer = ext_data_hash_transfer_v3();
        assert_eq!(
            hex::encode(fr_to_le_bytes(&transfer)),
            "a2ea8d746addc4f8d5c9223f58db927952466f0b873a2059ff961b42b8114714"
        );
        let fee = ext_data_hash_v3(ACTION_KIND_FEE_BURN, &[0u8; 32], FEE_BURN_LEM, 0, 0);
        assert_eq!(
            hex::encode(fr_to_le_bytes(&fee)),
            "08dca8217c6fc873f0a65215c1201b837d0d3eac6603c176d0a687801b3c4d0f"
        );
        let sample_tag = [
            0xe2, 0xda, 0x5a, 0x66, 0x52, 0x87, 0x52, 0x6f, 0xba, 0x71, 0x49, 0xea, 0x9e, 0xf1,
            0xa3, 0x2d, 0xaa, 0x53, 0xef, 0x20, 0x56, 0x20, 0x55, 0xb4, 0x20, 0x14, 0x44, 0x6b,
            0x35, 0x9e, 0x79, 0x12,
        ];
        let burn = ext_data_hash_burn_v3(&sample_tag, 250_000_000, 0);
        assert_eq!(
            hex::encode(fr_to_le_bytes(&burn)),
            "62b71735e179d613e2548fd0af1778de8acba1826944fc1f5c55c94411805b1a"
        );
    }
}
