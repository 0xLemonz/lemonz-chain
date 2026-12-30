//! Unified Action Bundle, TxEnvelope and ZIP-244-style separated `txid` / `wtxid`
//! (Blueprint §3.5, §3.6).
//!
//! * `txid` commits to consensus **effects** (header, bundle effecting digest = ciphertext,
//!   cmx/nf/cv/epk, value_balance, transparent bundle, memo commitment) but never to proof
//!   bytes, spend-auth signatures, randomized `rk` or the binding signature.
//! * `auth_digest` commits to the proof, signatures and memo body.
//! * `wtxid = BLAKE3(D_WTXID || txid || auth_digest)`; `txid || wtxid` is 64 bytes.

use crate::address::AddressError;
use crate::constants::*;
use crate::frame;
use crate::hash;
use crate::memo::{MemoBundle, MemoError};
use core::fmt;

/// Canonical tx/bundle codec error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxError {
    /// Invalid length / trailing bytes.
    InvalidLength,
    /// Unsupported version.
    UnsupportedVersion(u16),
    /// `padded_count` not in `{2, 8}`.
    InvalidPaddedCount(u8),
    /// Action/bundle limits violated.
    LimitExceeded(&'static str),
    /// `proof_len` field != actual proof length or exceeds frame budget.
    InvalidProofLen,
    /// Frame bucket exceeded.
    FrameExceeded { bucket: usize, used: usize },
    /// Canonical boolean / enum violation.
    NonCanonical(&'static str),
    /// Memo bundle error.
    Memo(MemoError),
}

impl TxError {
    pub const fn code(&self) -> &'static str {
        match self {
            TxError::FrameExceeded { .. } => "E-0202",
            TxError::InvalidProofLen => "E-0203",
            TxError::Memo(m) => m.code(),
            _ => "E-0201",
        }
    }
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxError::InvalidLength => write!(f, "E-0201: invalid length / trailing bytes"),
            TxError::UnsupportedVersion(v) => write!(f, "E-0201: unsupported version {v}"),
            TxError::InvalidPaddedCount(c) => write!(f, "E-0201: invalid padded_count {c}"),
            TxError::LimitExceeded(s) => write!(f, "E-0201: limit exceeded: {s}"),
            TxError::InvalidProofLen => write!(f, "E-0203: invalid proof_len"),
            TxError::FrameExceeded { bucket, used } => {
                write!(f, "E-0202: frame bucket {bucket} exceeded by {used} bytes")
            }
            TxError::NonCanonical(s) => write!(f, "E-0201: non-canonical: {s}"),
            TxError::Memo(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for TxError {}

impl From<MemoError> for TxError {
    fn from(e: MemoError) -> Self {
        TxError::Memo(e)
    }
}

/// One shielded Action (2,393 bytes on the wire).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// Pedersen value commitment (Pallas compressed, 32 B).
    pub cv: [u8; 32],
    /// Nullifier (field element, 32 B canonical).
    pub nullifier: [u8; 32],
    /// Randomized spend-auth key `rk = ak + [alpha]G` (Pallas compressed, 32 B).
    pub rk: [u8; 32],
    /// Note commitment `cmx` for the output note (32 B canonical field).
    pub cmx: [u8; 32],
    /// Ephemeral X25519 public key `epk` (32 B).
    pub epk_x25519: [u8; X25519_PK_BYTES],
    /// 1-byte view tag.
    pub view_tag: u8,
    /// RedPallas spend-authorization signature (64 B).
    pub spend_auth_sig: [u8; SPEND_AUTH_SIG_BYTES],
    /// `Kemeleon ML-KEM-1024 ct (1920) || XChaCha20-Poly1305 AEAD (184)` = 2,104 B.
    pub enc_ciphertext: [u8; ENC_CIPHERTEXT_BYTES],
    /// `AEAD tag (16) || sender recovery (48)` = 64 B.
    pub out_ciphertext: [u8; OUT_CIPHERTEXT_BYTES],
}

impl Action {
    /// Canonical LEC1 encoding (exactly 2,393 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ACTION_WIRE_BYTES);
        out.extend_from_slice(&self.cv);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&self.rk);
        out.extend_from_slice(&self.cmx);
        out.extend_from_slice(&self.epk_x25519);
        out.push(self.view_tag);
        out.extend_from_slice(&self.spend_auth_sig);
        out.extend_from_slice(&self.enc_ciphertext);
        out.extend_from_slice(&self.out_ciphertext);
        debug_assert_eq!(out.len(), ACTION_WIRE_BYTES);
        out
    }

    /// Strict decode of exactly one Action (2,393 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        if bytes.len() != ACTION_WIRE_BYTES {
            return Err(TxError::InvalidLength);
        }
        let mut pos = 0usize;
        let mut take = |n: usize| -> &[u8] {
            let s = &bytes[pos..pos + n];
            pos += n;
            s
        };
        let mut cv = [0u8; 32];
        cv.copy_from_slice(take(32));
        let mut nullifier = [0u8; 32];
        nullifier.copy_from_slice(take(32));
        let mut rk = [0u8; 32];
        rk.copy_from_slice(take(32));
        let mut cmx = [0u8; 32];
        cmx.copy_from_slice(take(32));
        let mut epk_x25519 = [0u8; X25519_PK_BYTES];
        epk_x25519.copy_from_slice(take(X25519_PK_BYTES));
        let view_tag = take(1)[0];
        let mut spend_auth_sig = [0u8; SPEND_AUTH_SIG_BYTES];
        spend_auth_sig.copy_from_slice(take(SPEND_AUTH_SIG_BYTES));
        let mut enc_ciphertext = [0u8; ENC_CIPHERTEXT_BYTES];
        enc_ciphertext.copy_from_slice(take(ENC_CIPHERTEXT_BYTES));
        let mut out_ciphertext = [0u8; OUT_CIPHERTEXT_BYTES];
        out_ciphertext.copy_from_slice(take(OUT_CIPHERTEXT_BYTES));
        Ok(Action {
            cv,
            nullifier,
            rk,
            cmx,
            epk_x25519,
            view_tag,
            spend_auth_sig,
            enc_ciphertext,
            out_ciphertext,
        })
    }

    /// Effecting bytes (excludes `rk` and `spend_auth_sig`).
    fn effecting_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ACTION_WIRE_BYTES - 96);
        out.extend_from_slice(&self.cv);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&self.cmx);
        out.extend_from_slice(&self.epk_x25519);
        out.push(self.view_tag);
        out.extend_from_slice(&self.enc_ciphertext);
        out.extend_from_slice(&self.out_ciphertext);
        out
    }
}

/// Cloud-LEC v2.0 canonical Action (`ACTION_V1_WIRE = 1,529 B`, Blueprint §5.5, `#523`).
///
/// Byte layout (exact):
/// `cmx[0..32] || nf[32..64] || cv[64..96] || rk[96..128] || epk[128..160] ||
/// view_tag[160] || enc_ct[161..1465] (X-Wing ct 1,120 + AEAD 184) || out_ct[1465..1529]`.
/// `spend_auth_sig` is NOT part of Cloud-LEC actions (the proof binds `rk = ak + [alpha]G`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionV1 {
    /// Output note commitment `cmx` (canonical field, 32 B).
    pub cmx: [u8; 32],
    /// Spend nullifier `nf` (canonical field, 32 B).
    pub nullifier: [u8; 32],
    /// Pedersen value commitment `cv` (compressed Pallas point, 32 B).
    pub cv: [u8; 32],
    /// Randomized spend-auth key `rk = ak + [alpha]·G` (32 B).
    pub rk: [u8; 32],
    /// X-Wing ephemeral public key (X25519 component of the X-Wing ciphertext, 32 B).
    pub epk: [u8; 32],
    /// 1-byte view tag.
    pub view_tag: u8,
    /// Per-output independent X-Wing ct (1,120) || AEAD tag+ct (184) = 1,304 B.
    pub enc_ct: [u8; ACTION_V1_ENC_CT_BYTES],
    /// Sender recovery: AEAD tag (16) || ct (48) = 64 B.
    pub out_ct: [u8; OUT_CIPHERTEXT_BYTES],
}

impl ActionV1 {
    /// Wire size constant for readability.
    pub const WIRE_BYTES: usize = ACTION_V1_WIRE_BYTES;

    /// Canonical 1,529-byte encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ACTION_V1_WIRE_BYTES);
        out.extend_from_slice(&self.cmx);
        out.extend_from_slice(&self.nullifier);
        out.extend_from_slice(&self.cv);
        out.extend_from_slice(&self.rk);
        out.extend_from_slice(&self.epk);
        out.push(self.view_tag);
        out.extend_from_slice(&self.enc_ct);
        out.extend_from_slice(&self.out_ct);
        debug_assert_eq!(out.len(), ACTION_V1_WIRE_BYTES);
        out
    }

    /// Strict decode of exactly one canonical `ActionV1` (1,529 B). Any other length
    /// (1,528 / 1,530 / shorter / longer) is rejected.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        if bytes.len() != ACTION_V1_WIRE_BYTES {
            return Err(TxError::InvalidLength);
        }
        let mut cmx = [0u8; 32];
        cmx.copy_from_slice(&bytes[0..32]);
        let mut nullifier = [0u8; 32];
        nullifier.copy_from_slice(&bytes[32..64]);
        let mut cv = [0u8; 32];
        cv.copy_from_slice(&bytes[64..96]);
        let mut rk = [0u8; 32];
        rk.copy_from_slice(&bytes[96..128]);
        let mut epk = [0u8; 32];
        epk.copy_from_slice(&bytes[128..160]);
        let view_tag = bytes[160];
        let mut enc_ct = [0u8; ACTION_V1_ENC_CT_BYTES];
        enc_ct.copy_from_slice(&bytes[161..161 + ACTION_V1_ENC_CT_BYTES]);
        let mut out_ct = [0u8; OUT_CIPHERTEXT_BYTES];
        out_ct.copy_from_slice(&bytes[161 + ACTION_V1_ENC_CT_BYTES..ACTION_V1_WIRE_BYTES]);
        Ok(ActionV1 {
            cmx,
            nullifier,
            cv,
            rk,
            epk,
            view_tag,
            enc_ct,
            out_ct,
        })
    }
}

/// ActionBundle with fixed, padded action count `{2, 8}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionBundle {
    pub version: u8,
    pub padded_count: u8,
    pub value_balance: i64,
    pub actions: Vec<Action>,
    pub proof_version: u16,
    pub proof: Vec<u8>,
    pub binding_sig: [u8; 64],
}

impl ActionBundle {
    /// Construct a bundle with strict validation of count, proof length and frame budget.
    pub fn new(
        padded_count: u8,
        value_balance: i64,
        actions: Vec<Action>,
        proof_version: u16,
        proof: Vec<u8>,
        binding_sig: [u8; 64],
    ) -> Result<Self, TxError> {
        if padded_count != 2 && padded_count != 8 {
            return Err(TxError::InvalidPaddedCount(padded_count));
        }
        if actions.len() != padded_count as usize {
            return Err(TxError::LimitExceeded("actions.len() != padded_count"));
        }
        if actions.len() > MAX_ACTION_SLOTS {
            return Err(TxError::LimitExceeded("more than 8 actions"));
        }
        let max_proof = frame::max_proof_bytes(padded_count)?;
        if proof.len() > max_proof {
            return Err(TxError::InvalidProofLen);
        }
        let bundle = ActionBundle {
            version: 1,
            padded_count,
            value_balance,
            actions,
            proof_version,
            proof,
            binding_sig,
        };
        bundle.check_frame_budget()?;
        Ok(bundle)
    }

    /// Wire size of the bundle (excluding tx envelope overhead and memo bundle).
    pub fn wire_size(&self) -> usize {
        ACTION_BUNDLE_FIXED_BYTES + self.actions.len() * ACTION_WIRE_BYTES + self.proof.len()
    }

    /// Canonical LEC1 encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_size());
        out.push(self.version);
        out.push(self.padded_count);
        out.extend_from_slice(&self.value_balance.to_le_bytes());
        for a in &self.actions {
            out.extend_from_slice(&a.to_bytes());
        }
        out.extend_from_slice(&self.proof_version.to_le_bytes());
        out.extend_from_slice(&(self.proof.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.proof);
        out.extend_from_slice(&self.binding_sig);
        out
    }

    /// Strict canonical decode.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TxError> {
        if bytes.len() < ACTION_BUNDLE_FIXED_BYTES {
            return Err(TxError::InvalidLength);
        }
        let version = bytes[0];
        if version != 1 {
            return Err(TxError::UnsupportedVersion(version as u16));
        }
        let padded_count = bytes[1];
        if padded_count != 2 && padded_count != 8 {
            return Err(TxError::InvalidPaddedCount(padded_count));
        }
        let value_balance = i64::from_le_bytes(bytes[2..10].try_into().unwrap());
        let actions_len = padded_count as usize * ACTION_WIRE_BYTES;
        let proof_hdr = 10 + actions_len;
        if bytes.len() < proof_hdr + 4 + 64 {
            return Err(TxError::InvalidLength);
        }
        let mut actions = Vec::with_capacity(padded_count as usize);
        for i in 0..padded_count as usize {
            let start = 10 + i * ACTION_WIRE_BYTES;
            actions.push(Action::from_bytes(
                &bytes[start..start + ACTION_WIRE_BYTES],
            )?);
        }
        let proof_version = u16::from_le_bytes(bytes[proof_hdr..proof_hdr + 2].try_into().unwrap());
        let proof_len =
            u16::from_le_bytes(bytes[proof_hdr + 2..proof_hdr + 4].try_into().unwrap()) as usize;
        let proof_start = proof_hdr + 4;
        let proof_end = proof_start
            .checked_add(proof_len)
            .ok_or(TxError::InvalidLength)?;
        if bytes.len() != proof_end + 64 {
            return Err(TxError::InvalidLength);
        }
        let proof = bytes[proof_start..proof_end].to_vec();
        if proof.len() > frame::max_proof_bytes(padded_count)? {
            return Err(TxError::InvalidProofLen);
        }
        let mut binding_sig = [0u8; 64];
        binding_sig.copy_from_slice(&bytes[proof_end..proof_end + 64]);
        let bundle = ActionBundle {
            version,
            padded_count,
            value_balance,
            actions,
            proof_version,
            proof,
            binding_sig,
        };
        bundle.check_frame_budget()?;
        Ok(bundle)
    }

    /// Bundle effecting digest (included in `txid`): everything except `rk`, spend-auth
    /// signatures, proof bytes and binding signature.
    pub fn effecting_digest(&self) -> [u8; 32] {
        let vb = self.value_balance.to_le_bytes();
        let version = [self.version, self.padded_count];
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.actions.len() + 1);
        parts.push(version.to_vec());
        parts.push(vb.to_vec());
        for a in &self.actions {
            parts.push(a.effecting_bytes());
        }
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        hash::domain_hash(hash::D_BUNDLE_EFFECT, &refs)
    }

    /// Per-action spend-auth digest: `BLAKE3(D_SPEND_AUTH || rk || spend_auth_sig)`.
    pub fn spend_auth_digests(&self) -> Vec<[u8; 32]> {
        self.actions
            .iter()
            .map(|a| hash::domain_hash(hash::D_SPEND_AUTH, &[&a.rk, &a.spend_auth_sig]))
            .collect()
    }

    /// `proof_digest = BLAKE3(D_PROOF || proof_version || proof_len || proof)`.
    pub fn proof_digest(&self) -> [u8; 32] {
        let pv = self.proof_version.to_le_bytes();
        let pl = (self.proof.len() as u16).to_le_bytes();
        hash::domain_hash(hash::D_PROOF, &[&pv, &pl, &self.proof])
    }

    /// `binding_sig_digest = BLAKE3(D_BINDING_SIG || binding_sig)`.
    pub fn binding_sig_digest(&self) -> [u8; 32] {
        hash::domain_hash(hash::D_BINDING_SIG, &[&self.binding_sig])
    }

    /// Validate that this bundle fits the single-frame bucket for its padded count.
    pub fn check_frame_budget(&self) -> Result<(), TxError> {
        let bucket = frame::bucket_for_padded_count(self.padded_count)?;
        let used = TX_ENVELOPE_OVERHEAD_BYTES
            + self.wire_size()
            + frame::memo_bundle_bytes(self.padded_count);
        if used > bucket {
            return Err(TxError::FrameExceeded { bucket, used });
        }
        Ok(())
    }
}

/// Anchor reference carried in `TxHeader`: `(root, height, block_time)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnchorRefWire {
    pub root: [u8; 32],
    pub height: u64,
    pub block_time: u64,
}

impl AnchorRefWire {
    pub const fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        let mut i = 0;
        while i < 32 {
            out[i] = self.root[i];
            i += 1;
        }
        let h = self.height.to_le_bytes();
        let t = self.block_time.to_le_bytes();
        i = 0;
        while i < 8 {
            out[32 + i] = h[i];
            out[40 + i] = t[i];
            i += 1;
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, TxError> {
        if b.len() != 48 {
            return Err(TxError::InvalidLength);
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(&b[..32]);
        let height = u64::from_le_bytes(b[32..40].try_into().unwrap());
        let block_time = u64::from_le_bytes(b[40..48].try_into().unwrap());
        Ok(AnchorRefWire {
            root,
            height,
            block_time,
        })
    }
}

/// Transaction header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxHeader {
    pub expiry_height: u64,
    pub fee_lem: u64,
    pub anchor: AnchorRefWire,
    pub transparent_digest: [u8; 32],
    pub shielded_digest: [u8; 32],
}

impl TxHeader {
    pub const fn size() -> usize {
        8 + 8 + 48 + 32 + 32
    }

    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[0..8].copy_from_slice(&self.expiry_height.to_le_bytes());
        out[8..16].copy_from_slice(&self.fee_lem.to_le_bytes());
        out[16..64].copy_from_slice(&self.anchor.to_bytes());
        out[64..96].copy_from_slice(&self.transparent_digest);
        out[96..128].copy_from_slice(&self.shielded_digest);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, TxError> {
        if b.len() != 128 {
            return Err(TxError::InvalidLength);
        }
        Ok(TxHeader {
            expiry_height: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            fee_lem: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            anchor: AnchorRefWire::from_bytes(&b[16..64])?,
            transparent_digest: b[64..96].try_into().unwrap(),
            shielded_digest: b[96..128].try_into().unwrap(),
        })
    }
}

/// Transparent input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransparentInput {
    pub prev_txid: [u8; 32],
    pub prev_vout: u32,
    pub sequence: u32,
}

/// Transparent output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransparentOutput {
    pub value_lem: u64,
    pub account_id: [u8; ACCOUNT_ID_BYTES],
}

/// Transparent bundle (at most 16 inputs and 16 outputs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparentBundle {
    pub inputs: Vec<TransparentInput>,
    pub outputs: Vec<TransparentOutput>,
}

impl TransparentBundle {
    pub fn to_bytes(&self) -> Result<Vec<u8>, TxError> {
        if self.inputs.len() > MAX_TRANSPARENT_INPUTS {
            return Err(TxError::LimitExceeded("transparent inputs > 16"));
        }
        if self.outputs.len() > MAX_TRANSPARENT_OUTPUTS {
            return Err(TxError::LimitExceeded("transparent outputs > 16"));
        }
        let mut out = Vec::with_capacity(2 + self.inputs.len() * 40 + self.outputs.len() * 28);
        out.push(self.inputs.len() as u8);
        out.push(self.outputs.len() as u8);
        for i in &self.inputs {
            out.extend_from_slice(&i.prev_txid);
            out.extend_from_slice(&i.prev_vout.to_le_bytes());
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        for o in &self.outputs {
            out.extend_from_slice(&o.value_lem.to_le_bytes());
            out.extend_from_slice(&o.account_id);
        }
        Ok(out)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, TxError> {
        if b.len() < 2 {
            return Err(TxError::InvalidLength);
        }
        let ni = b[0] as usize;
        let no = b[1] as usize;
        if ni > MAX_TRANSPARENT_INPUTS || no > MAX_TRANSPARENT_OUTPUTS {
            return Err(TxError::LimitExceeded("transparent bundle caps"));
        }
        let expected = 2 + ni * 40 + no * 28;
        if b.len() != expected {
            return Err(TxError::InvalidLength);
        }
        let mut pos = 2;
        let mut inputs = Vec::with_capacity(ni);
        for _ in 0..ni {
            let mut prev_txid = [0u8; 32];
            prev_txid.copy_from_slice(&b[pos..pos + 32]);
            let prev_vout = u32::from_le_bytes(b[pos + 32..pos + 36].try_into().unwrap());
            let sequence = u32::from_le_bytes(b[pos + 36..pos + 40].try_into().unwrap());
            pos += 40;
            inputs.push(TransparentInput {
                prev_txid,
                prev_vout,
                sequence,
            });
        }
        let mut outputs = Vec::with_capacity(no);
        for _ in 0..no {
            let value_lem = u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap());
            let mut account_id = [0u8; ACCOUNT_ID_BYTES];
            account_id.copy_from_slice(&b[pos + 8..pos + 28]);
            pos += 28;
            outputs.push(TransparentOutput {
                value_lem,
                account_id,
            });
        }
        Ok(TransparentBundle { inputs, outputs })
    }

    /// `transparent_effecting_digest = BLAKE3(D_TRANSPARENT_EFFECT || canonical_bytes)`.
    pub fn digest(&self) -> Result<[u8; 32], TxError> {
        let b = self.to_bytes()?;
        Ok(hash::domain_hash(hash::D_TRANSPARENT_EFFECT, &[&b]))
    }
}

/// Separated `txid`/`wtxid` pair (64 bytes together).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Txids {
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
}

impl Txids {
    /// 64-byte canonical representation: `txid || wtxid`.
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.txid);
        out[32..].copy_from_slice(&self.wtxid);
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, TxError> {
        if b.len() != 64 {
            return Err(TxError::InvalidLength);
        }
        Ok(Txids {
            txid: b[..32].try_into().unwrap(),
            wtxid: b[32..].try_into().unwrap(),
        })
    }
}

/// Complete transaction envelope (the parts needed for txid/wtxid/sighash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxEnvelope {
    pub version: u16,
    pub network_id: u8,
    pub consensus_branch: u32,
    pub header: TxHeader,
    pub bundle: Option<ActionBundle>,
    pub transparent: TransparentBundle,
    pub memo_bundle: Option<MemoBundle>,
}

impl TxEnvelope {
    /// Check the total single-frame size of this transaction (envelope > bucket rejected).
    pub fn check_frame_budget(&self) -> Result<(), TxError> {
        let padded = match &self.bundle {
            Some(b) => b.padded_count,
            None => 0,
        };
        let bucket = frame::bucket_for_padded_count(padded)?;
        let mut used = TX_ENVELOPE_OVERHEAD_BYTES;
        used += self.transparent.to_bytes()?.len();
        if let Some(b) = &self.bundle {
            used += b.wire_size();
        }
        if let Some(m) = &self.memo_bundle {
            if padded == 0 {
                return Err(TxError::LimitExceeded("memo bundle without action bundle"));
            }
            if m.chunk_count != padded {
                return Err(TxError::LimitExceeded("memo chunk_count != padded_count"));
            }
            used += m.wire_size();
        }
        if used > bucket {
            return Err(TxError::FrameExceeded { bucket, used });
        }
        Ok(())
    }

    /// `bundle_effecting_digest` (zero digest when no bundle).
    pub fn bundle_effecting_digest(&self) -> [u8; 32] {
        match &self.bundle {
            Some(b) => b.effecting_digest(),
            None => hash::domain_hash(hash::D_BUNDLE_EFFECT, &[&[0u8]]),
        }
    }

    /// `memo_commitment` (zero digest when no memo bundle).
    pub fn memo_commitment(&self) -> [u8; 32] {
        match &self.memo_bundle {
            Some(m) => m
                .memo_commitment()
                .unwrap_or_else(|_| hash::domain_hash(hash::D_MEMO_COMMIT, &[&[0u8]])),
            None => hash::domain_hash(hash::D_MEMO_COMMIT, &[&[0u8]]),
        }
    }

    /// `memo_body_digest` (zero digest when no memo bundle).
    pub fn memo_body_digest(&self) -> [u8; 32] {
        match &self.memo_bundle {
            Some(m) => m
                .memo_body_digest()
                .unwrap_or_else(|_| hash::domain_hash(hash::D_MEMO_BODY, &[&[0u8]])),
            None => hash::domain_hash(hash::D_MEMO_BODY, &[&[0u8]]),
        }
    }

    /// `auth_digest = BLAKE3(D_AUTH || proof_digest || spend_auth_digests ||
    /// binding_sig_digest || memo_body_digest)`.
    pub fn auth_digest(&self) -> [u8; 32] {
        let zero = hash::domain_hash(hash::D_PROOF, &[&[0u8]]);
        let proof_digest = self
            .bundle
            .as_ref()
            .map(|b| b.proof_digest())
            .unwrap_or(zero);
        let binding_sig_digest = self
            .bundle
            .as_ref()
            .map(|b| b.binding_sig_digest())
            .unwrap_or_else(|| hash::domain_hash(hash::D_BINDING_SIG, &[&[0u8]]));
        let spend_digests = self
            .bundle
            .as_ref()
            .map(|b| b.spend_auth_digests())
            .unwrap_or_default();
        let count = [spend_digests.len() as u8];
        let memo_body = self.memo_body_digest();
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(4 + spend_digests.len());
        parts.push(proof_digest.to_vec());
        parts.push(count.to_vec());
        for d in &spend_digests {
            parts.push(d.to_vec());
        }
        parts.push(binding_sig_digest.to_vec());
        parts.push(memo_body.to_vec());
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        hash::domain_hash(hash::D_AUTH, &refs)
    }

    /// `txid = BLAKE3(D_TXID || version || network_id || branch || TxHeader ||
    /// bundle_effecting_digest || transparent_effecting_digest || memo_commitment)`.
    pub fn txid(&self) -> [u8; 32] {
        let version = self.version.to_le_bytes();
        let network = [self.network_id];
        let branch = self.consensus_branch.to_le_bytes();
        let header = self.header.to_bytes();
        let bundle = self.bundle_effecting_digest();
        let transparent = self
            .transparent
            .digest()
            .unwrap_or_else(|_| hash::domain_hash(hash::D_TRANSPARENT_EFFECT, &[&[0u8]]));
        let memo = self.memo_commitment();
        hash::domain_hash(
            hash::D_TXID,
            &[
                &version,
                &network,
                &branch,
                &header,
                &bundle,
                &transparent,
                &memo,
            ],
        )
    }

    /// `wtxid = BLAKE3(D_WTXID || txid || auth_digest)`.
    pub fn wtxid(&self) -> [u8; 32] {
        let txid = self.txid();
        let auth = self.auth_digest();
        hash::domain_hash(hash::D_WTXID, &[&txid, &auth])
    }

    /// Both identifiers (64 B).
    pub fn txids(&self) -> Txids {
        Txids {
            txid: self.txid(),
            wtxid: self.wtxid(),
        }
    }

    /// `SIGHASH = BLAKE3(D_SIGHASH || txid || auth_digest || input_index || branch ||
    /// expiry_height || MSG_WTX)`.
    pub fn sighash(&self, input_index: u32) -> [u8; 32] {
        let txid = self.txid();
        let auth = self.auth_digest();
        let idx = input_index.to_le_bytes();
        let branch = self.consensus_branch.to_le_bytes();
        let expiry = self.header.expiry_height.to_le_bytes();
        let msg_wtx = hash::domain_key("LEC-v1-msg-wtx");
        hash::domain_hash(
            hash::D_SIGHASH,
            &[&txid, &auth, &idx, &branch, &expiry, &msg_wtx],
        )
    }
}

/// Re-export to keep `AddressError` in the public API lint-clean.
pub type UriAddressError = AddressError;
