//! ZIP-311-style **Signed Payment Disclosure** (`PaymentDisclosureV1`) and the
//! Penumbra-style **TransactionPerspective** (`TransactionViewV1`).
//!
//! * A disclosure is signed by an **authorized disclosure key** (RedPallas or Ed25519).
//!   The OVK only decrypts `out_ciphertext`; **OVK alone is never accepted as audit
//!   proof** — all-zero or fake OVKs are rejected (`E-0901 ZeroOrFakeOvk`).
//! * The verifier re-checks the note commitment against the transaction actions, the
//!   depth-32 NCT membership path for `leaf_index` under the anchor root, the anchor
//!   window (`AW-M-02` via `anchor_window_checks`), and opens the note with the disclosed
//!   `NotePlaintext` to confirm `value_lem`.
//! * Replays are rejected by `disclosure_id` and `(sender_pubkey, disclosure_nonce)`.

use crate::error::ComplianceError;
use lec_crypto::field::fp_to_repr;
use lec_crypto::note::{compute_cm, NotePlaintext};
use lec_crypto::redpallas;
use lec_primitives::address::UnifiedAddress;
use lec_primitives::constants::{Network, MEMO_CHUNK_BYTES};
use lec_primitives::hash;
use lec_primitives::tx::{ActionBundle, TxEnvelope};
use lec_state::anchor::{anchor_window_checks, AnchorRef};
use lec_state::merkle::{MerklePath, NoteCommitmentTree};
use pasta_curves::Fq;
use std::collections::HashSet;

/// Disclosure schema version.
pub const DISCLOSURE_VERSION: u16 = 1;
/// Perspective schema version.
pub const PERSPECTIVE_VERSION: u16 = 1;
/// Maximum memo bytes carried in a disclosure (2 memo chunks).
pub const MAX_DISCLOSURE_MEMO_BYTES: usize = 2 * MEMO_CHUNK_BYTES;

const D_DISCLOSURE_ID: &str = "LEC-v1-disclosure-id";
const D_DISCLOSURE_SIG: &str = "LEC-v1-disclosure-sig";
const D_PERSPECTIVE: &str = "LEC-v1-tx-perspective";

/// Signature scheme of the disclosure signer (decentralized selector).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisclosureSigScheme {
    RedPallas = 1,
    Ed25519 = 2,
}

impl DisclosureSigScheme {
    pub fn from_u8(v: u8) -> Result<Self, ComplianceError> {
        match v {
            1 => Ok(DisclosureSigScheme::RedPallas),
            2 => Ok(DisclosureSigScheme::Ed25519),
            _ => Err(ComplianceError::InvalidDisclosure(
                "unknown signature scheme",
            )),
        }
    }
}

/// Authorized disclosure public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedDisclosureKey {
    pub scheme: DisclosureSigScheme,
    pub pubkey: Vec<u8>,
}

impl AuthorizedDisclosureKey {
    pub fn redpallas_ak(ak: &pasta_curves::pallas::Point) -> Self {
        AuthorizedDisclosureKey {
            scheme: DisclosureSigScheme::RedPallas,
            pubkey: lec_crypto::field::point_to_bytes(ak).to_vec(),
        }
    }

    pub fn ed25519(key: &ed25519_dalek::VerifyingKey) -> Self {
        AuthorizedDisclosureKey {
            scheme: DisclosureSigScheme::Ed25519,
            pubkey: key.to_bytes().to_vec(),
        }
    }

    fn is_well_formed(&self) -> bool {
        !self.pubkey.is_empty()
            && !self.pubkey.iter().all(|b| *b == 0)
            && match self.scheme {
                DisclosureSigScheme::RedPallas => self.pubkey.len() == 32,
                DisclosureSigScheme::Ed25519 => self.pubkey.len() == 32,
            }
    }
}

/// Signer capability for disclosures (authorized key holder only).
pub enum DisclosureSigner {
    RedPallas(Fq),
    Ed25519(ed25519_dalek::SigningKey),
}

impl std::fmt::Debug for DisclosureSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DisclosureSigner(<redacted>)")
    }
}

/// ZIP-311-style signed payment disclosure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentDisclosureV1 {
    pub version: u16,
    pub network_id: u8,
    pub txid: [u8; 32],
    pub action_index: u32,
    pub note_commitment: [u8; 32],
    pub leaf_index: u64,
    pub anchor: AnchorRef,
    pub value_lem: u64,
    pub memo: Vec<u8>,
    pub recipient_zu: String,
    pub disclosure_nonce: [u8; 32],
    pub scheme: DisclosureSigScheme,
    pub sender_pubkey: Vec<u8>,
    pub sender_signature: Vec<u8>,
    pub disclosure_id: [u8; 32],
    /// Informational only — **never** accepted as audit proof.
    pub ovk: Option<[u8; 32]>,
}

impl PaymentDisclosureV1 {
    /// Compute `disclosure_id = BLAKE3(D_DISCLOSURE_ID || fields…)`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_id(
        network_id: u8,
        txid: &[u8; 32],
        action_index: u32,
        note_commitment: &[u8; 32],
        leaf_index: u64,
        anchor: &AnchorRef,
        value_lem: u64,
        recipient_zu: &str,
        disclosure_nonce: &[u8; 32],
    ) -> [u8; 32] {
        hash::domain_hash(
            D_DISCLOSURE_ID,
            &[
                &[network_id],
                txid,
                &action_index.to_le_bytes(),
                note_commitment,
                &leaf_index.to_le_bytes(),
                &anchor.to_bytes(),
                &value_lem.to_le_bytes(),
                recipient_zu.as_bytes(),
                disclosure_nonce,
            ],
        )
    }

    /// Build an unsigned disclosure (fields filled, `disclosure_id` computed).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        txid: [u8; 32],
        action_index: u32,
        note_commitment: [u8; 32],
        leaf_index: u64,
        anchor: AnchorRef,
        value_lem: u64,
        memo: Vec<u8>,
        recipient_zu: String,
        disclosure_nonce: [u8; 32],
    ) -> Result<Self, ComplianceError> {
        if memo.len() > MAX_DISCLOSURE_MEMO_BYTES {
            return Err(ComplianceError::InvalidDisclosure("memo too large"));
        }
        if !recipient_zu.is_empty() {
            UnifiedAddress::parse(&recipient_zu, network)
                .map_err(|_| ComplianceError::InvalidDisclosure("invalid recipient zu address"))?;
        }
        let network_id = network.network_id();
        let disclosure_id = Self::compute_id(
            network_id,
            &txid,
            action_index,
            &note_commitment,
            leaf_index,
            &anchor,
            value_lem,
            &recipient_zu,
            &disclosure_nonce,
        );
        Ok(PaymentDisclosureV1 {
            version: DISCLOSURE_VERSION,
            network_id,
            txid,
            action_index,
            note_commitment,
            leaf_index,
            anchor,
            value_lem,
            memo,
            recipient_zu,
            disclosure_nonce,
            scheme: DisclosureSigScheme::Ed25519,
            sender_pubkey: Vec::new(),
            sender_signature: Vec::new(),
            disclosure_id,
            ovk: None,
        })
    }

    /// Digest signed by the authorized disclosure key.
    pub fn signing_digest(&self) -> [u8; 32] {
        hash::domain_hash(
            D_DISCLOSURE_SIG,
            &[
                &self.disclosure_id,
                &self.txid,
                &[self.scheme as u8],
                &self.value_lem.to_le_bytes(),
            ],
        )
    }

    /// Sign with an authorized disclosure key (RedPallas or Ed25519).
    pub fn sign(&mut self, signer: &DisclosureSigner) -> Result<(), ComplianceError> {
        // Set scheme + public key first so the signing digest binds the right scheme.
        match signer {
            DisclosureSigner::RedPallas(ask) => {
                let ak = redpallas::public_key(*ask);
                self.scheme = DisclosureSigScheme::RedPallas;
                self.sender_pubkey = lec_crypto::field::point_to_bytes(&ak).to_vec();
                let msg = self.signing_digest();
                self.sender_signature = redpallas::sign(*ask, &msg).to_vec();
                Ok(())
            }
            DisclosureSigner::Ed25519(key) => {
                use ed25519_dalek::Signer;
                self.scheme = DisclosureSigScheme::Ed25519;
                self.sender_pubkey = key.verifying_key().to_bytes().to_vec();
                let msg = self.signing_digest();
                self.sender_signature = key.sign(&msg).to_bytes().to_vec();
                Ok(())
            }
        }
    }

    /// Verify the authorized-key signature (non-zero key, non-zero signature).
    pub fn verify_signature(&self) -> Result<(), ComplianceError> {
        if self.sender_pubkey.is_empty() || self.sender_pubkey.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidDisclosureSignature);
        }
        if self.sender_signature.len() != 64 || self.sender_signature.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidDisclosureSignature);
        }
        let msg = self.signing_digest();
        match self.scheme {
            DisclosureSigScheme::RedPallas => {
                let pk: [u8; 32] = self
                    .sender_pubkey
                    .as_slice()
                    .try_into()
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)?;
                let sig: [u8; 64] = self
                    .sender_signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)?;
                redpallas::verify(&pk, &msg, &sig)
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)
            }
            DisclosureSigScheme::Ed25519 => {
                use ed25519_dalek::{Signature, VerifyingKey};
                let pk: [u8; 32] = self
                    .sender_pubkey
                    .as_slice()
                    .try_into()
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)?;
                let vk = VerifyingKey::from_bytes(&pk)
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)?;
                let sig_bytes: [u8; 64] = self
                    .sender_signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)?;
                vk.verify_strict(&msg, &Signature::from_bytes(&sig_bytes))
                    .map_err(|_| ComplianceError::InvalidDisclosureSignature)
            }
        }
    }
}

/// Explicit rejection of "OVK-only" audit proofs: an OVK is a decryption key, not a
/// signature. All-zero or placeholder OVKs are rejected as fake.
pub fn reject_ovk_only_proof(ovk: &[u8; 32]) -> Result<(), ComplianceError> {
    if *ovk == [0u8; 32] {
        return Err(ComplianceError::ZeroOrFakeOvk);
    }
    // Even a well-formed OVK alone is not an authorized-key signature.
    Err(ComplianceError::InvalidDisclosureSignature)
}

/// Verification context for [`DisclosureVerifier::verify`].
pub struct DisclosureVerifyContext<'a> {
    pub network: Network,
    /// txid of the transaction the disclosure refers to.
    pub expected_txid: [u8; 32],
    /// `cmx` values of the transaction's actions (index = action index).
    pub action_cmxs: &'a [[u8; 32]],
    /// NCT root the anchor refers to (must equal `disclosure.anchor.root`).
    pub note_root: [u8; 32],
    /// NCT membership path of `note_commitment` in that root.
    pub merkle_path: &'a MerklePath,
    /// Tip height/time used for the anchor window (`AW-M-02`).
    pub tip_height: u64,
    pub tip_time: u64,
    /// Current UNIX time (disclosure freshness is checked against `tip_time`).
    pub now: u64,
    /// Authorized disclosure public keys.
    pub authorized_keys: &'a [AuthorizedDisclosureKey],
    /// Note opening proving `value_lem` against `note_commitment`.
    pub note_opening: &'a NotePlaintext,
}

/// Stateful verifier with replay protection.
#[derive(Clone, Debug, Default)]
pub struct DisclosureVerifier {
    seen_ids: HashSet<[u8; 32]>,
    seen_nonces: HashSet<(Vec<u8>, [u8; 32])>,
}

impl DisclosureVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Full ZIP-311-style verification.
    pub fn verify(
        &mut self,
        d: &PaymentDisclosureV1,
        ctx: &DisclosureVerifyContext,
    ) -> Result<(), ComplianceError> {
        let _ = ctx.now;
        if d.version != DISCLOSURE_VERSION {
            return Err(ComplianceError::InvalidDisclosure("unsupported version"));
        }
        if d.network_id != ctx.network.network_id() {
            return Err(ComplianceError::InvalidDisclosure("wrong network id"));
        }
        // OVK is informational only; all-zero/fake OVK is always rejected.
        if let Some(ovk) = &d.ovk {
            if *ovk == [0u8; 32] {
                return Err(ComplianceError::ZeroOrFakeOvk);
            }
        }
        // Recompute disclosure id.
        let expect_id = PaymentDisclosureV1::compute_id(
            d.network_id,
            &d.txid,
            d.action_index,
            &d.note_commitment,
            d.leaf_index,
            &d.anchor,
            d.value_lem,
            &d.recipient_zu,
            &d.disclosure_nonce,
        );
        if expect_id != d.disclosure_id {
            return Err(ComplianceError::InvalidDisclosure("disclosure_id mismatch"));
        }
        if d.disclosure_nonce.iter().all(|b| *b == 0) {
            return Err(ComplianceError::InvalidDisclosure("zero disclosure_nonce"));
        }
        // Authorized-key signature (never OVK-only).
        let key_ok = ctx
            .authorized_keys
            .iter()
            .any(|k| k.is_well_formed() && k.scheme == d.scheme && k.pubkey == d.sender_pubkey);
        if !key_ok {
            return Err(ComplianceError::InvalidDisclosureSignature);
        }
        d.verify_signature()?;
        // Tx / action binding.
        if d.txid != ctx.expected_txid {
            return Err(ComplianceError::DisclosureMismatch("txid mismatch"));
        }
        let idx = d.action_index as usize;
        if idx >= ctx.action_cmxs.len() {
            return Err(ComplianceError::DisclosureMismatch(
                "action_index out of range",
            ));
        }
        if ctx.action_cmxs[idx] != d.note_commitment {
            return Err(ComplianceError::DisclosureMismatch(
                "note_commitment does not match action cmx",
            ));
        }
        // Anchor + NCT membership for leaf_index.
        if d.anchor.root != ctx.note_root {
            return Err(ComplianceError::DisclosureMismatch(
                "anchor root != note root",
            ));
        }
        anchor_window_checks(&d.anchor, ctx.tip_height, ctx.tip_time)
            .map_err(|_| ComplianceError::DisclosureMismatch("anchor window (AW-M-02)"))?;
        if ctx.merkle_path.leaf_index != d.leaf_index {
            return Err(ComplianceError::DisclosureMismatch(
                "merkle path leaf_index mismatch",
            ));
        }
        if !NoteCommitmentTree::verify_membership(
            &ctx.note_root,
            &d.note_commitment,
            ctx.merkle_path,
        ) {
            return Err(ComplianceError::DisclosureMismatch(
                "NCT membership proof failed",
            ));
        }
        // Note opening → value binding.
        let cm = compute_cm(ctx.note_opening)
            .map_err(|_| ComplianceError::DisclosureMismatch("invalid note opening"))?;
        if fp_to_repr(cm) != d.note_commitment {
            return Err(ComplianceError::DisclosureMismatch(
                "note opening does not open note_commitment",
            ));
        }
        if ctx.note_opening.value_lem != d.value_lem {
            return Err(ComplianceError::DisclosureMismatch("value_lem mismatch"));
        }
        // Recipient validation.
        if !d.recipient_zu.is_empty() {
            UnifiedAddress::parse(&d.recipient_zu, ctx.network)
                .map_err(|_| ComplianceError::InvalidDisclosure("invalid recipient_zu"))?;
        }
        if d.memo.len() > MAX_DISCLOSURE_MEMO_BYTES {
            return Err(ComplianceError::InvalidDisclosure("memo too large"));
        }
        // Replay protection.
        if !self.seen_ids.insert(d.disclosure_id) {
            return Err(ComplianceError::DisclosureReplay);
        }
        if !self
            .seen_nonces
            .insert((d.sender_pubkey.clone(), d.disclosure_nonce))
        {
            return Err(ComplianceError::DisclosureReplay);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// TransactionPerspectiveV1 (Penumbra-style, versioned)
// ---------------------------------------------------------------------------------------------

/// Visible part of one action inside a perspective.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisibleAction {
    pub value_lem: Option<u64>,
    pub recipient_zu: Option<String>,
    pub memo: Option<Vec<u8>>,
}

/// One action view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionView {
    pub action_index: u32,
    pub cv: [u8; 32],
    pub nullifier: [u8; 32],
    pub rk: [u8; 32],
    pub cmx: [u8; 32],
    pub view_tag: u8,
    pub visible: Option<VisibleAction>,
}

/// One disclosed note opening: `(action_index, value_lem, rseed, rho, diversifier, pk_d)`.
pub type OpeningRecord = (u32, u64, [u8; 32], [u8; 32], [u8; 11], [u8; 32]);

/// Optional witness data exported with a perspective (auditor import).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerspectiveWitness {
    /// Per disclosed action note opening.
    pub openings: Vec<OpeningRecord>,
}

/// Penumbra-style transaction perspective (versioned schema).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionViewV1 {
    pub version: u16,
    pub network_id: u8,
    pub txid: [u8; 32],
    pub fee_lem: u64,
    pub value_balance: i64,
    pub action_views: Vec<ActionView>,
    pub memo_refs: Vec<[u8; 32]>,
    pub disclosure_refs: Vec<[u8; 32]>,
    pub witness: Option<PerspectiveWitness>,
}

impl TransactionViewV1 {
    /// Build a perspective from a transaction envelope's shielded bundle.
    pub fn from_envelope(
        network: Network,
        env: &TxEnvelope,
        disclosures: &[PaymentDisclosureV1],
    ) -> Result<Self, ComplianceError> {
        let bundle: &ActionBundle =
            env.bundle
                .as_ref()
                .ok_or(ComplianceError::InvalidDisclosure(
                    "tx has no action bundle",
                ))?;
        let mut action_views = Vec::with_capacity(bundle.actions.len());
        for (i, a) in bundle.actions.iter().enumerate() {
            let matching: Vec<&PaymentDisclosureV1> = disclosures
                .iter()
                .filter(|d| d.txid == env.txid() && d.action_index == i as u32)
                .collect();
            let visible = matching.first().map(|d| VisibleAction {
                value_lem: Some(d.value_lem),
                recipient_zu: if d.recipient_zu.is_empty() {
                    None
                } else {
                    Some(d.recipient_zu.clone())
                },
                memo: Some(d.memo.clone()),
            });
            action_views.push(ActionView {
                action_index: i as u32,
                cv: a.cv,
                nullifier: a.nullifier,
                rk: a.rk,
                cmx: a.cmx,
                view_tag: a.view_tag,
                visible,
            });
        }
        Ok(TransactionViewV1 {
            version: PERSPECTIVE_VERSION,
            network_id: network.network_id(),
            txid: env.txid(),
            fee_lem: env.header.fee_lem,
            value_balance: bundle.value_balance,
            action_views,
            memo_refs: Vec::new(),
            disclosure_refs: disclosures
                .iter()
                .filter(|d| d.txid == env.txid())
                .map(|d| d.disclosure_id)
                .collect(),
            witness: None,
        })
    }

    /// Canonical binary encoding (length-prefixed, no varint, deterministic).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LECPTV1\0");
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.network_id);
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.fee_lem.to_le_bytes());
        out.extend_from_slice(&self.value_balance.to_le_bytes());
        out.extend_from_slice(&(self.action_views.len() as u32).to_le_bytes());
        for a in &self.action_views {
            out.extend_from_slice(&a.action_index.to_le_bytes());
            out.extend_from_slice(&a.cv);
            out.extend_from_slice(&a.nullifier);
            out.extend_from_slice(&a.rk);
            out.extend_from_slice(&a.cmx);
            out.push(a.view_tag);
            match &a.visible {
                None => out.push(0),
                Some(v) => {
                    out.push(1);
                    match v.value_lem {
                        None => out.push(0),
                        Some(val) => {
                            out.push(1);
                            out.extend_from_slice(&val.to_le_bytes());
                        }
                    }
                    match &v.recipient_zu {
                        None => out.push(0),
                        Some(s) => {
                            out.push(1);
                            out.extend_from_slice(&(s.len() as u16).to_le_bytes());
                            out.extend_from_slice(s.as_bytes());
                        }
                    }
                    match &v.memo {
                        None => out.push(0),
                        Some(m) => {
                            out.push(1);
                            out.extend_from_slice(&(m.len() as u16).to_le_bytes());
                            out.extend_from_slice(m);
                        }
                    }
                }
            }
        }
        out.extend_from_slice(&(self.memo_refs.len() as u32).to_le_bytes());
        for m in &self.memo_refs {
            out.extend_from_slice(m);
        }
        out.extend_from_slice(&(self.disclosure_refs.len() as u32).to_le_bytes());
        for d in &self.disclosure_refs {
            out.extend_from_slice(d);
        }
        out.push(if self.witness.is_some() { 1 } else { 0 });
        if let Some(w) = &self.witness {
            out.extend_from_slice(&(w.openings.len() as u32).to_le_bytes());
            for (idx, val, rseed, rho, d, pk_d) in &w.openings {
                out.extend_from_slice(&idx.to_le_bytes());
                out.extend_from_slice(&val.to_le_bytes());
                out.extend_from_slice(rseed);
                out.extend_from_slice(rho);
                out.extend_from_slice(d);
                out.extend_from_slice(pk_d);
            }
        }
        out
    }

    /// Strict decode of [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ComplianceError> {
        let e = || ComplianceError::Encoding("truncated perspective");
        if bytes.len() < 8 || &bytes[..8] != b"LECPTV1\0" {
            return Err(ComplianceError::Encoding("bad perspective magic"));
        }
        let mut p = 8usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], ComplianceError> {
            if *p + n > bytes.len() {
                return Err(e());
            }
            let s = &bytes[*p..*p + n];
            *p += n;
            Ok(s)
        };
        let version = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap());
        if version != PERSPECTIVE_VERSION {
            return Err(ComplianceError::Encoding("unsupported perspective version"));
        }
        let network_id = take(&mut p, 1)?[0];
        let txid: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let fee_lem = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let value_balance = i64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let an = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let mut action_views = Vec::with_capacity(an.min(64));
        for _ in 0..an {
            let action_index = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            let cv: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let nullifier: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let rk: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let cmx: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            let view_tag = take(&mut p, 1)?[0];
            let visible = match take(&mut p, 1)?[0] {
                0 => None,
                1 => {
                    let value_lem = match take(&mut p, 1)?[0] {
                        0 => None,
                        1 => Some(u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap())),
                        _ => return Err(e()),
                    };
                    let recipient_zu = match take(&mut p, 1)?[0] {
                        0 => None,
                        1 => {
                            let l =
                                u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
                            Some(String::from_utf8(take(&mut p, l)?.to_vec()).map_err(|_| e())?)
                        }
                        _ => return Err(e()),
                    };
                    let memo = match take(&mut p, 1)?[0] {
                        0 => None,
                        1 => {
                            let l =
                                u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
                            Some(take(&mut p, l)?.to_vec())
                        }
                        _ => return Err(e()),
                    };
                    Some(VisibleAction {
                        value_lem,
                        recipient_zu,
                        memo,
                    })
                }
                _ => return Err(e()),
            };
            action_views.push(ActionView {
                action_index,
                cv,
                nullifier,
                rk,
                cmx,
                view_tag,
                visible,
            });
        }
        let mn = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let mut memo_refs = Vec::with_capacity(mn.min(64));
        for _ in 0..mn {
            memo_refs.push(take(&mut p, 32)?.try_into().unwrap());
        }
        let dn = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let mut disclosure_refs = Vec::with_capacity(dn.min(64));
        for _ in 0..dn {
            disclosure_refs.push(take(&mut p, 32)?.try_into().unwrap());
        }
        let witness = match take(&mut p, 1)?[0] {
            0 => None,
            1 => {
                let on = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
                let mut openings = Vec::with_capacity(on.min(64));
                for _ in 0..on {
                    let idx = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
                    let val = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
                    let rseed: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
                    let rho: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
                    let d: [u8; 11] = take(&mut p, 11)?.try_into().unwrap();
                    let pk_d: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
                    openings.push((idx, val, rseed, rho, d, pk_d));
                }
                Some(PerspectiveWitness { openings })
            }
            _ => return Err(e()),
        };
        if p != bytes.len() {
            return Err(ComplianceError::Encoding("trailing perspective bytes"));
        }
        Ok(TransactionViewV1 {
            version,
            network_id,
            txid,
            fee_lem,
            value_balance,
            action_views,
            memo_refs,
            disclosure_refs,
            witness,
        })
    }

    /// Digest of the perspective (for pinning/export integrity).
    pub fn digest(&self) -> [u8; 32] {
        hash::domain_hash(D_PERSPECTIVE, &[&self.encode()])
    }

    /// Check that every `disclosure_ref` corresponds to a valid disclosure for this tx.
    pub fn verify_disclosure_refs(
        &self,
        disclosures: &[PaymentDisclosureV1],
    ) -> Result<(), ComplianceError> {
        for id in &self.disclosure_refs {
            let d = disclosures.iter().find(|d| &d.disclosure_id == id).ok_or(
                ComplianceError::InvalidDisclosure("perspective references missing disclosure"),
            )?;
            if d.txid != self.txid {
                return Err(ComplianceError::DisclosureMismatch("ref txid mismatch"));
            }
            let view = self
                .action_views
                .iter()
                .find(|v| v.action_index == d.action_index)
                .ok_or(ComplianceError::DisclosureMismatch("ref action missing"))?;
            if view.cmx != d.note_commitment {
                return Err(ComplianceError::DisclosureMismatch("ref cmx mismatch"));
            }
            if let Some(vis) = &view.visible {
                if let Some(v) = vis.value_lem {
                    if v != d.value_lem {
                        return Err(ComplianceError::DisclosureMismatch(
                            "visible value mismatch",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Convenience helper: compute a disclosure's action `cmx` list from a bundle.
pub fn bundle_cmxs(env: &TxEnvelope) -> Vec<[u8; 32]> {
    env.bundle
        .as_ref()
        .map(|b| b.actions.iter().map(|a| a.cmx).collect())
        .unwrap_or_default()
}
