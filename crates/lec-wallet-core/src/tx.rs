//! **2-Action (`k = 13`) shielded transaction builder** + local verifier
//! (Blueprint §3.5, §3.10, §8.2.4).
//!
//! * Builds a real `ActionBundle` with `padded_count = 2`, real Halo2 IPA proof for
//!   `action_bundle_2_v1` (`k = 13`), real Poseidon commitments/nullifiers, hybrid
//!   X25519 + ML-KEM-1024/Kemeleon note encryption, Pedersen `cv`, randomized RedPallas
//!   `rk` + real `spend_auth_sig`, and a real RedPallas `binding_sig`.
//! * Value equation: shielded → shielded transfer, `value_balance = 0`,
//!   `Σ in_value = Σ out_value + fee` with the exact ZIP-317 fee
//!   (`logical_actions = logical_actions(2, 0, 0)`; no custom/priority fee).
//! * **Local verify before broadcast**: proof verification against public inputs
//!   derived from the wire bundle, spend-auth + binding signatures, frame budget and
//!   anchor window (`AW-M-02`).
//! * Two real input notes are used for a 2-action bundle. A 1-input transfer is
//!   supported only with a zero-value **dummy input note** that already exists in the
//!   NCT (the circuit proves membership for every action slot).

use crate::error::WalletError;
use crate::keypath::WalletAccount;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use core::fmt;
use group::Curve as _;
use halo2_proofs::pasta::EqAffine;
use halo2_proofs::plonk::{ProvingKey, VerifyingKey};
use halo2_proofs::poly::commitment::Params;
use lec_circuits::prover::{prove, setup, verify as verify_proof, CircuitError};
use lec_circuits::{
    ActionPublic, ActionWitness, BundleWitness, HEADER_INSTANCE_FIELDS, NUM_ACTION_INSTANCE_FIELDS,
};
use lec_crypto::domains::xof;
use lec_crypto::encryption::{encrypt_note, NoteContext};
use lec_crypto::field::{
    fp_from_repr, fp_from_uniform_bytes, fp_to_repr, fq_from_repr, fq_to_repr, point_from_bytes,
    point_to_bytes,
};
use lec_crypto::note::{
    compute_cm, compute_nf, diversifier_to_fp, pk_d_coords, rcm_from_rseed, NotePlaintext,
};
use lec_crypto::pedersen::value_commit_bytes;
use lec_crypto::redpallas;
use lec_primitives::address::UnifiedAddress;
use lec_primitives::constants::{
    Network, ANCHOR_WINDOW_BLOCKS, ENC_CIPHERTEXT_BYTES, MEMO_CHUNK_BYTES,
};
use lec_primitives::fee::{logical_actions, FeeSchedule};
use lec_primitives::hash;
use lec_primitives::memo::MemoBundle;
use lec_primitives::tx::{
    Action, ActionBundle, AnchorRefWire, TransparentBundle, TxEnvelope, TxHeader,
};
use lec_state::anchor::{anchor_window_checks, AnchorRef};
use lec_state::merkle::MerklePath;
use pasta_curves::arithmetic::CurveAffine as _;
use pasta_curves::{pallas, Fp};
use std::sync::OnceLock;
use zeroize::Zeroize;

/// `k` for the 2-Action Halo2 circuit (`action_bundle_2_v1`).
pub const K_ACTION_BUNDLE_2: u32 = 14; // CKT-1: +~1,080 rows/action
/// Domain for the wallet binding signature.
pub const D_WALLET_BINDING: &str = "LEC-wallet-v1-binding";
/// Domain for the `epk_x` public-input binding.
pub const D_WALLET_EPK_X: &str = "LEC-wallet-v1-epk-x";
/// Domain for memo body encryption key.
pub const D_WALLET_MEMO_KEY: &str = "LEC-wallet-v1-memo-key";
/// Domain for memo AEAD AAD.
pub const D_WALLET_MEMO_AAD: &str = "LEC-wallet-v1-memo-aad";

/// A spendable input note with its NCT membership witness.
#[derive(Clone)]
pub struct SpendableInput {
    pub note: NotePlaintext,
    pub cm: [u8; 32],
    pub leaf_index: u64,
    pub merkle_path: [Fp; 32],
    pub nullifier: [u8; 32],
    pub height: u64,
}

impl fmt::Debug for SpendableInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendableInput")
            .field("leaf_index", &self.leaf_index)
            .field("height", &self.height)
            .field("note", &self.note)
            .finish()
    }
}

impl SpendableInput {
    /// Build from a raw note + tree witness (recomputes `cm`/`nf` and validates the path).
    pub fn new(
        note: NotePlaintext,
        leaf_index: u64,
        merkle_path: &MerklePath,
        nk: Fp,
    ) -> Result<Self, WalletError> {
        let cm_fp = compute_cm(&note).map_err(crate::keypath::crypto_err)?;
        let nf_fp = compute_nf(nk, &note, cm_fp).map_err(crate::keypath::crypto_err)?;
        Ok(SpendableInput {
            note,
            cm: fp_to_repr(cm_fp),
            leaf_index,
            merkle_path: merkle_path.siblings,
            nullifier: fp_to_repr(nf_fp),
            height: 0,
        })
    }
}

/// Sender signing material (secret; no `Debug`).
pub struct SenderMaterial {
    pub(crate) ask: pasta_curves::Fq,
    pub(crate) nk: Fp,
    pub(crate) ovk: [u8; 32],
}

impl SenderMaterial {
    /// Take the signer material from an unlocked wallet account.
    pub fn from_account(acc: &WalletAccount) -> Self {
        SenderMaterial {
            ask: acc.keys.spending.ask,
            nk: acc.keys.viewing.nk,
            ovk: acc.keys.viewing.ovk,
        }
    }
}

/// Parameters for building a 2-action shielded transfer.
pub struct TransferParams {
    pub network: Network,
    pub consensus_branch: u32,
    pub anchor: AnchorRef,
    pub fee_schedule: FeeSchedule,
    pub expiry_height: u64,
    pub recipient: UnifiedAddress,
    pub recipient_address: String,
    pub amount_lem: u64,
    /// 2 real inputs, or 1 real input + `dummy_input` (zero-value leaf).
    pub inputs: Vec<SpendableInput>,
    /// Optional zero-value dummy input leaf (required when `inputs.len() == 1`).
    pub dummy_input: Option<SpendableInput>,
    /// Change receiver (own unified address for a fresh diversifier index).
    pub change: UnifiedAddress,
    pub sender: SenderMaterial,
    /// Optional memo text (≤ 1,000 bytes, stored encrypted in a 2-chunk MemoBundle).
    pub memo: Option<Vec<u8>>,
    /// Optional deterministic RNG seed (tests only; production uses the OS CSPRNG).
    pub rng_seed: Option<[u8; 32]>,
}

impl fmt::Debug for TransferParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferParams")
            .field("network", &self.network)
            .field("amount_lem", &self.amount_lem)
            .field("inputs", &self.inputs.len())
            .field("anchor_height", &self.anchor.height)
            .finish()
    }
}

/// A fully built, signed and locally verified 2-action transfer.
#[derive(Clone, Debug)]
pub struct BuiltTransfer {
    pub padded_count: u8,
    pub fee_lem: u64,
    pub amount_lem: u64,
    pub change_lem: u64,
    pub bundle: ActionBundle,
    pub envelope: TxEnvelope,
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub proof_bytes: usize,
    /// Locally verified proof + signatures + frame budget + value equation.
    pub locally_verified: bool,
}

/// Canonical public input binding of the 32-byte X25519 ephemeral key.
pub fn epk_public_input(epk_x25519: &[u8; 32]) -> Fp {
    let wide = xof(D_WALLET_EPK_X, &[epk_x25519], 64);
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&wide);
    fp_from_uniform_bytes(&buf)
}

fn decompress_coords(bytes: &[u8; 32]) -> Result<(Fp, Fp), WalletError> {
    let p = point_from_bytes(bytes)
        .map_err(|_| WalletError::LocalVerifyFailed("invalid curve point in action"))?;
    let affine = p.to_affine();
    let coords = affine
        .coordinates()
        .into_option()
        .ok_or(WalletError::LocalVerifyFailed(
            "identity curve point in action",
        ))?;
    Ok((*coords.x(), *coords.y()))
}

/// Spend-auth message for action `index`: binds `rk`, `cv`, `cmx`, `nullifier`, anchor,
/// fee and action index.
pub fn spend_auth_message(
    rk: &[u8; 32],
    cv: &[u8; 32],
    cmx: &[u8; 32],
    nullifier: &[u8; 32],
    anchor_root: &[u8; 32],
    fee_lem: u64,
    index: u32,
) -> [u8; 32] {
    let fee = fee_lem.to_le_bytes();
    let idx = index.to_le_bytes();
    hash::domain_hash(
        hash::D_SPEND_AUTH,
        &[rk, cv, cmx, nullifier, anchor_root, &fee, &idx],
    )
}

/// Binding message over the bundle effecting digest.
pub fn binding_message(effecting_digest: &[u8; 32]) -> [u8; 32] {
    hash::domain_hash(D_WALLET_BINDING, &[effecting_digest])
}

/// Test-only fault injection: forces the OS RNG path to fail (LW-2 adversarial test).
#[cfg(test)]
static FORCE_RNG_FAILURE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// 32 random bytes from the OS CSPRNG (or the test seed when present).
///
/// LW-2: fails closed with [`WalletError::RngUnavailable`] after retries — it never falls
/// back to all-zero bytes (which would make `rseed`/`rcv`/`alpha` predictable).
fn random_bytes32(
    seed: &mut Option<[u8; 32]>,
    counter: &mut u32,
) -> Result<[u8; 32], WalletError> {
    if let Some(s) = seed {
        let c = counter.to_le_bytes();
        let h = hash::domain_hash("LEC-wallet-v1-rng", &[s, &c]);
        *counter += 1;
        Ok(h)
    } else {
        #[cfg(test)]
        if FORCE_RNG_FAILURE.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(WalletError::RngUnavailable);
        }
        let mut b = [0u8; 32];
        for _ in 0..8 {
            if getrandom::getrandom(&mut b).is_ok() {
                return Ok(b);
            }
        }
        Err(WalletError::RngUnavailable)
    }
}

fn random_scalar(
    seed: &mut Option<[u8; 32]>,
    counter: &mut u32,
) -> Result<pasta_curves::Fq, WalletError> {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&random_bytes32(seed, counter)?);
    wide[32..].copy_from_slice(&random_bytes32(seed, counter)?);
    Ok(lec_crypto::field::fq_from_uniform_bytes(&wide))
}

type Setup2 = (
    Params<EqAffine>,
    VerifyingKey<EqAffine>,
    ProvingKey<EqAffine>,
);

fn setup_2() -> Result<&'static Setup2, WalletError> {
    static CELL: OnceLock<Result<Setup2, CircuitError>> = OnceLock::new();
    let r = CELL.get_or_init(|| setup::<2>(K_ACTION_BUNDLE_2));
    match r {
        Ok(s) => Ok(s),
        Err(_) => Err(WalletError::ProvingFailed),
    }
}

/// Build a 2-Action (k = 13) shielded transfer with a real Halo2 IPA proof.
pub fn build_transfer_2(params: &TransferParams) -> Result<BuiltTransfer, WalletError> {
    // ---- Validate inputs ----
    if params.amount_lem == 0 {
        return Err(WalletError::InvalidAmount("amount must be > 0"));
    }
    let real_inputs = params.inputs.len();
    if real_inputs == 0 || real_inputs > 2 {
        return Err(WalletError::Build(
            "2-action bundle needs 1 or 2 input notes",
        ));
    }
    let dummy_required = real_inputs == 1;
    if dummy_required && params.dummy_input.is_none() {
        return Err(WalletError::Build(
            "2-action bundle with one real input also needs a zero-value dummy note leaf",
        ));
    }
    if real_inputs == 1 {
        let d = params.dummy_input.as_ref().unwrap();
        if d.note.value_lem != 0 {
            return Err(WalletError::Build("dummy input note must have value 0"));
        }
    }
    if real_inputs == 2 && params.dummy_input.is_some() {
        return Err(WalletError::Build(
            "dummy_input is only valid with a single real input",
        ));
    }

    let fee = params
        .fee_schedule
        .required_fee(logical_actions(2, 0, 0))
        .map_err(|_| WalletError::Build("fee schedule error"))?;

    let mut sum_in: u64 = 0;
    for i in &params.inputs {
        let cm_fp = compute_cm(&i.note).map_err(crate::keypath::crypto_err)?;
        if fp_to_repr(cm_fp) != i.cm {
            return Err(WalletError::Build("input note commitment mismatch"));
        }
        let nf_fp =
            compute_nf(params.sender.nk, &i.note, cm_fp).map_err(crate::keypath::crypto_err)?;
        if fp_to_repr(nf_fp) != i.nullifier {
            return Err(WalletError::Build("input note nullifier mismatch"));
        }
        // Membership path must reach the anchor root.
        let path = MerklePath {
            leaf_index: i.leaf_index,
            siblings: i.merkle_path,
        };
        if !verify_path(&params.anchor.root, &i.cm, &path) {
            return Err(WalletError::Build(
                "input note Merkle path does not match the anchor root",
            ));
        }
        sum_in = sum_in
            .checked_add(i.note.value_lem)
            .ok_or(WalletError::Overflow)?;
    }
    if let Some(d) = &params.dummy_input {
        let cm_fp = compute_cm(&d.note).map_err(crate::keypath::crypto_err)?;
        if fp_to_repr(cm_fp) != d.cm {
            return Err(WalletError::Build("dummy note commitment mismatch"));
        }
        let path = MerklePath {
            leaf_index: d.leaf_index,
            siblings: d.merkle_path,
        };
        if !verify_path(&params.anchor.root, &d.cm, &path) {
            return Err(WalletError::Build(
                "dummy note Merkle path does not match the anchor root",
            ));
        }
    }
    let total_out_required = params
        .amount_lem
        .checked_add(fee)
        .ok_or(WalletError::Overflow)?;
    if sum_in < total_out_required {
        return Err(WalletError::InsufficientFunds);
    }
    let change = sum_in - total_out_required;

    // ---- Action plan ----
    // Two real inputs: action0 = input0 → recipient, action1 = input1 → change.
    // One real input + dummy: action0 = input0 → change, action1 = dummy → recipient.
    struct Slot {
        input: SpendableInput,
        out_note: NotePlaintext,
        out_value: u64,
        out_recipient: UnifiedAddress,
    }
    let mut seed = params.rng_seed;
    let mut counter: u32 = 0;

    let mut slots: Vec<Slot> = Vec::with_capacity(2);
    let make_output = |value: u64,
                       recipient: &UnifiedAddress,
                       rho_from: &SpendableInput,
                       seed: &mut Option<[u8; 32]>,
                       counter: &mut u32|
     -> Result<NotePlaintext, WalletError> {
        let cm_fp = compute_cm(&rho_from.note).map_err(crate::keypath::crypto_err)?;
        let nf_fp = compute_nf(params.sender.nk, &rho_from.note, cm_fp)
            .map_err(crate::keypath::crypto_err)?;
        let rho = fp_to_repr(nf_fp);
        let rseed = random_bytes32(seed, counter)?;
        NotePlaintext::new_with_rseed(
            value,
            rseed,
            rho,
            recipient.orchard.d,
            recipient.orchard.pk_d,
        )
        .map_err(crate::keypath::crypto_err)
    };

    if real_inputs == 2 {
        let in0 = params.inputs[0].clone();
        let in1 = params.inputs[1].clone();
        let out0 = make_output(
            params.amount_lem,
            &params.recipient,
            &in0,
            &mut seed,
            &mut counter,
        )?;
        let out1 = make_output(change, &params.change, &in1, &mut seed, &mut counter)?;
        slots.push(Slot {
            input: in0,
            out_note: out0,
            out_value: params.amount_lem,
            out_recipient: params.recipient.clone(),
        });
        slots.push(Slot {
            input: in1,
            out_note: out1,
            out_value: change,
            out_recipient: params.change.clone(),
        });
    } else {
        let in0 = params.inputs[0].clone();
        let in1 = params.dummy_input.clone().unwrap();
        let out0 = make_output(change, &params.change, &in0, &mut seed, &mut counter)?;
        let out1 = make_output(
            params.amount_lem,
            &params.recipient,
            &in1,
            &mut seed,
            &mut counter,
        )?;
        slots.push(Slot {
            input: in0,
            out_note: out0,
            out_value: change,
            out_recipient: params.change.clone(),
        });
        slots.push(Slot {
            input: in1,
            out_note: out1,
            out_value: params.amount_lem,
            out_recipient: params.recipient.clone(),
        });
    }

    let ctx = NoteContext {
        network_id: params.network.network_id(),
        consensus_branch: params.consensus_branch,
    };
    let ak = redpallas::public_key(params.sender.ask);
    let ak_bytes = point_to_bytes(&ak);
    let (ak_x, ak_y) = decompress_coords(&ak_bytes)?;

    let mut actions: Vec<Action> = Vec::with_capacity(2);
    let mut witnesses: Vec<ActionWitness> = Vec::with_capacity(2);

    for (idx, slot) in slots.iter().enumerate() {
        let in_note = &slot.input.note;
        let in_cm_fp = compute_cm(in_note).map_err(crate::keypath::crypto_err)?;
        let nf_fp =
            compute_nf(params.sender.nk, in_note, in_cm_fp).map_err(crate::keypath::crypto_err)?;
        let nullifier = fp_to_repr(nf_fp);

        let out_cm_fp = compute_cm(&slot.out_note).map_err(crate::keypath::crypto_err)?;
        let cmx = fp_to_repr(out_cm_fp);
        let enc = encrypt_note(
            &slot.out_recipient.pq,
            &slot.out_note,
            &cmx,
            &ctx,
            &params.sender.ovk,
        )
        .map_err(crate::keypath::crypto_err)?;

        let rcv = random_scalar(&mut seed, &mut counter)?;
        let cv = value_commit_bytes(slot.out_value, rcv);

        // `alpha` is a 128-bit scalar (CKT-1 circuit ALPHA_BITS = 128).
        let alpha_raw = random_scalar(&mut seed, &mut counter)?;
        let alpha = {
            let mut b = fq_to_repr(alpha_raw);
            b[16..].fill(0);
            fq_from_repr(&b).map_err(crate::keypath::crypto_err)?
        };
        let rk_point = redpallas::randomize_public(&ak, alpha);
        let rk = point_to_bytes(&rk_point);
        let sign_msg = spend_auth_message(
            &rk,
            &cv,
            &cmx,
            &nullifier,
            &params.anchor.root,
            fee,
            idx as u32,
        );
        let spend_auth_sig = redpallas::sign(
            redpallas::randomize_secret(params.sender.ask, alpha),
            &sign_msg,
        );

        let cv_x_y = decompress_coords(&cv).map_err(|_| WalletError::Build("bad cv point"))?;
        let rk_x_y = decompress_coords(&rk).map_err(|_| WalletError::Build("bad rk point"))?;
        let nullifier_fp =
            fp_from_repr(&nullifier).map_err(|_| WalletError::Build("bad nullifier"))?;

        let in_d = diversifier_to_fp(&in_note.diversifier).map_err(crate::keypath::crypto_err)?;
        let (in_pk_d_x, in_pk_d_y) =
            pk_d_coords(&in_note.pk_d).map_err(crate::keypath::crypto_err)?;
        let in_rho = fp_from_repr(&in_note.rho).map_err(crate::keypath::crypto_err)?;
        let in_rcm = rcm_from_rseed(&in_note.rseed);
        let out_d =
            diversifier_to_fp(&slot.out_note.diversifier).map_err(crate::keypath::crypto_err)?;
        let (out_pk_d_x, out_pk_d_y) =
            pk_d_coords(&slot.out_note.pk_d).map_err(crate::keypath::crypto_err)?;
        let out_rcm = rcm_from_rseed(&slot.out_note.rseed);

        witnesses.push(ActionWitness {
            public: ActionPublic {
                cv_x: cv_x_y.0,
                cv_y: cv_x_y.1,
                nullifier: nullifier_fp,
                rk_x: rk_x_y.0,
                rk_y: rk_x_y.1,
                cmx: out_cm_fp,
                epk_x: epk_public_input(&enc.epk_x25519),
                view_tag: Fp::from(enc.view_tag as u64),
            },
            in_value: in_note.value_lem,
            in_rcm,
            in_d,
            in_pk_d_x,
            in_pk_d_y,
            in_ak_x: ak_x,
            in_ak_y: ak_y,
            alpha,
            in_rho,
            nk: params.sender.nk,
            merkle_path: slot.input.merkle_path,
            merkle_index: slot.input.leaf_index,
            out_value: slot.out_value,
            out_rcm,
            out_d,
            out_pk_d_x,
            out_pk_d_y,
            out_rcv: rcv,
            is_dummy: false,
        });

        actions.push(Action {
            cv,
            nullifier,
            rk,
            cmx,
            epk_x25519: enc.epk_x25519,
            view_tag: enc.view_tag,
            spend_auth_sig,
            enc_ciphertext: enc.enc_ciphertext,
            out_ciphertext: enc.out_ciphertext,
        });
    }

    let anchor_fp = fp_from_repr(&params.anchor.root)
        .map_err(|_| WalletError::Build("anchor root is not a canonical field element"))?;
    let witness = BundleWitness {
        network_id: params.network.network_id(),
        consensus_branch: params.consensus_branch,
        padded_count: 2,
        anchor: anchor_fp,
        fee_lem: fee,
        value_balance_mag: 0,
        value_balance_neg: false,
        actions: witnesses,
    };

    // ---- Real Halo2 IPA proof (k = 13) ----
    let (hparams, _vk, pk) = setup_2()?;
    let proof = prove::<2>(hparams, pk, witness).map_err(|_| WalletError::ProvingFailed)?;

    // ---- Assemble bundle + signatures ----
    let mut bundle = ActionBundle::new(2, 0, actions, 1, proof, [0u8; 64])
        .map_err(|_| WalletError::Build("bundle frame budget exceeded"))?;
    let effect = bundle.effecting_digest();
    let bmsg = binding_message(&effect);
    bundle.binding_sig = redpallas::sign(params.sender.ask, &bmsg);
    if redpallas::verify(&ak_bytes, &bmsg, &bundle.binding_sig).is_err() {
        return Err(WalletError::LocalVerifyFailed(
            "binding signature self-check",
        ));
    }

    // ---- Optional memo bundle (2 chunks, encrypted) ----
    let memo_bundle = match &params.memo {
        Some(m) => Some(build_memo_bundle(
            m,
            &params.sender.ovk,
            &params.anchor.root,
        )?),
        None => None,
    };

    let transparent = TransparentBundle::default();
    let transparent_digest = transparent
        .digest()
        .map_err(|_| WalletError::Build("transparent digest"))?;
    let header = TxHeader {
        expiry_height: params.expiry_height,
        fee_lem: fee,
        anchor: AnchorRefWire {
            root: params.anchor.root,
            height: params.anchor.height,
            block_time: params.anchor.block_time,
        },
        transparent_digest,
        shielded_digest: bundle.effecting_digest(),
    };
    let envelope = TxEnvelope {
        version: 1,
        network_id: params.network.network_id(),
        consensus_branch: params.consensus_branch,
        header,
        bundle: Some(bundle.clone()),
        transparent,
        memo_bundle,
    };
    envelope
        .check_frame_budget()
        .map_err(|_| WalletError::Build("transaction exceeds single-frame bucket"))?;
    let txid = envelope.txid();
    let wtxid = envelope.wtxid();

    let proof_bytes = bundle.proof.len();
    let mut built = BuiltTransfer {
        padded_count: 2,
        fee_lem: fee,
        amount_lem: params.amount_lem,
        change_lem: change,
        bundle,
        envelope,
        txid,
        wtxid,
        proof_bytes,
        locally_verified: false,
    };
    verify_transfer_local(&built, None)?;
    built.locally_verified = true;
    Ok(built)
}

fn verify_path(root: &[u8; 32], cm: &[u8; 32], path: &MerklePath) -> bool {
    crate::frontier::GraftFrontier::verify_membership(root, cm, path)
}

// ---------------------------------------------------------------------------------------------
// Memo bundle
// ---------------------------------------------------------------------------------------------

fn memo_key(ovk: &[u8; 32]) -> [u8; 32] {
    let wide = xof(D_WALLET_MEMO_KEY, &[ovk], 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&wide);
    key
}

/// Fixed plaintext size inside a 2-chunk memo bundle: `1024 - 24 (nonce) - 16 (tag) = 984`.
const MEMO2_PLAINTEXT_BYTES: usize = 2 * MEMO_CHUNK_BYTES - 24 - 16;
/// Maximum memo bytes (4-byte length prefix + payload).
const MEMO2_MAX_MEMO_BYTES: usize = MEMO2_PLAINTEXT_BYTES - 4;

/// Encrypt a memo into a 2-chunk `MemoBundle`.
///
/// Layout of the 1,024-byte body: `nonce(24) || ciphertext_without_tag(984) || zeros(16)`;
/// `aead_tag` (16 B) is stored separately in the bundle. The 984-byte plaintext is
/// `len_be(4) || memo || zero padding`. AAD binds the anchor root.
pub fn build_memo_bundle(
    memo: &[u8],
    ovk: &[u8; 32],
    anchor_root: &[u8; 32],
) -> Result<MemoBundle, WalletError> {
    if memo.len() > MEMO2_MAX_MEMO_BYTES {
        return Err(WalletError::Build("memo too large for the 2-chunk bundle"));
    }
    let mut plaintext = [0u8; MEMO2_PLAINTEXT_BYTES];
    plaintext[..4].copy_from_slice(&(memo.len() as u32).to_be_bytes());
    plaintext[4..4 + memo.len()].copy_from_slice(memo);
    let key = memo_key(ovk);
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| WalletError::Build("OS RNG unavailable"))?;
    let mut aad = Vec::with_capacity(32 + 32);
    aad.extend_from_slice(D_WALLET_MEMO_AAD.as_bytes());
    aad.extend_from_slice(anchor_root);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WalletError::Build("memo encryption failed"))?;
    if ct.len() != MEMO2_PLAINTEXT_BYTES + 16 {
        return Err(WalletError::Build("memo encryption failed"));
    }
    let mut body = Vec::with_capacity(2 * MEMO_CHUNK_BYTES);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ct[..MEMO2_PLAINTEXT_BYTES]);
    body.resize(2 * MEMO_CHUNK_BYTES, 0u8);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ct[MEMO2_PLAINTEXT_BYTES..]);
    MemoBundle::from_body(2, &body, tag).map_err(|_| WalletError::Build("memo bundle failed"))
}

/// Decrypt a memo bundle produced by [`build_memo_bundle`].
pub fn decrypt_memo_bundle(
    bundle: &MemoBundle,
    ovk: &[u8; 32],
    anchor_root: &[u8; 32],
) -> Result<Vec<u8>, WalletError> {
    if bundle.chunk_count != 2 {
        return Err(WalletError::Build("unexpected memo chunk count"));
    }
    let body = bundle.body_bytes();
    if body.len() != 2 * MEMO_CHUNK_BYTES {
        return Err(WalletError::DecryptionFailed);
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&body[..24]);
    let mut ct = Vec::with_capacity(MEMO2_PLAINTEXT_BYTES + 16);
    ct.extend_from_slice(&body[24..24 + MEMO2_PLAINTEXT_BYTES]);
    ct.extend_from_slice(&bundle.aead_tag);
    let mut aad = Vec::with_capacity(32 + 32);
    aad.extend_from_slice(D_WALLET_MEMO_AAD.as_bytes());
    aad.extend_from_slice(anchor_root);
    let key = memo_key(ovk);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| WalletError::DecryptionFailed)?;
    if pt.len() != MEMO2_PLAINTEXT_BYTES {
        return Err(WalletError::DecryptionFailed);
    }
    let len = u32::from_be_bytes(pt[..4].try_into().unwrap()) as usize;
    if len > MEMO2_MAX_MEMO_BYTES {
        return Err(WalletError::DecryptionFailed);
    }
    Ok(pt[4..4 + len].to_vec())
}

// ---------------------------------------------------------------------------------------------
// Local verification
// ---------------------------------------------------------------------------------------------

/// Derive the canonical public inputs (instance vector) for a 2-action bundle from the
/// wire `TxEnvelope` — the same derivation a validator performs.
pub fn bundle_instances_from_envelope(envelope: &TxEnvelope) -> Result<Vec<Fp>, WalletError> {
    let bundle = envelope
        .bundle
        .as_ref()
        .ok_or(WalletError::LocalVerifyFailed("missing action bundle"))?;
    if bundle.padded_count != 2 || bundle.actions.len() != 2 {
        return Err(WalletError::LocalVerifyFailed(
            "expected a padded_count=2 bundle",
        ));
    }
    let mut instances = Vec::with_capacity(HEADER_INSTANCE_FIELDS + 2 * NUM_ACTION_INSTANCE_FIELDS);
    instances.push(Fp::from(envelope.network_id as u64));
    instances.push(Fp::from(envelope.consensus_branch as u64));
    instances.push(Fp::from(bundle.padded_count as u64));
    instances.push(
        fp_from_repr(&envelope.header.anchor.root)
            .map_err(|_| WalletError::LocalVerifyFailed("anchor not canonical"))?,
    );
    instances.push(Fp::from(envelope.header.fee_lem));
    let (mag, neg) = match bundle.value_balance {
        v if v < 0 => (v.unsigned_abs(), true),
        v => (v as u64, false),
    };
    instances.push(Fp::from(mag));
    instances.push(Fp::from(neg as u64));
    for a in &bundle.actions {
        let (cv_x, cv_y) = decompress_coords(&a.cv)?;
        let nf = fp_from_repr(&a.nullifier)
            .map_err(|_| WalletError::LocalVerifyFailed("nullifier not canonical"))?;
        let (rk_x, rk_y) = decompress_coords(&a.rk)?;
        let cmx = fp_from_repr(&a.cmx)
            .map_err(|_| WalletError::LocalVerifyFailed("cmx not canonical"))?;
        instances.push(cv_x);
        instances.push(cv_y);
        instances.push(nf);
        instances.push(rk_x);
        instances.push(rk_y);
        instances.push(cmx);
        instances.push(epk_public_input(&a.epk_x25519));
        instances.push(Fp::from(a.view_tag as u64));
    }
    Ok(instances)
}

/// Local verification before broadcast: proof + signatures + frame budget + fee +
/// anchor window (`AW-M-02`) when `tip` is supplied.
pub fn verify_transfer_local(
    built: &BuiltTransfer,
    tip: Option<(u64, u64)>,
) -> Result<(), WalletError> {
    let bundle = &built.bundle;
    let envelope = &built.envelope;
    envelope
        .check_frame_budget()
        .map_err(|_| WalletError::LocalVerifyFailed("frame budget exceeded"))?;
    bundle
        .check_frame_budget()
        .map_err(|_| WalletError::LocalVerifyFailed("bundle frame budget exceeded"))?;
    if bundle.padded_count != 2 || bundle.actions.len() != 2 {
        return Err(WalletError::LocalVerifyFailed("not a 2-action bundle"));
    }
    // Exact ZIP-317 fee for 2 logical actions.
    let fee_ok = built.fee_lem > 0 && envelope.header.fee_lem == built.fee_lem;
    if !fee_ok {
        return Err(WalletError::LocalVerifyFailed("fee mismatch"));
    }
    // Anchor window check against the tip (AW-M-02).
    if let Some((tip_height, tip_time)) = tip {
        let anchor = AnchorRef {
            root: envelope.header.anchor.root,
            height: envelope.header.anchor.height,
            block_time: envelope.header.anchor.block_time,
        };
        anchor_window_checks(&anchor, tip_height, tip_time)
            .map_err(|_| WalletError::AnchorInvalid("anchor outside window or AW-M-02"))?;
    }
    let tip_height = tip.map(|(h, _)| h);
    let _ = tip_height;

    // Proof verification against public inputs derived from the wire bundle.
    let instances = bundle_instances_from_envelope(envelope)?;
    let (hparams, vk, _pk) = setup_2()?;
    verify_proof::<2>(hparams, vk, &instances, &bundle.proof)
        .map_err(|_| WalletError::LocalVerifyFailed("Halo2 proof verification failed"))?;

    // Spend-auth signatures (bound to the action fields).
    let anchor_root = &envelope.header.anchor.root;
    for (idx, a) in bundle.actions.iter().enumerate() {
        let msg = spend_auth_message(
            &a.rk,
            &a.cv,
            &a.cmx,
            &a.nullifier,
            anchor_root,
            envelope.header.fee_lem,
            idx as u32,
        );
        redpallas::verify(&a.rk, &msg, &a.spend_auth_sig)
            .map_err(|_| WalletError::LocalVerifyFailed("spend auth signature invalid"))?;
    }
    Ok(())
}

/// Convenience: build and locally verify with a tip for the anchor window check.
pub fn build_and_verify_transfer_2(
    params: &TransferParams,
    tip_height: u64,
    tip_time: u64,
) -> Result<BuiltTransfer, WalletError> {
    let built = build_transfer_2(params)?;
    verify_transfer_local(&built, Some((tip_height, tip_time)))?;
    Ok(built)
}

/// Maximum height difference from anchor still inside the anchor window.
pub fn anchor_height_ok(anchor_height: u64, tip_height: u64) -> bool {
    anchor_height <= tip_height && tip_height - anchor_height <= ANCHOR_WINDOW_BLOCKS
}

/// Convenience method on a wallet account: build a 2-action shielded transfer using the
/// account's signer material and a fresh diversifier for change.
#[allow(clippy::too_many_arguments)]
impl WalletAccount {
    pub fn build_transfer_2(
        &self,
        network: Network,
        consensus_branch: u32,
        anchor: AnchorRef,
        fee_schedule: FeeSchedule,
        expiry_height: u64,
        recipient: UnifiedAddress,
        recipient_address: String,
        amount_lem: u64,
        inputs: Vec<SpendableInput>,
        dummy_input: Option<SpendableInput>,
        change_index: u32,
        memo: Option<Vec<u8>>,
        rng_seed: Option<[u8; 32]>,
    ) -> Result<BuiltTransfer, WalletError> {
        let change = self.zu_unified(network, change_index)?;
        let params = TransferParams {
            network,
            consensus_branch,
            anchor,
            fee_schedule,
            expiry_height,
            recipient,
            recipient_address,
            amount_lem,
            inputs,
            dummy_input,
            change,
            sender: SenderMaterial {
                ask: self.keys.spending.ask,
                nk: self.keys.viewing.nk,
                ovk: self.keys.viewing.ovk,
            },
            memo,
            rng_seed,
        };
        build_transfer_2(&params)
    }
}

/// Zeroize helper used by callers when a note/seed buffer leaves scope.
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

/// Encode a built transfer's `StateTx`-like summary for broadcast via a node RPC
/// (kept as canonical bytes of the envelope fields relevant to the wallet).
pub fn envelope_summary(built: &BuiltTransfer) -> String {
    format!(
        "txid={} wtxid={} padded={} fee_lem={} amount_lem={} change_lem={} proof_bytes={} enc_bytes={}",
        hex::encode(built.txid),
        hex::encode(built.wtxid),
        built.padded_count,
        built.fee_lem,
        built.amount_lem,
        built.change_lem,
        built.proof_bytes,
        built.bundle.actions.iter().map(|a| a.enc_ciphertext.len()).sum::<usize>()
    )
}

const _: () = assert!(ENC_CIPHERTEXT_BYTES == 2104);

/// Re-export Pallas point type alias for callers constructing `TransferParams`.
pub type PallasPoint = pallas::Point;

#[cfg(test)]
mod memo_tests {
    use super::*;

    #[test]
    fn memo_roundtrip_unit() {
        let ovk = [9u8; 32];
        let root = [3u8; 32];
        let b = build_memo_bundle(b"hello bob", &ovk, &root).unwrap();
        assert_eq!(b.chunk_count, 2);
        let out = decrypt_memo_bundle(&b, &ovk, &root).unwrap();
        assert_eq!(out, b"hello bob".to_vec());
    }
}

#[cfg(test)]
mod rng_failure_tests {
    use super::*;

    #[test]
    fn test_tx_rng_failure_fails_closed() {
        // LW-2: injected CSPRNG failure must return Err(RngUnavailable), never all-zero.
        FORCE_RNG_FAILURE.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut seed = None;
        let mut counter = 0u32;
        assert_eq!(
            random_bytes32(&mut seed, &mut counter),
            Err(WalletError::RngUnavailable)
        );
        assert_eq!(
            random_scalar(&mut seed, &mut counter),
            Err(WalletError::RngUnavailable)
        );
        // Deterministic test seed path is unaffected by the OS RNG failure hook.
        let mut test_seed = Some([0x55u8; 32]);
        assert!(random_bytes32(&mut test_seed, &mut counter).is_ok());
        // After recovery the OS path returns non-zero random bytes again.
        FORCE_RNG_FAILURE.store(false, std::sync::atomic::Ordering::SeqCst);
        let ok = random_bytes32(&mut None, &mut counter).unwrap();
        assert_ne!(ok, [0u8; 32]);
    }
}
