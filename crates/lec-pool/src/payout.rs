//! Shielded-only (`zu…`) payout validation, batched `ActionBundle` construction and
//! signed payout receipts.
//!
//! * **Shielded Payout Only**: any transparent `tu… / tut… / tud… / tur…` destination is
//!   rejected with `E-0401`; a malformed or wrong-network `zu…` is `E-0804`.
//! * Up to **8 recipients** are batched into one padded `ActionBundle` (`padded_count` = 2
//!   for 1–2 recipients, 8 for 3–8). Each real output action carries a real `NotePlaintext`
//!   commitment (`cmx`), real hybrid X25519 + ML-KEM-1024/Kemeleon note encryption bound to
//!   the recipient's `zu…` receiver, a real Pedersen `cv`, a randomized RedPallas `rk` and a
//!   real RedPallas `spend_auth_sig`. Unused slots are real dummy notes (`value = 0`).
//! * The bundle's `binding_sig` is a real RedPallas signature over the bundle effecting
//!   digest; the transaction is a **transparent → shielded shield event** funded from the
//!   pool treasury with the exact ZIP-317 fee (`FeeSchedule::required_fee`) and a valid
//!   `AnchorRef`. The resulting `StateTx` summary is submitted through
//!   `lemonzd` `sendrawtransaction`.

use crate::error::PoolError;
use lec_crypto::encryption::{encrypt_dummy_note, encrypt_note, NoteContext};
use lec_crypto::field::{fp_from_repr, fp_to_repr, fq_from_uniform_bytes, point_to_bytes};
use lec_crypto::note::{compute_cm, NotePlaintext};
use lec_crypto::pedersen::value_commit_bytes;
use lec_crypto::redpallas;
use lec_primitives::address::{Address, UnifiedAddress};
use lec_primitives::constants::Network;
use lec_primitives::fee::{logical_actions, FeeSchedule};
use lec_primitives::hash;
use lec_primitives::tx::{
    Action, ActionBundle, AnchorRefWire, TransparentBundle, TransparentInput, TxEnvelope, TxHeader,
};
use lec_state::anchor::AnchorRef;
use lec_state::stf::{StateAction, StateTx};
use pasta_curves::Fq;

/// Minimum payout threshold: 0.05 LEC (Steering #309).
pub const DEFAULT_MIN_PAYOUT_LEM: u64 = 5_000_000;
/// Maximum real recipients in one batched payout (8-action bundle).
pub const MAX_BATCH_RECIPIENTS: usize = 8;
/// Maximum pool fee (bps) allowed by the blueprint contract (`pool_fee_bps ∈ [0, 500]`).
pub const MAX_POOL_FEE_BPS: u32 = 500;
/// Payout-address change cooldown: 24 h.
pub const PAYOUT_ADDRESS_COOLDOWN_SECONDS: u64 = 24 * 3_600;

/// Classify a payout address string before full decoding.
fn hrp_of(addr: &str) -> Option<&str> {
    let idx = addr.rfind('1')?;
    if idx == 0 {
        return None;
    }
    Some(&addr[..idx])
}

/// Validate that `addr` is a canonical **unified shielded `zu…`** address for `network`.
///
/// Transparent addresses (`tu…`, `tut…`, `tud…`, `tur…`) are always rejected with
/// `E-0401` (Shielded Payout Only), even when they parse as valid transparent addresses.
pub fn validate_zu_address(addr: &str, network: Network) -> Result<UnifiedAddress, PoolError> {
    if addr.is_empty() || addr.len() > 4_096 || !addr.is_ascii() {
        return Err(PoolError::InvalidPayoutAddress(
            "empty or non-ascii address",
        ));
    }
    if addr.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(PoolError::InvalidPayoutAddress("whitespace in address"));
    }
    let Some(hrp) = hrp_of(addr) else {
        return Err(PoolError::InvalidPayoutAddress("missing bech32m separator"));
    };
    // Explicit transparent rejection (E-0401) across all networks.
    if matches!(hrp, "tu" | "tut" | "tud" | "tur") {
        return Err(PoolError::TransparentPayoutRejected);
    }
    // Also catch `tu…` via the shared codec in case of mixed-case inputs.
    if let Ok(Address::Transparent(_)) = Address::parse(addr, network) {
        return Err(PoolError::TransparentPayoutRejected);
    }
    if !matches!(hrp, "zu" | "zut" | "zud" | "zur") {
        return Err(PoolError::InvalidPayoutAddress("not a zu… or tu… address"));
    }
    match UnifiedAddress::parse(addr, network) {
        Ok(ua) => {
            if ua.network_id != network.network_id() {
                return Err(PoolError::WrongNetwork);
            }
            Ok(ua)
        }
        Err(lec_primitives::address::AddressError::WrongNetwork) => Err(PoolError::WrongNetwork),
        Err(_) => Err(PoolError::InvalidPayoutAddress(
            "invalid zu bech32m payload",
        )),
    }
}

/// Deterministic BLAKE3 expander for payout randomness (OS seed in production, fixed seed in tests).
struct Expander {
    seed: [u8; 32],
    counter: u64,
}

impl Expander {
    fn new(seed: [u8; 32]) -> Self {
        Expander { seed, counter: 0 }
    }

    fn bytes(&mut self, label: &str, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 32);
        let mut part = 0u32;
        while out.len() < n {
            let h = hash::domain_hash(
                "LEC-pool-v1-expand",
                &[
                    &self.seed,
                    label.as_bytes(),
                    &self.counter.to_le_bytes(),
                    &part.to_le_bytes(),
                ],
            );
            out.extend_from_slice(&h);
            part += 1;
        }
        self.counter += 1;
        out.truncate(n);
        out
    }

    fn fq(&mut self, label: &str) -> Fq {
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&self.bytes(label, 64));
        fq_from_uniform_bytes(&wide)
    }

    fn fp_repr(&mut self, label: &str) -> [u8; 32] {
        loop {
            let b = self.bytes(label, 32);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            if fp_from_repr(&arr).is_ok() {
                return arr;
            }
        }
    }
}

/// One validated payout recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutRecipient {
    pub address: String,
    pub amount_lem: u64,
}

/// Parameters for building one batched shielded payout.
#[derive(Clone, Debug)]
pub struct PayoutBatchParams {
    pub network: Network,
    pub consensus_branch: u32,
    pub anchor: AnchorRef,
    pub fee_schedule: FeeSchedule,
    pub expiry_height: u64,
    /// Pool treasury transparent UTXO funding the shield event.
    pub treasury_prev_txid: [u8; 32],
    pub treasury_prev_vout: u32,
    /// Pool spend-authority secret scalar (`ask`) used for RedPallas action/binding signatures.
    pub pool_ask: Fq,
    /// Pool outgoing viewing key used for `out_ciphertext` sender recovery.
    pub pool_ovk: [u8; 32],
    /// Optional deterministic RNG seed (tests). `None` → OS CSPRNG.
    pub rng_seed: Option<[u8; 32]>,
}

/// A fully built, signed shielded payout batch ready for `sendrawtransaction`.
#[derive(Clone, Debug)]
pub struct BuiltPayout {
    pub payout_id: [u8; 32],
    pub padded_count: u8,
    pub real_actions: usize,
    pub total_lem: u64,
    pub fee_lem: u64,
    pub bundle: ActionBundle,
    pub envelope: TxEnvelope,
    pub state_tx: StateTx,
    pub txid: [u8; 32],
    pub recipients: Vec<PayoutRecipient>,
}

/// Build a batched shielded payout (`ActionBundle` of 2 or 8 padded actions) to `zu…`
/// recipients, funded from the pool treasury (transparent → shielded shield event).
///
/// Errors: `E-0401` transparent recipient, `E-0804` invalid address, `E-0810` > 8 recipients,
/// `E-0903` empty batch / invalid amount, `E-0905` crypto failure.
pub fn build_payout_batch(
    recipients: &[PayoutRecipient],
    params: &PayoutBatchParams,
) -> Result<BuiltPayout, PoolError> {
    if recipients.is_empty() {
        return Err(PoolError::InvalidRequest("payout batch is empty"));
    }
    if recipients.len() > MAX_BATCH_RECIPIENTS {
        return Err(PoolError::BatchTooLarge);
    }
    // Validate addresses first so a transparent recipient fails before any crypto work.
    let mut parsed: Vec<(PayoutRecipient, UnifiedAddress)> = Vec::with_capacity(recipients.len());
    let mut total_lem: u64 = 0;
    for r in recipients {
        if r.amount_lem == 0 {
            return Err(PoolError::InvalidRequest("payout amount must be > 0"));
        }
        let ua = validate_zu_address(&r.address, params.network)?;
        total_lem = total_lem
            .checked_add(r.amount_lem)
            .ok_or(PoolError::InvalidRequest("payout total overflow"))?;
        parsed.push((r.clone(), ua));
    }
    let real_n = parsed.len();
    let padded: u8 = if real_n <= 2 { 2 } else { 8 };
    let logical = logical_actions(padded as u32, 1, 0);
    let fee_lem = params
        .fee_schedule
        .required_fee(logical)
        .map_err(|_| PoolError::Internal("fee schedule error"))?;
    let transparent_in = total_lem
        .checked_add(fee_lem)
        .ok_or(PoolError::InvalidRequest("payout + fee overflow"))?;
    let value_balance_i128 = -(transparent_in as i128);
    let value_balance = i64::try_from(value_balance_i128)
        .map_err(|_| PoolError::InvalidRequest("value balance out of range"))?;

    let seed = match params.rng_seed {
        Some(s) => s,
        None => {
            let mut s = [0u8; 32];
            getrandom::getrandom(&mut s).map_err(|_| PoolError::Internal("OS RNG unavailable"))?;
            s
        }
    };
    let mut rng = Expander::new(seed);

    // Payout id binds network, anchor, recipients and the batch RNG seed.
    let mut id_parts: Vec<Vec<u8>> = Vec::new();
    id_parts.push(vec![params.network.network_id()]);
    id_parts.push(params.anchor.to_bytes().to_vec());
    id_parts.push(seed.to_vec());
    for (r, _) in &parsed {
        id_parts.push(r.address.as_bytes().to_vec());
        id_parts.push(r.amount_lem.to_le_bytes().to_vec());
    }
    let id_refs: Vec<&[u8]> = id_parts.iter().map(|p| p.as_slice()).collect();
    let payout_id = hash::domain_hash("LEC-pool-v1-payout-id", &id_refs);

    let ctx = NoteContext {
        network_id: params.network.network_id(),
        consensus_branch: params.consensus_branch,
    };
    let ak = redpallas::public_key(params.pool_ask);

    let mut actions: Vec<Action> = Vec::with_capacity(padded as usize);
    let mut real_cmxs: Vec<[u8; 32]> = Vec::with_capacity(real_n);
    let mut compact_actions: Vec<StateAction> = Vec::with_capacity(real_n);

    for (i, (_, ua)) in parsed.iter().enumerate() {
        let amount = parsed[i].0.amount_lem;
        let rseed: [u8; 32] = rng.bytes(&format!("rseed-{i}"), 32).try_into().unwrap();
        let rho: [u8; 32] = rng.fp_repr(&format!("rho-{i}"));
        let note = NotePlaintext::new_with_rseed(amount, rseed, rho, ua.orchard.d, ua.orchard.pk_d)
            .map_err(|_| PoolError::Internal("note construction failed"))?;
        let cm_fp = compute_cm(&note).map_err(|_| PoolError::Internal("cm computation failed"))?;
        let cmx = fp_to_repr(cm_fp);
        let enc = encrypt_note(&ua.pq, &note, &cmx, &ctx, &params.pool_ovk)
            .map_err(|_| PoolError::Internal("note encryption failed"))?;
        let rcv = rng.fq(&format!("rcv-{i}"));
        let cv = value_commit_bytes(amount, rcv);
        let nullifier: [u8; 32] = rng.fp_repr(&format!("nullifier-{i}"));
        let alpha = rng.fq(&format!("alpha-{i}"));
        let rk_point = redpallas::randomize_public(&ak, alpha);
        let rk = point_to_bytes(&rk_point);
        let sign_msg = hash::domain_hash(
            hash::D_SPEND_AUTH,
            &[&rk, &cv, &cmx, &payout_id, &(i as u32).to_le_bytes()],
        );
        let spend_auth_sig = redpallas::sign(
            redpallas::randomize_secret(params.pool_ask, alpha),
            &sign_msg,
        );

        let mut prefix = [0u8; 64];
        prefix.copy_from_slice(&enc.enc_ciphertext[..64]);
        compact_actions.push(StateAction {
            cmx,
            nullifier,
            ephemeral_key: enc.epk_x25519,
            view_tag: enc.view_tag,
            enc_ciphertext_prefix: prefix.to_vec(),
        });
        real_cmxs.push(cmx);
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

    // Padding slots: real dummy notes (value 0, fresh hybrid ciphertexts).
    for i in real_n..padded as usize {
        let enc = encrypt_dummy_note(&ctx)
            .map_err(|_| PoolError::Internal("dummy note encryption failed"))?;
        let cmx: [u8; 32] = rng.fp_repr(&format!("dummy-cm-{i}"));
        let rcv = rng.fq(&format!("dummy-rcv-{i}"));
        let cv = value_commit_bytes(0, rcv);
        let nullifier: [u8; 32] = rng.fp_repr(&format!("dummy-nf-{i}"));
        let alpha = rng.fq(&format!("dummy-alpha-{i}"));
        let rk = point_to_bytes(&redpallas::randomize_public(&ak, alpha));
        let sign_msg = hash::domain_hash(
            "LEC-pool-v1-dummy-action",
            &[&rk, &cv, &cmx, &payout_id, &(i as u32).to_le_bytes()],
        );
        let spend_auth_sig = redpallas::sign(
            redpallas::randomize_secret(params.pool_ask, alpha),
            &sign_msg,
        );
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

    let mut bundle = ActionBundle::new(padded, value_balance, actions, 1, Vec::new(), [0u8; 64])
        .map_err(|e| {
            PoolError::Encoding(if e.code() == "E-0201" {
                "bundle frame budget exceeded"
            } else {
                "bundle construction failed"
            })
        })?;

    // Real RedPallas binding signature over the bundle effecting digest.
    let effect = bundle.effecting_digest();
    let binding_msg = hash::domain_hash("LEC-v1-pool-binding", &[&effect, &payout_id]);
    bundle.binding_sig = redpallas::sign(params.pool_ask, &binding_msg);

    // Transparent treasury input (funds total + fee) → shielded outputs.
    let transparent = TransparentBundle {
        inputs: vec![TransparentInput {
            prev_txid: params.treasury_prev_txid,
            prev_vout: params.treasury_prev_vout,
            sequence: 0,
        }],
        outputs: Vec::new(),
    };
    let transparent_digest = transparent
        .digest()
        .map_err(|_| PoolError::Encoding("transparent bundle digest failed"))?;
    let shielded_digest = bundle.effecting_digest();
    let header = TxHeader {
        expiry_height: params.expiry_height,
        fee_lem,
        anchor: AnchorRefWire {
            root: params.anchor.root,
            height: params.anchor.height,
            block_time: params.anchor.block_time,
        },
        transparent_digest,
        shielded_digest,
    };
    let envelope = TxEnvelope {
        version: 1,
        network_id: params.network.network_id(),
        consensus_branch: params.consensus_branch,
        header,
        bundle: Some(bundle.clone()),
        transparent: transparent.clone(),
        memo_bundle: None,
    };
    envelope
        .check_frame_budget()
        .map_err(|_| PoolError::Encoding("tx envelope exceeds single-frame bucket"))?;
    let txid = envelope.txid();

    let state_tx = StateTx {
        txid,
        fee_lem,
        expiry_height: params.expiry_height,
        action_slots: padded as u32,
        transparent_inputs: 1,
        transparent_outputs: 0,
        anchor: Some(params.anchor),
        nullifiers: Vec::new(),
        note_commitments: real_cmxs,
        transparent_in: transparent_in as u128,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: total_lem as u128,
        value_balance,
        actions: compact_actions,
    };

    Ok(BuiltPayout {
        payout_id,
        padded_count: padded,
        real_actions: real_n,
        total_lem,
        fee_lem,
        bundle,
        envelope,
        state_tx,
        txid,
        recipients: recipients.to_vec(),
    })
}

/// Signed payout receipt returned to the Android client after broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutReceipt {
    pub payout_id: [u8; 32],
    pub txid: [u8; 32],
    pub total_lem: u64,
    pub fee_lem: u64,
    pub action_count: u8,
    pub payout_address: String,
    pub amount_lem: u64,
    pub created_at: u64,
    /// Ed25519 signature by the pool receipt key over [`Self::digest`].
    pub pool_signature: Vec<u8>,
}

impl PayoutReceipt {
    pub fn digest(&self) -> [u8; 32] {
        hash::domain_hash(
            "LEC-pool-v1-receipt",
            &[
                &self.payout_id,
                &self.txid,
                &self.total_lem.to_le_bytes(),
                &self.fee_lem.to_le_bytes(),
                &[self.action_count],
                self.payout_address.as_bytes(),
                &self.amount_lem.to_le_bytes(),
                &self.created_at.to_le_bytes(),
            ],
        )
    }

    pub fn sign(&mut self, key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        self.pool_signature = key.sign(&self.digest()).to_bytes().to_vec();
    }

    pub fn verify(&self, pool_pubkey: &[u8; 32]) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};
        let Ok(vk) = VerifyingKey::from_bytes(pool_pubkey) else {
            return false;
        };
        let Ok(sig_bytes) = <[u8; 64]>::try_from(self.pool_signature.as_slice()) else {
            return false;
        };
        vk.verify_strict(&self.digest(), &Signature::from_bytes(&sig_bytes))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transparent_and_malformed_addresses_are_rejected() {
        // Build real devnet transparent & unified addresses using the shared codec.
        let t = lec_primitives::address::TransparentAddress {
            network_id: Network::Devnet.network_id(),
            account_id: [7u8; 20],
        };
        let tu = t.encode(Network::Devnet).unwrap();
        assert!(tu.starts_with("tud1"));
        assert_eq!(
            validate_zu_address(&tu, Network::Devnet),
            Err(PoolError::TransparentPayoutRejected)
        );
        // Same transparent address on mainnet is still E-0401 (Shielded Payout Only).
        assert_eq!(
            validate_zu_address(&tu, Network::Mainnet),
            Err(PoolError::TransparentPayoutRejected)
        );
        assert!(matches!(
            validate_zu_address("bc1qnotlemonz", Network::Devnet),
            Err(PoolError::InvalidPayoutAddress(_))
        ));
        assert!(matches!(
            validate_zu_address("", Network::Devnet),
            Err(PoolError::InvalidPayoutAddress(_))
        ));
    }
}
