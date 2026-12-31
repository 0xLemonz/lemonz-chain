//! **`ShieldedActionCircuitV2<K>`** — Phase 9B circuit **v2** (BN254 Groth16).
//!
//! Additive alongside the untouched v1 [`crate::circuit::ShieldedActionCircuit`]:
//!
//! 1. **Ownership binding (closes the v1 gap, Bob `#754` #1):** for every non-dummy
//!    action `owner_pk_in == Poseidon1(TAG_PK = 0x04, [nk])` (static / `zu2`) **or**
//!    `== Poseidon1(TAG_DIV = 0x07, [nk, d])` (one-time / `zuot1`), selected by a
//!    private `is_static` bit, gated by `(1 − is_dummy)`. The **same single `nk`
//!    witness wire** feeds both the ownership hash and `nf = Poseidon1(Nf, [nk, rho, pos])`.
//! 2. **`ext_data_hash` bound as public input `4K + 1` (Bob `#754` #2, Jack `#755`):**
//!    `ext_pub · ext_pub == ext_sq` (non-eliminable square constraint) **plus** a
//!    253-bit boolean range check ⇒ `IC[4K+1] ≠ O` (no `Unconstrained Public Input`
//!    malleability); the value is the masked 253-bit `SHA-256("LEC_EXT_DATA_V2" ‖ …)`
//!    digest, always `< 2^253 < q`.
//! 3. **H-2 hardening (D-20):** `(value_in ≠ 0) == ¬is_dummy` ⇒ every non-dummy action
//!    has `value_in > 0` and therefore always runs Merkle membership (no free arbitrary
//!    nullifier); `active := ¬is_dummy`.
//!
//! # Public inputs (`4·K + 2` canonical `Fr`, 32-byte LE on the wire)
//!
//! ```text
//! index 0            domain_id = 0x54·2^16 + 2 = 5,505,026  (0x540002)
//! for action i in 0..K:
//!   4i + 1  anchor_i
//!   4i + 2  nf_i              (0 iff is_dummy)
//!   4i + 3  cm_out_i
//!   4i + 4  value_balance_i
//! index 4K + 1       ext_data_hash   (253-bit digest, < 2^253 < q)
//! ```
//!
//! # Constraint counts (measured by `tests/shielded_v2.rs`)
//!
//! Per action: v1's 16,835 + ownership block (`is_static` booleanity 1 + `P(Ivk,[nk])`
//! 234 + `P(Div,[nk,d])` 237 + select 1 + gated equality 1 = 474) and the H-2 swap
//! (`active` AND → `(v_in≠0) == ¬dummy` equality, net 0) = **17,309**.
//! Bundle-level: domain header 1 + `ext_pub² == ext_sq` 1 (`square_equals`, one
//! non-eliminable constraint) + 253-bit range check 254 = **256**.
//! Totals: **`K=2 → 34,874`**, **`K=8 → 138,728`** (blueprint prediction 34,872 /
//! 138,720 ±12 — the +1/action is the booleanity of the `is_static` flag).

use crate::circuit::{
    hash_cm_gadget, hash_nf_gadget, merkle_node_gadget, poseidon_hash_domain_gadget, range_check_u64,
    VALUE_BITS,
};
use crate::merkle::MERKLE_DEPTH;
use crate::poseidon::DomainTag;
use ark_bn254::Fr;
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Circuit version mixed into `domain_id_v2` (`0x54·2^16 + 2 = 5,505,026`).
pub const SHIELDED_V2_CIRCUIT_VERSION: u16 = 2;
/// LEC testnet chain id (`0x54`).
pub const SHIELDED_V2_CHAIN_ID: u64 = 0x54;
/// Per-action public inputs in v2 (unchanged order `anchor, nf, cm_out, value_balance`).
pub const V2_PUBLIC_INPUTS_PER_ACTION: usize = 4;
/// Bundle-header public inputs: `domain_id` + trailing `ext_data_hash`.
pub const V2_PUBLIC_INPUTS_HEADER: usize = 2;
/// Bit width of the `ext_data_hash` range check (`ext_data_hash < 2^253`).
pub const EXT_DATA_HASH_BITS: usize = 253;

/// `domain_id_v2 = chain_id(0x54) · 2^16 + version(2) = 5,505,026` (`0x540002`).
pub fn domain_id_v2() -> Fr {
    crate::circuit::domain_id(SHIELDED_V2_CHAIN_ID, SHIELDED_V2_CIRCUIT_VERSION)
}

/// Total number of public inputs for a `K`-action v2 bundle: `4·K + 2`.
pub const fn public_inputs_len_v2(k: usize) -> usize {
    1 + V2_PUBLIC_INPUTS_PER_ACTION * k + 1
}

/// Complete witness + claimed public inputs of one **v2** shielded action.
#[derive(Clone, Debug)]
pub struct ActionWitnessV2 {
    // ---- claimed public inputs (allocated as inputs, in this order) ----
    /// Merkle root the input note is anchored at.
    pub anchor: Fr,
    /// Nullifier `Poseidon1(Nf, [nk, rho, pos])`; `0` iff dummy.
    pub nf: Fr,
    /// Output note commitment `Poseidon1(Cm, [value_out, owner_pk_out, nf, rcm_out])`.
    pub cm_out: Fr,
    /// `value_in - value_out` mod q (canonical).
    pub value_balance: Fr,
    // ---- private witness ----
    /// `true` = output-only action (mint / shield / change / unshield dummy).
    pub is_dummy: bool,
    /// `true` = static branch A (`owner_pk_in == P(0x04, [nk])`), `false` = diversified branch B.
    pub is_static: bool,
    /// Input note value (`< 2^64`; forced to 0 when dummy).
    pub value_in: Fr,
    /// Input note randomness `rcm_in`.
    pub rcm_in: Fr,
    /// Input note owner public key (must equal the selected ownership hash when non-dummy).
    pub owner_pk_in: Fr,
    /// Note uniqueness `rho`.
    pub rho: Fr,
    /// Spend key `nk` — the **single** wire shared by ownership and nullifier.
    pub nk: Fr,
    /// One-time diversifier `d` (`= 0` when `is_static` or dummy).
    pub d: Fr,
    /// Merkle sibling path (level 0 → 31).
    pub merkle_path: [Fr; MERKLE_DEPTH],
    /// Leaf position in the depth-32 tree.
    pub merkle_index: u32,
    /// Output note value (`< 2^64`).
    pub value_out: Fr,
    /// Output note randomness.
    pub rcm_out: Fr,
    /// Output note owner public key.
    pub owner_pk_out: Fr,
}

impl ActionWitnessV2 {
    /// Build a **static-branch (A)** real spend witness (`is_static = true`, `d = 0`).
    ///
    /// `owner_pk_in` is supplied verbatim (the circuit enforces
    /// `owner_pk_in == Poseidon1(TAG_PK, [nk])` unless dummy — pass
    /// [`crate::poseidon::hash_owner_pk`]`(nk)` for an honest note).
    #[allow(clippy::too_many_arguments)]
    pub fn spend_static(
        anchor: Fr,
        value_in: u64,
        rcm_in: Fr,
        owner_pk_in: Fr,
        nk: Fr,
        rho: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            false,
            true,
            Fr::from(value_in),
            rcm_in,
            owner_pk_in,
            rho,
            nk,
            Fr::zero(),
            merkle_path,
            merkle_index,
            Fr::from(value_out),
            rcm_out,
            owner_pk_out,
        )
    }

    /// Build a **diversified-branch (B)** real spend witness (`is_static = false`, `d`).
    ///
    /// `owner_pk_in` is supplied verbatim (honest note:
    /// `owner_pk_in == Poseidon1(TAG_DIV, [nk, d])` = [`crate::poseidon::hash_diversified_pk`]).
    #[allow(clippy::too_many_arguments)]
    pub fn spend_diversified(
        anchor: Fr,
        value_in: u64,
        rcm_in: Fr,
        owner_pk_in: Fr,
        nk: Fr,
        rho: Fr,
        d: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            false,
            false,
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
        )
    }

    /// Low-level constructor for adversarial witnesses (raw `Fr` value fields, explicit
    /// branch flags and `d`); public inputs are derived honestly from the witness so
    /// only the targeted circuit constraint can fail.
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        anchor: Fr,
        is_dummy: bool,
        is_static: bool,
        value_in: Fr,
        rcm_in: Fr,
        owner_pk_in: Fr,
        rho: Fr,
        nk: Fr,
        d: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        value_out: Fr,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        let nf = if is_dummy {
            Fr::zero()
        } else {
            crate::poseidon::hash_nf(nk, rho, Fr::from(merkle_index as u64))
        };
        let cm_out = crate::poseidon::hash_cm(value_out, owner_pk_out, nf, rcm_out);
        let value_balance = value_in - value_out;
        Self {
            anchor,
            nf,
            cm_out,
            value_balance,
            is_dummy,
            is_static,
            value_in,
            rcm_in,
            owner_pk_in,
            rho,
            nk,
            d,
            merkle_path,
            merkle_index,
            value_out,
            rcm_out,
            owner_pk_out,
        }
    }

    /// Build a **dummy / output-only** v2 action (`is_dummy = 1`, `is_static = 0`,
    /// `nk = d = 0`, `nf = 0`, `rho_out = 0`). `value_out` may be `0` (unshield
    /// companion action) or `> 0` (change output).
    pub fn dummy(anchor: Fr, value_out: u64, rcm_out: Fr, owner_pk_out: Fr) -> Self {
        Self::from_raw_parts(
            anchor,
            true,
            false,
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            [Fr::zero(); MERKLE_DEPTH],
            0,
            Fr::from(value_out),
            rcm_out,
            owner_pk_out,
        )
    }

    /// Claimed public inputs of this action in instance order:
    /// `[anchor, nf, cm_out, value_balance]`.
    pub fn public_inputs(&self) -> [Fr; V2_PUBLIC_INPUTS_PER_ACTION] {
        [self.anchor, self.nf, self.cm_out, self.value_balance]
    }
}

/// Bundle-level `ext_data_hash` witness: the public input plus its square witness
/// (`ext_sq` must equal `ext_data_hash²`).
#[derive(Clone, Copy, Debug)]
pub struct ExtWitness {
    /// Public input `4K + 1`: the masked 253-bit `ext_data_hash` (`< 2^253`).
    pub ext_data_hash: Fr,
    /// Witness: `ext_data_hash²` (checked by the non-eliminable square constraint).
    pub ext_sq: Fr,
}

impl ExtWitness {
    /// Honest witness for `ext_data_hash` (`ext_sq = ext_data_hash²`).
    pub fn new(ext_data_hash: Fr) -> Self {
        Self {
            ext_data_hash,
            ext_sq: ext_data_hash.square(),
        }
    }

    /// Zero witness (setup-shape placeholder).
    pub fn zero() -> Self {
        Self {
            ext_data_hash: Fr::zero(),
            ext_sq: Fr::zero(),
        }
    }
}

/// Public inputs (`4·K + 2`) of a v2 bundle in canonical order:
/// `[domain_id, (anchor, nf, cm_out, value_balance)×K, ext_data_hash]`.
pub fn public_inputs_v2<const K: usize>(
    domain_id: Fr,
    actions: &[ActionWitnessV2; K],
    ext_data_hash: Fr,
) -> Vec<Fr> {
    let mut out = Vec::with_capacity(public_inputs_len_v2(K));
    out.push(domain_id);
    for a in actions {
        out.extend_from_slice(&a.public_inputs());
    }
    out.push(ext_data_hash);
    out
}

/// Phase 9B **circuit v2**: `K` actions + `ext_data_hash` binding.
#[derive(Clone, Debug)]
pub struct ShieldedActionCircuitV2<const K: usize> {
    /// `domain_id_v2()` bound as public input 0.
    pub domain_id: Fr,
    /// The `K` action witnesses.
    pub actions: [ActionWitnessV2; K],
    /// `ext_data_hash` public input + square witness.
    pub ext: ExtWitness,
}

impl<const K: usize> ShieldedActionCircuitV2<K> {
    /// Build a v2 bundle circuit from exactly `K` action witnesses and an `ext` witness.
    pub fn new(domain_id: Fr, actions: Vec<ActionWitnessV2>, ext: ExtWitness) -> Self {
        assert_eq!(
            actions.len(),
            K,
            "ShieldedActionCircuitV2<{K}> needs exactly {K} actions, got {}",
            actions.len()
        );
        let actions: [ActionWitnessV2; K] = actions
            .try_into()
            .unwrap_or_else(|_| unreachable!("length checked by assert_eq"));
        Self {
            domain_id,
            actions,
            ext,
        }
    }

    /// Public inputs of the bundle in canonical order (`4·K + 2` field elements).
    pub fn public_inputs(&self) -> Vec<Fr> {
        public_inputs_v2(self.domain_id, &self.actions, self.ext.ext_data_hash)
    }

    /// Number of public inputs (`4·K + 2`).
    pub fn n_public_inputs(&self) -> usize {
        public_inputs_len_v2(K)
    }

    /// Structural placeholder circuit for the deterministic dev/testnet setup.
    pub fn setup_shape(domain_id: Fr) -> Self {
        let a = ActionWitnessV2::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero());
        Self {
            domain_id,
            actions: std::array::from_fn(|_| a.clone()),
            ext: ExtWitness::zero(),
        }
    }
}

impl<const K: usize> ConstraintSynthesizer<Fr> for ShieldedActionCircuitV2<K> {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // ---- header: public input 0 = domain_id, bound to the circuit's configured id ----
        let domain_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.domain_id))?;
        domain_pub.enforce_equal(&FpVar::Constant(self.domain_id))?;

        // ---- the K actions (4 public inputs each, allocated before the ext input) ----
        for action in self.actions.iter() {
            synthesize_action_v2(cs.clone(), action)?;
        }

        // ---- ext_data_hash binding (public input index 4K + 1) ----
        // Allocated AFTER the actions so its instance index is exactly 4K + 1.
        let ext_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.ext.ext_data_hash))?;
        let ext_sq = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.ext.ext_sq))?;
        // Non-eliminable quadratic constraint `ext_pub · ext_pub == ext_sq` (1
        // constraint; ext_pub appears in both the A and B rows ⇒ its column is non-zero
        // ⇒ IC[4K+1] != O (cannot be swapped by a relayer).
        ext_pub.square_equals(&ext_sq)?;
        // 253-bit range check: 253 booleanity constraints + 1 recomposition equality.
        range_check_bits(&cs, &ext_pub, EXT_DATA_HASH_BITS)?;
        Ok(())
    }
}

/// Strict `n`-bit boolean range check: witness `v` must equal `Σ 2^i·b_i` for `n`
/// boolean-constrained bits. Costs `n` booleanity constraints + 1 equality constraint
/// (`n + 1` total). Any field element `≥ 2^n` is unsatisfiable.
pub fn range_check_bits(
    cs: &ConstraintSystemRef<Fr>,
    v: &FpVar<Fr>,
    n: usize,
) -> Result<(), SynthesisError> {
    assert!(n <= VALUE_BITS * 4, "range_check_bits supports up to 256 bits");
    // In setup mode `v.value()` is `None`; bits are irrelevant then and `false`
    // keeps the constraint shape identical.
    let bigint = v.value().ok().map(|f| f.into_bigint());
    let mut bits = Vec::with_capacity(n);
    for i in 0..n {
        let bit = bigint.map(|b| b.get_bit(i)).unwrap_or(false);
        bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    let recomposed = Boolean::le_bits_to_fp(&bits)?;
    recomposed.enforce_equal(v)
}

/// Synthesize all constraints of one v2 action.
fn synthesize_action_v2(
    cs: ConstraintSystemRef<Fr>,
    w: &ActionWitnessV2,
) -> Result<(), SynthesisError> {
    // ---- 1. Public inputs (instance variables), fixed order ------------------------
    let anchor = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.anchor))?;
    let nf_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.nf))?;
    let cm_out_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.cm_out))?;
    let vb_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.value_balance))?;

    // ---- 2. Private witnesses -------------------------------------------------------
    let is_dummy = Boolean::new_witness(cs.clone(), || Ok(w.is_dummy))?;
    let is_static = Boolean::new_witness(cs.clone(), || Ok(w.is_static))?;
    let value_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.value_in))?;
    let rcm_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rcm_in))?;
    let owner_pk_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.owner_pk_in))?;
    let rho = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rho))?;
    // ONE allocation of `nk`, cloned (R1CS wire clone, same variable index) into both
    // the ownership hash and the nullifier hash — Bob `#754` #1.
    let nk = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.nk))?;
    let d = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.d))?;
    let value_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.value_out))?;
    let rcm_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rcm_out))?;
    let owner_pk_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.owner_pk_out))?;
    let pos = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(w.merkle_index as u64)))?;
    let mut merkle_path = Vec::with_capacity(MERKLE_DEPTH);
    for p in w.merkle_path.iter() {
        merkle_path.push(FpVar::<Fr>::new_witness(cs.clone(), || Ok(*p))?);
    }
    let mut index_bits = Vec::with_capacity(MERKLE_DEPTH);
    for level in 0..MERKLE_DEPTH {
        let bit = ((w.merkle_index >> level) & 1) == 1;
        index_bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }

    // ---- 3. Strict 64-bit boolean range checks on both values (v1) -------------------
    range_check_u64(&cs, &value_in)?;
    range_check_u64(&cs, &value_out)?;

    // ---- 4. `pos` binding: pos == Σ 2^level · index_bit[level] (v1) ------------------
    let pos_from_bits = Boolean::le_bits_to_fp(&index_bits)?;
    pos_from_bits.enforce_equal(&pos)?;

    // ---- 5. Note commitments (v1) -----------------------------------------------------
    let cm_in = hash_cm_gadget(value_in.clone(), owner_pk_in.clone(), rho.clone(), rcm_in)?;
    let cm_out_calc = hash_cm_gadget(value_out.clone(), owner_pk_out, nf_pub.clone(), rcm_out)?;
    cm_out_calc.enforce_equal(&cm_out_pub)?;

    // ---- 6. Nullifier: nf_pub = nf_calc · (1 − is_dummy) — SAME `nk` wire (v1) -------
    let nf_calc = hash_nf_gadget(nk.clone(), rho, pos)?;
    let dummy_fp = FpVar::from(is_dummy.clone());
    let not_dummy = FpVar::Constant(Fr::one()) - &dummy_fp;
    nf_calc.mul_equals(&not_dummy, &nf_pub)?;

    // ---- 7. OWNERSHIP (NEW, Pillar 1) -------------------------------------------------
    // h_static = Poseidon1(TAG_PK = 0x04, [nk]) == hash_ivk(nk, 1)  — 234 constraints
    let h_static = poseidon_hash_domain_gadget(DomainTag::Ivk, std::slice::from_ref(&nk))?;
    // h_div    = Poseidon1(TAG_DIV = 0x07, [nk, d])               — 237 constraints
    let h_div = poseidon_hash_domain_gadget(DomainTag::Div, &[nk, d])?;
    // sel = is_static ? h_static : h_div                          — 1 constraint
    let sel = is_static.select(&h_static, &h_div)?;
    // (sel − owner_pk_in) · (1 − is_dummy) == 0                    — 1 constraint
    let owner_diff = &sel - &owner_pk_in;
    owner_diff.mul_equals(&not_dummy, &FpVar::Constant(Fr::zero()))?;

    // ---- 8. Value conservation: value_in − value_out == value_balance (v1) -----------
    let vb_calc = &value_in - &value_out;
    vb_calc.enforce_equal(&vb_pub)?;

    // ---- 9. Dummy safety: is_dummy · value_in == 0 (v1) --------------------------------
    value_in.mul_equals(&dummy_fp, &FpVar::Constant(Fr::zero()))?;

    // ---- 10. H-2 hardening (D-20): (value_in ≠ 0) == ¬is_dummy ------------------------
    // Every non-dummy action has value_in > 0 ⇒ Merkle membership always active.
    let value_in_nonzero = value_in.is_neq(&FpVar::Constant(Fr::zero()))?;
    FpVar::from(value_in_nonzero).enforce_equal(&not_dummy)?;

    // ---- 11. Merkle membership (depth 32, level-bound), active := ¬is_dummy ----------
    let mut cur = cm_in;
    for level in 0..MERKLE_DEPTH {
        let bit = &index_bits[level];
        let sib = &merkle_path[level];
        let left = bit.select(sib, &cur)?;
        let right = bit.select(&cur, sib)?;
        cur = merkle_node_gadget(level, left, right)?;
    }
    let active_fp = not_dummy;
    let diff = &cur - &anchor;
    diff.mul_equals(&active_fp, &FpVar::Constant(Fr::zero()))?;

    Ok(())
}
