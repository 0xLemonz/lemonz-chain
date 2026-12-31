//! **`ShieldedActionCircuitV3<K>`** — Phase 14B MASP **v3** shielded-action circuit
//! (BN254 Groth16). Additive alongside the untouched v1 (`crate::circuit`) and v2
//! (`crate::v2`) circuits.
//!
//! # What v3 changes over v2
//!
//! 1. **5-input note commitment with an asset tag** (`TAG_CM_V3 = 0x11`):
//!    `cm3 = Poseidon1(0x11, [asset_tag, value, owner_pk, rho, rcm])` (3 permutations,
//!    717 constraints). `asset_tag = 0` is native LEC; a token note carries its private
//!    `asset_tag` — never a public input.
//! 2. **Private `asset_common` witness** (Bob `#772`): every non-dummy input note and
//!    every output note of the bundle must carry the **same** asset:
//!    `(asset_in_i − asset_common)·(1 − is_dummy_i) == 0` and
//!    `asset_out_i − asset_common == 0`. There is **no cross-asset conversion**.
//! 3. **Public value balance removed** (D-5): public inputs are `3K + 4` =
//!    `[domain_id, (anchor, nf, cm_out)×K, boundary_asset_tag, pool_out, ext_data_hash]`.
//!    Value is conserved in-circuit: `Σ (value_in − value_out) == pool_out` over
//!    strict 64-bit range-checked values.
//! 4. **Reveal gate** (`is_revealed = (pool_out ≠ 0)`):
//!    `(asset_common − boundary_asset_tag)·is_revealed == 0`. On a `z→z` transfer
//!    (`pool_out = 0`) the asset stays completely hidden; on a burn / fee burn the
//!    asset must equal the public boundary tag.
//! 5. **Legacy branch `is_legacy`** (D-7): a v1/v2 LEC note commitment
//!    `cm_in_legacy = Poseidon1(0x01, [value_in, owner_pk_in, rho, rcm_in])` (477 c) is
//!    computed alongside `cm_in_v3`; `sel = is_legacy ? cm_in_legacy : cm_in_v3` feeds
//!    the Merkle path, and `asset_in · is_legacy == 0` forces legacy notes to LEC.
//!    Output notes are always `cm3` (spending a legacy note upgrades value to v3).
//! 6. **Ownership binding** unchanged from v2 (474 c): `owner_pk_in == P(0x04,[nk])`
//!    (static `zu2…`) or `P(0x07,[nk,d])` (one-time `zuot1…`), one shared `nk` wire
//!    feeding both ownership and `nf = P(0x02,[nk,rho,pos])`.
//! 7. **`ext_data_hash_v3`** bound as public input `3K + 3` by a non-eliminable square
//!    plus a 253-bit boolean range check (255 c).
//!
//! # Public inputs (`3·K + 4` canonical `Fr`, 32-byte LE on the wire; `K = 2 → 10`)
//!
//! ```text
//! index 0            domain_id_v3 = 0x54·2^16 + 3 = 5,505,027  (0x540003)
//! action 0:  1 anchor_0   2 nf_0   3 cm_out_0
//! action 1:  4 anchor_1   5 nf_1   6 cm_out_1
//! index 3K + 1       boundary_asset_tag   (Fr; 0 for TRANSFER / FEE_BURN)
//! index 3K + 2       pool_out             (u64 as Fr, 64-bit range-checked)
//! index 3K + 3       ext_data_hash_v3     (253-bit masked digest < 2^253 < q)
//! ```
//!
//! # Measured constraint counts (`tests/shielded_v3.rs`)
//!
//! Per action **18,270** = `cm_in` 1,197 (`cm3` 717 + legacy `cm` 477 + select 1 +
//! `is_legacy` bool 1 + `asset_in·is_legacy` 1) + `cm_out` 717 + `nf` 477 + ownership
//! 474 + Merkle 15,168 + bits/swaps 96 + value ranges 130 + flags/equalities 11.
//! Bundle **327** = domain 1 + `ext` square 1 + 253-bit check 254 + `pool_out` 64-bit
//! check 65 + sum gate 1 + `is_revealed` bool 1 + `is_neq(pool_out)` 2 + equality 1 +
//! reveal gate 1. **`K = 2 → 36,867`** constraints.

use crate::circuit::{merkle_node_gadget, poseidon_hash_domain_gadget, range_check_u64, VALUE_BITS};
use crate::merkle::MERKLE_DEPTH;
use crate::poseidon::{hash_cm, hash_cm_v3, hash_nf, DomainTag};
use crate::v3::ext::EXT_DATA_HASH_BITS_V3;
use ark_bn254::Fr;
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Circuit version mixed into `domain_id_v3` (`0x54·2^16 + 3 = 5,505,027`).
pub const SHIELDED_V3_CIRCUIT_VERSION: u16 = 3;
/// LEC testnet chain id (`0x54`).
pub const SHIELDED_V3_CHAIN_ID: u64 = 0x54;
/// Per-action public inputs in v3: `[anchor, nf, cm_out]`.
pub const V3_PUBLIC_INPUTS_PER_ACTION: usize = 3;
/// Bundle-header public input: `domain_id`.
pub const V3_PUBLIC_INPUTS_HEADER: usize = 1;
/// Bundle-trailer public inputs: `[boundary_asset_tag, pool_out, ext_data_hash]`.
pub const V3_PUBLIC_INPUTS_TRAILER: usize = 3;
/// Bit width of the `ext_data_hash_v3` range check (`ext < 2^253`).
pub const EXT_DATA_HASH_BITS: usize = EXT_DATA_HASH_BITS_V3;

/// `domain_id_v3 = chain_id(0x54) · 2^16 + version(3) = 5,505,027` (`0x540003`).
pub fn domain_id_v3() -> Fr {
    crate::circuit::domain_id(SHIELDED_V3_CHAIN_ID, SHIELDED_V3_CIRCUIT_VERSION)
}

/// Total number of public inputs for a `K`-action v3 bundle: `3·K + 4`.
pub const fn public_inputs_len_v3(k: usize) -> usize {
    V3_PUBLIC_INPUTS_HEADER + V3_PUBLIC_INPUTS_PER_ACTION * k + V3_PUBLIC_INPUTS_TRAILER
}

/// Complete witness + claimed public inputs of one **v3** shielded action.
#[derive(Clone, Debug)]
pub struct ActionWitnessV3 {
    // ---- claimed public inputs (allocated as inputs, in this order) ----
    /// Merkle root the input note is anchored at.
    pub anchor: Fr,
    /// Nullifier `Poseidon1(Nf, [nk, rho, pos])`; `0` iff dummy.
    pub nf: Fr,
    /// Output note commitment `Poseidon1(0x11, [asset_out, value_out, owner_pk_out, nf, rcm_out])`.
    pub cm_out: Fr,
    // ---- private witness ----
    /// `true` = output-only action (padding / change-without-input).
    pub is_dummy: bool,
    /// `true` = static branch (`owner_pk_in == P(0x04, [nk])`), `false` = diversified.
    pub is_static: bool,
    /// `true` = spend a legacy v1/v2 LEC note (`cm_in_legacy = P(0x01, …)`).
    pub is_legacy: bool,
    /// Input note asset tag (`Fr`; `0` = LEC; forced to `0` when dummy / legacy).
    pub asset_in: Fr,
    /// Input note value (`< 2^64`; forced to 0 when dummy).
    pub value_in: Fr,
    /// Input note randomness `rcm_in`.
    pub rcm_in: Fr,
    /// Input note owner public key.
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
    /// Output note asset tag (must equal the bundle `asset_common`).
    pub asset_out: Fr,
}

impl ActionWitnessV3 {
    /// Low-level constructor: public inputs are derived honestly from the private
    /// fields (`nf = P(Nf,[nk,rho,pos]) · ¬dummy`,
    /// `cm_out = P(0x11,[asset_out, value_out, owner_pk_out, nf, rcm_out])`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        anchor: Fr,
        is_dummy: bool,
        is_static: bool,
        is_legacy: bool,
        asset_in: Fr,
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
        asset_out: Fr,
    ) -> Self {
        let nf = if is_dummy {
            Fr::zero()
        } else {
            hash_nf(nk, rho, Fr::from(merkle_index as u64))
        };
        let cm_out = hash_cm_v3(asset_out, value_out, owner_pk_out, nf, rcm_out);
        Self {
            anchor,
            nf,
            cm_out,
            is_dummy,
            is_static,
            is_legacy,
            asset_in,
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
            asset_out,
        }
    }

    /// Build a **static-branch** v3 spend (`is_static = true`, `is_legacy = false`,
    /// `d = 0`).
    #[allow(clippy::too_many_arguments)]
    pub fn spend_static(
        anchor: Fr,
        asset_in: Fr,
        value_in: u64,
        rcm_in: Fr,
        owner_pk_in: Fr,
        nk: Fr,
        rho: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        asset_out: Fr,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            false,
            true,
            false,
            asset_in,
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
            asset_out,
        )
    }

    /// Build a **diversified-branch** v3 spend (`is_static = false`, `is_legacy = false`).
    #[allow(clippy::too_many_arguments)]
    pub fn spend_diversified(
        anchor: Fr,
        asset_in: Fr,
        value_in: u64,
        rcm_in: Fr,
        owner_pk_in: Fr,
        nk: Fr,
        rho: Fr,
        d: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        asset_out: Fr,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            false,
            false,
            false,
            asset_in,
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
            asset_out,
        )
    }

    /// Build a **legacy LEC note spend** (`is_legacy = true`, `asset_in = 0`).
    /// Output notes are regular v3 `cm3` notes (`asset_out` is normally `0` = LEC).
    /// `d == 0` selects the static branch, otherwise the diversified branch.
    #[allow(clippy::too_many_arguments)]
    pub fn spend_legacy(
        anchor: Fr,
        value_in: u64,
        rcm_in: Fr,
        owner_pk_in: Fr,
        nk: Fr,
        rho: Fr,
        d: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        asset_out: Fr,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            false,
            d.is_zero(),
            true,
            Fr::zero(),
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
            asset_out,
        )
    }

    /// Build a **dummy / output-only** v3 action (`is_dummy = 1`, `is_static = 0`,
    /// `is_legacy = 0`, `nk = d = rho = 0`, `nf = 0`, `rho_out = 0`).
    pub fn dummy(
        anchor: Fr,
        asset_out: Fr,
        value_out: u64,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        Self::from_raw_parts(
            anchor,
            true,
            false,
            false,
            Fr::zero(),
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
            asset_out,
        )
    }

    /// Claimed public inputs of this action in instance order:
    /// `[anchor, nf, cm_out]`.
    pub fn public_inputs(&self) -> [Fr; V3_PUBLIC_INPUTS_PER_ACTION] {
        [self.anchor, self.nf, self.cm_out]
    }

    /// Native input-note commitment `cm3` implied by the private fields (v3 preimage,
    /// independent of `is_legacy`). Used by fixtures/tests to build Merkle paths.
    pub fn cm_in_v3(&self) -> Fr {
        hash_cm_v3(
            self.asset_in,
            self.value_in,
            self.owner_pk_in,
            self.rho,
            self.rcm_in,
        )
    }

    /// Native legacy input-note commitment `P(0x01, [v, owner, rho, rcm])`.
    pub fn cm_in_legacy(&self) -> Fr {
        hash_cm(self.value_in, self.owner_pk_in, self.rho, self.rcm_in)
    }
}

/// Bundle-level `ext_data_hash_v3` witness: the public input plus its square witness.
#[derive(Clone, Copy, Debug)]
pub struct ExtWitnessV3 {
    /// Public input `3K + 3`: masked 253-bit `ext_data_hash_v3`.
    pub ext_data_hash: Fr,
    /// Witness: `ext_data_hash²` (checked by the non-eliminable square constraint).
    pub ext_sq: Fr,
}

impl ExtWitnessV3 {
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

/// Public inputs (`3·K + 4`) of a v3 bundle in canonical order:
/// `[domain_id, (anchor, nf, cm_out)×K, boundary_asset_tag, pool_out, ext_data_hash]`.
pub fn public_inputs_v3<const K: usize>(
    domain_id: Fr,
    actions: &[ActionWitnessV3; K],
    boundary_asset_tag: Fr,
    pool_out: Fr,
    ext_data_hash: Fr,
) -> Vec<Fr> {
    let mut out = Vec::with_capacity(public_inputs_len_v3(K));
    out.push(domain_id);
    for a in actions {
        out.extend_from_slice(&a.public_inputs());
    }
    out.push(boundary_asset_tag);
    out.push(pool_out);
    out.push(ext_data_hash);
    out
}

/// Phase 14B **circuit v3** (MASP `ShieldedActionCircuitV3<K>`).
#[derive(Clone, Debug)]
pub struct ShieldedActionCircuitV3<const K: usize> {
    /// `domain_id_v3()` bound as public input 0.
    pub domain_id: Fr,
    /// The `K` action witnesses.
    pub actions: [ActionWitnessV3; K],
    /// Public input `3K + 1`: asset revealed by a burn / fee burn (`0` for transfer).
    pub boundary_asset_tag: Fr,
    /// Public input `3K + 2`: public value leaving the pool (`0` for `z→z`).
    pub pool_out: Fr,
    /// Public input `3K + 3` + square witness.
    pub ext: ExtWitnessV3,
    /// Private bundle witness: the single asset all non-dummy inputs and outputs share.
    pub asset_common: Fr,
}

impl<const K: usize> ShieldedActionCircuitV3<K> {
    /// Build a v3 bundle circuit from exactly `K` action witnesses.
    pub fn new(
        domain_id: Fr,
        actions: Vec<ActionWitnessV3>,
        boundary_asset_tag: Fr,
        pool_out: Fr,
        ext: ExtWitnessV3,
        asset_common: Fr,
    ) -> Self {
        assert_eq!(
            actions.len(),
            K,
            "ShieldedActionCircuitV3<{K}> needs exactly {K} actions, got {}",
            actions.len()
        );
        let actions: [ActionWitnessV3; K] = actions
            .try_into()
            .unwrap_or_else(|_| unreachable!("length checked by assert_eq"));
        Self {
            domain_id,
            actions,
            boundary_asset_tag,
            pool_out,
            ext,
            asset_common,
        }
    }

    /// Public inputs of the bundle in canonical order (`3·K + 4` field elements).
    pub fn public_inputs(&self) -> Vec<Fr> {
        public_inputs_v3(
            self.domain_id,
            &self.actions,
            self.boundary_asset_tag,
            self.pool_out,
            self.ext.ext_data_hash,
        )
    }

    /// Number of public inputs (`3·K + 4`).
    pub fn n_public_inputs(&self) -> usize {
        public_inputs_len_v3(K)
    }

    /// Structural placeholder circuit for the deterministic dev/testnet setup.
    pub fn setup_shape(domain_id: Fr) -> Self {
        let a = ActionWitnessV3::dummy(Fr::zero(), Fr::zero(), 0, Fr::zero(), Fr::zero());
        Self {
            domain_id,
            actions: std::array::from_fn(|_| a.clone()),
            boundary_asset_tag: Fr::zero(),
            pool_out: Fr::zero(),
            ext: ExtWitnessV3::zero(),
            asset_common: Fr::zero(),
        }
    }
}

/// Strict `n`-bit boolean range check: witness `v == Σ 2^i·b_i` for boolean bits
/// (`n + 1` constraints).
pub fn range_check_bits(
    cs: &ConstraintSystemRef<Fr>,
    v: &FpVar<Fr>,
    n: usize,
) -> Result<(), SynthesisError> {
    assert!(n <= VALUE_BITS * 4, "range_check_bits supports up to 256 bits");
    let bigint = v.value().ok().map(|f| f.into_bigint());
    let mut bits = Vec::with_capacity(n);
    for i in 0..n {
        let bit = bigint.map(|b| b.get_bit(i)).unwrap_or(false);
        bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    let recomposed = Boolean::le_bits_to_fp(&bits)?;
    recomposed.enforce_equal(v)
}

impl<const K: usize> ConstraintSynthesizer<Fr> for ShieldedActionCircuitV3<K> {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // ---- header: public input 0 = domain_id ----
        let domain_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.domain_id))?;
        domain_pub.enforce_equal(&FpVar::Constant(self.domain_id))?;

        // ---- PRIVATE bundle witness: the single asset shared by the bundle ----
        let asset_common = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.asset_common))?;

        // ---- the K actions (each allocates 3 public inputs) ----
        let mut value_diff_sum = FpVar::<Fr>::Constant(Fr::zero());
        for action in self.actions.iter() {
            let diff = synthesize_action_v3(cs.clone(), action, &asset_common)?;
            value_diff_sum = &value_diff_sum + &diff;
        }

        // ---- trailer public inputs: boundary_asset_tag, pool_out, ext_data_hash ----
        let boundary_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.boundary_asset_tag))?;
        let pool_out_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.pool_out))?;
        let ext_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.ext.ext_data_hash))?;

        // ext_data_hash binding: non-eliminable square + 253-bit range check.
        let ext_sq = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.ext.ext_sq))?;
        ext_pub.square_equals(&ext_sq)?;
        range_check_bits(&cs, &ext_pub, EXT_DATA_HASH_BITS)?;

        // pool_out strict u64 range check (64 bits + 1 recomposition = 65 c).
        range_check_u64(&cs, &pool_out_pub)?;

        // Value conservation: Σ (value_in − value_out) − pool_out == 0 (1 c).
        let diff = &value_diff_sum - &pool_out_pub;
        diff.enforce_equal(&FpVar::Constant(Fr::zero()))?;

        // Reveal gate: is_revealed = (pool_out ≠ 0) and
        // (asset_common − boundary_asset_tag) · is_revealed == 0.
        let zero = FpVar::Constant(Fr::zero());
        let pool_nz = pool_out_pub.is_neq(&zero)?;
        let is_revealed = Boolean::new_witness(cs.clone(), || Ok(!self.pool_out.is_zero()))?;
        FpVar::from(is_revealed.clone()).enforce_equal(&FpVar::from(pool_nz))?;
        let revealed_fp = FpVar::from(is_revealed);
        (&asset_common - &boundary_pub).mul_equals(&revealed_fp, &zero)?;

        Ok(())
    }
}

/// Synthesize one v3 action; returns `value_in − value_out` (as an `FpVar` linear
/// combination) for the bundle-level conservation sum.
fn synthesize_action_v3(
    cs: ConstraintSystemRef<Fr>,
    w: &ActionWitnessV3,
    asset_common: &FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    // ---- 1. Public inputs (instance variables), fixed order [anchor, nf, cm_out] ----
    let anchor = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.anchor))?;
    let nf_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.nf))?;
    let cm_out_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.cm_out))?;

    // ---- 2. Private witnesses ----
    let is_dummy = Boolean::new_witness(cs.clone(), || Ok(w.is_dummy))?;
    let is_static = Boolean::new_witness(cs.clone(), || Ok(w.is_static))?;
    let is_legacy = Boolean::new_witness(cs.clone(), || Ok(w.is_legacy))?;
    let asset_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.asset_in))?;
    let value_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.value_in))?;
    let rcm_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rcm_in))?;
    let owner_pk_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.owner_pk_in))?;
    let rho = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rho))?;
    // ONE allocation of `nk`, cloned (same variable index) into ownership and nf.
    let nk = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.nk))?;
    let d = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.d))?;
    let value_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.value_out))?;
    let rcm_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rcm_out))?;
    let owner_pk_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.owner_pk_out))?;
    let asset_out = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.asset_out))?;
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

    let zero = FpVar::<Fr>::Constant(Fr::zero());
    let dummy_fp = FpVar::from(is_dummy.clone());
    let not_dummy = FpVar::Constant(Fr::one()) - &dummy_fp;

    // ---- 3. Strict 64-bit range checks on input and output values (2 × 65 c) ----
    range_check_u64(&cs, &value_in)?;
    range_check_u64(&cs, &value_out)?;

    // ---- 4. `pos` binding: pos == Σ 2^level · index_bit[level] (1 c) ----
    let pos_from_bits = Boolean::le_bits_to_fp(&index_bits)?;
    pos_from_bits.enforce_equal(&pos)?;

    // ---- 5. Input commitments: v3 cm3 (717 c) + legacy cm (477 c) + select (1 c) ----
    let cm_in_v3 = poseidon_hash_domain_gadget(
        DomainTag::Cm3,
        &[
            asset_in.clone(),
            value_in.clone(),
            owner_pk_in.clone(),
            rho.clone(),
            rcm_in.clone(),
        ],
    )?;
    let cm_in_legacy = poseidon_hash_domain_gadget(
        DomainTag::Cm,
        &[
            value_in.clone(),
            owner_pk_in.clone(),
            rho.clone(),
            rcm_in,
        ],
    )?;
    // is_legacy ? cm_in_legacy : cm_in_v3  (1 constraint)
    let cm_in = is_legacy.select(&cm_in_legacy, &cm_in_v3)?;
    // Legacy branch is LEC-only: asset_in · is_legacy == 0 (1 c).
    asset_in.mul_equals(&FpVar::from(is_legacy), &zero)?;

    // ---- 6. Output commitment cm3 (717 c) and cm_out equality (1 c) ----
    let cm_out_calc = poseidon_hash_domain_gadget(
        DomainTag::Cm3,
        &[
            asset_out.clone(),
            value_out.clone(),
            owner_pk_out,
            nf_pub.clone(),
            rcm_out,
        ],
    )?;
    cm_out_calc.enforce_equal(&cm_out_pub)?;

    // ---- 7. Nullifier (477 c) + gated equality (1 c) ----
    let nf_calc = crate::circuit::hash_nf_gadget(nk.clone(), rho, pos)?;
    nf_calc.mul_equals(&not_dummy, &nf_pub)?;

    // ---- 8. Ownership binding (v2: 474 c) ----
    let h_static = poseidon_hash_domain_gadget(DomainTag::Ivk, std::slice::from_ref(&nk))?;
    let h_div = poseidon_hash_domain_gadget(DomainTag::Div, &[nk, d])?;
    let sel_owner = is_static.select(&h_static, &h_div)?;
    (&sel_owner - &owner_pk_in).mul_equals(&not_dummy, &zero)?;

    // ---- 9. Dummy safety: is_dummy · value_in == 0 (1 c) ----
    value_in.mul_equals(&dummy_fp, &zero)?;

    // ---- 10. (value_in ≠ 0) == ¬is_dummy (is_neq 2 + equality 1 = 3 c) ----
    let value_in_nonzero = value_in.is_neq(&zero)?;
    FpVar::from(value_in_nonzero).enforce_equal(&not_dummy)?;

    // ---- 11. Asset binding to the private `asset_common` (2 c) ----
    // (asset_in − asset_common) · (1 − is_dummy) == 0
    (&asset_in - asset_common).mul_equals(&not_dummy, &zero)?;
    // asset_out == asset_common
    (&asset_out - asset_common).enforce_equal(&zero)?;

    // ---- 12. Merkle membership (depth 32, level-bound), active := ¬is_dummy ----
    let mut cur = cm_in;
    for level in 0..MERKLE_DEPTH {
        let bit = &index_bits[level];
        let sib = &merkle_path[level];
        let left = bit.select(sib, &cur)?;
        let right = bit.select(&cur, sib)?;
        cur = merkle_node_gadget(level, left, right)?;
    }
    (&cur - &anchor).mul_equals(&not_dummy, &zero)?;

    Ok(&value_in - &value_out)
}

/// In-circuit legacy input commitment `Poseidon1(Cm=0x01, [value_in, owner_pk_in,
/// rho, rcm_in])` — a separate helper mirroring `hash_cm_gadget` (477 c).
pub fn legacy_cm_in_gadget(
    value_in: FpVar<Fr>,
    owner_pk_in: FpVar<Fr>,
    rho: FpVar<Fr>,
    rcm_in: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    poseidon_hash_domain_gadget(DomainTag::Cm, &[value_in, owner_pk_in, rho, rcm_in])
}
