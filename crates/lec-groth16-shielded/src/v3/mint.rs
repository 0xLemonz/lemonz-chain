//! **`MintNoteCircuit`** (`LECM3` / domain `0x540004`) — the only value-from-nothing
//! circuit of MASP v3 (blueprint §3.10).
//!
//! # Public inputs (6 canonical `Fr`)
//!
//! ```text
//! 0  domain_id_mint = 0x54·2^16 + 4 = 5,505,028 (0x540004)
//! 1  boundary_asset_tag   (asset tag of the minted notes; 0 = native LEC)
//! 2  pool_in              (u64 total minted amount; 64-bit range checked)
//! 3  ext_data_hash        (253-bit masked `ext_mint(genesis, auth_digest, asset_id, pool_in)`)
//! 4  cm_out_0             (P(0x11, [asset_common, v_0, owner_pk_0, 0, rcm_0]))
//! 5  cm_out_1             (P(0x11, [asset_common, v_1, owner_pk_1, 0, rcm_1]))
//! ```
//!
//! # Statement
//!
//! Exists a private `asset_common` and, for `i ∈ {0, 1}`, `(v_i, owner_pk_i, rcm_i)`
//! with `v_i < 2^64` and `cm_out_i = Poseidon1(0x11, [asset_common, v_i, owner_pk_i, 0,
//! rcm_i])` (note `rho_out = 0`: minted notes carry zero `rho`; their nullifier
//! `P(0x02, [nk, 0, pos])` is still unique because `pos` is unique), such that
//! `asset_common == boundary_asset_tag`, `v_0 + v_1 == pool_in`, `pool_in < 2^64`, and
//! `ext_data_hash` is bound by a non-eliminable square + 253-bit range check.
//!
//! # Constraints
//!
//! Per output: `cm3` 717 + range 65 + cm equality 1 = **783** (×2 = 1,566).
//! Bundle: domain 1 + ext square 1 + ext 253-bit check 254 + `pool_in` 64-bit check
//! 65 + sum equality 1 + `asset_common == boundary_asset_tag` 1 = **323**.
//! **Total = 1,889** constraints (blueprint predicted 1,891 from a per-output
//! arithmetic typo `717+65+1 = 784`; measured and pinned in `manifest_v3.json`).

use crate::poseidon::hash_cm_v3;
use crate::v3::circuit::{range_check_bits, ExtWitnessV3};
use crate::circuit::range_check_u64;
use crate::v3::ext::EXT_DATA_HASH_BITS_V3;
use ark_bn254::Fr;
use ark_ff::Zero;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Circuit version mixed into `domain_id_mint`: `0x54·2^16 + 4 = 5,505,028`.
pub const MINT_CIRCUIT_VERSION: u16 = 4;
/// LEC testnet chain id (`0x54`).
pub const MINT_CHAIN_ID: u64 = 0x54;
/// Number of public inputs of `MintNoteCircuit`: `6`.
pub const MINT_PUBLIC_INPUTS: usize = 6;
/// Number of output notes: `2`.
pub const MINT_OUTPUTS: usize = 2;

/// `domain_id_mint = 0x540004 = 5,505,028`.
pub fn domain_id_mint() -> Fr {
    crate::circuit::domain_id(MINT_CHAIN_ID, MINT_CIRCUIT_VERSION)
}

/// Private witness of one minted output note.
#[derive(Clone, Debug)]
pub struct MintOutputWitness {
    /// Note value (`< 2^64`).
    pub value: Fr,
    /// Owner public key (`P(0x04,[nk])` or `P(0x07,[nk,d])`).
    pub owner_pk: Fr,
    /// Note randomness `rcm`.
    pub rcm: Fr,
}

impl MintOutputWitness {
    /// Build an honest output witness.
    pub fn new(value: u64, owner_pk: Fr, rcm: Fr) -> Self {
        Self {
            value: Fr::from(value),
            owner_pk,
            rcm,
        }
    }

    /// Native `cm3` of this output under `asset_common` (rho_out = 0).
    pub fn cm_out(&self, asset_common: Fr) -> Fr {
        hash_cm_v3(asset_common, self.value, self.owner_pk, Fr::zero(), self.rcm)
    }
}

/// **`MintNoteCircuit`** — proves that two `cm3` output notes carry one asset and
/// sum exactly to the public `pool_in`, bound to `ext_data_hash`.
#[derive(Clone, Debug)]
pub struct MintNoteCircuit {
    /// `domain_id_mint()` bound as public input 0.
    pub domain_id: Fr,
    /// Public input 1: asset tag of the minted notes.
    pub boundary_asset_tag: Fr,
    /// Public input 2: total minted amount (`u64` range-checked).
    pub pool_in: Fr,
    /// Public input 3 + square witness.
    pub ext: ExtWitnessV3,
    /// Private witness: asset tag shared by both output commitments.
    pub asset_common: Fr,
    /// Private witnesses of the two outputs.
    pub outputs: [MintOutputWitness; MINT_OUTPUTS],
    /// Claimed public inputs 4 and 5, derived honestly by [`MintNoteCircuit::new`].
    pub cm_out: [Fr; MINT_OUTPUTS],
}

impl MintNoteCircuit {
    /// Build a mint circuit, deriving `cm_out_i = P(0x11, [asset_common, v_i, owner_i,
    /// 0, rcm_i])` honestly from the output witnesses.
    pub fn new(
        domain_id: Fr,
        boundary_asset_tag: Fr,
        pool_in: Fr,
        ext_data_hash: Fr,
        asset_common: Fr,
        outputs: [MintOutputWitness; MINT_OUTPUTS],
    ) -> Self {
        let cm_out = [
            outputs[0].cm_out(asset_common),
            outputs[1].cm_out(asset_common),
        ];
        Self {
            domain_id,
            boundary_asset_tag,
            pool_in,
            ext: ExtWitnessV3::new(ext_data_hash),
            asset_common,
            outputs,
            cm_out,
        }
    }

    /// Public inputs `[domain, boundary_asset_tag, pool_in, ext_data_hash, cm_out_0,
    /// cm_out_1]`.
    pub fn public_inputs(&self) -> Vec<Fr> {
        vec![
            self.domain_id,
            self.boundary_asset_tag,
            self.pool_in,
            self.ext.ext_data_hash,
            self.cm_out[0],
            self.cm_out[1],
        ]
    }

    /// Number of public inputs (`6`).
    pub fn n_public_inputs(&self) -> usize {
        MINT_PUBLIC_INPUTS
    }

    /// Structural placeholder for the deterministic dev/testnet setup.
    pub fn setup_shape(domain_id: Fr) -> Self {
        let out = MintOutputWitness {
            value: Fr::zero(),
            owner_pk: Fr::zero(),
            rcm: Fr::zero(),
        };
        Self::new(
            domain_id,
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            [out.clone(), out],
        )
    }
}

impl ConstraintSynthesizer<Fr> for MintNoteCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let zero = FpVar::<Fr>::Constant(Fr::zero());

        // ---- public inputs 0..3 ----
        let domain_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.domain_id))?;
        domain_pub.enforce_equal(&FpVar::Constant(self.domain_id))?;
        let boundary_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.boundary_asset_tag))?;
        let pool_in_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.pool_in))?;
        let ext_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.ext.ext_data_hash))?;

        // ---- ext binding: square + 253-bit range check ----
        let ext_sq = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.ext.ext_sq))?;
        ext_pub.square_equals(&ext_sq)?;
        range_check_bits(&cs, &ext_pub, EXT_DATA_HASH_BITS_V3)?;

        // ---- pool_in strict u64 range check ----
        range_check_u64(&cs, &pool_in_pub)?;

        // ---- private witness: single asset tag ----
        let asset_common = FpVar::<Fr>::new_witness(cs.clone(), || Ok(self.asset_common))?;

        // ---- outputs: public cm_out inputs 4 and 5 ----
        let mut value_vars: Vec<FpVar<Fr>> = Vec::with_capacity(MINT_OUTPUTS);
        for (i, out) in self.outputs.iter().enumerate() {
            let cm_out_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.cm_out[i]))?;
            let value = FpVar::<Fr>::new_witness(cs.clone(), || Ok(out.value))?;
            let owner_pk = FpVar::<Fr>::new_witness(cs.clone(), || Ok(out.owner_pk))?;
            let rcm = FpVar::<Fr>::new_witness(cs.clone(), || Ok(out.rcm))?;
            range_check_u64(&cs, &value)?;
            let cm_calc = crate::circuit::poseidon_hash_domain_gadget(
                crate::poseidon::DomainTag::Cm3,
                &[
                    asset_common.clone(),
                    value.clone(),
                    owner_pk,
                    FpVar::Constant(Fr::zero()),
                    rcm,
                ],
            )?;
            cm_calc.enforce_equal(&cm_out_pub)?;
            value_vars.push(value);
        }

        // ---- sum(v_0, v_1) == pool_in (same witness wires as the range-checked cm3 values) ----
        let sum_values = &value_vars[0] + &value_vars[1];
        sum_values.enforce_equal(&pool_in_pub)?;

        // ---- asset_common == boundary_asset_tag ----
        (&asset_common - &boundary_pub).enforce_equal(&zero)?;

        Ok(())
    }
}

/// Native input-note commitment for a minted note (`rho_out = 0`):
/// `cm3 = Poseidon1(0x11, [asset_tag, value, owner_pk, 0, rcm])`.
pub fn mint_note_cm(asset_tag: Fr, value: Fr, owner_pk: Fr, rcm: Fr) -> Fr {
    hash_cm_v3(asset_tag, value, owner_pk, Fr::zero(), rcm)
}

/// Placeholder helper so tests can build an honest zero-value output witness.
pub fn zero_output_witness() -> MintOutputWitness {
    MintOutputWitness {
        value: Fr::zero(),
        owner_pk: Fr::zero(),
        rcm: Fr::zero(),
    }
}
