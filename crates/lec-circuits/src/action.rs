//! The Action / BatchAction Halo2 circuit (Pallas `Fp` arithmetic, Vesta commitments via IPA).

use core::marker::PhantomData;

use ff::{Field, PrimeField};
use group::{Curve as _, Group as _};
use halo2_proofs::circuit::{AssignedCell, Cell, Layouter, Region, SimpleFloorPlanner, Value};
use halo2_proofs::plonk::Circuit;
use halo2_proofs::plonk::{
    Advice, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
};
use halo2_proofs::poly::Rotation as PolyRotation;
use lec_crypto::field::{fp_to_repr, fq_to_repr};
use lec_crypto::note::{address_base_g0, address_base_g1};
use lec_crypto::pedersen::{generator_r, generator_v};
use lec_crypto::poseidon::{
    params as poseidon_params, DomainTag, PARTIAL_ROUNDS, PREFIX_CM, PREFIX_NF,
};
use pasta_curves::arithmetic::CurveAffine as _;
use pasta_curves::{pallas, Fp, Fq};

/// Header public inputs: `network, branch, padded_count, anchor, fee, value_balance_mag,
/// value_balance_neg`.
pub const HEADER_INSTANCE_FIELDS: usize = 7;
/// Per-action public inputs: `cv_x, cv_y, nf, rk_x, rk_y, cmx, epk_x, view_tag`.
pub const NUM_ACTION_INSTANCE_FIELDS: usize = 8;

const NOTE_TREE_DEPTH: usize = 32;
const RANGE_BITS: usize = 64;
/// Number of scalar bits used for the Pedersen blinding `rcv` (`Fq < 2^255`).
pub const RCV_SCALAR_BITS: usize = 255;
/// Diversifier bit length (11 bytes = 88 bits < `q`).
pub const DIVERSIFIER_BITS: usize = 88;
/// Spend-auth key randomization scalar bit length (128-bit `alpha`, still 2^128 security,
/// halves fixed-base multiplication rows vs 255 bits).
pub const ALPHA_BITS: usize = 128;

/// Public fields of one Action (bound as public inputs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionPublic {
    pub cv_x: Fp,
    pub cv_y: Fp,
    pub nullifier: Fp,
    pub rk_x: Fp,
    pub rk_y: Fp,
    pub cmx: Fp,
    pub epk_x: Fp,
    pub view_tag: Fp,
}

impl ActionPublic {
    /// Canonical instance ordering for this action.
    pub fn to_fields(&self) -> [Fp; NUM_ACTION_INSTANCE_FIELDS] {
        [
            self.cv_x,
            self.cv_y,
            self.nullifier,
            self.rk_x,
            self.rk_y,
            self.cmx,
            self.epk_x,
            self.view_tag,
        ]
    }
}

/// Witness for one Action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionWitness {
    pub public: ActionPublic,
    // Input note
    pub in_value: u64,
    pub in_rcm: Fp,
    pub in_d: Fp,
    pub in_pk_d_x: Fp,
    pub in_pk_d_y: Fp,
    /// Spend validating key `ak = [ask]·G` coordinates (CKT-1: binds `ivk`/`pk_d`/`rk`).
    pub in_ak_x: Fp,
    pub in_ak_y: Fp,
    /// Spend-auth key randomization scalar `alpha` (`rk = ak + [alpha]·G`).
    pub alpha: Fq,
    pub in_rho: Fp,
    pub nk: Fp,
    pub merkle_path: [Fp; NOTE_TREE_DEPTH],
    pub merkle_index: u64,
    // Output note (`rho_out = nf_in` is enforced, not a free witness)
    pub out_value: u64,
    pub out_rcm: Fp,
    pub out_d: Fp,
    pub out_pk_d_x: Fp,
    pub out_pk_d_y: Fp,
    /// Blinding scalar `rcv` for the Pedersen value commitment
    /// `cv = [out_value]·V + [out_rcv]·R` on Pallas (`Fq`, canonical `1 <= rcv < q`).
    pub out_rcv: Fq,
    pub is_dummy: bool,
}

/// Witness for the bundle circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleWitness {
    pub network_id: u8,
    pub consensus_branch: u32,
    pub padded_count: u8,
    pub anchor: Fp,
    pub fee_lem: u64,
    pub value_balance_mag: u64,
    pub value_balance_neg: bool,
    pub actions: Vec<ActionWitness>,
}

impl BundleWitness {
    /// Flattened public inputs in the normative order:
    /// `network_id, branch, padded_count, anchor, fee, value_balance_mag,
    /// value_balance_neg, [cv_x, cv_y, nf, rk_x, rk_y, cmx, epk_x, view_tag] × N`.
    pub fn instance_values(&self) -> Vec<Fp> {
        let mut v = Vec::with_capacity(
            HEADER_INSTANCE_FIELDS + self.actions.len() * NUM_ACTION_INSTANCE_FIELDS,
        );
        v.push(Fp::from(self.network_id as u64));
        v.push(Fp::from(self.consensus_branch as u64));
        v.push(Fp::from(self.padded_count as u64));
        v.push(self.anchor);
        v.push(Fp::from(self.fee_lem));
        v.push(Fp::from(self.value_balance_mag));
        v.push(Fp::from(self.value_balance_neg as u64));
        for a in &self.actions {
            v.extend_from_slice(&a.public.to_fields());
        }
        v
    }
}

/// Circuit configuration: Poseidon state columns (a,b,c), auxiliary columns (d,e,f),
/// round-constant fixed columns and gate selectors.
#[derive(Clone, Debug)]
pub struct PoseidonConfig {
    pub a: Column<Advice>,
    pub b: Column<Advice>,
    pub c: Column<Advice>,
    pub d: Column<Advice>,
    pub e: Column<Advice>,
    pub f: Column<Advice>,
    pub rc_a: Column<Fixed>,
    pub rc_b: Column<Fixed>,
    pub rc_c: Column<Fixed>,
    pub constant_col: Column<Fixed>,
    pub instance: Column<Instance>,
    pub q_full: Selector,
    pub q_partial: Selector,
    pub q_absorb: Selector,
    pub q_bool: Selector,
    pub q_cond_swap: Selector,
    pub q_range: Selector,
    pub q_dummy: Selector,
    pub q_add: Selector,
    pub q_value_eq: Selector,
    pub q_vb: Selector,
    /// Global Pallas on-curve gate for witness points (`y² = x³ + 5`).
    pub q_oncurve: Selector,
    /// 4-bit packed range-check gate (`acc' = 16·acc + 8b0 + 4b1 + 2b2 + b3`).
    pub q_pack4: Selector,
    pub ecc: EccConfig,
}

/// Configuration for the in-circuit Pallas Pedersen `cv` ECC gadget
/// (`cv = [v]·V + [rcv]·R`, complete affine addition, fixed-base power tables stored
/// in fixed columns, canonical 255-bit `rcv` range + non-zero check, non-identity `cv`).
#[derive(Clone, Debug)]
pub struct EccConfig {
    pub x_p: Column<Advice>,
    pub y_p: Column<Advice>,
    pub x_q: Column<Advice>,
    pub y_q: Column<Advice>,
    pub x_r: Column<Advice>,
    pub y_r: Column<Advice>,
    pub lambda: Column<Advice>,
    pub alpha: Column<Advice>,
    pub beta: Column<Advice>,
    pub gamma: Column<Advice>,
    pub delta: Column<Advice>,
    pub bit: Column<Advice>,
    pub borrow: Column<Advice>,
    pub seen: Column<Advice>,
    pub neq: Column<Advice>,
    pub nz_inv: Column<Advice>,
    /// Variable-base point coordinates (`Q = bit · (vx, vy)`) for CKT-1 `rk = ak + [α]G`.
    pub vx: Column<Advice>,
    pub vy: Column<Advice>,
    pub cx: Column<Fixed>,
    pub cy: Column<Fixed>,
    pub qbit: Column<Fixed>,
    pub q_add_ecc: Selector,
    /// Variable-base variant of the complete addition gate (uses `vx/vy` instead of `cx/cy`).
    pub q_add_var: Selector,
    pub q_rcv_cmp: Selector,
    pub q_nonzero: Selector,
}

/// Action / BatchAction circuit parameterized by padded action count `N ∈ {2, 8}`.
#[derive(Clone, Debug)]
pub struct ActionBundleCircuit<const N: usize> {
    /// `None` means "without witnesses" (used for key generation).
    pub witness: Option<BundleWitness>,
    _marker: PhantomData<()>,
}

/// 2-Action circuit (`action_bundle_2_v1`).
pub type ActionCircuit = ActionBundleCircuit<2>;
/// 8-Action batch circuit (`action_bundle_8_v1`).
pub type BatchActionCircuit = ActionBundleCircuit<8>;

impl<const N: usize> ActionBundleCircuit<N> {
    /// Construct from a witness.
    pub fn new(witness: BundleWitness) -> Self {
        ActionBundleCircuit {
            witness: Some(witness),
            _marker: PhantomData,
        }
    }

    /// Construct without witnesses (for keygen).
    pub fn empty() -> Self {
        ActionBundleCircuit {
            witness: None,
            _marker: PhantomData,
        }
    }
}

/// `pow5` expression helper.
fn pow5(v: Expression<Fp>) -> Expression<Fp> {
    let v2 = v.clone() * v.clone();
    v2.clone() * v2 * v
}

impl<const N: usize> Circuit<Fp> for ActionBundleCircuit<N> {
    type Config = PoseidonConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        ActionBundleCircuit::empty()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let a = meta.advice_column();
        let b = meta.advice_column();
        let c = meta.advice_column();
        let d = meta.advice_column();
        let e = meta.advice_column();
        let f = meta.advice_column();
        let rc_a = meta.fixed_column();
        let rc_b = meta.fixed_column();
        let rc_c = meta.fixed_column();
        let constant_col = meta.fixed_column();
        meta.enable_constant(constant_col);
        let instance = meta.instance_column();
        for col in [a, b, c, d, e, f] {
            meta.enable_equality(col);
        }
        meta.enable_equality(instance);

        let q_full = meta.selector();
        let q_partial = meta.selector();
        let q_absorb = meta.selector();
        let q_bool = meta.selector();
        let q_cond_swap = meta.selector();
        let q_range = meta.selector();
        let q_dummy = meta.selector();
        let q_add = meta.selector();
        let q_value_eq = meta.selector();
        let q_vb = meta.selector();

        // ---- Pedersen cv ECC gadget columns / selectors ----
        let ecc_x_p = meta.advice_column();
        let ecc_y_p = meta.advice_column();
        let ecc_x_q = meta.advice_column();
        let ecc_y_q = meta.advice_column();
        let ecc_x_r = meta.advice_column();
        let ecc_y_r = meta.advice_column();
        let ecc_lambda = meta.advice_column();
        let ecc_alpha = meta.advice_column();
        let ecc_beta = meta.advice_column();
        let ecc_gamma = meta.advice_column();
        let ecc_delta = meta.advice_column();
        let ecc_bit = meta.advice_column();
        let ecc_borrow = meta.advice_column();
        let ecc_seen = meta.advice_column();
        let ecc_neq = meta.advice_column();
        let ecc_nz_inv = meta.advice_column();
        let ecc_cx = meta.fixed_column();
        let ecc_cy = meta.fixed_column();
        let ecc_qbit = meta.fixed_column();
        for col in [
            ecc_x_p, ecc_y_p, ecc_x_q, ecc_y_q, ecc_x_r, ecc_y_r, ecc_bit, ecc_borrow, ecc_seen,
            ecc_neq,
        ] {
            meta.enable_equality(col);
        }
        let ecc_vx = meta.advice_column();
        let ecc_vy = meta.advice_column();
        meta.enable_equality(ecc_vx);
        meta.enable_equality(ecc_vy);
        let q_add_ecc = meta.selector();
        let q_add_var = meta.selector();
        let q_rcv_cmp = meta.selector();
        let q_nonzero = meta.selector();
        let q_oncurve = meta.selector();
        let q_pack4 = meta.selector();

        let p = poseidon_params();
        let mds = p.mds;

        // Full round: next_i = Σ_j M[i][j] * (state_j + rc_j)^5
        meta.create_gate("poseidon full round", |meta| {
            let q = meta.query_selector(q_full);
            let state = [
                meta.query_advice(a, PolyRotation::cur()),
                meta.query_advice(b, PolyRotation::cur()),
                meta.query_advice(c, PolyRotation::cur()),
            ];
            let rc = [
                meta.query_fixed(rc_a),
                meta.query_fixed(rc_b),
                meta.query_fixed(rc_c),
            ];
            let next = [
                meta.query_advice(a, PolyRotation::next()),
                meta.query_advice(b, PolyRotation::next()),
                meta.query_advice(c, PolyRotation::next()),
            ];
            (0..3)
                .map(|i| {
                    let mut expr = -next[i].clone();
                    for j in 0..3 {
                        expr = expr + pow5(state[j].clone() + rc[j].clone()) * mds[i][j];
                    }
                    q.clone() * expr
                })
                .collect::<Vec<_>>()
        });

        // Partial round: only state[0] goes through the S-box.
        meta.create_gate("poseidon partial round", |meta| {
            let q = meta.query_selector(q_partial);
            let s0 = meta.query_advice(a, PolyRotation::cur()) + meta.query_fixed(rc_a);
            let s1 = meta.query_advice(b, PolyRotation::cur()) + meta.query_fixed(rc_b);
            let s2 = meta.query_advice(c, PolyRotation::cur()) + meta.query_fixed(rc_c);
            let sbox0 = pow5(s0);
            let next = [
                meta.query_advice(a, PolyRotation::next()),
                meta.query_advice(b, PolyRotation::next()),
                meta.query_advice(c, PolyRotation::next()),
            ];
            (0..3)
                .map(|i| {
                    let expr = -next[i].clone()
                        + sbox0.clone() * mds[i][0]
                        + s1.clone() * mds[i][1]
                        + s2.clone() * mds[i][2];
                    q.clone() * expr
                })
                .collect::<Vec<_>>()
        });

        // Absorb: next_a = a + d, next_b = b + e, next_c = c.
        meta.create_gate("sponge absorb", |meta| {
            let q = meta.query_selector(q_absorb);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            let c_c = meta.query_advice(c, PolyRotation::cur());
            let d_c = meta.query_advice(d, PolyRotation::cur());
            let e_c = meta.query_advice(e, PolyRotation::cur());
            let a_n = meta.query_advice(a, PolyRotation::next());
            let b_n = meta.query_advice(b, PolyRotation::next());
            let c_n = meta.query_advice(c, PolyRotation::next());
            vec![
                q.clone() * (a_n - (a_c + d_c)),
                q.clone() * (b_n - (b_c + e_c)),
                q * (c_n - c_c),
            ]
        });

        // Boolean column f.
        meta.create_gate("bool", |meta| {
            let q = meta.query_selector(q_bool);
            let f_c = meta.query_advice(f, PolyRotation::cur());
            vec![q * f_c.clone() * (f_c - Expression::Constant(Fp::one()))]
        });

        // Conditional swap: a=cur, b=sib, f=bit, c=left, d=right.
        meta.create_gate("cond swap", |meta| {
            let q = meta.query_selector(q_cond_swap);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            let f_c = meta.query_advice(f, PolyRotation::cur());
            let c_c = meta.query_advice(c, PolyRotation::cur());
            let d_c = meta.query_advice(d, PolyRotation::cur());
            let left = a_c.clone() + f_c.clone() * (b_c.clone() - a_c.clone());
            let right = b_c.clone() + f_c * (a_c - b_c.clone());
            vec![q.clone() * (c_c - left), q * (d_c - right)]
        });

        // Range check: bit in d (boolean), running sum a_next = 2*a + d.
        meta.create_gate("range64", |meta| {
            let q = meta.query_selector(q_range);
            let d_c = meta.query_advice(d, PolyRotation::cur());
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let a_n = meta.query_advice(a, PolyRotation::next());
            vec![
                q.clone() * d_c.clone() * (d_c.clone() - Expression::Constant(Fp::one())),
                q * (a_n - (a_c * Expression::Constant(Fp::from(2u64)) + d_c)),
            ]
        });

        // Dummy: f boolean, f * (a + b) = 0.
        meta.create_gate("dummy", |meta| {
            let q = meta.query_selector(q_dummy);
            let f_c = meta.query_advice(f, PolyRotation::cur());
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            vec![
                q.clone() * f_c.clone() * (f_c.clone() - Expression::Constant(Fp::one())),
                q * f_c * (a_c + b_c),
            ]
        });

        // Accumulator add: c = a + b.
        meta.create_gate("add", |meta| {
            let q = meta.query_selector(q_add);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            let c_c = meta.query_advice(c, PolyRotation::cur());
            vec![q * (c_c - (a_c + b_c))]
        });

        // Value equation: a - b - c - d = 0.
        meta.create_gate("value equation", |meta| {
            let q = meta.query_selector(q_value_eq);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            let c_c = meta.query_advice(c, PolyRotation::cur());
            let d_c = meta.query_advice(d, PolyRotation::cur());
            vec![q * (a_c - b_c - c_c - d_c)]
        });

        // Signed value balance: b = a * (1 - 2f), f = neg bit.
        meta.create_gate("value balance", |meta| {
            let q = meta.query_selector(q_vb);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let b_c = meta.query_advice(b, PolyRotation::cur());
            let f_c = meta.query_advice(f, PolyRotation::cur());
            let signed = a_c
                * (Expression::Constant(Fp::one()) - f_c * Expression::Constant(Fp::from(2u64)));
            vec![q * (b_c - signed)]
        });

        // ---- Pedersen cv complete affine addition gate (RCB / Orchard complete formula).
        // One row per conditional addition `R = P + Q`, where `Q = bit · C` for the
        // row-constant fixed-base multiple `C = [2^j]·V` or `[2^j]·R` stored in (cx, cy).
        meta.create_gate("pedersen cv complete add", |meta| {
            let q = meta.query_selector(q_add_ecc);
            let q_var = meta.query_selector(q_add_var);
            // Fixed-base rows (q_add_ecc: Q = bit·(cx,cy)) and variable-base rows
            // (q_add_var: Q = bit·(vx,vy)) both satisfy the same complete-addition
            // polynomials; each selector is applied separately (simple selectors cannot be
            // added in halo2).
            let vx = meta.query_advice(ecc_vx, PolyRotation::cur());
            let vy = meta.query_advice(ecc_vy, PolyRotation::cur());
            let x_p = meta.query_advice(ecc_x_p, PolyRotation::cur());
            let y_p = meta.query_advice(ecc_y_p, PolyRotation::cur());
            let x_q = meta.query_advice(ecc_x_q, PolyRotation::cur());
            let y_q = meta.query_advice(ecc_y_q, PolyRotation::cur());
            let x_r = meta.query_advice(ecc_x_r, PolyRotation::cur());
            let y_r = meta.query_advice(ecc_y_r, PolyRotation::cur());
            let lambda = meta.query_advice(ecc_lambda, PolyRotation::cur());
            let alpha = meta.query_advice(ecc_alpha, PolyRotation::cur());
            let beta = meta.query_advice(ecc_beta, PolyRotation::cur());
            let gamma = meta.query_advice(ecc_gamma, PolyRotation::cur());
            let delta = meta.query_advice(ecc_delta, PolyRotation::cur());
            let bit = meta.query_advice(ecc_bit, PolyRotation::cur());
            let cx = meta.query_fixed(ecc_cx);
            let cy = meta.query_fixed(ecc_cy);

            let one = Expression::Constant(Fp::one());
            let two = Expression::Constant(Fp::from(2u64));
            let three = Expression::Constant(Fp::from(3u64));

            let x_q_minus_x_p = x_q.clone() - x_p.clone();
            let x_p_minus_x_r = x_p.clone() - x_r.clone();
            let y_q_plus_y_p = y_q.clone() + y_p.clone();
            let if_alpha = x_q_minus_x_p.clone() * alpha;
            let if_beta = x_p.clone() * beta;
            let if_gamma = x_q.clone() * gamma;
            let if_delta = y_q_plus_y_p.clone() * delta;

            let poly1 = {
                let y_q_minus_y_p = y_q.clone() - y_p.clone();
                let incomplete = x_q_minus_x_p.clone() * lambda.clone() - y_q_minus_y_p;
                x_q_minus_x_p.clone() * incomplete
            };
            let poly2 = {
                let three_x_p_sq = three * x_p.clone().square();
                let two_y_p = two * y_p.clone();
                let tangent_line = two_y_p * lambda.clone() - three_x_p_sq;
                (one.clone() - if_alpha.clone()) * tangent_line
            };
            let nonexceptional_x_r =
                lambda.clone().square() - x_p.clone() - x_q.clone() - x_r.clone();
            let nonexceptional_y_r = lambda.clone() * x_p_minus_x_r - y_p.clone() - y_r.clone();
            let poly3a =
                x_p.clone() * x_q.clone() * x_q_minus_x_p.clone() * nonexceptional_x_r.clone();
            let poly3b = x_p.clone() * x_q.clone() * x_q_minus_x_p * nonexceptional_y_r.clone();
            let poly3c = x_p.clone() * x_q.clone() * y_q_plus_y_p.clone() * nonexceptional_x_r;
            let poly3d = x_p.clone() * x_q.clone() * y_q_plus_y_p * nonexceptional_y_r;
            let poly4a = (one.clone() - if_beta.clone()) * (x_r.clone() - x_q.clone());
            let poly4b = (one.clone() - if_beta) * (y_r.clone() - y_q.clone());
            let poly5a = (one.clone() - if_gamma.clone()) * (x_r.clone() - x_p.clone());
            let poly5b = (one.clone() - if_gamma) * (y_r.clone() - y_p.clone());
            let poly6a = (one.clone() - if_alpha.clone() - if_delta.clone()) * x_r.clone();
            let poly6b = (one.clone() - if_alpha - if_delta) * y_r.clone();

            let polys = [poly1, poly2, poly3a, poly3b, poly3c, poly3d, poly4a, poly4b, poly5a, poly5b, poly6a, poly6b];
            let mut constraints = vec![
                q.clone() * bit.clone() * (bit.clone() - one.clone()),
                q_var.clone() * bit.clone() * (bit.clone() - one),
                q.clone() * (x_q.clone() - bit.clone() * cx),
                q.clone() * (y_q.clone() - bit.clone() * cy),
                q_var.clone() * (x_q.clone() - bit.clone() * vx),
                q_var.clone() * (y_q - bit * vy),
            ];
            for poly in polys {
                constraints.push(q.clone() * poly.clone());
                constraints.push(q_var.clone() * poly);
            }
            constraints
        });

        // ---- Pallas on-curve check (CKT-1): `y² = x³ + 5` for witness points (ak). ----
        meta.create_gate("pallas on-curve", |meta| {
            let q = meta.query_selector(q_oncurve);
            let x = meta.query_advice(a, PolyRotation::cur());
            let y = meta.query_advice(b, PolyRotation::cur());
            let five = Expression::Constant(Fp::from(5u64));
            vec![q * (y.clone() * y - x.clone() * x.clone() * x - five)]
        });

        // ---- 4-bit packed range check: bits in columns b,c,d,e, Horner acc in column a.
        // One row checks 4 bits (acc_next = 16*acc + 8*b0 + 4*b1 + 2*b2 + b3), cutting
        // decomposition rows 4× (J-1/CKT-1 row budget).
        meta.create_gate("packed 4-bit range", |meta| {
            let q = meta.query_selector(q_pack4);
            let acc = meta.query_advice(a, PolyRotation::cur());
            let acc_next = meta.query_advice(a, PolyRotation::next());
            let b0 = meta.query_advice(b, PolyRotation::cur());
            let b1 = meta.query_advice(c, PolyRotation::cur());
            let b2 = meta.query_advice(d, PolyRotation::cur());
            let b3 = meta.query_advice(e, PolyRotation::cur());
            let one = Expression::Constant(Fp::one());
            let two = Expression::Constant(Fp::from(2u64));
            let four = Expression::Constant(Fp::from(4u64));
            let eight = Expression::Constant(Fp::from(8u64));
            let sixteen = Expression::Constant(Fp::from(16u64));
            vec![
                q.clone() * b0.clone() * (b0.clone() - one.clone()),
                q.clone() * b1.clone() * (b1.clone() - one.clone()),
                q.clone() * b2.clone() * (b2.clone() - one.clone()),
                q.clone() * b3.clone() * (b3.clone() - one),
                q * (acc_next
                    - (sixteen * acc
                        + eight * b0
                        + four * b1
                        + two * b2
                        + b3)),
            ]
        });

        // ---- Canonical 255-bit `rcv` range (`1 <= rcv < q`).
        // Ripple-borrow comparator against the scalar-field modulus bit `qbit`
        // (`diff = qbit - bit - borrow`), a running OR column `seen` over rcv bits
        // (rejects `rcv = 0`), and a running OR column `neq` over `bit XOR qbit`
        // (rejects `rcv = q`). Final boundaries: borrow = 0 (`rcv <= q`), seen = 1,
        // neq = 1 → `1 <= rcv < q`.
        meta.create_gate("pedersen rcv range and nonzero", |meta| {
            let q = meta.query_selector(q_rcv_cmp);
            let bit = meta.query_advice(ecc_bit, PolyRotation::cur());
            let borrow = meta.query_advice(ecc_borrow, PolyRotation::cur());
            let borrow_next = meta.query_advice(ecc_borrow, PolyRotation::next());
            let seen = meta.query_advice(ecc_seen, PolyRotation::cur());
            let seen_next = meta.query_advice(ecc_seen, PolyRotation::next());
            let neq = meta.query_advice(ecc_neq, PolyRotation::cur());
            let neq_next = meta.query_advice(ecc_neq, PolyRotation::next());
            let q_bit = meta.query_fixed(ecc_qbit);
            let one = Expression::Constant(Fp::one());
            let two = Expression::Constant(Fp::from(2u64));
            let diff = q_bit.clone() - bit.clone() - borrow;
            let xor = bit.clone() + q_bit.clone() - two.clone() * bit.clone() * q_bit;
            let or_next = seen.clone() + bit.clone() - seen.clone() * bit.clone();
            let neq_next_expr = neq.clone() + xor.clone() - neq * xor;
            vec![
                q.clone() * bit.clone() * (bit.clone() - one.clone()),
                q.clone() * borrow_next.clone() * (borrow_next.clone() - one.clone()),
                q.clone()
                    * borrow_next.clone()
                    * (diff.clone() + one.clone())
                    * (diff.clone() + two.clone()),
                q.clone() * (one.clone() - borrow_next.clone()) * diff.clone() * (diff - one),
                q.clone() * (seen_next - or_next),
                q * (neq_next - neq_next_expr),
            ]
        });

        // ---- Non-zero check: a * nz_inv = 1 (used for 1 <= rcv < q and cv != identity).
        meta.create_gate("nonzero", |meta| {
            let q = meta.query_selector(q_nonzero);
            let a_c = meta.query_advice(a, PolyRotation::cur());
            let inv = meta.query_advice(ecc_nz_inv, PolyRotation::cur());
            vec![q * (a_c * inv - Expression::Constant(Fp::one()))]
        });

        let ecc = EccConfig {
            x_p: ecc_x_p,
            y_p: ecc_y_p,
            x_q: ecc_x_q,
            y_q: ecc_y_q,
            x_r: ecc_x_r,
            y_r: ecc_y_r,
            lambda: ecc_lambda,
            alpha: ecc_alpha,
            beta: ecc_beta,
            gamma: ecc_gamma,
            delta: ecc_delta,
            bit: ecc_bit,
            borrow: ecc_borrow,
            seen: ecc_seen,
            neq: ecc_neq,
            nz_inv: ecc_nz_inv,
            vx: ecc_vx,
            vy: ecc_vy,
            cx: ecc_cx,
            cy: ecc_cy,
            qbit: ecc_qbit,
            q_add_ecc,
            q_add_var,
            q_rcv_cmp,
            q_nonzero,
        };

        PoseidonConfig {
            a,
            b,
            c,
            d,
            e,
            f,
            rc_a,
            rc_b,
            rc_c,
            constant_col,
            instance,
            q_full,
            q_partial,
            q_absorb,
            q_bool,
            q_cond_swap,
            q_range,
            q_dummy,
            q_add,
            q_value_eq,
            q_vb,
            q_oncurve,
            q_pack4,
            ecc,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let w = self.witness.as_ref();
        let bindings = layouter.assign_region(
            || "lec action bundle",
            |mut region| synthesize_region::<N>(&mut region, &config, w),
        )?;
        for (cell, idx) in bindings {
            layouter.constrain_instance(cell, config.instance, idx)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Region synthesis helpers
// ---------------------------------------------------------------------------------------------

fn assign_val(
    region: &mut Region<Fp>,
    col: Column<Advice>,
    row: usize,
    value: Value<Fp>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    region.assign_advice(|| "witness", col, row, || value)
}

fn assign_const(
    region: &mut Region<Fp>,
    col: Column<Advice>,
    row: usize,
    value: Fp,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    region.assign_advice_from_constant(|| "constant", col, row, value)
}

fn copy_cell(
    region: &mut Region<Fp>,
    col: Column<Advice>,
    row: usize,
    src: &AssignedCell<Fp, Fp>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    let value = src.value().copied();
    let cell = region.assign_advice(|| "copy", col, row, || value)?;
    region.constrain_equal(cell.cell(), src.cell())?;
    Ok(cell)
}

fn zip3(a: Value<Fp>, b: Value<Fp>, c: Value<Fp>) -> Value<[Fp; 3]> {
    a.zip(b).zip(c).map(|((x, y), z)| [x, y, z])
}

fn full_round_values(state: [Fp; 3], rc: &[Fp; 3], mds: &[[Fp; 3]; 3]) -> [Fp; 3] {
    let mut s = [Fp::zero(); 3];
    for j in 0..3 {
        let x = state[j] + rc[j];
        let sq = x.square();
        s[j] = sq.square() * x;
    }
    let mut out = [Fp::zero(); 3];
    for i in 0..3 {
        for j in 0..3 {
            out[i] += mds[i][j] * s[j];
        }
    }
    out
}

fn partial_round_values(state: [Fp; 3], rc: &[Fp; 3], mds: &[[Fp; 3]; 3]) -> [Fp; 3] {
    let x = state[0] + rc[0];
    let sq = x.square();
    let s = [sq.square() * x, state[1] + rc[1], state[2] + rc[2]];
    let mut out = [Fp::zero(); 3];
    for i in 0..3 {
        for j in 0..3 {
            out[i] += mds[i][j] * s[j];
        }
    }
    out
}

/// Run the full 64-round Poseidon permutation starting from the state cells at `start_row`.
/// Returns the output state cells (at `start_row + 64`) and the output row index.
fn poseidon_permutation(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    start_row: usize,
    state: [AssignedCell<Fp, Fp>; 3],
) -> Result<([AssignedCell<Fp, Fp>; 3], usize), Error> {
    let p = poseidon_params();
    let mds = &p.mds;
    let rcs = &p.round_constants;
    let half_full = 4usize;
    let mut cur = state;
    for (round, rc_ref) in rcs.iter().enumerate().take(half_full * 2 + PARTIAL_ROUNDS) {
        let r = start_row + round;
        let is_full = round < half_full || round >= half_full + PARTIAL_ROUNDS;
        let rc = *rc_ref;
        if is_full {
            cfg.q_full.enable(region, r)?;
        } else {
            cfg.q_partial.enable(region, r)?;
        }
        region.assign_fixed(|| "rc_a", cfg.rc_a, r, || Value::known(rc[0]))?;
        region.assign_fixed(|| "rc_b", cfg.rc_b, r, || Value::known(rc[1]))?;
        region.assign_fixed(|| "rc_c", cfg.rc_c, r, || Value::known(rc[2]))?;

        let vals = zip3(
            cur[0].value().copied(),
            cur[1].value().copied(),
            cur[2].value().copied(),
        );
        let next_vals: Value<[Fp; 3]> = vals.map(|st| {
            if is_full {
                full_round_values(st, &rc, mds)
            } else {
                partial_round_values(st, &rc, mds)
            }
        });
        let na = assign_val(region, cfg.a, r + 1, next_vals.as_ref().map(|v| v[0]))?;
        let nb = assign_val(region, cfg.b, r + 1, next_vals.as_ref().map(|v| v[1]))?;
        let nc = assign_val(region, cfg.c, r + 1, next_vals.as_ref().map(|v| v[2]))?;
        cur = [na, nb, nc];
    }
    Ok((cur, start_row + half_full * 2 + PARTIAL_ROUNDS))
}

/// Input to the Poseidon sponge in-circuit.
#[derive(Clone, Copy)]
enum In<'a> {
    Cell(&'a AssignedCell<Fp, Fp>),
    Const(Fp),
}

fn assign_in(
    region: &mut Region<Fp>,
    col: Column<Advice>,
    row: usize,
    input: In<'_>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    match input {
        In::Cell(c) => copy_cell(region, col, row, c),
        In::Const(f) => assign_const(region, col, row, f),
    }
}

/// In-circuit Poseidon sponge (identical to `lec_crypto::poseidon::hash`).
/// `*row` is advanced past the final output row.
fn poseidon_sponge(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: &mut usize,
    tag: DomainTag,
    inputs: &[In<'_>],
) -> Result<AssignedCell<Fp, Fp>, Error> {
    let tag_val = tag.value();
    let start = *row;
    let a0 = assign_in(region, cfg.a, start, inputs[0])?;
    let b0 = if inputs.len() > 1 {
        assign_in(region, cfg.b, start, inputs[1])?
    } else {
        assign_const(region, cfg.b, start, Fp::one())?
    };
    let c0 = assign_const(region, cfg.c, start, tag_val)?;
    let (mut state, mut out_row) = poseidon_permutation(region, cfg, start, [a0, b0, c0])?;
    let mut i = 2usize;
    while i < inputs.len() {
        let r = out_row;
        cfg.q_absorb.enable(region, r)?;
        let x = assign_in(region, cfg.d, r, inputs[i])?;
        let y = if i + 1 < inputs.len() {
            assign_in(region, cfg.e, r, inputs[i + 1])?
        } else {
            assign_const(region, cfg.e, r, Fp::one())?
        };
        let na_val = state[0]
            .value()
            .copied()
            .zip(x.value().copied())
            .map(|(s, v)| s + v);
        let nb_val = state[1]
            .value()
            .copied()
            .zip(y.value().copied())
            .map(|(s, v)| s + v);
        let na = assign_val(region, cfg.a, r + 1, na_val)?;
        let nb = assign_val(region, cfg.b, r + 1, nb_val)?;
        let nc = copy_cell(region, cfg.c, r + 1, &state[2])?;
        let (st, ro) = poseidon_permutation(region, cfg, r + 1, [na, nb, nc])?;
        state = st;
        out_row = ro;
        i += 2;
    }
    *row = out_row + 1;
    Ok(state[0].clone())
}

/// An affine Pallas point represented by its two assigned coordinate cells `(x, y)`.
type AssignedPoint = (AssignedCell<Fp, Fp>, AssignedCell<Fp, Fp>);
/// MSB-first 64-bit range-check cells for one value.
type ValueBits = Vec<AssignedCell<Fp, Fp>>;

/// 64-bit range check of `value`; returns a cell whose value equals the range-checked value
/// together with its 64 boolean bit cells in **MSB-first** order (level 0 = bit 63).
/// `*row` is advanced by 65.
fn range_check_64(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: &mut usize,
    value: Value<Fp>,
) -> Result<(AssignedCell<Fp, Fp>, ValueBits), Error> {
    range_check_n(region, cfg, row, RANGE_BITS, value)
}

/// `n`-bit range check of `value` (0 ≤ value < 2^n) via Horner accumulation:
/// `acc_{k+1} = 2·acc_k + bit_k` (MSB-first). Returns the accumulator cell (constrained equal
/// to the range-checked value by the caller when needed) plus the `n` bit cells MSB-first.
/// `*row` is advanced by `n + 1`.
fn range_check_n(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: &mut usize,
    n: usize,
    value: Value<Fp>,
) -> Result<(AssignedCell<Fp, Fp>, ValueBits), Error> {
    let chunks = n.div_ceil(4);
    let padded = chunks * 4; // multiple of 4, >= n; leading zeros pad the value
    let start = *row;
    let acc0 = assign_const(region, cfg.a, start, Fp::zero())?;
    let mut acc = acc0;
    let mut bits = Vec::with_capacity(padded);
    for k in 0..chunks {
        let r = start + k;
        let mut chunk_cells: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(4);
        let mut chunk_val = Value::known(Fp::zero());
        for q in 0..4usize {
            let idx = k * 4 + q; // 0 = most significant of the padded representation
            let bit_val: Value<Fp> = if idx < padded - n {
                Value::known(Fp::zero())
            } else {
                value.as_ref().map(|v| {
                    let repr = fp_to_repr(*v);
                    let bit_index = padded - 1 - idx;
                    let bit = (repr[bit_index / 8] >> (bit_index % 8)) & 1;
                    Fp::from(bit as u64)
                })
            };
            let col = match q {
                0 => cfg.b,
                1 => cfg.c,
                2 => cfg.d,
                _ => cfg.e,
            };
            let cell = assign_val(region, col, r, bit_val)?;
            chunk_val = chunk_val
                .zip(cell.value().copied())
                .map(|(a, b)| a + a + b);
            chunk_cells.push(cell);
        }
        let next_val = acc
            .value()
            .copied()
            .zip(chunk_val)
            .map(|(acc, c)| {
                let two = Fp::from(2u64);
                let four = Fp::from(4u64);
                let _ = two;
                let _ = four;
                acc * Fp::from(16u64) + c
            });
        let next_acc = assign_val(region, cfg.a, r + 1, next_val)?;
        cfg.q_pack4.enable(region, r)?;
        bits.extend(chunk_cells);
        acc = next_acc;
    }
    *row = start + chunks + 1;
    Ok((acc, bits))
}

/// Enforce `cell != 0` using the shared `q_nonzero` gate (`a · nz_inv = 1`).
fn enforce_nonzero(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: &mut usize,
    cell: &AssignedCell<Fp, Fp>,
) -> Result<(), Error> {
    let r = *row;
    cfg.ecc.q_nonzero.enable(region, r)?;
    let x_copy = copy_cell(region, cfg.a, r, cell)?;
    let nz = inv0(x_copy.value().copied());
    assign_val(region, cfg.ecc.nz_inv, r, nz)?;
    *row = r + 1;
    Ok(())
}

/// Map over `Value<Fp>` computing the field inverse, returning `0` for zero inputs
/// (the `inv0` convention used by the complete affine addition gadget).
fn inv0(v: Value<Fp>) -> Value<Fp> {
    v.map(|x| Option::<Fp>::from(x.invert()).unwrap_or(Fp::zero()))
}

/// Fixed-base power table `[2^j]·G` in affine coordinates for `j = 0..n`.
fn generator_powers(g: pallas::Point, n: usize) -> Vec<(Fp, Fp)> {
    let mut out = Vec::with_capacity(n);
    let mut p = g;
    for _ in 0..n {
        let aff = p.to_affine();
        let coords = aff
            .coordinates()
            .into_option()
            .expect("non-identity Pallas generator multiple");
        out.push((*coords.x(), *coords.y()));
        p = p.double();
    }
    out
}

fn v_generator_powers() -> &'static [(Fp, Fp)] {
    static CELL: std::sync::OnceLock<Vec<(Fp, Fp)>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| generator_powers(generator_v(), RANGE_BITS))
        .as_slice()
}

fn r_generator_powers() -> &'static [(Fp, Fp)] {
    static CELL: std::sync::OnceLock<Vec<(Fp, Fp)>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| generator_powers(generator_r(), RCV_SCALAR_BITS))
        .as_slice()
}

/// `[2^j]·G0` for the address base generator `G0` (255 bits, CKT-1 `[ivk]·G0`).
fn g0_generator_powers() -> &'static [(Fp, Fp)] {
    static CELL: std::sync::OnceLock<Vec<(Fp, Fp)>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| generator_powers(address_base_g0(), RCV_SCALAR_BITS))
        .as_slice()
}

/// `[2^j]·G1` for the address base generator `G1` (88 bits, CKT-1 `[d]·G1`).
fn g1_generator_powers() -> &'static [(Fp, Fp)] {
    static CELL: std::sync::OnceLock<Vec<(Fp, Fp)>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| generator_powers(address_base_g1(), DIVERSIFIER_BITS))
        .as_slice()
}

/// `[2^j]·G` for the RedPallas base generator `G` (255 bits, CKT-1 `[alpha]·G`).
fn base_generator_powers() -> &'static [(Fp, Fp)] {
    static CELL: std::sync::OnceLock<Vec<(Fp, Fp)>> = std::sync::OnceLock::new();
    CELL.get_or_init(|| generator_powers(pallas::Point::generator(), RCV_SCALAR_BITS))
        .as_slice()
}

/// Bits of the Pallas scalar-field modulus `q` (little-endian bit order, 255 bits).
fn fq_modulus_bits() -> [u8; RCV_SCALAR_BITS] {
    // q = repr(q - 1) + 1
    let mut bytes = fq_to_repr(Fq::zero() - Fq::one());
    let mut carry = 1u16;
    for b in bytes.iter_mut() {
        let s = *b as u16 + carry;
        *b = s as u8;
        carry = s >> 8;
    }
    let mut bits = [0u8; RCV_SCALAR_BITS];
    for (i, bit) in bits.iter_mut().enumerate() {
        *bit = (bytes[i / 8] >> (i % 8)) & 1;
    }
    bits
}

/// One row of the complete affine addition gadget: `R = P + Q`, `Q = bit · C` where
/// `C = (cx, cy)` is the row-constant fixed-base multiple. `bit_cell` must live in the
/// `ecc.bit` column at `row` (so the gate's `bit` query sees it).
#[allow(clippy::too_many_arguments)]
fn ecc_conditional_add(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: usize,
    p_prev: Option<&AssignedPoint>,
    bit_cell: &AssignedCell<Fp, Fp>,
    cx: Fp,
    cy: Fp,
) -> Result<AssignedPoint, Error> {
    let ecc = &cfg.ecc;
    let (p_x, p_y) = match p_prev {
        Some((px, py)) => (
            copy_cell(region, ecc.x_p, row, px)?,
            copy_cell(region, ecc.y_p, row, py)?,
        ),
        None => (
            assign_const(region, ecc.x_p, row, Fp::zero())?,
            assign_const(region, ecc.y_p, row, Fp::zero())?,
        ),
    };
    region.assign_fixed(|| "ecc cx", ecc.cx, row, || Value::known(cx))?;
    region.assign_fixed(|| "ecc cy", ecc.cy, row, || Value::known(cy))?;

    let bval = bit_cell.value().copied();
    let qx = bval.map(|b| if b == Fp::one() { cx } else { Fp::zero() });
    let qy = bval.map(|b| if b == Fp::one() { cy } else { Fp::zero() });
    let x_q = assign_val(region, ecc.x_q, row, qx)?;
    let y_q = assign_val(region, ecc.y_q, row, qy)?;

    let xp = p_x.value().copied();
    let yp = p_y.value().copied();
    let xqv = x_q.value().copied();
    let yqv = y_q.value().copied();

    let alpha = inv0(xqv.zip(xp).map(|(q, p)| q - p));
    let beta = inv0(xp);
    let gamma = inv0(xqv);
    let delta = xp.zip(xqv).zip(yp).zip(yqv).map(|(((xp, xq), yp), yq)| {
        if xq == xp {
            Option::<Fp>::from((yq + yp).invert()).unwrap_or(Fp::zero())
        } else {
            Fp::zero()
        }
    });
    let lambda = xp
        .zip(yp)
        .zip(xqv)
        .zip(yqv)
        .zip(alpha)
        .map(|((((xp, yp), xq), yq), alpha)| {
            if xq != xp {
                (yq - yp) * alpha
            } else if !yp.is_zero_vartime() {
                let three_x_p_sq = xp.square() * Fp::from(3u64);
                let inv_two_y_p =
                    Option::<Fp>::from(yp.invert()).unwrap_or(Fp::zero()) * Fp::TWO_INV;
                three_x_p_sq * inv_two_y_p
            } else {
                Fp::zero()
            }
        });

    assign_val(region, ecc.lambda, row, lambda)?;
    assign_val(region, ecc.alpha, row, alpha)?;
    assign_val(region, ecc.beta, row, beta)?;
    assign_val(region, ecc.gamma, row, gamma)?;
    assign_val(region, ecc.delta, row, delta)?;

    let r = xp
        .zip(yp)
        .zip(xqv)
        .zip(yqv)
        .zip(lambda)
        .map(|((((xp, yp), xq), yq), lambda)| {
            if xp.is_zero_vartime() {
                (xq, yq)
            } else if xq.is_zero_vartime() {
                (xp, yp)
            } else if xq == xp && yq == -yp {
                (Fp::zero(), Fp::zero())
            } else {
                let x_r = lambda.square() - xp - xq;
                let y_r = lambda * (xp - x_r) - yp;
                (x_r, y_r)
            }
        });
    let x_r = assign_val(region, ecc.x_r, row, r.map(|v| v.0))?;
    let y_r = assign_val(region, ecc.y_r, row, r.map(|v| v.1))?;
    ecc.q_add_ecc.enable(region, row)?;
    Ok((x_r, y_r))
}

/// Variable-base complete addition row (CKT-1): `R = P + Q`, `Q = bit · (vx, vy)` where
/// `(vx, vy)` are advice cells copied from the variable base point (e.g. `ak`). The
/// `q_add_var` selector activates the same complete-addition polynomials as the fixed-base
/// gate, with `x_q = bit·vx`, `y_q = bit·vy`.
#[allow(clippy::too_many_arguments)]
fn ecc_add_var(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: usize,
    p_prev: Option<&AssignedPoint>,
    q_x: &AssignedCell<Fp, Fp>,
    q_y: &AssignedCell<Fp, Fp>,
    bit_cell: &AssignedCell<Fp, Fp>,
) -> Result<AssignedPoint, Error> {
    let ecc = &cfg.ecc;
    let (p_x, p_y) = match p_prev {
        Some((px, py)) => (
            copy_cell(region, ecc.x_p, row, px)?,
            copy_cell(region, ecc.y_p, row, py)?,
        ),
        None => (
            assign_const(region, ecc.x_p, row, Fp::zero())?,
            assign_const(region, ecc.y_p, row, Fp::zero())?,
        ),
    };
    let vx = copy_cell(region, ecc.vx, row, q_x)?;
    let vy = copy_cell(region, ecc.vy, row, q_y)?;
    let bval = bit_cell.value().copied();
    let qx = bval
        .zip(vx.value().copied())
        .map(|(b, v)| if b == Fp::one() { v } else { Fp::zero() });
    let qy = bval
        .zip(vy.value().copied())
        .map(|(b, v)| if b == Fp::one() { v } else { Fp::zero() });
    let x_q = assign_val(region, ecc.x_q, row, qx)?;
    let y_q = assign_val(region, ecc.y_q, row, qy)?;
    let xp = p_x.value().copied();
    let yp = p_y.value().copied();
    let xqv = x_q.value().copied();
    let yqv = y_q.value().copied();

    let alpha = inv0(xqv.zip(xp).map(|(q, p)| q - p));
    let beta = inv0(xp);
    let gamma = inv0(xqv);
    let delta = xp.zip(xqv).zip(yp).zip(yqv).map(|(((xp, xq), yp), yq)| {
        if xq == xp {
            Option::<Fp>::from((yq + yp).invert()).unwrap_or(Fp::zero())
        } else {
            Fp::zero()
        }
    });
    let lambda = xp
        .zip(yp)
        .zip(xqv)
        .zip(yqv)
        .zip(alpha)
        .map(|((((xp, yp), xq), yq), alpha)| {
            if xq != xp {
                (yq - yp) * alpha
            } else if !yp.is_zero_vartime() {
                let three_x_p_sq = xp.square() * Fp::from(3u64);
                let inv_two_y_p =
                    Option::<Fp>::from(yp.invert()).unwrap_or(Fp::zero()) * Fp::TWO_INV;
                three_x_p_sq * inv_two_y_p
            } else {
                Fp::zero()
            }
        });

    assign_val(region, ecc.lambda, row, lambda)?;
    assign_val(region, ecc.alpha, row, alpha)?;
    assign_val(region, ecc.beta, row, beta)?;
    assign_val(region, ecc.gamma, row, gamma)?;
    assign_val(region, ecc.delta, row, delta)?;

    let r = xp
        .zip(yp)
        .zip(xqv)
        .zip(yqv)
        .zip(lambda)
        .map(|((((xp, yp), xq), yq), lambda)| {
            if xp.is_zero_vartime() {
                (xq, yq)
            } else if xq.is_zero_vartime() {
                (xp, yp)
            } else if xq == xp && yq == -yp {
                (Fp::zero(), Fp::zero())
            } else {
                let x_r = lambda.square() - xp - xq;
                let y_r = lambda * (xp - x_r) - yp;
                (x_r, y_r)
            }
        });
    let x_r = assign_val(region, ecc.x_r, row, r.map(|v| v.0))?;
    let y_r = assign_val(region, ecc.y_r, row, r.map(|v| v.1))?;
    ecc.q_add_var.enable(region, row)?;
    Ok((x_r, y_r))
}

/// Enforce `cv = [out_value]·V + [out_rcv]·R` in-circuit for one action.
///
/// * `v_bits_msb` are the 64 range-check bit cells of `out_value` (MSB-first).
/// * `out_rcv` is decomposed into its canonical 255-bit little-endian `Fq` representation,
///   range-checked `< q` and `!= 0`, and accumulated with fixed-base `[2^j]·R` constants.
/// * The final accumulator is constrained non-identity (`x != 0`) and returned for public
///   instance binding.
fn synthesize_pedersen_cv(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    row: &mut usize,
    v_bits_msb: &[AssignedCell<Fp, Fp>],
    aw: Option<&ActionWitness>,
) -> Result<AssignedPoint, Error> {
    let v_pows = v_generator_powers();
    let r_pows = r_generator_powers();
    let mut acc: Option<AssignedPoint> = None;

    // `[out_value]·V`: bit j (LSB = 0) is v_bits_msb[63 - j].
    for j in 0..RANGE_BITS {
        let r = *row;
        let bit_cell = copy_cell(region, cfg.ecc.bit, r, &v_bits_msb[RANGE_BITS - 1 - j])?;
        let (cx, cy) = v_pows[j];
        acc = Some(ecc_conditional_add(
            region,
            cfg,
            r,
            acc.as_ref(),
            &bit_cell,
            cx,
            cy,
        )?);
        *row = r + 1;
    }

    // `[out_rcv]·R`: canonical 255-bit little-endian `Fq` representation.
    let rcv_bytes: [u8; 32] = match aw {
        Some(a) => fq_to_repr(a.out_rcv),
        None => [0u8; 32],
    };
    let mut rcv_bit_cells: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(RCV_SCALAR_BITS);
    for j in 0..RCV_SCALAR_BITS {
        let r = *row;
        let bit_val = match aw {
            Some(_) => Value::known(Fp::from(((rcv_bytes[j / 8] >> (j % 8)) & 1) as u64)),
            None => Value::unknown(),
        };
        let bit_cell = assign_val(region, cfg.ecc.bit, r, bit_val)?;
        let (cx, cy) = r_pows[j];
        acc = Some(ecc_conditional_add(
            region,
            cfg,
            r,
            acc.as_ref(),
            &bit_cell,
            cx,
            cy,
        )?);
        rcv_bit_cells.push(bit_cell);
        *row = r + 1;
    }
    let (cv_x_cell, cv_y_cell) = acc.expect("Pedersen gadget always evaluates at least one add");

    // Canonical range `1 <= rcv < q` (borrow chain against modulus bits) + non-zero (`seen`).
    let qbits = fq_modulus_bits();
    let bit_vals: Vec<Value<Fp>> = rcv_bit_cells.iter().map(|c| c.value().copied()).collect();
    let mut borrows: Vec<Value<Fp>> = Vec::with_capacity(RCV_SCALAR_BITS + 1);
    let mut seens: Vec<Value<Fp>> = Vec::with_capacity(RCV_SCALAR_BITS + 1);
    let mut neqs: Vec<Value<Fp>> = Vec::with_capacity(RCV_SCALAR_BITS + 1);
    let mut br = Value::known(Fp::zero());
    let mut sn = Value::known(Fp::zero());
    let mut nq = Value::known(Fp::zero());
    borrows.push(br);
    seens.push(sn);
    neqs.push(nq);
    for i in 0..RCV_SCALAR_BITS {
        let qb = Fp::from(qbits[i] as u64);
        let b = bit_vals[i];
        let next_br = br.zip(b).map(move |(brv, bv)| {
            let diff = qb - bv - brv;
            if diff == -Fp::one() || diff == -Fp::from(2u64) {
                Fp::one()
            } else {
                Fp::zero()
            }
        });
        let next_sn = sn.zip(b).map(|(s, bv)| s + bv - s * bv);
        let next_nq = nq.zip(b).map(move |(n, bv)| {
            let xor = bv + qb - (bv * qb) - (bv * qb);
            n + xor - n * xor
        });
        borrows.push(next_br);
        seens.push(next_sn);
        neqs.push(next_nq);
        br = next_br;
        sn = next_sn;
        nq = next_nq;
    }

    let cmp_start = *row;
    for i in 0..RCV_SCALAR_BITS {
        let r = cmp_start + i;
        // Borrow / seen / neq chain cells at row r (row 0 is constrained to zero constants).
        if i == 0 {
            assign_const(region, cfg.ecc.borrow, r, Fp::zero())?;
            assign_const(region, cfg.ecc.seen, r, Fp::zero())?;
            assign_const(region, cfg.ecc.neq, r, Fp::zero())?;
        } else {
            assign_val(region, cfg.ecc.borrow, r, borrows[i])?;
            assign_val(region, cfg.ecc.seen, r, seens[i])?;
            assign_val(region, cfg.ecc.neq, r, neqs[i])?;
        }
        copy_cell(region, cfg.ecc.bit, r, &rcv_bit_cells[i])?;
        region.assign_fixed(
            || "ecc qbit",
            cfg.ecc.qbit,
            r,
            || Value::known(Fp::from(qbits[i] as u64)),
        )?;
        cfg.ecc.q_rcv_cmp.enable(region, r)?;
    }
    // Final borrow = 0 (`rcv <= q`), final seen = 1 (`rcv != 0`), final neq = 1 (`rcv != q`).
    let final_row = cmp_start + RCV_SCALAR_BITS;
    assign_const(region, cfg.ecc.borrow, final_row, Fp::zero())?;
    assign_const(region, cfg.ecc.seen, final_row, Fp::one())?;
    assign_const(region, cfg.ecc.neq, final_row, Fp::one())?;
    *row = final_row + 1;

    // Non-identity commitment: final `cv_x != 0`.
    let r = *row;
    cfg.ecc.q_nonzero.enable(region, r)?;
    let x_copy = copy_cell(region, cfg.a, r, &cv_x_cell)?;
    let nz = inv0(x_copy.value().copied());
    assign_val(region, cfg.ecc.nz_inv, r, nz)?;
    *row = r + 1;

    Ok((cv_x_cell, cv_y_cell))
}

fn synthesize_region<const N: usize>(
    region: &mut Region<Fp>,
    cfg: &PoseidonConfig,
    w: Option<&BundleWitness>,
) -> Result<Vec<(Cell, usize)>, Error> {
    let mut bindings: Vec<(Cell, usize)> = Vec::new();
    let mut row = 0usize;

    // -------------------- Header public inputs --------------------
    let network_val = match w {
        Some(w) => Value::known(Fp::from(w.network_id as u64)),
        None => Value::unknown(),
    };
    let network_cell = assign_val(region, cfg.a, row, network_val)?;
    bindings.push((network_cell.cell(), 0));
    row += 1;

    let branch_val = match w {
        Some(w) => Value::known(Fp::from(w.consensus_branch as u64)),
        None => Value::unknown(),
    };
    let branch_cell = assign_val(region, cfg.a, row, branch_val)?;
    bindings.push((branch_cell.cell(), 1));
    row += 1;

    // padded_count is constant `N` for this circuit.
    let padded_cell = assign_const(region, cfg.a, row, Fp::from(N as u64))?;
    bindings.push((padded_cell.cell(), 2));
    row += 1;

    let anchor_val = match w {
        Some(w) => Value::known(w.anchor),
        None => Value::unknown(),
    };
    let anchor_cell = assign_val(region, cfg.a, row, anchor_val)?;
    bindings.push((anchor_cell.cell(), 3));
    row += 1;

    // Fee (64-bit range checked).
    let fee_val = match w {
        Some(w) => Value::known(Fp::from(w.fee_lem)),
        None => Value::unknown(),
    };
    let (fee_cell, _) = range_check_64(region, cfg, &mut row, fee_val)?;
    bindings.push((fee_cell.cell(), 4));

    // value_balance magnitude (64-bit range checked) + sign bit.
    let vb_mag_val = match w {
        Some(w) => Value::known(Fp::from(w.value_balance_mag)),
        None => Value::unknown(),
    };
    let (vb_mag_cell, _) = range_check_64(region, cfg, &mut row, vb_mag_val)?;
    bindings.push((vb_mag_cell.cell(), 5));

    let vb_neg_val = match w {
        Some(w) => Value::known(Fp::from(w.value_balance_neg as u64)),
        None => Value::unknown(),
    };
    let vb_neg_cell = assign_val(region, cfg.f, row, vb_neg_val)?;
    cfg.q_bool.enable(region, row)?;
    bindings.push((vb_neg_cell.cell(), 6));
    row += 1;

    // Signed value balance cell: vb = mag * (1 - 2*neg).
    let vb_row = row;
    cfg.q_vb.enable(region, vb_row)?;
    let mag_copy = copy_cell(region, cfg.a, vb_row, &vb_mag_cell)?;
    let neg_copy = copy_cell(region, cfg.f, vb_row, &vb_neg_cell)?;
    let vb_val = mag_copy
        .value()
        .copied()
        .zip(neg_copy.value().copied())
        .map(|(m, n)| m * (Fp::one() - n - n));
    let vb_cell = assign_val(region, cfg.b, vb_row, vb_val)?;
    row += 1;

    // -------------------- Per-action witnesses --------------------
    let mut v_in_cells: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(N);
    let mut v_out_cells: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(N);

    for i in 0..N {
        let aw = w.and_then(|w| w.actions.get(i));
        let mac = |get: &dyn Fn(&ActionWitness) -> Fp| -> Value<Fp> {
            match aw {
                Some(a) => Value::known(get(a)),
                None => Value::unknown(),
            }
        };

        // Witness-only note fields.
        let in_rcm = assign_val(region, cfg.a, row, mac(&|a| a.in_rcm))?;
        row += 1;
        let in_d = assign_val(region, cfg.a, row, mac(&|a| a.in_d))?;
        row += 1;
        let in_pkdx = assign_val(region, cfg.a, row, mac(&|a| a.in_pk_d_x))?;
        row += 1;
        let in_pkdy = assign_val(region, cfg.a, row, mac(&|a| a.in_pk_d_y))?;
        row += 1;
        let in_rho = assign_val(region, cfg.a, row, mac(&|a| a.in_rho))?;
        row += 1;
        let nk_cell = assign_val(region, cfg.a, row, mac(&|a| a.nk))?;
        row += 1;
        let out_rcm = assign_val(region, cfg.a, row, mac(&|a| a.out_rcm))?;
        row += 1;
        let out_d = assign_val(region, cfg.a, row, mac(&|a| a.out_d))?;
        row += 1;
        let out_pkdx = assign_val(region, cfg.a, row, mac(&|a| a.out_pk_d_x))?;
        row += 1;
        let out_pkdy = assign_val(region, cfg.a, row, mac(&|a| a.out_pk_d_y))?;
        row += 1;

        // Public action fields bound to witness cells. (`cv_x`, `cv_y` are NOT witnessed
        // here: they are bound to the Pedersen ECC accumulator below, so the proof
        // enforces `cv = [out_value]·V + [out_rcv]·R` against the public instance.)
        let base = HEADER_INSTANCE_FIELDS + i * NUM_ACTION_INSTANCE_FIELDS;
        let rk_x_w = mac(&|a| a.public.rk_x);
        let rk_y_w = mac(&|a| a.public.rk_y);
        let epk_x_w = mac(&|a| a.public.epk_x);
        let view_tag_w = mac(&|a| a.public.view_tag);
        let rk_x = assign_val(region, cfg.a, row, rk_x_w)?;
        bindings.push((rk_x.cell(), base + 3));
        row += 1;
        let rk_y = assign_val(region, cfg.a, row, rk_y_w)?;
        bindings.push((rk_y.cell(), base + 4));
        row += 1;
        let epk_x = assign_val(region, cfg.a, row, epk_x_w)?;
        bindings.push((epk_x.cell(), base + 6));
        row += 1;
        let view_tag = assign_val(region, cfg.a, row, view_tag_w)?;
        bindings.push((view_tag.cell(), base + 7));
        row += 1;

        // --------------------------------------------------------------------------
        // CKT-1 key-chain enforcement:
        //   ak on-curve, ivk = Poseidon(Ivk, [ak.x, ak.y, nk]),
        //   pk_d == [ivk]·G0 + [d]·G1 (both canonical decompositions bound),
        //   rk   == ak + [alpha]·G   (alpha 255-bit decomposition),
        // plus non-identity checks on pk_d and rk.
        // --------------------------------------------------------------------------
        let in_ak_x = assign_val(region, cfg.a, row, mac(&|a| a.in_ak_x))?;
        row += 1;
        let in_ak_y = assign_val(region, cfg.a, row, mac(&|a| a.in_ak_y))?;
        row += 1;
        // ak must be a genuine Pallas point: y² = x³ + 5 (also excludes the (0,0) identity
        // encoding because 0 ≠ 5).
        {
            let r = row;
            cfg.q_oncurve.enable(region, r)?;
            let _x = copy_cell(region, cfg.a, r, &in_ak_x)?;
            let _y = copy_cell(region, cfg.b, r, &in_ak_y)?;
            row = r + 1;
        }
        // ivk = Poseidon(DomainTag::Ivk, [ak.x, ak.y, nk]) — direct scalar (p < q).
        let ivk_hash = poseidon_sponge(
            region,
            cfg,
            &mut row,
            DomainTag::Ivk,
            &[
                In::Cell(&in_ak_x),
                In::Cell(&in_ak_y),
                In::Cell(&nk_cell),
            ],
        )?;
        // 255-bit canonical decomposition of ivk, bound to the hash output cell.
        let (ivk_acc, ivk_bits) = range_check_n(
            region,
            cfg,
            &mut row,
            RCV_SCALAR_BITS,
            ivk_hash.value().copied(),
        )?;
        debug_assert_eq!(ivk_bits.len(), 256);
        region.constrain_equal(ivk_acc.cell(), ivk_hash.cell())?;
        // 88-bit decomposition of the diversifier, bound to the witnessed in_d cell.
        let (d_acc, d_bits) = range_check_n(
            region,
            cfg,
            &mut row,
            DIVERSIFIER_BITS,
            in_d.value().copied(),
        )?;
        region.constrain_equal(d_acc.cell(), in_d.cell())?;
        // pk_d = [ivk]·G0 + [d]·G1.
        let g0_pows = g0_generator_powers();
        let g1_pows = g1_generator_powers();
        let mut pk_acc: Option<AssignedPoint> = None;
        for j in 0..RCV_SCALAR_BITS {
            let r = row;
            // ivk_bits is 256 bits MSB-first (one leading pad zero): LSB bit j is index 255-j.
            let bit_cell = copy_cell(
                region,
                cfg.ecc.bit,
                r,
                &ivk_bits[255 - j],
            )?;
            let (cx, cy) = g0_pows[j];
            pk_acc = Some(ecc_conditional_add(
                region,
                cfg,
                r,
                pk_acc.as_ref(),
                &bit_cell,
                cx,
                cy,
            )?);
            row = r + 1;
        }
        for j in 0..DIVERSIFIER_BITS {
            let r = row;
            let bit_cell = copy_cell(
                region,
                cfg.ecc.bit,
                r,
                &d_bits[DIVERSIFIER_BITS - 1 - j],
            )?;
            let (cx, cy) = g1_pows[j];
            pk_acc = Some(ecc_conditional_add(
                region,
                cfg,
                r,
                pk_acc.as_ref(),
                &bit_cell,
                cx,
                cy,
            )?);
            row = r + 1;
        }
        let (pkdx_calc, pkdy_calc) =
            pk_acc.expect("address gadget always evaluates at least one add");
        region.constrain_equal(pkdx_calc.cell(), in_pkdx.cell())?;
        region.constrain_equal(pkdy_calc.cell(), in_pkdy.cell())?;
        // pk_d != identity (x != 0).
        enforce_nonzero(region, cfg, &mut row, &in_pkdx)?;

        // rk = ak + [alpha]·G.
        let alpha_bytes: [u8; 32] = match aw {
            Some(a) => fq_to_repr(a.alpha),
            None => [0u8; 32],
        };
        let base_pows = base_generator_powers();
        let mut rk_acc: Option<AssignedPoint> = None;
        for j in 0..ALPHA_BITS {
            let r = row;
            let bit_val = match aw {
                Some(_) => {
                    Value::known(Fp::from(((alpha_bytes[j / 8] >> (j % 8)) & 1) as u64))
                }
                None => Value::unknown(),
            };
            let bit_cell = assign_val(region, cfg.ecc.bit, r, bit_val)?;
            let (cx, cy) = base_pows[j];
            rk_acc = Some(ecc_conditional_add(
                region,
                cfg,
                r,
                rk_acc.as_ref(),
                &bit_cell,
                cx,
                cy,
            )?);
            row = r + 1;
        }
        {
            let r = row;
            let bit_one = assign_const(region, cfg.ecc.bit, r, Fp::one())?;
            rk_acc = Some(ecc_add_var(
                region,
                cfg,
                r,
                rk_acc.as_ref(),
                &in_ak_x,
                &in_ak_y,
                &bit_one,
            )?);
            row = r + 1;
        }
        let (rkx_calc, rky_calc) = rk_acc.expect("rk gadget always evaluates at least one add");
        region.constrain_equal(rkx_calc.cell(), rk_x.cell())?;
        region.constrain_equal(rky_calc.cell(), rk_y.cell())?;
        enforce_nonzero(region, cfg, &mut row, &rk_x)?;

        // Value range checks.
        let v_in_val = match aw {
            Some(a) => Value::known(Fp::from(a.in_value)),
            None => Value::unknown(),
        };
        let (v_in, _) = range_check_64(region, cfg, &mut row, v_in_val)?;
        let v_out_val = match aw {
            Some(a) => Value::known(Fp::from(a.out_value)),
            None => Value::unknown(),
        };
        let (v_out, v_out_bits) = range_check_64(region, cfg, &mut row, v_out_val)?;

        // Input note commitment:
        // cm = Poseidon(CM, [PREFIX_CM, rcm, d, pk_d.x, pk_d.y, v_in, rho_in])
        let cm_in = poseidon_sponge(
            region,
            cfg,
            &mut row,
            DomainTag::Cm,
            &[
                In::Const(Fp::from(PREFIX_CM)),
                In::Cell(&in_rcm),
                In::Cell(&in_d),
                In::Cell(&in_pkdx),
                In::Cell(&in_pkdy),
                In::Cell(&v_in),
                In::Cell(&in_rho),
            ],
        )?;

        // Nullifier: nf = Poseidon(NF, [PREFIX_NF, nk, rho_in, cm_in]) (CKT-1: dedicated domain tag)
        let nf = poseidon_sponge(
            region,
            cfg,
            &mut row,
            DomainTag::Nf,
            &[
                In::Const(Fp::from(PREFIX_NF)),
                In::Cell(&nk_cell),
                In::Cell(&in_rho),
                In::Cell(&cm_in),
            ],
        )?;
        bindings.push((nf.cell(), base + 2));

        // Depth-32 NCT membership of cm_in against the anchor root.
        let merkle_index_val: Value<Fp> = match aw {
            Some(a) => Value::known(Fp::from(a.merkle_index)),
            None => Value::unknown(),
        };
        let mut cur = cm_in;
        for depth in 0..NOTE_TREE_DEPTH {
            let bit_val: Value<Fp> = merkle_index_val.as_ref().map(|idx| {
                // Extract bit `depth` of the leaf index as an Fp integer.
                let bytes = fp_to_repr(*idx);
                let mut v = 0u64;
                for (bi, byte) in bytes[..8].iter().enumerate() {
                    v |= (*byte as u64) << (8 * bi);
                }
                Fp::from((v >> depth) & 1)
            });
            let sib_val: Value<Fp> = match aw {
                Some(a) => Value::known(a.merkle_path[depth]),
                None => Value::unknown(),
            };
            let r = row;
            cfg.q_cond_swap.enable(region, r)?;
            cfg.q_bool.enable(region, r)?;
            let a_cell = copy_cell(region, cfg.a, r, &cur)?;
            let b_cell = assign_val(region, cfg.b, r, sib_val)?;
            let f_cell = assign_val(region, cfg.f, r, bit_val)?;
            let left_val = a_cell
                .value()
                .copied()
                .zip(b_cell.value().copied())
                .zip(f_cell.value().copied())
                .map(|((x, y), bit)| x + bit * (y - x));
            let right_val = a_cell
                .value()
                .copied()
                .zip(b_cell.value().copied())
                .zip(f_cell.value().copied())
                .map(|((x, y), bit)| y + bit * (x - y));
            let left_cell = assign_val(region, cfg.c, r, left_val)?;
            let right_cell = assign_val(region, cfg.d, r, right_val)?;
            row = r + 1;
            // Node = Poseidon(NCT, [left, right]) == compress(Nct, left, right).
            cur = poseidon_sponge(
                region,
                cfg,
                &mut row,
                DomainTag::Nct,
                &[In::Cell(&left_cell), In::Cell(&right_cell)],
            )?;
        }
        // Anchor membership: the computed root must equal the anchor public input cell.
        region.constrain_equal(cur.cell(), anchor_cell.cell())?;

        // Output note commitment with rho_new = nf_old:
        // cm_out = Poseidon(CM, [PREFIX_CM, rcm_out, d_out, pk_d_out.x, pk_d_out.y, v_out, nf])
        let cm_out = poseidon_sponge(
            region,
            cfg,
            &mut row,
            DomainTag::Cm,
            &[
                In::Const(Fp::from(PREFIX_CM)),
                In::Cell(&out_rcm),
                In::Cell(&out_d),
                In::Cell(&out_pkdx),
                In::Cell(&out_pkdy),
                In::Cell(&v_out),
                In::Cell(&nf),
            ],
        )?;
        bindings.push((cm_out.cell(), base + 5));

        // Dummy constraint: dummy => v_in + v_out == 0.
        let dummy_val = match aw {
            Some(a) => Value::known(Fp::from(a.is_dummy as u64)),
            None => Value::unknown(),
        };
        let r = row;
        cfg.q_dummy.enable(region, r)?;
        let _dummy_cell = assign_val(region, cfg.f, r, dummy_val)?;
        let _vin_copy = copy_cell(region, cfg.a, r, &v_in)?;
        let _vout_copy = copy_cell(region, cfg.b, r, &v_out)?;
        row = r + 1;

        // Pedersen value commitment: `cv = [out_value]·V + [out_rcv]·R`.
        // The final ECC accumulator cells are bound to the public `cv_x`, `cv_y` inputs.
        let (cv_x_cell, cv_y_cell) =
            synthesize_pedersen_cv(region, cfg, &mut row, &v_out_bits, aw)?;
        bindings.push((cv_x_cell.cell(), base));
        bindings.push((cv_y_cell.cell(), base + 1));

        v_in_cells.push(v_in);
        v_out_cells.push(v_out);
    }

    // -------------------- Value sums and value equation --------------------
    // Sum of input values.
    let zero_cell = assign_const(region, cfg.a, row, Fp::zero())?;
    row += 1;
    let mut s_in = zero_cell;
    for v in &v_in_cells {
        let r = row;
        cfg.q_add.enable(region, r)?;
        let a_cell = copy_cell(region, cfg.a, r, &s_in)?;
        let b_cell = copy_cell(region, cfg.b, r, v)?;
        let val = a_cell
            .value()
            .copied()
            .zip(b_cell.value().copied())
            .map(|(x, y)| x + y);
        let c_cell = assign_val(region, cfg.c, r, val)?;
        s_in = c_cell;
        row = r + 1;
    }
    // Sum of output values.
    let zero_cell2 = assign_const(region, cfg.a, row, Fp::zero())?;
    row += 1;
    let mut s_out = zero_cell2;
    for v in &v_out_cells {
        let r = row;
        cfg.q_add.enable(region, r)?;
        let a_cell = copy_cell(region, cfg.a, r, &s_out)?;
        let b_cell = copy_cell(region, cfg.b, r, v)?;
        let val = a_cell
            .value()
            .copied()
            .zip(b_cell.value().copied())
            .map(|(x, y)| x + y);
        let c_cell = assign_val(region, cfg.c, r, val)?;
        s_out = c_cell;
        row = r + 1;
    }
    // Equation: S_in - S_out - fee - vb = 0.
    let r = row;
    cfg.q_value_eq.enable(region, r)?;
    let _a = copy_cell(region, cfg.a, r, &s_in)?;
    let _b = copy_cell(region, cfg.b, r, &s_out)?;
    let _c = copy_cell(region, cfg.c, r, &fee_cell)?;
    let _d = copy_cell(region, cfg.d, r, &vb_cell)?;
    row += 1;

    let _ = row;
    Ok(bindings)
}
