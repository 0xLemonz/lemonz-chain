//! **`ShieldedActionCircuit<K>`** — the real private shielded action circuit over
//! BN254 (`ark-groth16`), Phase 8B Wave 1 (incorporating Bob `#693` + Suçuk `#694`).
//!
//! Each action is a **1-spend + 1-output** shielded transfer (with a `is_dummy` flag for
//! output-only mint / shield / change actions).
//!
//! # Public inputs (fixed, canonical `Fr`, 32-byte little-endian on the wire)
//!
//! ```text
//! index 0                     domain_id = chain_id || circuit_version   (Fr = chain_id·2^16 + circuit_version)
//! for action i in 0..K:
//!   4*i + 1  anchor_i           NCT root the input note is anchored at (canonical Fr)
//!   4*i + 2  nf_i               nullifier; 0 iff is_dummy
//!   4*i + 3  cm_out_i           output note commitment
//!   4*i + 4  value_balance_i    value_in − value_out (mod q, canonical)
//! ```
//!
//! **Total public inputs = `1 + 4·K`** (`K = 1 → 5`, `K = 2 → 9`, `K = 8 → 33`;
//! all ≤ `lec-groth16-gate::MAX_PUBLIC_INPUTS = 128`).
//!
//! `domain_id` is bound in-circuit (`domain_pub == configured domain_id`); because the
//! configured value is a **constant** in that constraint, the R1CS matrices and the
//! pinned verifying key depend on it (a separate setup/pin per chain + circuit version).
//! The gateway verifier MUST additionally check `public_inputs[0] == expected_domain_id`
//! for the deployed chain (`chain_id`, [`SHIELDED_CIRCUIT_VERSION`]) — a proof for one
//! chain/circuit version then cannot be replayed on another.
//!
//! # Value-conservation model (v1, explicit `value_balance`) — Suçuk `#694` question
//!
//! This circuit version **v1** commits `value_balance = value_in − value_out` as a
//! **public input per action** (canonical Fr mod q; negative values appear as `q − |d|`).
//! The bundle verifier checks `Σ_i value_balance_i ≡ fee_lem (mod q)` by summing the
//! canonical Fr values. Because both operands are strict 64-bit integers, each balance
//! lies in `(−2^64, 2^64)` and the sum over `K ≤ 8` actions lies in
//! `(−8·2^64, 8·2^64)`, far below `q/2` — the modular sum is unambiguous.
//!
//! **Not** implemented in v1: Pedersen `cv = [v]·V + [rcv]·R` value commitments with
//! NUMS hash-to-curve generators + `binding_sig`. That is the fully value-hiding variant
//! (allows splitting `value_balance` across bundles without revealing per-action net
//! flow); it is deferred to a later circuit version (v2) — this is documented honestly
//! so nothing here is labelled more private than it is: individual note values and
//! owners stay private, the per-action net balance is public.
//!
//! # Constraints enforced for every action
//!
//! 1. **Note commitment** `cm = Poseidon1(Cm, [v, owner_pk_x, rho, rcm])` (Bob `#693`
//!    fixed order) — computed for the private input note (`cm_in`) and for the output
//!    note `cm_out`, which must equal public input `4*i+3`.
//! 2. **Nullifier** `nf = Poseidon1(Nf, [nk, rho, pos])` and
//!    `nf_calc · (1 − is_dummy) == nf_pub` (dummy ⇒ `nf_pub = 0`).
//! 3. **`pos` binding**: `pos` (the 32-bit leaf position) is reconstructed from the
//!    same 32 boolean index bits that drive the Merkle path direction
//!    (`Σ 2^level · bit_level == pos`), so `nf` is bound to the actual leaf position
//!    and changing any bit of `pos` or the path breaks the nullifier / root.
//! 4. **Merkle membership (depth 32, level-bound)** — when `!is_dummy && value_in > 0`,
//!    `cm_in` is hashed up 32 levels with
//!    `node = Poseidon1(Merkle, [level, left, right])` (level = height of the children,
//!    0..31; Bob `#693`) and the root must equal public `anchor`:
//!    `(root − anchor) · active == 0`, `active = (value_in ≠ 0) ∧ ¬is_dummy`.
//! 5. **Strict 64-bit boolean range checks** on BOTH `value_in` and `value_out`: each is
//!    decomposed into 64 boolean-constrained bits (`b·(1−b) == 0`) whose weighted sum
//!    equals the witnessed field element. `value = 2^64` or larger is **unsatisfiable**
//!    (no field wraparound).
//! 6. **Value conservation** `value_in − value_out == value_balance` (public `4*i+4`).
//! 7. **Dummy safety** (Bob `#693`): `is_dummy · (1 − is_dummy) == 0` (booleanity
//!    constraint of the allocated bit) **and** `is_dummy · value_in == 0` (a dummy can
//!    never claim input value; its `value_balance = −value_out ≤ 0`).
//! 8. **`rho_out` binding** (Suçuk `#694`, anti-Faerie-Gold): the output note's `rho` is
//!    the action's nullifier — `cm_out = Poseidon1(Cm, [value_out, owner_pk_out, nf_pub,
//!    rcm_out])`. A duplicate `cm_out` is blocked because every non-dummy spend has a
//!    unique `nf` (and dummies use `rho_out = 0` with a fresh `rcm_out` from the wallet).
//!
//! # Constraint count (measured by `constraint_count_is_as_documented`)
//!
//! Poseidon1 permutation = 80 S-boxes × 3 mult constraints = 240 (linear round-constant
//! / MDS steps are free LCs; a permutation whose first block contains the constant
//! capacity slot saves 3–6 constraints on the opening round).
//!
//! Per action: `cm_in` (4-input, 2 perm) = 477 + `cm_out` (4-input, 2 perm) = 477 +
//! `nf` (3-input, 2 perm) = 477 + 32 level-bound Merkle nodes × 474 (2 perm each) =
//! 15,168 ⇒ **16,599** hash constraints; plus 32 path-bit booleanity + 64 conditional
//! swaps (2/level) + 2 × 65 range checks + 10 flag/equality constraints
//! (`pos` reconstruction, `is_dummy` booleanity, `nf`, `value_balance`, `cm_out`,
//! `is_dummy·value_in`, `is_neq`, `active` AND, `(root−anchor)·active`) = **16,835
//! constraints per action**. Bundle header adds 1 constraint (`domain_id` binding):
//! **`K = 1 → 16,836`, `K = 2 → 33,671`, `K = 8 → 134,681`**.

use crate::merkle::MERKLE_DEPTH;
use crate::poseidon::{params, DomainTag, FULL_ROUNDS, PARTIAL_ROUNDS, TOTAL_ROUNDS, WIDTH};
use ark_bn254::Fr;
use ark_ff::{BigInteger, One, PrimeField, Zero};
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::prelude::*;
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use std::ops::Not;

/// Number of public inputs contributed by one action.
pub const PUBLIC_INPUTS_PER_ACTION: usize = 4;
/// Number of bundle-header public inputs (index 0 = `domain_id`).
pub const PUBLIC_INPUTS_HEADER: usize = 1;
/// Names of the 4 per-action public inputs in instance order (after the header).
pub const PUBLIC_INPUT_LABELS: [&str; PUBLIC_INPUTS_PER_ACTION] =
    ["anchor", "nf", "cm_out", "value_balance"];
/// Bit width of the strict value range checks and of the leaf position `pos`.
pub const VALUE_BITS: usize = 64;

/// Circuit version mixed into `domain_id` (bump on any constraint/layout change).
pub const SHIELDED_CIRCUIT_VERSION: u16 = 1;
/// LEC testnet chain id (`0x54`, aligned with the wallet network id — blueprint §3.9).
pub const LEC_TESTNET_CHAIN_ID: u64 = 0x54;

/// `domain_id = chain_id || circuit_version = chain_id · 2^16 + circuit_version`
/// (canonical `Fr` for any `chain_id < 2^48`). Mixed into every proof as public input 0.
pub fn domain_id(chain_id: u64, circuit_version: u16) -> Fr {
    assert!(chain_id < (1u64 << 48), "chain_id must fit in 48 bits");
    Fr::from((chain_id << 16) | circuit_version as u64)
}

/// Domain id used for the LEC testnet fixtures: `domain_id(0x54, SHIELDED_CIRCUIT_VERSION)`.
pub fn testnet_domain_id() -> Fr {
    domain_id(LEC_TESTNET_CHAIN_ID, SHIELDED_CIRCUIT_VERSION)
}

/// Total number of public inputs for a `K`-action bundle: `1 + 4·K`.
pub const fn public_inputs_len(k: usize) -> usize {
    PUBLIC_INPUTS_HEADER + PUBLIC_INPUTS_PER_ACTION * k
}

/// Public inputs (`1 + 4·K`) of a `K`-action bundle in canonical order:
/// `[domain_id, anchor_0, nf_0, cm_out_0, value_balance_0, …]`.
pub fn bundle_public_inputs<const K: usize>(
    domain_id: Fr,
    actions: &[ActionWitness; K],
) -> Vec<Fr> {
    let mut out = Vec::with_capacity(public_inputs_len(K));
    out.push(domain_id);
    for a in actions {
        out.extend_from_slice(&a.public_inputs());
    }
    out
}

/// Complete witness + claimed public inputs of one shielded action.
///
/// The **claimed public inputs** (`anchor`, `nf`, `cm_out`, `value_balance`) are allocated
/// as instance variables; the private witness fields are allocated as witnesses. The
/// circuit proves that the private witness derives exactly those public inputs. Negative
/// tests work by mutating one side without the other.
#[derive(Clone, Debug)]
pub struct ActionWitness {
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
    /// `true` = output-only action (mint / shield / change): no input note, `nf = 0`.
    pub is_dummy: bool,
    /// Input note value (`< 2^64`; forced to 0 when dummy).
    pub value_in: Fr,
    /// Input note randomness `rcm_in`.
    pub rcm_in: Fr,
    /// Input note owner public key x-coordinate (`owner_pk_x`).
    pub owner_pk_in: Fr,
    /// Note uniqueness `rho` of the input note.
    pub rho: Fr,
    /// Spend key `nk` (nullifier key).
    pub nk: Fr,
    /// Merkle sibling path, level 0 (leaf level) → level 31 (root level).
    pub merkle_path: [Fr; MERKLE_DEPTH],
    /// Leaf position in the depth-32 tree (bit `level` = direction at level `level`,
    /// LSB first). Also the `pos` input of the nullifier hash.
    pub merkle_index: u32,
    /// Output note value (`< 2^64`).
    pub value_out: Fr,
    /// Output note randomness.
    pub rcm_out: Fr,
    /// Output note owner public key x-coordinate.
    pub owner_pk_out: Fr,
}

impl ActionWitness {
    /// Build a **real spend** action witness. `anchor` must be the root matching
    /// `(cm_in, merkle_path, merkle_index)` (use [`crate::merkle::merkle_root_from_path`]
    /// or [`crate::merkle::single_leaf_merkle_path`]); the public inputs `nf`, `cm_out`,
    /// `value_balance` are derived natively from the private fields:
    ///
    /// * `cm_in = Poseidon1(Cm, [value_in, owner_pk_in, rho, rcm_in])`
    /// * `nf = Poseidon1(Nf, [nk, rho, pos])` with `pos = merkle_index`
    /// * `cm_out = Poseidon1(Cm, [value_out, owner_pk_out, nf, rcm_out])` (`rho_out = nf`)
    #[allow(clippy::too_many_arguments)]
    pub fn spend(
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
        let value_in_f = Fr::from(value_in);
        let value_out_f = Fr::from(value_out);
        Self::from_raw_parts(
            anchor,
            false,
            value_in_f,
            rcm_in,
            owner_pk_in,
            rho,
            nk,
            merkle_path,
            merkle_index,
            value_out_f,
            rcm_out,
            owner_pk_out,
        )
    }

    /// Low-level constructor for adversarial witnesses: accepts the value fields as
    /// **raw `Fr`** (e.g. `2^64` to exercise the 64-bit range check) and derives the
    /// claimed public inputs from them honestly, so the only thing that can fail is the
    /// circuit constraint under test.
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        anchor: Fr,
        is_dummy: bool,
        value_in: Fr,
        rcm_in: Fr,
        owner_pk_in: Fr,
        rho: Fr,
        nk: Fr,
        merkle_path: [Fr; MERKLE_DEPTH],
        merkle_index: u32,
        value_out: Fr,
        rcm_out: Fr,
        owner_pk_out: Fr,
    ) -> Self {
        let nf = if is_dummy {
            Fr::zero()
        } else {
            let cm_in = crate::poseidon::hash_cm(value_in, owner_pk_in, rho, rcm_in);
            let _ = cm_in; // cm_in is recomputed in-circuit; nf depends on (nk, rho, pos).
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
            value_in,
            rcm_in,
            owner_pk_in,
            rho,
            nk,
            merkle_path,
            merkle_index,
            value_out,
            rcm_out,
            owner_pk_out,
        }
    }

    /// Build a **dummy / output-only** action witness (`is_dummy = 1`, `value_in = 0`,
    /// `nf = 0`, `rho_out = 0`, `value_balance = −value_out mod q`). `anchor` is not
    /// membership-checked for dummies (still a public input; use the current tree root).
    pub fn dummy(anchor: Fr, value_out: u64, rcm_out: Fr, owner_pk_out: Fr) -> Self {
        Self::from_raw_parts(
            anchor,
            true,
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

    /// Claimed public inputs of this action, in instance order:
    /// `[anchor, nf, cm_out, value_balance]`.
    pub fn public_inputs(&self) -> [Fr; PUBLIC_INPUTS_PER_ACTION] {
        [self.anchor, self.nf, self.cm_out, self.value_balance]
    }
}

/// **The real private shielded action circuit** (BN254 Groth16, `ark-groth16`) for a
/// bundle of `K` actions (`K = 1, 2, 8`, …). Public inputs: `1 + 4·K`:
/// `[domain_id, (anchor, nf, cm_out, value_balance) × K]`.
#[derive(Clone, Debug)]
pub struct ShieldedActionCircuit<const K: usize> {
    /// `domain_id = chain_id || circuit_version` bound as public input 0.
    pub domain_id: Fr,
    /// The `K` action witnesses.
    pub actions: [ActionWitness; K],
}

impl<const K: usize> ShieldedActionCircuit<K> {
    /// Build a bundle circuit from exactly `K` action witnesses.
    pub fn new(domain_id: Fr, actions: Vec<ActionWitness>) -> Self {
        assert_eq!(
            actions.len(),
            K,
            "ShieldedActionCircuit<{K}> needs exactly {K} actions, got {}",
            actions.len()
        );
        let actions: [ActionWitness; K] = actions
            .try_into()
            .unwrap_or_else(|_| unreachable!("length checked by assert_eq"));
        Self { domain_id, actions }
    }

    /// Public inputs of the bundle in canonical order (`1 + 4·K` field elements).
    pub fn public_inputs(&self) -> Vec<Fr> {
        bundle_public_inputs(self.domain_id, &self.actions)
    }

    /// Number of public inputs (`1 + 4·K`).
    pub fn n_public_inputs(&self) -> usize {
        public_inputs_len(K)
    }

    /// Structural placeholder circuit used for the deterministic **dev/testnet** setup
    /// (the constraint shape does not depend on witness values). `K` dummy actions at
    /// the given `domain_id`.
    pub fn setup_shape(domain_id: Fr) -> Self {
        let a = ActionWitness::dummy(Fr::zero(), 0, Fr::zero(), Fr::zero());
        Self {
            domain_id,
            actions: std::array::from_fn(|_| a.clone()),
        }
    }
}

impl<const K: usize> ConstraintSynthesizer<Fr> for ShieldedActionCircuit<K> {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // ---- header: public input 0 = domain_id, bound to the circuit's configured id ----
        let domain_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.domain_id))?;
        domain_pub.enforce_equal(&FpVar::Constant(self.domain_id))?;
        for action in self.actions.iter() {
            synthesize_action(cs.clone(), action)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Poseidon1-BN254 in-circuit gadget (must match `crate::poseidon` bit-for-bit)
// ---------------------------------------------------------------------------

/// In-circuit S-box `x ↦ x^5`: `x2 = x²`, `x4 = x2²`, `x5 = x4·x` — 3 constraints.
fn sbox_gadget(x: &FpVar<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let x2 = x.square()?;
    let x4 = x2.square()?;
    Ok(&x4 * x)
}

/// In-circuit Poseidon1-BN254 permutation: 64 rounds (4 full, 56 partial, 4 full),
/// `240` multiplication constraints per call (80 S-boxes × 3). Round-constant additions
/// and MDS matrix multiplications are linear combinations (zero constraints).
pub fn poseidon_permute_gadget(
    mut state: [FpVar<Fr>; WIDTH],
) -> Result<[FpVar<Fr>; WIDTH], SynthesisError> {
    let p = params();
    let half_full = FULL_ROUNDS / 2;
    for r in 0..TOTAL_ROUNDS {
        let rc = &p.round_constants[r];
        for j in 0..WIDTH {
            state[j] = &state[j] + FpVar::Constant(rc[j]);
        }
        let is_full = r < half_full || r >= half_full + PARTIAL_ROUNDS;
        if is_full {
            for s in state.iter_mut() {
                *s = sbox_gadget(s)?;
            }
        } else {
            state[0] = sbox_gadget(&state[0])?;
        }
        let mut next = [
            FpVar::Constant(Fr::zero()),
            FpVar::Constant(Fr::zero()),
            FpVar::Constant(Fr::zero()),
        ];
        for (i, n) in next.iter_mut().enumerate() {
            let mut acc = FpVar::Constant(Fr::zero());
            for (j, s) in state.iter().enumerate() {
                acc = &acc + &(s * p.mds[i][j]);
            }
            *n = acc;
        }
        state = next;
    }
    Ok(state)
}

/// In-circuit domain-separated sponge hash — the exact mirror of
/// [`crate::poseidon::poseidon_hash_domain`].
pub fn poseidon_hash_domain_gadget(
    tag: DomainTag,
    inputs: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut state = [
        FpVar::Constant(Fr::zero()),
        FpVar::Constant(Fr::zero()),
        FpVar::Constant(tag.value()),
    ];
    if inputs.is_empty() {
        state[0] = &state[0] + FpVar::Constant(Fr::one());
        return Ok(poseidon_permute_gadget(state)?[0].clone());
    }
    let mut i = 0;
    while i < inputs.len() {
        state[0] = &state[0] + &inputs[i];
        if i + 1 < inputs.len() {
            state[1] = &state[1] + &inputs[i + 1];
        } else {
            state[1] = &state[1] + FpVar::Constant(Fr::one());
        }
        state = poseidon_permute_gadget(state)?;
        i += 2;
    }
    Ok(state[0].clone())
}

/// In-circuit raw 2-to-1 compression `permute([a, b, 0])[0]` (mirror of
/// [`crate::poseidon::poseidon_hash_2`]).
pub fn poseidon_hash_2_gadget(a: FpVar<Fr>, b: FpVar<Fr>) -> Result<FpVar<Fr>, SynthesisError> {
    let out = poseidon_permute_gadget([a, b, FpVar::Constant(Fr::zero())])?;
    Ok(out[0].clone())
}

/// In-circuit `cm = Poseidon1(Cm, [v, owner_pk_x, rho, rcm])` (4 inputs → 2 perms).
pub fn hash_cm_gadget(
    v: FpVar<Fr>,
    owner_pk_x: FpVar<Fr>,
    rho: FpVar<Fr>,
    rcm: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    poseidon_hash_domain_gadget(DomainTag::Cm, &[v, owner_pk_x, rho, rcm])
}

/// In-circuit `nf = Poseidon1(Nf, [nk, rho, pos])` (3 inputs → 2 perms).
pub fn hash_nf_gadget(
    nk: FpVar<Fr>,
    rho: FpVar<Fr>,
    pos: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    poseidon_hash_domain_gadget(DomainTag::Nf, &[nk, rho, pos])
}

/// In-circuit level-bound NCT node `Poseidon1(Merkle, [level, left, right])`
/// (3 inputs → 2 perms).
pub fn merkle_node_gadget(
    level: usize,
    left: FpVar<Fr>,
    right: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    poseidon_hash_domain_gadget(
        DomainTag::Merkle,
        &[FpVar::Constant(Fr::from(level as u64)), left, right],
    )
}

// ---------------------------------------------------------------------------
// Action synthesis
// ---------------------------------------------------------------------------

/// Strict 64-bit boolean range check: witness `v` must equal the weighted sum of 64
/// boolean-constrained bits (`b·(1−b) == 0` via `Boolean::new_witness`), i.e.
/// `Σ 2^i·b_i == v`. Costs 64 booleanity constraints + 1 equality constraint.
/// Any field element `≥ 2^64` (including `2^64` itself) is unsatisfiable.
pub fn range_check_u64(cs: &ConstraintSystemRef<Fr>, v: &FpVar<Fr>) -> Result<(), SynthesisError> {
    // In setup mode `v.value()` is `None`; the bit values are irrelevant then (witness
    // closures are not invoked) and `false` keeps the shape identical.
    let bigint = v.value().ok().map(|f| f.into_bigint());
    let mut bits = Vec::with_capacity(VALUE_BITS);
    for i in 0..VALUE_BITS {
        let bit = bigint.map(|b| b.get_bit(i)).unwrap_or(false);
        bits.push(Boolean::new_witness(cs.clone(), || Ok(bit))?);
    }
    let recomposed = Boolean::le_bits_to_fp(&bits)?;
    recomposed.enforce_equal(v)
}

/// Synthesize all constraints of one action (public inputs first, in the documented
/// order `[anchor, nf, cm_out, value_balance]`).
fn synthesize_action(cs: ConstraintSystemRef<Fr>, w: &ActionWitness) -> Result<(), SynthesisError> {
    // ---- 1. Public inputs (instance variables), fixed order ------------------------
    let anchor = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.anchor))?;
    let nf_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.nf))?;
    let cm_out_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.cm_out))?;
    let vb_pub = FpVar::<Fr>::new_input(cs.clone(), || Ok(w.value_balance))?;

    // ---- 2. Private witnesses -------------------------------------------------------
    // `Boolean::new_witness` allocates a bit and enforces booleanity b·(1−b) == 0.
    let is_dummy = Boolean::new_witness(cs.clone(), || Ok(w.is_dummy))?;
    let value_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.value_in))?;
    let rcm_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rcm_in))?;
    let owner_pk_in = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.owner_pk_in))?;
    let rho = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.rho))?;
    let nk = FpVar::<Fr>::new_witness(cs.clone(), || Ok(w.nk))?;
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

    // ---- 3. Strict 64-bit boolean range checks on both values -----------------------
    range_check_u64(&cs, &value_in)?;
    range_check_u64(&cs, &value_out)?;

    // ---- 4. `pos` binding: pos == Σ 2^level · index_bit[level] (u32) ----------------
    let pos_from_bits = Boolean::le_bits_to_fp(&index_bits)?;
    pos_from_bits.enforce_equal(&pos)?;

    // ---- 5. Note commitments ---------------------------------------------------------
    // cm_in = Poseidon1(Cm, [value_in, owner_pk_in, rho, rcm_in])
    let cm_in = hash_cm_gadget(value_in.clone(), owner_pk_in, rho.clone(), rcm_in)?;
    // cm_out = Poseidon1(Cm, [value_out, owner_pk_out, rho_out = nf_pub, rcm_out])
    // (Suçuk #694: rho_out bound to the action's nullifier — anti-Faerie-Gold.)
    let cm_out_calc = hash_cm_gadget(value_out.clone(), owner_pk_out, nf_pub.clone(), rcm_out)?;
    // public cm_out must equal the derived output commitment.
    cm_out_calc.enforce_equal(&cm_out_pub)?;

    // ---- 6. Nullifier: nf_pub = nf_calc · (1 − is_dummy) -----------------------------
    // nf = Poseidon1(Nf, [nk, rho, pos])
    let nf_calc = hash_nf_gadget(nk, rho, pos)?;
    let dummy_fp = FpVar::from(is_dummy.clone()); // 0 or 1 in Fr (bit is booleanity-checked)
    let not_dummy = FpVar::Constant(Fr::one()) - &dummy_fp;
    nf_calc.mul_equals(&not_dummy, &nf_pub)?;

    // ---- 7. Value conservation: value_in − value_out == value_balance (public) ------
    let vb_calc = &value_in - &value_out;
    vb_calc.enforce_equal(&vb_pub)?;

    // ---- 8. Dummy safety: is_dummy · value_in == 0 -----------------------------------
    value_in.mul_equals(&dummy_fp, &FpVar::Constant(Fr::zero()))?;

    // ---- 9. Merkle membership (depth 32, level-bound), active iff !is_dummy && v_in≠0
    let mut cur = cm_in;
    for level in 0..MERKLE_DEPTH {
        let bit = &index_bits[level];
        let sib = &merkle_path[level];
        // bit = 1 ⇒ current node is the right child ⇒ left = sibling, right = cur.
        let left = bit.select(sib, &cur)?;
        let right = bit.select(&cur, sib)?;
        cur = merkle_node_gadget(level, left, right)?;
    }
    let value_in_nonzero = value_in.is_neq(&FpVar::Constant(Fr::zero()))?;
    let active = value_in_nonzero & is_dummy.not();
    let active_fp = FpVar::from(active);
    // (root − anchor) · active == 0  ⇔  active ⇒ root == anchor.
    let diff = &cur - &anchor;
    diff.mul_equals(&active_fp, &FpVar::Constant(Fr::zero()))?;

    Ok(())
}
