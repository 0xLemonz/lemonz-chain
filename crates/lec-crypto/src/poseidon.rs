//! Unified Poseidon on Pallas `Fp` (D-00): **one** permutation, **four** domain tags,
//! Grain-LFSR-generated MDS/round constants, width 3 / rate 2 / capacity 1, alpha 5,
//! `R_F = 8`, `R_P = 56`.
//!
//! Domain separation: capacity element = `Fp` from the 64-byte BLAKE3 XOF of
//! `"LEC_POSEIDON:" || tag_name`, where `tag_name ∈ {LEC_POSEIDON_CM, LEC_POSEIDON_IVK,
//! LEC_POSEIDON_NCT, LEC_POSEIDON_IMT, LEC_POSEIDON_NF}` (the fifth tag `Nf` separates
//! nullifiers from note commitments — CKT-1 fix).
//!
//! Sponge convention (shared bit-for-bit with `lec-circuits`):
//! * state = `[rate0, rate1, capacity]`, capacity = tag value, initial rate = 0.
//! * Each block adds up to two input words into `rate0`, `rate1`, then permutes.
//! * Odd-length inputs pad the empty second rate slot with `1` (the field one).
//! * Output is `rate0`.
//! * Two-to-one compression `compress(tag, left, right)` = `permute([left, right, tag])[0]`,
//!   identical to `hash(tag, &[left, right])`.

use crate::field::fp_from_uniform_bytes;
use halo2_poseidon::{generate_constants, Mds, Spec};
use pasta_curves::Fp;
use std::sync::OnceLock;

/// Poseidon width.
pub const WIDTH: usize = 3;
/// Poseidon rate.
pub const RATE: usize = 2;
/// Full rounds.
pub const FULL_ROUNDS: usize = 8;
/// Partial rounds.
pub const PARTIAL_ROUNDS: usize = 56;
/// S-box exponent.
pub const ALPHA: u64 = 5;
/// `cm` inner prefix (first sponge word) — not a fifth tag.
pub const PREFIX_CM: u64 = 1;
/// `nf` inner prefix (first sponge word) — not a fifth tag.
pub const PREFIX_NF: u64 = 2;

/// The five permitted Poseidon domain tags (`Nf` added for CKT-1 domain separation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DomainTag {
    /// `LEC_POSEIDON_CM` — NoteCommit (`cm`).
    Cm,
    /// `LEC_POSEIDON_IVK` — `ivk` derivation.
    Ivk,
    /// `LEC_POSEIDON_NCT` — Note Commitment Tree nodes and subtree roots.
    Nct,
    /// `LEC_POSEIDON_IMT` — Nullifier Indexed Merkle Tree leaves / nodes.
    Imt,
    /// `LEC_POSEIDON_NF` — Nullifier derivation (`nf = Poseidon(Nf, nk, rho, cm)`).
    Nf,
}

impl DomainTag {
    /// All five tags in normative order (CM/IVK/NCT/IMT unchanged; NF appended).
    pub const ALL: [DomainTag; 5] = [
        DomainTag::Cm,
        DomainTag::Ivk,
        DomainTag::Nct,
        DomainTag::Imt,
        DomainTag::Nf,
    ];

    /// Normative tag string.
    pub const fn name(self) -> &'static str {
        match self {
            DomainTag::Cm => "LEC_POSEIDON_CM",
            DomainTag::Ivk => "LEC_POSEIDON_IVK",
            DomainTag::Nct => "LEC_POSEIDON_NCT",
            DomainTag::Imt => "LEC_POSEIDON_IMT",
            DomainTag::Nf => "LEC_POSEIDON_NF",
        }
    }

    /// Tag field element: wide reduction of the 64-byte BLAKE3 XOF of
    /// `"LEC_POSEIDON:" || name`.
    pub fn value(self) -> Fp {
        static CACHE: OnceLock<[Fp; 5]> = OnceLock::new();
        let cache = CACHE.get_or_init(|| {
            let mut out = [Fp::zero(); 5];
            for (i, tag) in DomainTag::ALL.iter().enumerate() {
                let mut msg = Vec::with_capacity(13 + tag.name().len());
                msg.extend_from_slice(b"LEC_POSEIDON:");
                msg.extend_from_slice(tag.name().as_bytes());
                let mut wide = [0u8; 64];
                let mut h = blake3::Hasher::new();
                h.update(&msg);
                let mut reader = h.finalize_xof();
                reader.fill(&mut wide);
                out[i] = fp_from_uniform_bytes(&wide);
            }
            out
        });
        cache[self as usize]
    }
}

/// Spec adapter so `halo2_poseidon::generate_constants` can drive the Grain LFSR with the
/// LEC parameters (`P128Pow5T3`-equivalent, `secure_mds = 0`).
#[derive(Debug)]
pub struct LecPoseidonSpec;

impl Spec<Fp, WIDTH, RATE> for LecPoseidonSpec {
    fn full_rounds() -> usize {
        FULL_ROUNDS
    }

    fn partial_rounds() -> usize {
        PARTIAL_ROUNDS
    }

    fn sbox(val: Fp) -> Fp {
        let sq = val.square();
        sq.square() * val
    }

    fn secure_mds() -> usize {
        0
    }

    fn constants() -> (Vec<[Fp; WIDTH]>, Mds<Fp, WIDTH>, Mds<Fp, WIDTH>) {
        generate_constants::<Fp, Self, WIDTH, RATE>()
    }
}

/// Cached Poseidon parameters generated via Grain LFSR.
#[derive(Clone, Debug)]
pub struct PoseidonParams {
    /// 64 round constant rows (8 full + 56 partial + 8 full? exactly 8+56+8? No:
    /// `2 * (R_F / 2) + R_P = 64` rows, ordered: first 4 full, 56 partial, last 4 full,
    /// matching `halo2_poseidon::permute`).
    pub round_constants: Vec<[Fp; WIDTH]>,
    /// 3×3 MDS matrix.
    pub mds: [[Fp; WIDTH]; WIDTH],
}

/// Grain-LFSR generated parameters (cached process-wide).
pub fn params() -> &'static PoseidonParams {
    static CACHE: OnceLock<PoseidonParams> = OnceLock::new();
    CACHE.get_or_init(|| {
        let (round_constants, mds, _mds_inv) =
            <LecPoseidonSpec as Spec<Fp, WIDTH, RATE>>::constants();
        PoseidonParams {
            round_constants,
            mds,
        }
    })
}

#[inline]
fn apply_mds(state: [Fp; WIDTH], mds: &[[Fp; WIDTH]; WIDTH]) -> [Fp; WIDTH] {
    let mut out = [Fp::zero(); WIDTH];
    for i in 0..WIDTH {
        for j in 0..WIDTH {
            out[i] += mds[i][j] * state[j];
        }
    }
    out
}

/// The single Poseidon permutation on `[Fp; 3]`.
pub fn permute(mut state: [Fp; WIDTH]) -> [Fp; WIDTH] {
    let p = params();
    let half_full = FULL_ROUNDS / 2;
    for rc in &p.round_constants[..half_full] {
        for i in 0..WIDTH {
            let x = state[i] + rc[i];
            let sq = x.square();
            state[i] = sq.square() * x;
        }
        state = apply_mds(state, &p.mds);
    }
    for rc in &p.round_constants[half_full..half_full + PARTIAL_ROUNDS] {
        for i in 0..WIDTH {
            state[i] += rc[i];
        }
        let x = state[0];
        let sq = x.square();
        state[0] = sq.square() * x;
        state = apply_mds(state, &p.mds);
    }
    for rc in &p.round_constants[half_full + PARTIAL_ROUNDS..] {
        for i in 0..WIDTH {
            let x = state[i] + rc[i];
            let sq = x.square();
            state[i] = sq.square() * x;
        }
        state = apply_mds(state, &p.mds);
    }
    state
}

/// Two-to-one compression with a domain tag in the capacity slot:
/// `permute([left, right, tag])[0]` == `hash(tag, &[left, right])`.
pub fn compress(tag: DomainTag, left: Fp, right: Fp) -> Fp {
    permute([left, right, tag.value()])[0]
}

/// Fixed-arity/flexible Poseidon sponge with the domain tag in the capacity slot.
pub fn hash(tag: DomainTag, inputs: &[Fp]) -> Fp {
    let cap = tag.value();
    let mut state = [Fp::zero(), Fp::zero(), cap];
    if inputs.is_empty() {
        state[0] += Fp::one();
        return permute(state)[0];
    }
    let mut i = 0;
    while i < inputs.len() {
        state[0] += inputs[i];
        if i + 1 < inputs.len() {
            state[1] += inputs[i + 1];
        } else {
            // Odd-length block: pad the empty rate slot with 1.
            state[1] += Fp::one();
        }
        state = permute(state);
        i += 2;
    }
    state[0]
}

/// `hash(tag, &[...])` over a fixed list of field elements.
pub fn hash_slice(tag: DomainTag, inputs: &[Fp]) -> Fp {
    hash(tag, inputs)
}

/// Convenience: canonical `cm` hash (7 words: `PREFIX_CM, rcm, d, pk_d_x, pk_d_y, v, rho`).
pub fn hash_cm(rcm: Fp, d: Fp, pk_d_x: Fp, pk_d_y: Fp, value: u64, rho: Fp) -> Fp {
    hash(
        DomainTag::Cm,
        &[
            Fp::from(PREFIX_CM),
            rcm,
            d,
            pk_d_x,
            pk_d_y,
            Fp::from(value),
            rho,
        ],
    )
}

/// Convenience: canonical `nf` hash (4 words: `PREFIX_NF, nk, rho, cm`) under the dedicated
/// `LEC_POSEIDON_NF` domain tag (CKT-1: no longer shares `DomainTag::Cm` with `cm`).
pub fn hash_nf(nk: Fp, rho: Fp, cm: Fp) -> Fp {
    hash(DomainTag::Nf, &[Fp::from(PREFIX_NF), nk, rho, cm])
}

/// Convenience: `ivk` hash (3 words: `ak_x, ak_y, nk`) under `LEC_POSEIDON_IVK`.
pub fn hash_ivk(ak_x: Fp, ak_y: Fp, nk: Fp) -> Fp {
    hash(DomainTag::Ivk, &[ak_x, ak_y, nk])
}

/// NCT node hash: `compress(Nct, left, right)`.
pub fn hash_nct_node(left: Fp, right: Fp) -> Fp {
    compress(DomainTag::Nct, left, right)
}

/// IMT leaf hash: `compress(Imt, value, next_index as Fp)`.
pub fn hash_imt_leaf(value: Fp, next_index: u32) -> Fp {
    compress(DomainTag::Imt, value, Fp::from(next_index as u64))
}

/// IMT internal node hash: `compress(Imt, left, right)`.
pub fn hash_imt_node(left: Fp, right: Fp) -> Fp {
    compress(DomainTag::Imt, left, right)
}
