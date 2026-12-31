//! **Poseidon1 over the BN254 scalar field `Fr`** — the Phase 8B shielded-circuit hash.
//!
//! Fresh, self-contained reference implementation whose parameters are **documented and
//! deterministically derived**; the in-circuit `ark-r1cs-std` gadget in
//! [`crate::circuit`] matches this native code **bit-for-bit** (`native_vs_gadget_hash_parity`).
//!
//! # Parameters (pinned by [`params_sha256`] and `research/params/poseidon1-bn254.json`)
//!
//! | Parameter | Value |
//! |---|---|
//! | Field | BN254 scalar field `Fr` (`q = 21888242871839275222246405745257275088548364400416034343698204186575808495617`) |
//! | Width `t` | 3 (`rate r = 2`, `capacity c = 1`) |
//! | S-box | `x ↦ x^5` (α = 5, `gcd(5, q-1) = 1`) |
//! | Full rounds `R_F` | 8 (4 at the start, 4 at the end) |
//! | Partial rounds `R_P` | 56 (consecutive, in the middle) |
//! | Total rounds | 64 |
//! | MDS matrix | 3×3 **Cauchy** `M[i][j] = 1 / (x_i + y_j)`, `x = [0, 1, 2]`, `y = [3, 4, 5]` (all distinct ⇒ every square submatrix non-singular ⇒ MDS, branch number `t + 1 = 4`) |
//! | Round constants | `64 × 3 = 192` `Fr` elements, rejection-sampled from the **SHAKE256** XOF stream seeded with `"LEC_POSEIDON_BN254_V1/ROUND_CONSTANTS"` (32 little-endian bytes per draw; accepted iff the integer `< q`) |
//!
//! Round structure (Poseidon1, MDS — `ePrint 2026/306` position):
//!
//! ```text
//! for round r in 0..64:
//!     state[j] += RC[r][j]                     for j in 0..3
//!     if full round (r < 4 or r >= 60):  state[j] = state[j]^5  for all j
//!     else (partial round):              state[0] = state[0]^5 only
//!     state = M · state
//! ```
//!
//! # Domain separation — 5 tags (Bob `#693` numbering)
//!
//! | Tag | Value | Use |
//! |---|---|---|
//! | [`DomainTag::Cm`] | `0x01` | note commitment `cm = Poseidon1(Cm, v, owner_pk_x, rho, rcm)` |
//! | [`DomainTag::Nf`] | `0x02` | nullifier `nf = Poseidon1(Nf, nk, rho, pos)` |
//! | [`DomainTag::Merkle`] | `0x03` | NCT node `Poseidon1(Merkle, level, left, right)` (**level included** — no depth-swap / second-preimage) |
//! | [`DomainTag::Ivk`] | `0x04` | incoming viewing key `ivk = Poseidon1(Ivk, nk, ak_x)` |
//! | [`DomainTag::Imt`] | `0x05` | Nullifier Indexed Merkle Tree (reserved, Wave 2/3) |
//!
//! Tag value sits in the **capacity slot**; sponge convention (shared with the
//! `lec-crypto` Pallas convention):
//!
//! * `state = [rate0, rate1, capacity]`, `capacity = tag`, initial rate = 0;
//! * each block absorbs up to two input words into `rate0`, `rate1` (odd-length block
//!   pads the empty second slot with the field element `1`), then permutes;
//! * output = `rate0` after the last permutation.
//!
//! Hence `hash(tag, &[a, b]) == permute([a, b, tag])[0] == compress(tag, a, b)`
//! (1 permutation), while 3 inputs cost 2 permutations and 4 inputs cost 2 permutations.

use ark_bn254::Fr;
use ark_ff::{BigInteger, BigInteger256, Field, One, PrimeField, Zero};
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::sync::OnceLock;

/// Poseidon state width (`t`).
pub const WIDTH: usize = 3;
/// Sponge rate (`r = t - c`).
pub const RATE: usize = 2;
/// Sponge capacity (`c = 1`).
pub const CAPACITY: usize = 1;
/// Number of full rounds (`R_F`): 4 at the start, 4 at the end.
pub const FULL_ROUNDS: usize = 8;
/// Number of partial rounds (`R_P`).
pub const PARTIAL_ROUNDS: usize = 56;
/// Total number of permutation rounds.
pub const TOTAL_ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;
/// S-box exponent `α` (`x^5`).
pub const ALPHA: u64 = 5;
/// Personalisation string for the round-constant XOF.
pub const SEED_LABEL: &[u8] = b"LEC_POSEIDON_BN254_V1";
/// XOF seed for the 192 round constants: `SEED_LABEL || "/ROUND_CONSTANTS"`.
pub const ROUND_CONSTANTS_SEED: &[u8] = b"LEC_POSEIDON_BN254_V1/ROUND_CONSTANTS";

/// Complete, deterministically derived Poseidon1-BN254 parameter set.
#[derive(Clone, Debug)]
pub struct PoseidonParams {
    /// 3×3 Cauchy MDS matrix (`M[i][j] = 1/(i + 3 + j)`).
    pub mds: [[Fr; WIDTH]; WIDTH],
    /// `TOTAL_ROUNDS` round-constant rows of 3 field elements.
    pub round_constants: [[Fr; WIDTH]; TOTAL_ROUNDS],
}

static PARAMS: OnceLock<PoseidonParams> = OnceLock::new();

/// Returns the lazily derived, immutable Poseidon1-BN254 parameters.
pub fn params() -> &'static PoseidonParams {
    PARAMS.get_or_init(build_params)
}

fn cauchy_mds() -> [[Fr; WIDTH]; WIDTH] {
    // x_i = i, y_j = WIDTH + j  ⇒  M[i][j] = 1 / (i + WIDTH + j).
    let mut m = [[Fr::zero(); WIDTH]; WIDTH];
    for (i, row) in m.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            let denom = Fr::from((i + WIDTH + j) as u64);
            *cell = denom
                .inverse()
                .expect("Cauchy denominator 3..=7 is non-zero in Fr");
        }
    }
    m
}

fn sample_fr(reader: &mut impl XofReader) -> Fr {
    loop {
        let mut buf = [0u8; 32];
        reader.read(&mut buf);
        let limbs = [
            u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            u64::from_le_bytes(buf[8..16].try_into().unwrap()),
            u64::from_le_bytes(buf[16..24].try_into().unwrap()),
            u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        ];
        // `from_bigint` returns `None` iff the integer is `>= q` (rejection sampling,
        // uniform over Fr, no modular bias).
        if let Some(fr) = Fr::from_bigint(BigInteger256::new(limbs)) {
            return fr;
        }
    }
}

fn build_params() -> PoseidonParams {
    let mds = cauchy_mds();
    let mut hasher = Shake256::default();
    hasher.update(ROUND_CONSTANTS_SEED);
    let mut reader = hasher.finalize_xof();
    let mut round_constants = [[Fr::zero(); WIDTH]; TOTAL_ROUNDS];
    for row in round_constants.iter_mut() {
        for cell in row.iter_mut() {
            *cell = sample_fr(&mut reader);
        }
    }
    PoseidonParams {
        mds,
        round_constants,
    }
}

/// The five permitted domain tags (Bob `#693` numbering, capacity-slot values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum DomainTag {
    /// `TAG_CM = 0x01` — note commitment `cm`.
    Cm = 0x01,
    /// `TAG_NF = 0x02` — nullifier `nf`.
    Nf = 0x02,
    /// `TAG_MERKLE = 0x03` — NCT nodes (with `level` in the input block).
    Merkle = 0x03,
    /// `TAG_IVK = 0x04` — incoming viewing key `ivk`.
    Ivk = 0x04,
    /// `TAG_IMT = 0x05` — Nullifier Indexed Merkle Tree (reserved).
    Imt = 0x05,
    /// `TAG_DIV = 0x07` — Phase 9B circuit **v2** diversified public key
    /// `pk_d = Poseidon1(Div, [nk, d])` (`0x06` stays reserved/unused).
    ///
    /// NOT part of [`DomainTag::ALL`] on purpose: the five v1 tags (and therefore
    /// `poseidon1_bn254.json` / `params_sha256`) stay byte-identical.
    Div = 0x07,
    /// `TAG_CM_V3 = 0x11` — Phase 14B MASP **v3** note commitment
    /// `cm3 = Poseidon1(Cm3, [asset_tag, value, owner_pk, rho, rcm])`.
    ///
    /// NOT part of [`DomainTag::ALL`]: the v1 parameter object / pin is unchanged.
    Cm3 = 0x11,
    /// `TAG_ASSET_V3 = 0x12` — private token asset tag
    /// `asset_tag = Poseidon1(AssetV3, [creator_ot_pk_fr, creation_salt_fr, metadata_hash_fr])`.
    AssetV3 = 0x12,
    /// `TAG_LP_V3 = 0x13` — synthetic LP-share asset tag
    /// `lp_asset_tag = Poseidon1(LpAssetV3, [asset0_tag, asset1_tag])`.
    LpAssetV3 = 0x13,
    /// `TAG_POS_V3 = 0x14` — batch AMM position commitment
    /// `cm_pos = Poseidon1(PosV3, [kind, asset0, asset1, epoch, a, b, owner_pk, nf0, nf1,
    /// rcm_pos, rcm_out, rcm_refund])` (12 inputs → 6 permutations).
    PosV3 = 0x14,
}

impl DomainTag {
    /// All five tags in normative order.
    pub const ALL: [DomainTag; 5] = [
        DomainTag::Cm,
        DomainTag::Nf,
        DomainTag::Merkle,
        DomainTag::Ivk,
        DomainTag::Imt,
    ];

    /// Normative tag string (used in docs / params JSON).
    pub const fn name(self) -> &'static str {
        match self {
            DomainTag::Cm => "LEC_POSEIDON_BN254_CM",
            DomainTag::Nf => "LEC_POSEIDON_BN254_NF",
            DomainTag::Merkle => "LEC_POSEIDON_BN254_MERKLE",
            DomainTag::Ivk => "LEC_POSEIDON_BN254_IVK",
            DomainTag::Imt => "LEC_POSEIDON_BN254_IMT",
            DomainTag::Div => "LEC_POSEIDON_BN254_DIV_V2",
            DomainTag::Cm3 => "LEC_POSEIDON_BN254_CM_V3",
            DomainTag::AssetV3 => "LEC_POSEIDON_BN254_ASSET_V3",
            DomainTag::LpAssetV3 => "LEC_POSEIDON_BN254_LP_ASSET_V3",
            DomainTag::PosV3 => "LEC_POSEIDON_BN254_POS_V3",
        }
    }

    /// Capacity-slot field value of the tag (`1..=5`).
    pub fn value(self) -> Fr {
        Fr::from(self as u64)
    }
}

/// Native Poseidon1-BN254 permutation (64 rounds, 8 full + 56 partial).
pub fn permute(mut state: [Fr; WIDTH]) -> [Fr; WIDTH] {
    let p = params();
    let half_full = FULL_ROUNDS / 2;
    for r in 0..TOTAL_ROUNDS {
        let rc = &p.round_constants[r];
        for (s, c) in state.iter_mut().zip(rc.iter()) {
            *s += c;
        }
        let is_full = r < half_full || r >= half_full + PARTIAL_ROUNDS;
        if is_full {
            for s in state.iter_mut() {
                *s = sbox(*s);
            }
        } else {
            state[0] = sbox(state[0]);
        }
        let mut next = [Fr::zero(); WIDTH];
        for (i, n) in next.iter_mut().enumerate() {
            let mut acc = Fr::zero();
            for (j, s) in state.iter().enumerate() {
                acc += p.mds[i][j] * s;
            }
            *n = acc;
        }
        state = next;
    }
    state
}

#[inline]
fn sbox(x: Fr) -> Fr {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x
}

/// Raw 2-to-1 compression `permute([a, b, 0])[0]` (zero capacity — **not** domain
/// separated). Critical paths use [`poseidon_hash_domain`] / [`compress`] with a
/// [`DomainTag`]; exposed for parity tests and internal use.
pub fn poseidon_hash_2(a: Fr, b: Fr) -> Fr {
    permute([a, b, Fr::zero()])[0]
}

/// Two-to-one tagged compression: `permute([left, right, tag])[0]`.
/// Identical to `poseidon_hash_domain(tag, &[left, right])`.
pub fn compress(tag: DomainTag, left: Fr, right: Fr) -> Fr {
    permute([left, right, tag.value()])[0]
}

/// Domain-separated Poseidon sponge hash:
/// `state = [0, 0, tag]`; absorb `inputs` two words at a time (odd block pads with `1`);
/// permute after each block; return `state[0]`.
pub fn poseidon_hash_domain(tag: DomainTag, inputs: &[Fr]) -> Fr {
    let cap = tag.value();
    let mut state = [Fr::zero(), Fr::zero(), cap];
    if inputs.is_empty() {
        state[0] += Fr::one();
        return permute(state)[0];
    }
    let mut i = 0;
    while i < inputs.len() {
        state[0] += inputs[i];
        if i + 1 < inputs.len() {
            state[1] += inputs[i + 1];
        } else {
            state[1] += Fr::one();
        }
        state = permute(state);
        i += 2;
    }
    state[0]
}

/// `cm = Poseidon1(Cm, [v, owner_pk_x, rho, rcm])` (4 inputs → 2 permutations).
///
/// Bob `#693` fixed order: `TAG_CM = 0x01, v, owner_pk_x, rho, rcm`.
pub fn hash_cm(v: Fr, owner_pk_x: Fr, rho: Fr, rcm: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Cm, &[v, owner_pk_x, rho, rcm])
}

/// `nf = Poseidon1(Nf, [nk, rho, pos])` (3 inputs → 2 permutations).
///
/// Bob `#693` fixed order: `TAG_NF = 0x02, nk, rho, pos`.
pub fn hash_nf(nk: Fr, rho: Fr, pos: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Nf, &[nk, rho, pos])
}

/// NCT node hash with **level binding** (Bob `#693`):
/// `Poseidon1(Merkle, [level, left, right])` (3 inputs → 2 permutations).
///
/// `level ∈ 0..32` is the height of the two children (0 = leaves combined into a
/// height-1 node; 31 = children at height 31 combined into the root at height 32).
/// Including `level` prevents depth-swap / second-preimage attacks.
pub fn merkle_node(level: usize, left: Fr, right: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Merkle, &[Fr::from(level as u64), left, right])
}

/// `ivk = Poseidon1(Ivk, [nk, ak_x])` (2 inputs → 1 permutation) — key-chain hash for
/// Wave 2 (`TAG_IVK = 0x04`).
pub fn hash_ivk(nk: Fr, ak_x: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Ivk, &[nk, ak_x])
}

/// IMT node compression (`compress(Imt, left, right)`) — reserved for the Wave 2/3
/// nullifier indexed Merkle tree.
pub fn hash_imt_node(left: Fr, right: Fr) -> Fr {
    compress(DomainTag::Imt, left, right)
}

/// Phase 9B v2 `TAG_PK`: the static ownership key tag **is** `DomainTag::Ivk = 0x04`
/// (D-2) — `owner_pk = Poseidon1(TAG_PK, [nk])`, and because the sponge pads an odd
/// block with `1`, `Poseidon1(0x04, [nk]) == Poseidon1(0x04, [nk, 1]) == hash_ivk(nk, 1)`.
pub const TAG_PK: u64 = 0x04;
/// Phase 9B v2 `TAG_DIV = 0x07` (`LEC_POSEIDON_BN254_DIV_V2`); `0x06` stays reserved.
pub const TAG_DIV: u64 = 0x07;

/// Static ownership key (v2 branch A / `zu2`): `owner_pk = Poseidon1(TAG_PK=0x04, [nk])`.
///
/// Byte-identical to [`hash_ivk`]`(nk, 1)` — the key the wallet has always derived for
/// every note, so existing v1 notes satisfy the v2 ownership constraint unchanged.
pub fn hash_owner_pk(nk: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Ivk, &[nk])
}

/// One-time diversified public key (v2 branch B / `zuot1`):
/// `pk_d = Poseidon1(TAG_DIV=0x07, [nk, d])` where `d = int_le(d_i)` for an 11-byte
/// diversifier `d_i`.
pub fn hash_diversified_pk(nk: Fr, d: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Div, &[nk, d])
}

/// Phase 14B MASP **v3** note commitment:
/// `cm3 = Poseidon1(TAG_CM_V3=0x11, [asset_tag, value, owner_pk, rho, rcm])`
/// (5 inputs → 3 permutations).
///
/// `asset_tag = 0` is native LEC; any non-zero canonical `Fr` is a registered token
/// or LP asset tag.
pub fn hash_cm_v3(asset_tag: Fr, value: Fr, owner_pk: Fr, rho: Fr, rcm: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::Cm3, &[asset_tag, value, owner_pk, rho, rcm])
}

/// Private token asset tag derivation (`TAG_ASSET_V3 = 0x12`, 3 inputs → 2 perms):
/// `asset_tag = Poseidon1(AssetV3, [creator_ot_pk_fr, creation_salt_fr, metadata_hash_fr])`.
pub fn hash_asset_tag_v3(creator_ot_pk_fr: Fr, creation_salt_fr: Fr, metadata_hash_fr: Fr) -> Fr {
    poseidon_hash_domain(
        DomainTag::AssetV3,
        &[creator_ot_pk_fr, creation_salt_fr, metadata_hash_fr],
    )
}

/// Synthetic LP-share asset tag (`TAG_LP_V3 = 0x13`, 2 inputs → 1 perm):
/// `lp_asset_tag = Poseidon1(LpAssetV3, [asset0_tag, asset1_tag])`.
pub fn hash_lp_asset_v3(asset0_tag: Fr, asset1_tag: Fr) -> Fr {
    poseidon_hash_domain(DomainTag::LpAssetV3, &[asset0_tag, asset1_tag])
}

/// Batch AMM position commitment (`TAG_POS_V3 = 0x14`, 12 inputs → 6 perms):
/// `cm_pos = Poseidon1(PosV3, [kind, asset0, asset1, epoch, a, b, owner_pk, nf0, nf1,
/// rcm_pos, rcm_out, rcm_refund])`.
#[allow(clippy::too_many_arguments)]
pub fn hash_pos_v3(kind: Fr, asset0: Fr, asset1: Fr, epoch: Fr, a: Fr, b: Fr, owner_pk: Fr, nf0: Fr, nf1: Fr, rcm_pos: Fr, rcm_out: Fr, rcm_refund: Fr) -> Fr {
    poseidon_hash_domain(
        DomainTag::PosV3,
        &[
            kind, asset0, asset1, epoch, a, b, owner_pk, nf0, nf1, rcm_pos, rcm_out,
            rcm_refund,
        ],
    )
}

fn fr_le_bytes(v: &Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&v.into_bigint().to_bytes_le());
    out
}

/// SHA-256 pin of the complete derived parameter set:
/// `SHA-256( "LEC_POSEIDON_BN254_V1/PARAMS" || M (9×32B LE) || RC (192×32B LE) )`.
pub fn params_sha256() -> [u8; 32] {
    let p = params();
    let mut h = Sha256::new();
    Digest::update(&mut h, b"LEC_POSEIDON_BN254_V1/PARAMS");
    for row in p.mds.iter() {
        for cell in row.iter() {
            Digest::update(&mut h, fr_le_bytes(cell));
        }
    }
    for row in p.round_constants.iter() {
        for cell in row.iter() {
            Digest::update(&mut h, fr_le_bytes(cell));
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// SHA-256 pin of the MDS matrix alone: `SHA-256("LEC_POSEIDON_BN254_V1/MDS" || M)`.
pub fn mds_sha256() -> [u8; 32] {
    let p = params();
    let mut h = Sha256::new();
    Digest::update(&mut h, b"LEC_POSEIDON_BN254_V1/MDS");
    for row in p.mds.iter() {
        for cell in row.iter() {
            Digest::update(&mut h, fr_le_bytes(cell));
        }
    }
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn fr_dec(v: &Fr) -> String {
    v.into_bigint().to_string()
}

/// Render the complete parameter object (and conformance vectors) as JSON, matching
/// `research/params/poseidon1-bn254.json`.
pub fn params_json() -> String {
    let p = params();
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"name\": \"Poseidon1-BN254-LEC-v1\",\n");
    s.push_str("  \"field\": \"BN254 Fr\",\n");
    s.push_str("  \"field_modulus\": \"21888242871839275222246405745257275088548364400416034343698204186575808495617\",\n");
    s.push_str("  \"width\": 3,\n");
    s.push_str("  \"rate\": 2,\n");
    s.push_str("  \"capacity\": 1,\n");
    s.push_str("  \"alpha\": 5,\n");
    s.push_str("  \"full_rounds\": 8,\n");
    s.push_str("  \"partial_rounds\": 56,\n");
    s.push_str("  \"total_rounds\": 64,\n");
    s.push_str("  \"full_round_placement\": \"4 at the start, 56 partial rounds in the middle, 4 full rounds at the end\",\n");
    s.push_str("  \"mds\": \"Cauchy M[i][j] = 1/(x_i + y_j), x = [0,1,2], y = [3,4,5] over Fr (MDS, branch number 4)\",\n");
    s.push_str("  \"round_constants_seed\": \"LEC_POSEIDON_BN254_V1/ROUND_CONSTANTS\",\n");
    s.push_str("  \"round_constants_derivation\": \"SHAKE256(seed) XOF; 32 little-endian bytes per draw; reject and re-draw iff integer >= Fr modulus\",\n");
    s.push_str(&format!(
        "  \"params_sha256\": \"{}\",\n",
        hex::encode(params_sha256())
    ));
    s.push_str(&format!(
        "  \"mds_sha256\": \"{}\",\n",
        hex::encode(mds_sha256())
    ));
    s.push_str("  \"domain_tags\": {\n");
    for (i, t) in DomainTag::ALL.iter().enumerate() {
        let comma = if i + 1 == DomainTag::ALL.len() {
            ""
        } else {
            ","
        };
        s.push_str(&format!("    \"{}\": {}{}\n", t.name(), *t as u64, comma));
    }
    s.push_str("  },\n");
    s.push_str("  \"hash_conventions\": {\n");
    s.push_str("    \"sponge\": \"state = [rate0, rate1, capacity], capacity = tag, initial rate = 0; absorb 2 words/block (odd block pads slot 1 with 1), permute each block, output rate0\",\n");
    s.push_str("    \"cm\": \"Poseidon1(Cm, [v, owner_pk_x, rho, rcm])\",\n");
    s.push_str("    \"nf\": \"Poseidon1(Nf, [nk, rho, pos])\",\n");
    s.push_str("    \"merkle_node\": \"Poseidon1(Merkle, [level, left, right]), level = height of the children (0..31)\",\n");
    s.push_str("    \"ivk\": \"Poseidon1(Ivk, [nk, ak_x])\"\n");
    s.push_str("  },\n");
    s.push_str("  \"mds_matrix\": [\n");
    for (i, row) in p.mds.iter().enumerate() {
        let vals: Vec<String> = row.iter().map(|v| format!("\"{}\"", fr_dec(v))).collect();
        let comma = if i + 1 == WIDTH { "" } else { "," };
        s.push_str(&format!("    [{}]{}\n", vals.join(", "), comma));
    }
    s.push_str("  ],\n");
    s.push_str("  \"round_constants\": [\n");
    for (i, row) in p.round_constants.iter().enumerate() {
        let vals: Vec<String> = row.iter().map(|v| format!("\"{}\"", fr_dec(v))).collect();
        let comma = if i + 1 == TOTAL_ROUNDS { "" } else { "," };
        s.push_str(&format!("    [{}]{}\n", vals.join(", "), comma));
    }
    s.push_str("  ],\n");
    // Conformance vectors (fixed inputs, native reference).
    let cm = hash_cm(
        Fr::from(10u64),
        Fr::from(42u64),
        Fr::from(99u64),
        Fr::from(123456u64),
    );
    let nf = hash_nf(Fr::from(7u64), Fr::from(99u64), Fr::from(3u64));
    let node = merkle_node(0, cm, nf);
    let ivk = hash_ivk(Fr::from(7u64), Fr::from(42u64));
    s.push_str("  \"vectors\": {\n");
    s.push_str(&format!(
        "    \"poseidon_hash_2(1,2)\": \"{}\",\n",
        fr_dec(&poseidon_hash_2(Fr::from(1u64), Fr::from(2u64)))
    ));
    s.push_str(&format!(
        "    \"hash_cm(v=10,owner_pk_x=42,rho=99,rcm=123456)\": \"{}\",\n",
        fr_dec(&cm)
    ));
    s.push_str(&format!(
        "    \"hash_nf(nk=7,rho=99,pos=3)\": \"{}\",\n",
        fr_dec(&nf)
    ));
    s.push_str(&format!(
        "    \"merkle_node(level=0,cm,nf)\": \"{}\",\n",
        fr_dec(&node)
    ));
    s.push_str(&format!(
        "    \"hash_ivk(nk=7,ak_x=42)\": \"{}\"\n",
        fr_dec(&ivk)
    ));
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::needless_range_loop)]
    fn mds_is_invertible() {
        let p = params();
        let a = p.mds;
        let det = a[0][0] * (a[1][1] * a[2][2] - a[1][2] * a[2][1])
            - a[0][1] * (a[1][0] * a[2][2] - a[1][2] * a[2][0])
            + a[0][2] * (a[1][0] * a[2][1] - a[1][1] * a[2][0]);
        assert!(!det.is_zero(), "MDS determinant must be non-zero");
        let det_inv = det.inverse().unwrap();
        let cof = [
            [
                (a[1][1] * a[2][2] - a[1][2] * a[2][1]) * det_inv,
                -(a[0][1] * a[2][2] - a[0][2] * a[2][1]) * det_inv,
                (a[0][1] * a[1][2] - a[0][2] * a[1][1]) * det_inv,
            ],
            [
                -(a[1][0] * a[2][2] - a[1][2] * a[2][0]) * det_inv,
                (a[0][0] * a[2][2] - a[0][2] * a[2][0]) * det_inv,
                -(a[0][0] * a[1][2] - a[0][2] * a[1][0]) * det_inv,
            ],
            [
                (a[1][0] * a[2][1] - a[1][1] * a[2][0]) * det_inv,
                -(a[0][0] * a[2][1] - a[0][1] * a[2][0]) * det_inv,
                (a[0][0] * a[1][1] - a[0][1] * a[1][0]) * det_inv,
            ],
        ];
        for i in 0..3 {
            for j in 0..3 {
                let mut sum = Fr::zero();
                for k in 0..3 {
                    sum += a[i][k] * cof[k][j];
                }
                let expected = if i == j { Fr::one() } else { Fr::zero() };
                assert_eq!(sum, expected, "M * M^-1 != I at ({i},{j})");
            }
        }
    }

    #[test]
    fn domain_tags_are_distinct_and_match_bob693() {
        assert_eq!(DomainTag::Cm as u64, 0x01);
        assert_eq!(DomainTag::Nf as u64, 0x02);
        assert_eq!(DomainTag::Merkle as u64, 0x03);
        assert_eq!(DomainTag::Ivk as u64, 0x04);
        assert_eq!(DomainTag::Imt as u64, 0x05);
        let mut seen = std::collections::BTreeSet::new();
        for t in DomainTag::ALL {
            assert!(seen.insert(t as u64), "duplicate tag value");
            assert!(!t.value().is_zero());
        }
        assert_eq!(seen.len(), 5);
    }

    #[test]
    fn merkle_level_changes_hash() {
        let a = hash_cm(
            Fr::from(1u64),
            Fr::from(2u64),
            Fr::from(3u64),
            Fr::from(4u64),
        );
        let b = hash_nf(Fr::from(5u64), Fr::from(6u64), Fr::from(7u64));
        assert_ne!(merkle_node(0, a, b), merkle_node(1, a, b));
        assert_ne!(merkle_node(0, a, b), merkle_node(0, b, a));
    }
}
