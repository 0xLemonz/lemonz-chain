//! **ZK Proof of Reserve / Solvency** (`MProve-Nova` + `Summa` accumulator pattern).
//!
//! * Public statement: `ReserveStatement { version, epoch, exchange_id_hash, pool_id,
//!   note_root, nullifier_root, C_res, C_liab, auditor_nonce, issued_at, expires_at,
//!   note_count, notes_digest }`. It contains **no** nullifier, key image, txid, address
//!   or per-note value — the only explicit leak is the note count.
//! * Proof artifact (auditor-side): per-note opening + depth-32 NCT membership path +
//!   IMT non-membership proof of the note nullifier + Pedersen commitment `C_i`, the
//!   reserve commitment `C_res = Σ C_i`, and a real 64-bit Pedersen **Borromean bit OR
//!   range proof** that `C_res − C_liab` commits to a non-negative 64-bit surplus.
//! * Negative checks: a spent note (nullifier present in the IMT) fails non-membership
//!   (`SpentNote`); inflated reserves break the `Σ C_i == C_res` Pedersen sum
//!   (`InvalidPor`); liabilities above reserves are `Insolvent`.

use crate::error::ComplianceError;
use group::Group as _;
use lec_crypto::field::{
    fp_from_repr, fp_to_repr, fq_from_uniform_bytes, fq_to_repr, point_from_bytes, point_to_bytes,
};
use lec_crypto::note::{compute_cm, compute_nf, NotePlaintext};
use lec_crypto::pedersen::{generator_r, generator_v, value_commit};
use lec_primitives::hash;
use lec_state::imt::{IndexedMerkleTree, NonMembershipProof};
use lec_state::merkle::{MerklePath, NoteCommitmentTree};
use pasta_curves::{pallas, Fq};

/// ZK-PoR schema version.
pub const POR_VERSION: u16 = 1;
/// Reserve pool id (shielded pool 1).
pub const POR_POOL_ID: u8 = 1;
/// Range proof width (64-bit values).
pub const RANGE_BITS: usize = 64;
const D_POR_STATEMENT: &str = "LEC-v1-por-statement";
const D_POR_NOTES: &str = "LEC-v1-por-notes";
const D_POR_RANGE: &str = "LEC-v1-por-range";

/// Public reserve statement (the only public transcript; no nullifier/key_image/txid).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveStatement {
    pub version: u16,
    pub epoch: u64,
    pub exchange_id_hash: [u8; 32],
    pub pool_id: u8,
    pub note_root: [u8; 32],
    pub nullifier_root: [u8; 32],
    pub c_res: [u8; 32],
    pub c_liab: [u8; 32],
    pub auditor_nonce: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub note_count: u64,
    pub notes_digest: [u8; 32],
}

impl ReserveStatement {
    /// Canonical public encoding (fixed layout, no sensitive fields, no txid).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"LECPORS1");
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.exchange_id_hash);
        out.push(self.pool_id);
        out.extend_from_slice(&self.note_root);
        out.extend_from_slice(&self.nullifier_root);
        out.extend_from_slice(&self.c_res);
        out.extend_from_slice(&self.c_liab);
        out.extend_from_slice(&self.auditor_nonce);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&self.note_count.to_le_bytes());
        out.extend_from_slice(&self.notes_digest);
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        hash::domain_hash(D_POR_STATEMENT, &[&self.encode()])
    }

    /// Compute the public notes accumulator digest over per-note `(cmx, C_i)` pairs.
    pub fn notes_digest(entries: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
        let mut acc = hash::domain_key(D_POR_NOTES);
        for (cmx, ci) in entries {
            acc = hash::domain_hash(D_POR_NOTES, &[&acc, cmx, ci]);
        }
        acc
    }
}

/// Private per-note witness contained in the proof artifact (never in the public statement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PorNoteWitness {
    pub value_lem: u64,
    pub rseed: [u8; 32],
    pub rho: [u8; 32],
    pub diversifier: [u8; 11],
    pub pk_d: [u8; 32],
    pub cmx: [u8; 32],
    pub leaf_index: u64,
    pub merkle_path: MerklePath,
    /// Nullifier deriving key `nk` (canonical `Fp`). Required by CM-1: the nullifier is
    /// no longer a free witness — it must equal `Poseidon(Nf, nk, rho, cm)`.
    pub nk: [u8; 32],
    /// Spend nullifier of this note (private artifact only), derived from `(nk, rho, cm)`.
    pub nullifier: [u8; 32],
    /// IMT non-membership proof of `nullifier` under `nullifier_root`.
    pub nf_proof: NonMembershipProof,
    /// Pedersen blinding scalar opening `C_i = value·V + blinding·R`.
    pub pedersen_blinding: [u8; 32],
}

/// 64-bit Pedersen range proof: each bit commits `C_i = b_i·V + r_i·R`; for every bit a
/// Schnorr OR-proof shows `C_i` opens to 0 or 1 (w.r.t. base `R`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof {
    pub bit_commitments: Vec<[u8; 32]>,
    pub e0: Vec<[u8; 32]>,
    pub z0: Vec<[u8; 32]>,
    pub e1: Vec<[u8; 32]>,
    pub z1: Vec<[u8; 32]>,
}

impl RangeProof {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.bit_commitments.len() * 5 * 32);
        out.extend_from_slice(b"LECRNG01");
        out.push(self.bit_commitments.len() as u8);
        for i in 0..self.bit_commitments.len() {
            out.extend_from_slice(&self.bit_commitments[i]);
            out.extend_from_slice(&self.e0[i]);
            out.extend_from_slice(&self.z0[i]);
            out.extend_from_slice(&self.e1[i]);
            out.extend_from_slice(&self.z1[i]);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ComplianceError> {
        if bytes.len() < 9 || &bytes[..8] != b"LECRNG01" {
            return Err(ComplianceError::InvalidRangeProof);
        }
        let n = bytes[8] as usize;
        if bytes.len() != 9 + n * 5 * 32 {
            return Err(ComplianceError::InvalidRangeProof);
        }
        let mut p = 9usize;
        let take32 = |p: &mut usize| -> [u8; 32] {
            let mut a = [0u8; 32];
            a.copy_from_slice(&bytes[*p..*p + 32]);
            *p += 32;
            a
        };
        let mut rp = RangeProof {
            bit_commitments: Vec::with_capacity(n),
            e0: Vec::with_capacity(n),
            z0: Vec::with_capacity(n),
            e1: Vec::with_capacity(n),
            z1: Vec::with_capacity(n),
        };
        for _ in 0..n {
            rp.bit_commitments.push(take32(&mut p));
            rp.e0.push(take32(&mut p));
            rp.z0.push(take32(&mut p));
            rp.e1.push(take32(&mut p));
            rp.z1.push(take32(&mut p));
        }
        Ok(rp)
    }
}

struct FqRng {
    seed: [u8; 32],
    counter: u64,
}

impl FqRng {
    fn new(seed: [u8; 32]) -> Self {
        FqRng { seed, counter: 0 }
    }

    fn fq(&mut self) -> Fq {
        let h1 = hash::domain_hash(
            "LEC-por-rng",
            &[&self.seed, &self.counter.to_le_bytes(), b"a"],
        );
        let h2 = hash::domain_hash(
            "LEC-por-rng",
            &[&self.seed, &self.counter.to_le_bytes(), b"b"],
        );
        self.counter += 1;
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&h1);
        wide[32..].copy_from_slice(&h2);
        fq_from_uniform_bytes(&wide)
    }
}

fn fq_of(bytes: &[u8; 32]) -> Result<Fq, ComplianceError> {
    lec_crypto::field::fq_from_repr(bytes).map_err(|_| ComplianceError::InvalidRangeProof)
}

fn range_challenge(i: usize, ci: &[u8; 32], a0: &pallas::Point, a1: &pallas::Point) -> Fq {
    let a0b = point_to_bytes(a0);
    let a1b = point_to_bytes(a1);
    let h1 = hash::domain_hash(
        D_POR_RANGE,
        &[b"ch-a", &(i as u32).to_le_bytes(), ci, &a0b, &a1b],
    );
    let h2 = hash::domain_hash(
        D_POR_RANGE,
        &[b"ch-b", &(i as u32).to_le_bytes(), ci, &a0b, &a1b],
    );
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    fq_from_uniform_bytes(&wide)
}

/// Create a real 64-bit range proof for the Pedersen commitment `value·V + blinding·R`.
pub fn prove_range(value: u64, blinding: Fq, seed: [u8; 32]) -> RangeProof {
    let mut rng = FqRng::new(seed);
    let mut r_bits: Vec<Fq> = Vec::with_capacity(RANGE_BITS);
    let mut acc = Fq::from(0u64);
    for _ in 0..RANGE_BITS - 1 {
        let r = rng.fq();
        acc += r;
        r_bits.push(r);
    }
    r_bits.push(blinding - acc);

    let v = generator_v();
    let r_gen = generator_r();
    let mut rp = RangeProof {
        bit_commitments: Vec::with_capacity(RANGE_BITS),
        e0: Vec::with_capacity(RANGE_BITS),
        z0: Vec::with_capacity(RANGE_BITS),
        e1: Vec::with_capacity(RANGE_BITS),
        z1: Vec::with_capacity(RANGE_BITS),
    };
    for (i, r_i) in r_bits.iter().copied().enumerate() {
        let bit = (value >> i) & 1;
        // Weighted bit commitment C_i = b_i·2^i·V + r_i·R so that Σ C_i = value·V + (Σ r_i)·R.
        let vi = v * Fq::from(1u64 << i);
        let ci_point = vi * Fq::from(bit) + r_gen * r_i;
        let ci = point_to_bytes(&ci_point);
        let p0 = ci_point; // C_i - 0·2^i·V
        let p1 = ci_point - vi; // C_i - 1·2^i·V

        let (e0, e1, z0, z1) = if bit == 0 {
            let k = rng.fq();
            let a0 = r_gen * k;
            let e1 = rng.fq();
            let z1 = rng.fq();
            let a1 = r_gen * z1 - p1 * e1;
            let e = range_challenge(i, &ci, &a0, &a1);
            let e0 = e - e1;
            let z0 = k + e0 * r_i;
            (e0, e1, z0, z1)
        } else {
            let k = rng.fq();
            let a1 = r_gen * k;
            let e0 = rng.fq();
            let z0 = rng.fq();
            let a0 = r_gen * z0 - p0 * e0;
            let e = range_challenge(i, &ci, &a0, &a1);
            let e1 = e - e0;
            let z1 = k + e1 * r_i;
            (e0, e1, z0, z1)
        };
        rp.bit_commitments.push(ci);
        rp.e0.push(fq_to_repr(e0));
        rp.z0.push(fq_to_repr(z0));
        rp.e1.push(fq_to_repr(e1));
        rp.z1.push(fq_to_repr(z1));
    }
    rp
}

/// Verify a 64-bit Pedersen range proof against commitment bytes `commitment`.
pub fn verify_range(commitment: &[u8; 32], proof: &RangeProof) -> Result<(), ComplianceError> {
    if proof.bit_commitments.len() != RANGE_BITS
        || proof.e0.len() != RANGE_BITS
        || proof.z0.len() != RANGE_BITS
        || proof.e1.len() != RANGE_BITS
        || proof.z1.len() != RANGE_BITS
    {
        return Err(ComplianceError::InvalidRangeProof);
    }
    let v = generator_v();
    let r_gen = generator_r();
    let mut sum = pallas::Point::identity();
    for i in 0..RANGE_BITS {
        let ci = point_from_bytes(&proof.bit_commitments[i])
            .map_err(|_| ComplianceError::InvalidRangeProof)?;
        sum += ci;
        let e0 = fq_of(&proof.e0[i])?;
        let z0 = fq_of(&proof.z0[i])?;
        let e1 = fq_of(&proof.e1[i])?;
        let z1 = fq_of(&proof.z1[i])?;
        let vi = v * Fq::from(1u64 << i);
        let p0 = ci;
        let p1 = ci - vi;
        let a0 = r_gen * z0 - p0 * e0;
        let a1 = r_gen * z1 - p1 * e1;
        let e = range_challenge(i, &proof.bit_commitments[i], &a0, &a1);
        if e0 + e1 != e {
            return Err(ComplianceError::InvalidRangeProof);
        }
    }
    let c = point_from_bytes(commitment).map_err(|_| ComplianceError::InvalidRangeProof)?;
    if sum != c {
        return Err(ComplianceError::InvalidRangeProof);
    }
    Ok(())
}

/// Full ZK-PoR proof artifact (auditor-side; includes witness notes, excludes them from
/// the public statement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveProof {
    pub statement: ReserveStatement,
    pub notes: Vec<PorNoteWitness>,
    /// Pedersen blinding of `C_res = Σ C_i`.
    pub reserve_blinding: [u8; 32],
    /// Optional liability opening `(liability_lem, blinding)` checked against `C_liab`.
    pub liability_opening: Option<(u64, [u8; 32])>,
    /// Range proof on `C_res − C_liab` (non-negative 64-bit surplus).
    pub surplus_range_proof: RangeProof,
}

/// Input note for the prover (state witness is derived from the trees).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveNoteSpec {
    pub value_lem: u64,
    pub rseed: [u8; 32],
    pub rho: [u8; 32],
    pub diversifier: [u8; 11],
    pub pk_d: [u8; 32],
    /// Nullifier deriving key `nk` (canonical `Fp`).
    pub nk: [u8; 32],
    /// Expected nullifier; must equal the canonical `compute_nf(nk, rho, cm)`.
    pub nullifier: [u8; 32],
    pub pedersen_blinding: [u8; 32],
    pub leaf_index: u64,
}

/// Prover: build a ZK-PoR proof from real NCT/IMT state.
#[allow(clippy::too_many_arguments)]
pub fn prove_reserves(
    epoch: u64,
    exchange_id_hash: [u8; 32],
    note_tree: &NoteCommitmentTree,
    imt: &IndexedMerkleTree,
    notes: &[ReserveNoteSpec],
    liability_lem: u64,
    liability_blinding: Fq,
    auditor_nonce: [u8; 32],
    issued_at: u64,
    expires_at: u64,
    range_seed: [u8; 32],
) -> Result<ReserveProof, ComplianceError> {
    if notes.is_empty() {
        return Err(ComplianceError::InvalidPor("no reserve notes"));
    }
    if auditor_nonce == [0u8; 32] {
        return Err(ComplianceError::InvalidPor("zero auditor_nonce"));
    }
    let note_root = note_tree.root();
    let nullifier_root = imt.root();
    let mut witnesses: Vec<PorNoteWitness> = Vec::with_capacity(notes.len());
    let mut digest_entries: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(notes.len());
    let mut c_res_sum = pallas::Point::identity();
    let mut total_liability_blinding = Fq::from(0u64);
    let mut total_value: u128 = 0;

    for spec in notes {
        let note = NotePlaintext::new_with_rseed(
            spec.value_lem,
            spec.rseed,
            spec.rho,
            spec.diversifier,
            spec.pk_d,
        )
        .map_err(|_| ComplianceError::InvalidPor("invalid note plaintext"))?;
        let cm = compute_cm(&note).map_err(|_| ComplianceError::InvalidPor("cm failed"))?;
        let cmx = fp_to_repr(cm);
        // Verify the note commitment sits at the declared leaf index.
        let leaf_index = spec.leaf_index;
        let merkle_path = note_tree
            .witness(leaf_index)
            .ok_or(ComplianceError::InvalidPor("no merkle witness"))?;
        if !NoteCommitmentTree::verify_membership(&note_root, &cmx, &merkle_path) {
            return Err(ComplianceError::InvalidPor(
                "note commitment not at declared leaf index",
            ));
        }
        let nf_fp = fp_from_repr(&spec.nullifier)
            .map_err(|_| ComplianceError::InvalidPor("non-canonical nullifier"))?;
        // CM-1: the nullifier is derived from (nk, rho, cm) — never a free witness.
        let nk_fp = fp_from_repr(&spec.nk)
            .map_err(|_| ComplianceError::InvalidPor("non-canonical nullifier key"))?;
        let expected_nf = compute_nf(nk_fp, &note, cm)
            .map_err(|_| ComplianceError::InvalidPor("nullifier derivation failed"))?;
        if fp_to_repr(expected_nf) != spec.nullifier {
            return Err(ComplianceError::NullifierMismatch);
        }
        // A spent note has its nullifier inside the IMT: non_membership() yields None.
        let nf_proof = imt
            .non_membership(nf_fp)
            .ok_or(ComplianceError::SpentNote)?;
        let blinding_fq = fq_of(&spec.pedersen_blinding)?;
        let c_i = value_commit(spec.value_lem, blinding_fq);
        c_res_sum += c_i;
        total_liability_blinding += blinding_fq;
        total_value = total_value
            .checked_add(spec.value_lem as u128)
            .ok_or(ComplianceError::InvalidPor("reserve total overflow"))?;
        digest_entries.push((cmx, point_to_bytes(&c_i)));
        witnesses.push(PorNoteWitness {
            value_lem: spec.value_lem,
            rseed: spec.rseed,
            rho: spec.rho,
            diversifier: spec.diversifier,
            pk_d: spec.pk_d,
            cmx,
            leaf_index,
            merkle_path,
            nk: spec.nk,
            nullifier: spec.nullifier,
            nf_proof,
            pedersen_blinding: spec.pedersen_blinding,
        });
    }
    if total_value < liability_lem as u128 {
        return Err(ComplianceError::Insolvent);
    }
    witness_index_sanity(&witnesses)?;
    let c_res = point_to_bytes(&c_res_sum);
    let c_liab = point_to_bytes(&value_commit(liability_lem, liability_blinding));
    let surplus = u64::try_from(total_value - liability_lem as u128)
        .map_err(|_| ComplianceError::InvalidPor("surplus overflows u64"))?;
    let surplus_blinding = total_liability_blinding - liability_blinding;
    let surplus_commit = value_commit(surplus, surplus_blinding);
    let statement = ReserveStatement {
        version: POR_VERSION,
        epoch,
        exchange_id_hash,
        pool_id: POR_POOL_ID,
        note_root,
        nullifier_root,
        c_res,
        c_liab,
        auditor_nonce,
        issued_at,
        expires_at,
        note_count: witnesses.len() as u64,
        notes_digest: ReserveStatement::notes_digest(&digest_entries),
    };
    let surplus_range_proof = prove_range(surplus, surplus_blinding, range_seed);
    // Sanity: the range proof must verify against the surplus commitment.
    verify_range(&point_to_bytes(&surplus_commit), &surplus_range_proof)?;
    Ok(ReserveProof {
        statement,
        notes: witnesses,
        reserve_blinding: fq_to_repr(total_liability_blinding),
        liability_opening: Some((liability_lem, fq_to_repr(liability_blinding))),
        surplus_range_proof,
    })
}

fn witness_index_sanity(witnesses: &[PorNoteWitness]) -> Result<(), ComplianceError> {
    let mut seen_leaves = std::collections::HashSet::with_capacity(witnesses.len());
    let mut seen_nfs = std::collections::HashSet::with_capacity(witnesses.len());
    for w in witnesses {
        if !seen_leaves.insert(w.leaf_index) {
            return Err(ComplianceError::InvalidPor("duplicate reserve leaf"));
        }
        if !seen_nfs.insert(w.nullifier) {
            return Err(ComplianceError::InvalidPor("duplicate reserve nullifier"));
        }
    }
    Ok(())
}

/// Verify a ZK-PoR proof at time `now`. On failure returns the precise reason.
///
/// The statement itself never contains a nullifier, key image, txid or address — only
/// the private `notes` artifact does, and that artifact is not part of `statement.encode()`.
pub fn verify_reserves(proof: &ReserveProof, now: u64) -> Result<(), ComplianceError> {
    let st = &proof.statement;
    if st.version != POR_VERSION {
        return Err(ComplianceError::InvalidPor("unsupported PoR version"));
    }
    if st.pool_id != POR_POOL_ID {
        return Err(ComplianceError::InvalidPor("wrong pool id"));
    }
    if st.auditor_nonce == [0u8; 32] {
        return Err(ComplianceError::PorExpired);
    }
    if now < st.issued_at || now > st.expires_at {
        return Err(ComplianceError::PorExpired);
    }
    if proof.notes.is_empty() || proof.notes.len() as u64 != st.note_count {
        return Err(ComplianceError::InvalidPor("note count mismatch"));
    }
    if proof.notes.len() > 100_000 {
        return Err(ComplianceError::InvalidPor("too many notes"));
    }
    let mut digest_entries: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(proof.notes.len());
    let mut sum_c = pallas::Point::identity();
    let mut total_value: u128 = 0;
    let mut seen_leaves = std::collections::HashSet::with_capacity(proof.notes.len());
    let mut seen_nfs = std::collections::HashSet::with_capacity(proof.notes.len());
    for w in proof.notes.iter() {
        if !seen_leaves.insert(w.leaf_index) {
            return Err(ComplianceError::InvalidPor("duplicate reserve leaf"));
        }
        if !seen_nfs.insert(w.nullifier) {
            return Err(ComplianceError::InvalidPor("duplicate reserve nullifier"));
        }
        let note =
            NotePlaintext::new_with_rseed(w.value_lem, w.rseed, w.rho, w.diversifier, w.pk_d)
                .map_err(|_| ComplianceError::InvalidPor("invalid note opening"))?;
        let cm = compute_cm(&note).map_err(|_| ComplianceError::InvalidPor("cm failed"))?;
        if fp_to_repr(cm) != w.cmx {
            return Err(ComplianceError::InvalidPor(
                "cmx does not match note opening",
            ));
        }
        // CM-1: bind the nullifier to the note via nf = Poseidon(Nf, nk, rho, cm).
        // Without this a prover could supply any unspent-looking nullifier for a spent note.
        let nk_fp = fp_from_repr(&w.nk)
            .map_err(|_| ComplianceError::InvalidPor("non-canonical nullifier key"))?;
        let expected_nf = compute_nf(nk_fp, &note, cm)
            .map_err(|_| ComplianceError::InvalidPor("nullifier derivation failed"))?;
        if fp_to_repr(expected_nf) != w.nullifier {
            return Err(ComplianceError::NullifierMismatch);
        }
        if w.merkle_path.leaf_index != w.leaf_index {
            return Err(ComplianceError::InvalidPor("merkle path index mismatch"));
        }
        if !NoteCommitmentTree::verify_membership(&st.note_root, &w.cmx, &w.merkle_path) {
            return Err(ComplianceError::InvalidPor("NCT membership failed"));
        }
        // Spent-note rejection: nullifier must be absent from the IMT.
        if !IndexedMerkleTree::verify_non_membership(&st.nullifier_root, &w.nullifier, &w.nf_proof)
        {
            return Err(ComplianceError::SpentNote);
        }
        let blinding = fq_of(&w.pedersen_blinding)?;
        let c_i = value_commit(w.value_lem, blinding);
        let c_i_bytes = point_to_bytes(&c_i);
        sum_c += c_i;
        digest_entries.push((w.cmx, c_i_bytes));
        total_value = total_value
            .checked_add(w.value_lem as u128)
            .ok_or(ComplianceError::InvalidPor("reserve total overflow"))?;
    }
    if sum_c != point_from_bytes(&st.c_res).map_err(|_| ComplianceError::InvalidPor("bad C_res"))? {
        return Err(ComplianceError::InvalidPor(
            "reserve commitment sum mismatch (inflation)",
        ));
    }
    let expecting = ReserveStatement::notes_digest(&digest_entries);
    if expecting != st.notes_digest {
        return Err(ComplianceError::InvalidPor("notes digest mismatch"));
    }
    let c_res =
        point_from_bytes(&st.c_res).map_err(|_| ComplianceError::InvalidPor("bad C_res"))?;
    let c_liab =
        point_from_bytes(&st.c_liab).map_err(|_| ComplianceError::InvalidPor("bad C_liab"))?;
    // Optional liability opening.
    if let Some((liab, r_liab)) = &proof.liability_opening {
        let r_l = fq_of(r_liab)?;
        // Insolvency is checked first: reserves below the opened liabilities.
        if total_value < *liab as u128 {
            return Err(ComplianceError::Insolvent);
        }
        if value_commit(*liab, r_l) != c_liab {
            return Err(ComplianceError::InvalidPor("liability opening mismatch"));
        }
        let surplus = u64::try_from(total_value - *liab as u128)
            .map_err(|_| ComplianceError::InvalidPor("surplus overflows u64"))?;
        let reserve_blinding = fq_of(&proof.reserve_blinding)?;
        let expect_surplus = value_commit(surplus, reserve_blinding - r_l);
        if c_res - c_liab != expect_surplus {
            return Err(ComplianceError::InvalidPor("surplus commitment mismatch"));
        }
    }
    // Surplus = C_res − C_liab must be committed to a non-negative 64-bit value.
    let surplus_point = c_res - c_liab;
    if bool::from(surplus_point.is_identity()) {
        // Zero surplus: still a valid range proof for 0.
    }
    verify_range(&point_to_bytes(&surplus_point), &proof.surplus_range_proof)?;
    Ok(())
}
