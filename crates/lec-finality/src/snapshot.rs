//! Canonical binary snapshot codec for `FinalityBook` (persisted with node state
//! snapshots so reorgs restore finality policy/certificates atomically).

use crate::bootstrap::BootstrapPolicy;
use crate::finality::{
    FinalityBook, FinalityCheckpoint, FinalityError, FinalityVote, QuorumCertificate,
    ValidatorSignature, VotePhase,
};
use std::collections::BTreeMap;

const MAGIC: &[u8; 8] = b"LECFIN1\0";

fn err(s: &'static str) -> FinalityError {
    FinalityError::Invariant(s)
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FinalityError> {
        if self.p + n > self.b.len() {
            return Err(err("truncated finality snapshot"));
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, FinalityError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, FinalityError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, FinalityError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, FinalityError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn arr32(&mut self) -> Result<[u8; 32], FinalityError> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn arr64(&mut self) -> Result<[u8; 64], FinalityError> {
        Ok(self.take(64)?.try_into().unwrap())
    }
    fn done(&self) -> Result<(), FinalityError> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err(err("trailing finality snapshot bytes"))
        }
    }
}

fn put_vote(out: &mut Vec<u8>, v: &FinalityVote) {
    put_u16(out, v.version);
    out.push(v.network_id);
    put_u32(out, v.epoch);
    out.push(v.round);
    put_u64(out, v.checkpoint_height);
    out.extend_from_slice(&v.checkpoint_hash);
    out.extend_from_slice(&v.parent_finalized_hash);
    out.extend_from_slice(&v.validator_set_root);
    out.push(v.validator_index);
    out.push(v.phase.byte());
    out.extend_from_slice(&v.sig);
}

fn get_vote(r: &mut Reader<'_>) -> Result<FinalityVote, FinalityError> {
    let version = r.u16()?;
    let network_id = r.u8()?;
    let epoch = r.u32()?;
    let round = r.u8()?;
    let checkpoint_height = r.u64()?;
    let checkpoint_hash = r.arr32()?;
    let parent_finalized_hash = r.arr32()?;
    let validator_set_root = r.arr32()?;
    let validator_index = r.u8()?;
    let phase = match r.u8()? {
        0 => VotePhase::Prevote,
        1 => VotePhase::Precommit,
        _ => return Err(err("bad vote phase")),
    };
    let sig = r.arr64()?;
    Ok(FinalityVote {
        version,
        network_id,
        epoch,
        round,
        checkpoint_height,
        checkpoint_hash,
        parent_finalized_hash,
        validator_set_root,
        validator_index,
        phase,
        sig,
    })
}

fn put_cert(out: &mut Vec<u8>, c: &QuorumCertificate) {
    out.push(c.network_id);
    put_u32(out, c.epoch);
    out.push(c.round);
    put_u64(out, c.checkpoint_height);
    out.extend_from_slice(&c.checkpoint_hash);
    out.extend_from_slice(&c.parent_finalized_hash);
    out.extend_from_slice(&c.validator_set_root);
    put_u64(out, c.signer_bitmap);
    out.extend_from_slice(&c.vote_digest);
    put_u32(out, c.signatures.len() as u32);
    for s in &c.signatures {
        out.push(s.validator_index);
        out.extend_from_slice(&s.sig);
    }
    out.extend_from_slice(&c.aggregate_sig);
}

fn get_cert(r: &mut Reader<'_>) -> Result<QuorumCertificate, FinalityError> {
    let network_id = r.u8()?;
    let epoch = r.u32()?;
    let round = r.u8()?;
    let checkpoint_height = r.u64()?;
    let checkpoint_hash = r.arr32()?;
    let parent_finalized_hash = r.arr32()?;
    let validator_set_root = r.arr32()?;
    let signer_bitmap = r.u64()?;
    let vote_digest = r.arr32()?;
    let n = r.u32()? as usize;
    if n > 64 {
        return Err(err("too many QC signatures"));
    }
    let mut signatures = Vec::with_capacity(n);
    for _ in 0..n {
        let validator_index = r.u8()?;
        let sig = r.arr64()?;
        signatures.push(ValidatorSignature {
            validator_index,
            sig,
        });
    }
    let aggregate_sig = r.arr32()?;
    Ok(QuorumCertificate {
        network_id,
        epoch,
        round,
        checkpoint_height,
        checkpoint_hash,
        parent_finalized_hash,
        validator_set_root,
        signer_bitmap,
        vote_digest,
        signatures,
        aggregate_sig,
    })
}

/// Encode a `FinalityBook` snapshot.
pub fn encode_finality_book(book: &FinalityBook) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(book.network_id);
    out.extend_from_slice(&book.genesis_hash);
    // Bootstrap policy.
    out.push(book.policy.genesis_keys.len() as u8);
    for k in &book.policy.genesis_keys {
        out.extend_from_slice(k);
    }
    put_u32(&mut out, book.policy.bootstrap_end_epoch);
    out.push(book.policy.handed_off as u8);
    match book.policy.last_evaluated_epoch {
        Some(e) => {
            out.push(1);
            put_u32(&mut out, e);
        }
        None => out.push(0),
    }
    // Finalized checkpoint.
    match &book.finalized {
        Some(f) => {
            out.push(1);
            put_u32(&mut out, f.epoch);
            put_u64(&mut out, f.height);
            out.extend_from_slice(&f.hash);
            out.extend_from_slice(&f.parent_finalized_hash);
            out.extend_from_slice(&f.validator_set_root);
            out.extend_from_slice(&f.certificate_digest);
        }
        None => out.push(0),
    }
    // Certificates.
    put_u32(&mut out, book.certificates.len() as u32);
    for c in book.certificates.values() {
        put_cert(&mut out, c);
    }
    // Observed precommits.
    put_u32(&mut out, book.observed_precommits.len() as u32);
    for v in &book.observed_precommits {
        put_vote(&mut out, v);
    }
    match book.last_handoff_epoch {
        Some(e) => {
            out.push(1);
            put_u32(&mut out, e);
        }
        None => out.push(0),
    }
    out
}

/// Decode a `FinalityBook` snapshot.
pub fn decode_finality_book(bytes: &[u8]) -> Result<FinalityBook, FinalityError> {
    let mut r = Reader { b: bytes, p: 0 };
    if r.take(8)? != MAGIC {
        return Err(err("bad finality snapshot magic"));
    }
    let network_id = r.u8()?;
    let genesis_hash = r.arr32()?;
    let key_count = r.u8()? as usize;
    if key_count > 64 {
        return Err(err("too many genesis keys"));
    }
    let mut genesis_keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        genesis_keys.push(r.arr32()?);
    }
    let bootstrap_end_epoch = r.u32()?;
    let handed_off = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(err("bad handed_off flag")),
    };
    let last_evaluated_epoch = match r.u8()? {
        0 => None,
        1 => Some(r.u32()?),
        _ => return Err(err("bad last_evaluated flag")),
    };
    let policy = BootstrapPolicy {
        genesis_keys,
        bootstrap_end_epoch,
        handed_off,
        last_evaluated_epoch,
    };
    let finalized = match r.u8()? {
        0 => None,
        1 => {
            let epoch = r.u32()?;
            let height = r.u64()?;
            let hash = r.arr32()?;
            let parent_finalized_hash = r.arr32()?;
            let validator_set_root = r.arr32()?;
            let certificate_digest = r.arr32()?;
            Some(FinalityCheckpoint {
                epoch,
                height,
                hash,
                parent_finalized_hash,
                validator_set_root,
                certificate_digest,
            })
        }
        _ => return Err(err("bad finalized flag")),
    };
    let cert_count = r.u32()? as usize;
    if cert_count > 1_000_000 {
        return Err(err("too many certificates"));
    }
    let mut certificates = BTreeMap::new();
    for _ in 0..cert_count {
        let c = get_cert(&mut r)?;
        certificates.insert(c.epoch, c);
    }
    let vote_count = r.u32()? as usize;
    if vote_count > 10_000_000 {
        return Err(err("too many observed votes"));
    }
    let mut observed_precommits = Vec::with_capacity(vote_count);
    for _ in 0..vote_count {
        observed_precommits.push(get_vote(&mut r)?);
    }
    let last_handoff_epoch = match r.u8()? {
        0 => None,
        1 => Some(r.u32()?),
        _ => return Err(err("bad last_handoff flag")),
    };
    r.done()?;
    Ok(FinalityBook {
        network_id,
        genesis_hash,
        policy,
        finalized,
        certificates,
        observed_precommits,
        last_handoff_epoch,
    })
}

impl FinalityBook {
    /// Canonical snapshot bytes.
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        encode_finality_book(self)
    }

    /// Decode snapshot bytes.
    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, FinalityError> {
        decode_finality_book(bytes)
    }
}
