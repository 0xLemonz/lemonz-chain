//! Stempool (Dandelion++ private, RAM only) and Encrypted Mempool (threshold-sealed
//! DEX/Intent envelope queue) for `lec-node`.

use crate::tx_codec::encode_tx;
use core::fmt;
use lec_net::dandelion::{embargo_deadline_for, DandelionConfig};
use lec_net::Wtxid64;
use lec_primitives::constants::{
    ENC_TX_MIN_ESCROW_LEM, FRAME_BUCKET_2_BYTES, FRAME_BUCKET_8_BYTES, MAX_STEMPOOL_TXS,
};
use lec_state::stf::StateTx;
use std::collections::{BTreeMap, BTreeSet};

/// Fixed escrow denominations allowed by the encrypted lane (0.01 / 0.1 / 1 LEC).
pub const FIXED_ESCROW_DENOMINATIONS_LEM: [u64; 3] = [
    ENC_TX_MIN_ESCROW_LEM,
    10 * ENC_TX_MIN_ESCROW_LEM,
    100 * ENC_TX_MIN_ESCROW_LEM,
];
pub const ENCRYPTED_MEMPOOL_DEFAULT_THRESHOLD: u32 = 43;
pub const ENCRYPTED_MEMPOOL_MAX_ENVELOPES: usize = 4_096;
pub const ENCRYPTED_ENVELOPE_MAGIC: &[u8; 8] = b"LECENC1\0";
/// Envelope header bytes on the wire (magic 8 + version 2 + epoch 4 + key_set_root 32
/// + bucket 4 + ct_len 4 + commitment 32 + escrow 8 + valid_until 4 + escrow_note 32).
pub const ENVELOPE_HEADER_BYTES: usize = 8 + 2 + 4 + 32 + 4 + 4 + 32 + 8 + 4 + 32;
/// Single-frame bucket header bytes (must match `lec_net::frame::BUCKET_HEADER_BYTES`).
pub const ENVELOPE_FRAME_HEADER_BYTES: usize = 16;
/// Maximum ciphertext bytes that fit inside one 16,384/32,768 B single-frame bucket
/// together with the envelope + frame headers (32,768 - 16 - 130 = 32,622 B).
pub fn max_ciphertext_len(bucket: usize) -> usize {
    bucket.saturating_sub(ENVELOPE_FRAME_HEADER_BYTES + ENVELOPE_HEADER_BYTES)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MempoolError {
    /// Envelope/frame bucket or field encoding invalid (`E-0201`).
    InvalidEnvelope(&'static str),
    /// `ciphertext.len() != bucket` or bucket not 16,384 / 32,768 (`E-0201`).
    InvalidBucket { bucket: u32, len: usize },
    /// Escrow not one of the fixed denominations / too small (`E-0201`).
    InvalidEscrow(u64),
    /// Envelope expired for the current epoch (`E-0203`).
    Expired {
        valid_until_epoch: u32,
        current_epoch: u32,
    },
    /// Duplicate txid/wtxid/commitment (`E-0203`).
    Duplicate,
    /// Mempool/stempool capacity reached (`E-0204`).
    Full,
    /// Unknown commitment / share target (`E-0201`).
    UnknownCommitment,
    /// Invalid keyper index (`E-0201`).
    InvalidKeyper(u8),
}

impl MempoolError {
    pub const fn code(&self) -> &'static str {
        match self {
            MempoolError::Expired { .. } | MempoolError::Duplicate => "E-0203",
            MempoolError::Full => "E-0204",
            _ => "E-0201",
        }
    }
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MempoolError::InvalidEnvelope(s) => {
                write!(f, "{}: invalid encrypted envelope: {s}", self.code())
            }
            MempoolError::InvalidBucket { bucket, len } => write!(
                f,
                "{}: encrypted ciphertext length {len} != bucket {bucket}",
                self.code()
            ),
            MempoolError::InvalidEscrow(v) => write!(
                f,
                "{}: escrow {v} is not a fixed denomination (0.01/0.1/1 LEC)",
                self.code()
            ),
            MempoolError::Expired {
                valid_until_epoch,
                current_epoch,
            } => write!(
                f,
                "{}: envelope expired (valid_until_epoch {valid_until_epoch} <= {current_epoch})",
                self.code()
            ),
            MempoolError::Duplicate => write!(f, "{}: duplicate encrypted envelope", self.code()),
            MempoolError::Full => write!(f, "{}: encrypted mempool full", self.code()),
            MempoolError::UnknownCommitment => {
                write!(f, "{}: unknown envelope commitment", self.code())
            }
            MempoolError::InvalidKeyper(i) => {
                write!(f, "{}: invalid keyper index {i}", self.code())
            }
        }
    }
}

impl std::error::Error for MempoolError {}

/// One private stempool entry. Stempool is RAM only; there is no public accessor that
/// returns entries except `drain_due` (embargo expiry → fluff) inside the node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StempoolEntry {
    pub key: Wtxid64,
    pub tx: StateTx,
    pub tx_bytes: Vec<u8>,
    pub received_at: u64,
    pub embargo_deadline: u64,
    pub stem_epoch: u64,
    pub hop_count: u8,
}

#[derive(Clone, Debug)]
pub struct Stempool {
    entries: BTreeMap<Wtxid64, StempoolEntry>,
    max_entries: usize,
}

impl Default for Stempool {
    fn default() -> Self {
        Stempool::new(MAX_STEMPOOL_TXS)
    }
}

impl Stempool {
    pub fn new(max_entries: usize) -> Self {
        Stempool {
            entries: BTreeMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, key: &Wtxid64) -> bool {
        self.entries.contains_key(key)
    }

    pub fn contains_txid(&self, txid: &[u8; 32]) -> bool {
        self.entries.values().any(|e| &e.tx.txid == txid)
    }

    /// Insert a stem entry. Duplicate wtxid is ignored. Capacity eviction is by age/size
    /// (oldest `received_at`, never by fee: fee is fixed).
    pub fn insert(&mut self, entry: StempoolEntry) -> bool {
        if self.entries.contains_key(&entry.key) {
            return false;
        }
        if self.entries.len() >= self.max_entries {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| (e.received_at, e.key))
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(entry.key, entry);
        true
    }

    /// Drain entries whose embargo deadline has passed. Only exit from stempool to the
    /// public fluff path.
    pub fn drain_due(&mut self, now: u64) -> Vec<StempoolEntry> {
        let due: Vec<Wtxid64> = self
            .entries
            .iter()
            .filter(|(_, e)| e.embargo_deadline <= now)
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for k in due {
            if let Some(e) = self.entries.remove(&k) {
                out.push(e);
            }
        }
        out
    }

    /// Remove confirmed tx (never exposed otherwise).
    pub fn remove(&mut self, key: &Wtxid64) -> Option<StempoolEntry> {
        self.entries.remove(key)
    }

    /// Internal test hook: keys only. Not wired to RPC/indexer/network.
    pub fn keys_snapshot(&self) -> Vec<Wtxid64> {
        self.entries.keys().copied().collect()
    }
}

/// Canonical encrypted lane envelope (Phase C brief: up to 32,768 B payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub version: u16,
    pub epoch: u32,
    pub key_set_root: [u8; 32],
    /// 16,384 or 32,768; `ciphertext.len()` must equal `bucket`.
    pub bucket: u32,
    pub ciphertext: Vec<u8>,
    pub commitment: [u8; 32],
    pub fee_escrow_lem: u64,
    pub valid_until_epoch: u32,
    pub escrow_note: [u8; 32],
}

impl EncryptedEnvelope {
    pub fn compute_commitment(ciphertext: &[u8]) -> [u8; 32] {
        lec_primitives::hash::domain_hash("LEC-v1-enc-tx", &[ciphertext])
    }

    /// Construct and validate an envelope. Rejects non-bucket ciphertext (`E-0201`).
    pub fn new(
        epoch: u32,
        key_set_root: [u8; 32],
        bucket: u32,
        ciphertext: Vec<u8>,
        fee_escrow_lem: u64,
        valid_until_epoch: u32,
        escrow_note: [u8; 32],
    ) -> Result<Self, MempoolError> {
        if (bucket as usize != FRAME_BUCKET_2_BYTES && bucket as usize != FRAME_BUCKET_8_BYTES)
            || ciphertext.len() != max_ciphertext_len(bucket as usize)
        {
            return Err(MempoolError::InvalidBucket {
                bucket,
                len: ciphertext.len(),
            });
        }
        let commitment = Self::compute_commitment(&ciphertext);
        Ok(EncryptedEnvelope {
            version: 1,
            epoch,
            key_set_root,
            bucket,
            ciphertext,
            commitment,
            fee_escrow_lem,
            valid_until_epoch,
            escrow_note,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(8 + 2 + 4 + 32 + 4 + 4 + self.ciphertext.len() + 32 + 8 + 4 + 32);
        out.extend_from_slice(ENCRYPTED_ENVELOPE_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.key_set_root);
        out.extend_from_slice(&self.bucket.to_le_bytes());
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.fee_escrow_lem.to_le_bytes());
        out.extend_from_slice(&self.valid_until_epoch.to_le_bytes());
        out.extend_from_slice(&self.escrow_note);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MempoolError> {
        if bytes.len() < 8 + 2 + 4 + 32 + 4 + 4 + 32 + 8 + 4 + 32
            || &bytes[..8] != ENCRYPTED_ENVELOPE_MAGIC
        {
            return Err(MempoolError::InvalidEnvelope("bad magic/length"));
        }
        let mut p = 8usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], MempoolError> {
            if *p + n > bytes.len() {
                return Err(MempoolError::InvalidEnvelope("truncated"));
            }
            let s = &bytes[*p..*p + n];
            *p += n;
            Ok(s)
        };
        let version = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap());
        let epoch = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
        let key_set_root: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let bucket = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
        let ct_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        if (bucket as usize != FRAME_BUCKET_2_BYTES && bucket as usize != FRAME_BUCKET_8_BYTES)
            || ct_len != max_ciphertext_len(bucket as usize)
        {
            return Err(MempoolError::InvalidBucket {
                bucket,
                len: ct_len,
            });
        }
        let ciphertext = take(&mut p, ct_len)?.to_vec();
        let commitment: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let fee_escrow_lem = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let valid_until_epoch = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
        let escrow_note: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        if p != bytes.len() {
            return Err(MempoolError::InvalidEnvelope("trailing bytes"));
        }
        if version != 1 {
            return Err(MempoolError::InvalidEnvelope("unsupported version"));
        }
        if commitment != Self::compute_commitment(&ciphertext) {
            return Err(MempoolError::InvalidEnvelope("commitment mismatch"));
        }
        Ok(EncryptedEnvelope {
            version,
            epoch,
            key_set_root,
            bucket,
            ciphertext,
            commitment,
            fee_escrow_lem,
            valid_until_epoch,
            escrow_note,
        })
    }
}

/// Threshold-sealed encrypted mempool queue (DEX/Intent lane).
#[derive(Clone, Debug)]
pub struct EncryptedMempool {
    threshold: u32,
    max_envelopes: usize,
    envelopes: BTreeMap<[u8; 32], EncryptedEnvelope>,
    shares: BTreeMap<[u8; 32], BTreeMap<u8, [u8; 32]>>,
    ready: BTreeSet<[u8; 32]>,
}

impl Default for EncryptedMempool {
    fn default() -> Self {
        EncryptedMempool::new(
            ENCRYPTED_MEMPOOL_DEFAULT_THRESHOLD,
            ENCRYPTED_MEMPOOL_MAX_ENVELOPES,
        )
    }
}

impl EncryptedMempool {
    pub fn new(threshold: u32, max_envelopes: usize) -> Self {
        EncryptedMempool {
            threshold: threshold.max(1),
            max_envelopes: max_envelopes.max(1),
            envelopes: BTreeMap::new(),
            shares: BTreeMap::new(),
            ready: BTreeSet::new(),
        }
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn len(&self) -> usize {
        self.envelopes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.envelopes.is_empty()
    }

    pub fn contains(&self, commitment: &[u8; 32]) -> bool {
        self.envelopes.contains_key(commitment)
    }

    pub fn ready_len(&self) -> usize {
        self.ready.len()
    }

    /// Validate + enqueue an encrypted envelope for `current_epoch`.
    pub fn submit(
        &mut self,
        env: EncryptedEnvelope,
        current_epoch: u32,
    ) -> Result<[u8; 32], MempoolError> {
        if env.version != 1 {
            return Err(MempoolError::InvalidEnvelope("unsupported version"));
        }
        if (env.bucket as usize != FRAME_BUCKET_2_BYTES
            && env.bucket as usize != FRAME_BUCKET_8_BYTES)
            || env.ciphertext.len() != max_ciphertext_len(env.bucket as usize)
        {
            return Err(MempoolError::InvalidBucket {
                bucket: env.bucket,
                len: env.ciphertext.len(),
            });
        }
        if env.commitment != EncryptedEnvelope::compute_commitment(&env.ciphertext) {
            return Err(MempoolError::InvalidEnvelope("commitment mismatch"));
        }
        if !FIXED_ESCROW_DENOMINATIONS_LEM.contains(&env.fee_escrow_lem) {
            return Err(MempoolError::InvalidEscrow(env.fee_escrow_lem));
        }
        if env.valid_until_epoch <= current_epoch {
            return Err(MempoolError::Expired {
                valid_until_epoch: env.valid_until_epoch,
                current_epoch,
            });
        }
        if self.envelopes.contains_key(&env.commitment) {
            return Err(MempoolError::Duplicate);
        }
        if self.envelopes.len() >= self.max_envelopes {
            return Err(MempoolError::Full);
        }
        let c = env.commitment;
        self.envelopes.insert(c, env);
        Ok(c)
    }

    /// Record a keyper decrypt share. Returns true once the threshold is reached and the
    /// envelope is ready for ordered batch decryption.
    pub fn record_share(
        &mut self,
        commitment: &[u8; 32],
        keyper_index: u8,
        share: [u8; 32],
    ) -> Result<bool, MempoolError> {
        if keyper_index as u32 >= 64 {
            return Err(MempoolError::InvalidKeyper(keyper_index));
        }
        if !self.envelopes.contains_key(commitment) {
            return Err(MempoolError::UnknownCommitment);
        }
        let set = self.shares.entry(*commitment).or_default();
        set.insert(keyper_index, share);
        if set.len() as u32 >= self.threshold {
            self.ready.insert(*commitment);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Pop ready envelopes (commitment order) for decryption; leaves queue on `remove`.
    pub fn ready_commitments(&self) -> Vec<[u8; 32]> {
        self.ready.iter().copied().collect()
    }

    pub fn remove_committed(&mut self, commitment: &[u8; 32]) -> Option<EncryptedEnvelope> {
        self.ready.remove(commitment);
        self.shares.remove(commitment);
        self.envelopes.remove(commitment)
    }

    /// Test helper: envelope metadata (never exposed over RPC).
    pub fn get(&self, commitment: &[u8; 32]) -> Option<&EncryptedEnvelope> {
        self.envelopes.get(commitment)
    }
}

/// Derive 64-byte `(txid || wtxid)` identity for a node `StateTx`.
pub fn wtxid64_for_tx(tx: &StateTx) -> Wtxid64 {
    let bytes = encode_tx(tx);
    Wtxid64::from_tx_bytes(tx.txid, &bytes)
}

/// Compute the Dandelion++ origin/relay embargo deadline for a key.
pub fn default_embargo_deadline(key: &Wtxid64, now: u64) -> u64 {
    embargo_deadline_for(&DandelionConfig::default(), key, now)
}
