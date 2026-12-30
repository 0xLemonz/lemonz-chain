#![forbid(unsafe_code)]
//! `lec-storage` — pure-Rust persistent node storage (Blueprint §4.7 + Phase B brief).
//!
//! Design:
//! * **Crash-safe WAL** (`blocks.wal`): every record is `u32 len || u8 kind || payload ||
//!   u32 crc32`; torn tails are ignored on recovery. Block commits are written after the
//!   atomic snapshot file is fsynced+renamed, and a single WAL record binds block +
//!   snapshot filename/checksum.
//! * **Atomic state snapshots** (`snapshots/*.lecstate`): write temp → fsync → rename;
//!   contain the `ChainStateSnapshot` sections (NCT, IMT, SubtreeRoots, Turnstile,
//!   ValidatorRegistry, AnchorRing, FeeSchedule, history/txids) plus the node's finality
//!   book blob.
//! * **Indexes**: blocks by height/hash, confirmation/tx index by **txid only** (never
//!   wtxid), depth-16 SubtreeRoots index, finalized height/epoch/hash.
//! * **Atomic non-finalized reorg rollback**: `rollback_to(height)` rejects any target
//!   below finalized height, appends a `Rollback` WAL record + fsync first, then truncates
//!   blocks/tx_index/subtree_index/snapshot_index above the target and removes obsolete
//!   snapshot files. On reopen the same rollback is replayed deterministically.
//! * No C/C++ FFI and no RocksDB: cross-compiles cleanly for Windows GNU/MSVC and Linux.

use lec_primitives::hash;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const WAL_MAGIC: &[u8; 8] = b"LECWAL1\0";
const SNAPSHOT_MAGIC: &[u8; 8] = b"LECSNP1\0";
const KIND_BLOCK: u8 = 1;
const KIND_SUBTREE: u8 = 2;
const KIND_FINALIZED: u8 = 3;
const KIND_ROLLBACK: u8 = 4;

/// Storage error taxonomy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    /// Filesystem I/O error.
    Io(String),
    /// Corrupt WAL / record / snapshot file.
    Corrupt(String),
    /// Attempt to roll back below the finalized checkpoint.
    FinalizedReorg {
        finalized_height: u64,
        target_height: u64,
    },
    /// Attempt to roll back to a height whose block does not match the finalized hash
    /// (when target == finalized height).
    FinalizedHashMismatch,
    /// Block does not extend the current tip (height gap / non-monotonic).
    NonContiguousBlock { height: u64, tip: Option<u64> },
    /// Duplicate height or hash conflict.
    DuplicateBlock { height: u64 },
    /// Snapshot file missing or checksum mismatch.
    SnapshotMismatch(String),
}

impl StorageError {
    pub const fn code(&self) -> &'static str {
        match self {
            StorageError::FinalizedReorg { .. } | StorageError::FinalizedHashMismatch => "E-0703",
            StorageError::Corrupt(_) | StorageError::SnapshotMismatch(_) => "E-0801",
            _ => "E-0802",
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Io(s) => write!(f, "E-0802: storage I/O: {s}"),
            StorageError::Corrupt(s) => write!(f, "E-0801: corrupt storage: {s}"),
            StorageError::FinalizedReorg {
                finalized_height,
                target_height,
            } => write!(
                f,
                "E-0703: rollback target {target_height} below finalized height {finalized_height}"
            ),
            StorageError::FinalizedHashMismatch => {
                write!(f, "E-0703: rollback target does not match finalized hash")
            }
            StorageError::NonContiguousBlock { height, tip } => {
                write!(f, "E-0802: non-contiguous block {height} at tip {tip:?}")
            }
            StorageError::DuplicateBlock { height } => {
                write!(f, "E-0802: duplicate block at height {height}")
            }
            StorageError::SnapshotMismatch(s) => {
                write!(f, "E-0801: snapshot mismatch: {s}")
            }
        }
    }
}

impl std::error::Error for StorageError {}

fn io_err(e: std::io::Error) -> StorageError {
    StorageError::Io(e.to_string())
}

/// CRC32 (IEEE 802.3) used by the WAL record checksums.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Depth-16 subtree root record stored in the index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtreeRootRecord {
    pub pool_id: u8,
    pub subtree_index: u32,
    pub root: [u8; 32],
    pub completing_height: u64,
    pub completing_hash: [u8; 32],
    pub leaf_count: u64,
}

impl SubtreeRootRecord {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.pool_id);
        out.extend_from_slice(&self.subtree_index.to_le_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.completing_height.to_le_bytes());
        out.extend_from_slice(&self.completing_hash);
        out.extend_from_slice(&self.leaf_count.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Result<(Self, usize), StorageError> {
        if bytes.len() < 85 {
            return Err(StorageError::Corrupt("short subtree record".into()));
        }
        let pool_id = bytes[0];
        let subtree_index = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[5..37]);
        let completing_height = u64::from_le_bytes(bytes[37..45].try_into().unwrap());
        let mut completing_hash = [0u8; 32];
        completing_hash.copy_from_slice(&bytes[45..77]);
        let leaf_count = u64::from_le_bytes(bytes[77..85].try_into().unwrap());
        Ok((
            SubtreeRootRecord {
                pool_id,
                subtree_index,
                root,
                completing_height,
                completing_hash,
                leaf_count,
            },
            85,
        ))
    }
}

/// Snapshot file metadata recorded in the WAL with the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRef {
    pub file_name: String,
    pub checksum: [u8; 32],
}

/// Snapshot payload (state + finality blobs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotPayload {
    pub height: u64,
    pub hash: [u8; 32],
    pub state_blob: Vec<u8>,
    pub finality_blob: Vec<u8>,
}

impl SnapshotPayload {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            8 + 8 + 32 + 4 + self.state_blob.len() + 4 + self.finality_blob.len(),
        );
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&(self.state_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.state_blob);
        out.extend_from_slice(&(self.finality_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.finality_blob);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < 8 + 8 + 32 + 4 + 4 || &bytes[..8] != SNAPSHOT_MAGIC {
            return Err(StorageError::SnapshotMismatch(
                "bad snapshot magic/length".into(),
            ));
        }
        let height = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[16..48]);
        let state_len = u32::from_le_bytes(bytes[48..52].try_into().unwrap()) as usize;
        let state_start: usize = 52;
        let state_end = state_start
            .checked_add(state_len)
            .ok_or_else(|| StorageError::SnapshotMismatch("state length overflow".into()))?;
        let state_tail = state_end
            .checked_add(4)
            .ok_or_else(|| StorageError::SnapshotMismatch("state length overflow".into()))?;
        if state_tail > bytes.len() {
            return Err(StorageError::SnapshotMismatch(
                "truncated snapshot state".into(),
            ));
        }
        let state_blob = bytes[state_start..state_end].to_vec();
        let fin_len =
            u32::from_le_bytes(bytes[state_end..state_end + 4].try_into().unwrap()) as usize;
        let fin_start = state_end + 4;
        let fin_end = fin_start
            .checked_add(fin_len)
            .ok_or_else(|| StorageError::SnapshotMismatch("finality length overflow".into()))?;
        if fin_end != bytes.len() {
            return Err(StorageError::SnapshotMismatch(
                "trailing snapshot bytes".into(),
            ));
        }
        let finality_blob = bytes[fin_start..fin_end].to_vec();
        Ok(SnapshotPayload {
            height,
            hash,
            state_blob,
            finality_blob,
        })
    }
}

/// Block record persisted by the node. `txids` is the confirmation index — txid only,
/// never wtxid (Steering #299).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    pub height: u64,
    pub hash: [u8; 32],
    pub epoch: u32,
    pub timestamp: u64,
    /// Cumulative PoW chainwork through this block (`sum floor(2^256/target)` saturated).
    pub chainwork: u128,
    /// Full canonical consensus header bytes (including Equihash solution).
    pub header_bytes: Vec<u8>,
    /// Node-defined block body bytes (encoded `StateTx` list).
    pub body_bytes: Vec<u8>,
    /// Confirmation index: txid only.
    pub txids: Vec<[u8; 32]>,
    /// Subtree roots completed in this block.
    pub subtree_roots: Vec<SubtreeRootRecord>,
    /// Snapshot committed atomically with this block, if any.
    pub snapshot: Option<SnapshotRef>,
}

impl StoredBlock {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.chainwork.to_le_bytes());
        out.extend_from_slice(&(self.header_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.header_bytes);
        out.extend_from_slice(&(self.body_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.body_bytes);
        out.extend_from_slice(&(self.txids.len() as u32).to_le_bytes());
        for txid in &self.txids {
            out.extend_from_slice(txid);
        }
        out.extend_from_slice(&(self.subtree_roots.len() as u32).to_le_bytes());
        for sr in &self.subtree_roots {
            sr.encode(&mut out);
        }
        match &self.snapshot {
            Some(s) => {
                out.push(1);
                out.extend_from_slice(&(s.file_name.len() as u16).to_le_bytes());
                out.extend_from_slice(s.file_name.as_bytes());
                out.extend_from_slice(&s.checksum);
            }
            None => out.push(0),
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut p = 0usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8], StorageError> {
            // `checked_add` prevents usize wraparound on 32-bit (`wasm32`) targets from a
            // corrupted huge length field (`#540`).
            let end = p
                .checked_add(n)
                .ok_or_else(|| StorageError::Corrupt("block record length overflow".into()))?;
            if end > bytes.len() {
                return Err(StorageError::Corrupt("truncated block record".into()));
            }
            let s = &bytes[*p..end];
            *p = end;
            Ok(s)
        };
        let height = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let hash: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
        let epoch = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
        let timestamp = u64::from_le_bytes(take(&mut p, 8)?.try_into().unwrap());
        let chainwork = u128::from_le_bytes(take(&mut p, 16)?.try_into().unwrap());
        let header_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let header_bytes = take(&mut p, header_len)?.to_vec();
        let body_len = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        let body_bytes = take(&mut p, body_len)?.to_vec();
        let tx_count = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        // Bound the count by the remaining bytes BEFORE `with_capacity` (a corrupted
        // `tx_count = u32::MAX` must not trigger a multi-GiB allocation abort).
        let remaining = bytes.len() - p;
        if tx_count > remaining / 32 {
            return Err(StorageError::Corrupt(
                "tx_count exceeds block record".into(),
            ));
        }
        let mut txids = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            txids.push(take(&mut p, 32)?.try_into().unwrap());
        }
        let sub_count = u32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap()) as usize;
        // Every SubtreeRootRecord is exactly 85 bytes; bound the pre-allocation too.
        if sub_count > (bytes.len() - p) / 85 {
            return Err(StorageError::Corrupt(
                "subtree count exceeds block record".into(),
            ));
        }
        let mut subtree_roots = Vec::with_capacity(sub_count);
        for _ in 0..sub_count {
            let rest = &bytes[p..];
            let (sr, used) = SubtreeRootRecord::decode(rest)?;
            p += used;
            subtree_roots.push(sr);
        }
        let flag = take(&mut p, 1)?[0];
        let snapshot = if flag == 1 {
            let name_len = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap()) as usize;
            let name_bytes = take(&mut p, name_len)?;
            let file_name = String::from_utf8(name_bytes.to_vec())
                .map_err(|_| StorageError::Corrupt("non-utf8 snapshot filename".into()))?;
            let checksum: [u8; 32] = take(&mut p, 32)?.try_into().unwrap();
            Some(SnapshotRef {
                file_name,
                checksum,
            })
        } else if flag == 0 {
            None
        } else {
            return Err(StorageError::Corrupt("bad snapshot flag".into()));
        };
        if p != bytes.len() {
            return Err(StorageError::Corrupt("trailing block record bytes".into()));
        }
        Ok(StoredBlock {
            height,
            hash,
            epoch,
            timestamp,
            chainwork,
            header_bytes,
            body_bytes,
            txids,
            subtree_roots,
            snapshot,
        })
    }
}

/// Finalized checkpoint persisted in the WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedRecord {
    pub epoch: u32,
    pub height: u64,
    pub hash: [u8; 32],
    pub certificate_digest: [u8; 32],
}

/// Snapshot metadata retained in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub height: u64,
    pub hash: [u8; 32],
    pub file_name: String,
    pub checksum: [u8; 32],
}

/// Summary of an atomic rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackSummary {
    pub target_height: u64,
    pub removed_heights: Vec<u64>,
    pub freed_txids: usize,
    pub removed_subtree_roots: usize,
    pub removed_snapshots: usize,
    pub new_tip_height: Option<u64>,
}

/// Crash-safe storage handle.
pub struct Storage {
    dir: PathBuf,
    snap_dir: PathBuf,
    wal_path: PathBuf,
    wal_file: File,
    blocks: BTreeMap<u64, StoredBlock>,
    height_by_hash: HashMap<[u8; 32], u64>,
    tx_index: HashMap<[u8; 32], u64>,
    subtree_index: BTreeMap<(u8, u32), SubtreeRootRecord>,
    snapshot_index: BTreeMap<u64, SnapshotMeta>,
    finalized: Option<FinalizedRecord>,
    repaired_tail: bool,
}

/// Parse and CRC-validate one complete WAL frame starting at `pos`.
fn wal_frame_at(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 5 > data.len() {
        return None;
    }
    let len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
    let kind = data[pos + 4];
    if !matches!(kind, KIND_BLOCK | KIND_SUBTREE | KIND_FINALIZED | KIND_ROLLBACK) {
        return None;
    }
    let payload_start = pos + 5;
    let payload_end = payload_start.checked_add(len)?;
    let record_end = payload_end.checked_add(4)?;
    if record_end > data.len() {
        return None;
    }
    let expected_crc =
        u32::from_le_bytes(data[payload_end..payload_end + 4].try_into().unwrap());
    let mut crc_input = Vec::with_capacity(1 + len);
    crc_input.push(kind);
    crc_input.extend_from_slice(&data[payload_start..payload_end]);
    if crc32(&crc_input) != expected_crc {
        return None;
    }
    Some(record_end)
}

/// True if `pos..data.len()` is a non-empty chain of valid WAL frames reaching EOF.
fn wal_chain_valid_to_eof(data: &[u8], mut pos: usize) -> bool {
    if pos >= data.len() {
        return false;
    }
    while pos < data.len() {
        let Some(next) = wal_frame_at(data, pos) else {
            return false;
        };
        if next <= pos {
            return false;
        }
        pos = next;
    }
    true
}

/// True if a valid WAL frame exists anywhere after `from` (used to detect mid-log
/// corruption when the corrupted frame's own length field is untrustworthy).
fn wal_valid_frame_exists_after(data: &[u8], from: usize) -> bool {
    let mut pos = from;
    while pos + 5 <= data.len() {
        if let Some(next) = wal_frame_at(data, pos) {
            // A valid frame whose chain reaches EOF is strong evidence of mid-log corruption.
            if next == data.len() || wal_chain_valid_to_eof(data, next) {
                return true;
            }
        }
        pos += 1;
    }
    false
}

impl Storage {
    /// Open or create storage in `dir`.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let dir = dir.as_ref().to_path_buf();
        let snap_dir = dir.join("snapshots");
        fs::create_dir_all(&snap_dir).map_err(io_err)?;
        let wal_path = dir.join("blocks.wal");
        let is_new = !wal_path.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&wal_path)
            .map_err(io_err)?;
        if is_new || file.metadata().map_err(io_err)?.len() == 0 {
            file.write_all(WAL_MAGIC).map_err(io_err)?;
            file.sync_all().map_err(io_err)?;
        }
        let mut storage = Storage {
            dir,
            snap_dir,
            wal_path,
            wal_file: file,
            blocks: BTreeMap::new(),
            height_by_hash: HashMap::new(),
            tx_index: HashMap::new(),
            subtree_index: BTreeMap::new(),
            snapshot_index: BTreeMap::new(),
            finalized: None,
            repaired_tail: false,
        };
        storage.replay_wal()?;
        storage.cleanup_orphan_snapshots()?;
        Ok(storage)
    }

    /// True if recovery ignored a torn/corrupt WAL tail (crash safety).
    pub fn repaired_tail(&self) -> bool {
        self.repaired_tail
    }

    fn replay_wal(&mut self) -> Result<(), StorageError> {
        self.wal_file.seek(SeekFrom::Start(0)).map_err(io_err)?;
        let mut data = Vec::new();
        self.wal_file.read_to_end(&mut data).map_err(io_err)?;
        if data.len() < WAL_MAGIC.len() || &data[..WAL_MAGIC.len()] != WAL_MAGIC {
            return Err(StorageError::Corrupt("bad WAL magic".into()));
        }
        let mut pos = WAL_MAGIC.len();
        let mut torn = false;
        while pos < data.len() {
            // Truncated frame header at EOF: torn tail.
            if pos + 5 > data.len() {
                torn = true;
                break;
            }
            let len = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let kind = data[pos + 4];
            let payload_start = pos + 5;
            let payload_end = payload_start.checked_add(len);
            let record_end = payload_end.and_then(|e| e.checked_add(4));
            let (Some(payload_end), Some(record_end)) = (payload_end, record_end) else {
                torn = true;
                break;
            };
            if record_end > data.len() {
                // Incomplete final record (declared length runs past EOF): torn tail.
                torn = true;
                break;
            }
            let payload = &data[payload_start..payload_end];
            let expected_crc =
                u32::from_le_bytes(data[payload_end..payload_end + 4].try_into().unwrap());
            let mut crc_input = Vec::with_capacity(1 + payload.len());
            crc_input.push(kind);
            crc_input.extend_from_slice(payload);
            if crc32(&crc_input) != expected_crc {
                // Distinguish a torn final record from mid-log corruption (ST-1 / ST-3):
                // if any valid record chain exists after this boundary, fail closed instead
                // of silently dropping subsequent committed records.
                if wal_chain_valid_to_eof(&data, record_end)
                    || wal_valid_frame_exists_after(&data, payload_start)
                {
                    return Err(StorageError::Corrupt(format!(
                        "mid-log WAL corruption at offset {pos}"
                    )));
                }
                torn = true;
                break;
            }
            self.apply_record(kind, payload)?;
            pos = record_end;
        }
        if torn || pos < data.len() {
            self.repaired_tail = true;
            // ST-1: physically truncate the torn/corrupt tail so records appended after
            // recovery are not written behind unreachable garbage (which would hide them on
            // the next restart). `set_len` + fsync keeps the file a single valid frame chain.
            self.wal_file
                .set_len(pos as u64)
                .map_err(io_err)?;
            self.wal_file.sync_data().map_err(io_err)?;
        }
        // Position the writer at the end of the last valid record.
        self.wal_file
            .seek(SeekFrom::Start(pos as u64))
            .map_err(io_err)?;
        Ok(())
    }

    fn apply_record(&mut self, kind: u8, payload: &[u8]) -> Result<(), StorageError> {
        match kind {
            KIND_BLOCK => {
                let block = StoredBlock::decode(payload)?;
                self.insert_block_in_memory(block, false)?;
            }
            KIND_SUBTREE => {
                let (sr, _) = SubtreeRootRecord::decode(payload)?;
                self.subtree_index
                    .insert((sr.pool_id, sr.subtree_index), sr);
            }
            KIND_FINALIZED => {
                if payload.len() != 4 + 8 + 32 + 32 {
                    return Err(StorageError::Corrupt("finalized record length".into()));
                }
                let epoch = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                let height = u64::from_le_bytes(payload[4..12].try_into().unwrap());
                let hash: [u8; 32] = payload[12..44].try_into().unwrap();
                let certificate_digest: [u8; 32] = payload[44..76].try_into().unwrap();
                self.finalized = Some(FinalizedRecord {
                    epoch,
                    height,
                    hash,
                    certificate_digest,
                });
            }
            KIND_ROLLBACK => {
                if payload.len() != 8 {
                    return Err(StorageError::Corrupt("rollback record length".into()));
                }
                let target = u64::from_le_bytes(payload.try_into().unwrap());
                self.rollback_in_memory(target, false)?;
            }
            _ => {
                // Unknown record kind: treat as corrupt (fail closed).
                return Err(StorageError::Corrupt(format!("unknown WAL kind {kind}")));
            }
        }
        Ok(())
    }

    fn insert_block_in_memory(
        &mut self,
        block: StoredBlock,
        check_contiguous: bool,
    ) -> Result<(), StorageError> {
        if let Some(tip) = self.blocks.keys().next_back().copied() {
            if block.height <= tip {
                return Err(StorageError::DuplicateBlock {
                    height: block.height,
                });
            }
            if check_contiguous && block.height != tip + 1 {
                return Err(StorageError::NonContiguousBlock {
                    height: block.height,
                    tip: Some(tip),
                });
            }
        } else if check_contiguous && block.height != 0 {
            return Err(StorageError::NonContiguousBlock {
                height: block.height,
                tip: None,
            });
        }
        let height = block.height;
        self.height_by_hash.insert(block.hash, height);
        for txid in &block.txids {
            // Confirmation index by txid only.
            self.tx_index.insert(*txid, height);
        }
        for sr in &block.subtree_roots {
            self.subtree_index
                .insert((sr.pool_id, sr.subtree_index), sr.clone());
        }
        if let Some(sr) = &block.snapshot {
            self.snapshot_index.insert(
                height,
                SnapshotMeta {
                    height,
                    hash: block.hash,
                    file_name: sr.file_name.clone(),
                    checksum: sr.checksum,
                },
            );
        }
        self.blocks.insert(height, block);
        Ok(())
    }

    fn rollback_in_memory(
        &mut self,
        target_height: u64,
        enforce_finality: bool,
    ) -> Result<RollbackSummary, StorageError> {
        if let Some(fin) = &self.finalized {
            if target_height < fin.height {
                return Err(StorageError::FinalizedReorg {
                    finalized_height: fin.height,
                    target_height,
                });
            }
            if target_height == fin.height {
                if let Some(b) = self.blocks.get(&target_height) {
                    if b.hash != fin.hash {
                        return Err(StorageError::FinalizedHashMismatch);
                    }
                }
            }
        }
        let mut removed_heights = Vec::new();
        let heights_to_remove: Vec<u64> = self
            .blocks
            .range((target_height.saturating_add(1))..)
            .map(|(h, _)| *h)
            .collect();
        let mut freed_txids = 0usize;
        let mut removed_subtree_roots = 0usize;
        for h in heights_to_remove {
            if let Some(block) = self.blocks.remove(&h) {
                self.height_by_hash.remove(&block.hash);
                for txid in &block.txids {
                    if let Some(idx_h) = self.tx_index.get(txid).copied() {
                        if idx_h > target_height {
                            self.tx_index.remove(txid);
                            freed_txids += 1;
                        }
                    }
                }
                for sr in &block.subtree_roots {
                    self.subtree_index.remove(&(sr.pool_id, sr.subtree_index));
                    removed_subtree_roots += 1;
                }
                removed_heights.push(h);
            }
        }
        let snap_keys: Vec<u64> = self
            .snapshot_index
            .range((target_height.saturating_add(1))..)
            .map(|(h, _)| *h)
            .collect();
        let mut removed_snapshots = 0usize;
        for h in snap_keys {
            if let Some(meta) = self.snapshot_index.remove(&h) {
                if enforce_finality {
                    let _ = fs::remove_file(self.snap_dir.join(&meta.file_name));
                }
                removed_snapshots += 1;
            }
        }
        if enforce_finality {
            // Remove orphan snapshot files above target.
            if let Ok(rd) = fs::read_dir(&self.snap_dir) {
                for entry in rd.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        let known = self.snapshot_index.values().any(|m| m.file_name == name);
                        if !known {
                            if let Some(h) = parse_snapshot_height(name) {
                                if h > target_height {
                                    let _ = fs::remove_file(entry.path());
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(RollbackSummary {
            target_height,
            removed_heights,
            freed_txids,
            removed_subtree_roots,
            removed_snapshots,
            new_tip_height: self.blocks.keys().next_back().copied(),
        })
    }

    fn cleanup_orphan_snapshots(&self) -> Result<(), StorageError> {
        let known: HashSet<&str> = self
            .snapshot_index
            .values()
            .map(|m| m.file_name.as_str())
            .collect();
        if let Ok(rd) = fs::read_dir(&self.snap_dir) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if !known.contains(name) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    fn append_record(&mut self, kind: u8, payload: &[u8]) -> Result<(), StorageError> {
        let mut crc_input = Vec::with_capacity(1 + payload.len());
        crc_input.push(kind);
        crc_input.extend_from_slice(payload);
        let crc = crc32(&crc_input);
        self.wal_file.seek(SeekFrom::End(0)).map_err(io_err)?;
        self.wal_file
            .write_all(&(payload.len() as u32).to_le_bytes())
            .map_err(io_err)?;
        self.wal_file.write_all(&[kind]).map_err(io_err)?;
        self.wal_file.write_all(payload).map_err(io_err)?;
        self.wal_file
            .write_all(&crc.to_le_bytes())
            .map_err(io_err)?;
        self.wal_file.sync_data().map_err(io_err)?;
        Ok(())
    }

    /// Commit a block (optionally with a state snapshot). The snapshot file is written
    /// atomically (temp → fsync → rename) first; a single WAL record then binds the block
    /// and snapshot reference/checksum.
    pub fn commit_block(
        &mut self,
        mut block: StoredBlock,
        snapshot: Option<SnapshotPayload>,
    ) -> Result<(), StorageError> {
        if let Some(tip) = self.blocks.keys().next_back().copied() {
            if block.height != tip + 1 {
                return Err(StorageError::NonContiguousBlock {
                    height: block.height,
                    tip: Some(tip),
                });
            }
        } else if block.height != 0 {
            return Err(StorageError::NonContiguousBlock {
                height: block.height,
                tip: None,
            });
        }
        if let Some(snap) = snapshot {
            if snap.height != block.height || snap.hash != block.hash {
                return Err(StorageError::SnapshotMismatch(
                    "snapshot height/hash != block".into(),
                ));
            }
            let (file_name, checksum) = self.write_snapshot_file(&snap)?;
            block.snapshot = Some(SnapshotRef {
                file_name,
                checksum,
            });
        }
        let payload = block.encode();
        self.append_record(KIND_BLOCK, &payload)?;
        self.insert_block_in_memory(block, true)
    }

    fn write_snapshot_file(
        &self,
        snap: &SnapshotPayload,
    ) -> Result<(String, [u8; 32]), StorageError> {
        let bytes = snap.encode();
        let checksum = *blake3::hash(&bytes).as_bytes();
        let file_name = format!(
            "snap-{:020}-{}.lecstate",
            snap.height,
            hex::encode(&snap.hash[..8])
        );
        let final_path = self.snap_dir.join(&file_name);
        let tmp_path = self.snap_dir.join(format!("{file_name}.tmp"));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(io_err)?;
            f.write_all(&bytes).map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
        }
        fs::rename(&tmp_path, &final_path).map_err(io_err)?;
        // Best-effort directory sync (ignored on platforms where opening a dir fails).
        if let Ok(d) = File::open(&self.snap_dir) {
            let _ = d.sync_all();
        }
        Ok((file_name, checksum))
    }

    /// Mark a checkpoint finalized. Persisted in the WAL.
    pub fn set_finalized(&mut self, rec: FinalizedRecord) -> Result<(), StorageError> {
        if let Some(prev) = &self.finalized {
            if rec.height < prev.height {
                return Err(StorageError::FinalizedReorg {
                    finalized_height: prev.height,
                    target_height: rec.height,
                });
            }
        }
        let mut payload = Vec::with_capacity(76);
        payload.extend_from_slice(&rec.epoch.to_le_bytes());
        payload.extend_from_slice(&rec.height.to_le_bytes());
        payload.extend_from_slice(&rec.hash);
        payload.extend_from_slice(&rec.certificate_digest);
        self.append_record(KIND_FINALIZED, &payload)?;
        self.finalized = Some(rec);
        Ok(())
    }

    /// Append a standalone subtree root index record.
    pub fn put_subtree_root(&mut self, sr: SubtreeRootRecord) -> Result<(), StorageError> {
        let mut payload = Vec::with_capacity(85);
        sr.encode(&mut payload);
        self.append_record(KIND_SUBTREE, &payload)?;
        self.subtree_index
            .insert((sr.pool_id, sr.subtree_index), sr);
        Ok(())
    }

    /// Atomic rollback to `target_height` (inclusive). Rejects targets below the finalized
    /// height (and a target at finalized height whose block hash mismatches finality).
    pub fn rollback_to(&mut self, target_height: u64) -> Result<RollbackSummary, StorageError> {
        // Validate before touching disk.
        if let Some(fin) = &self.finalized {
            if target_height < fin.height {
                return Err(StorageError::FinalizedReorg {
                    finalized_height: fin.height,
                    target_height,
                });
            }
            if target_height == fin.height {
                if let Some(b) = self.blocks.get(&target_height) {
                    if b.hash != fin.hash {
                        return Err(StorageError::FinalizedHashMismatch);
                    }
                }
            }
        }
        let current_tip = self.blocks.keys().next_back().copied().unwrap_or(0);
        if target_height >= current_tip {
            return Ok(RollbackSummary {
                target_height,
                removed_heights: Vec::new(),
                freed_txids: 0,
                removed_subtree_roots: 0,
                removed_snapshots: 0,
                new_tip_height: Some(current_tip),
            });
        }
        self.append_record(KIND_ROLLBACK, &target_height.to_le_bytes())?;
        self.rollback_in_memory(target_height, true)
    }

    /// Load a snapshot at exact height.
    pub fn load_snapshot(&self, height: u64) -> Result<Option<SnapshotPayload>, StorageError> {
        let Some(meta) = self.snapshot_index.get(&height) else {
            return Ok(None);
        };
        let path = self.snap_dir.join(&meta.file_name);
        let bytes = fs::read(&path).map_err(|e| {
            StorageError::SnapshotMismatch(format!("cannot read {}: {e}", meta.file_name))
        })?;
        if *blake3::hash(&bytes).as_bytes() != meta.checksum {
            return Err(StorageError::SnapshotMismatch("blake3 checksum".into()));
        }
        let snap = SnapshotPayload::decode(&bytes)?;
        if snap.height != meta.height || snap.hash != meta.hash {
            return Err(StorageError::SnapshotMismatch("metadata mismatch".into()));
        }
        Ok(Some(snap))
    }

    /// Load the newest snapshot with height <= `max_height`.
    pub fn latest_snapshot_at_or_below(
        &self,
        max_height: u64,
    ) -> Result<Option<SnapshotPayload>, StorageError> {
        let h = self
            .snapshot_index
            .range(..=max_height)
            .next_back()
            .map(|(h, _)| *h);
        match h {
            Some(h) => self.load_snapshot(h),
            None => Ok(None),
        }
    }

    /// Block by height.
    pub fn block_by_height(&self, height: u64) -> Option<&StoredBlock> {
        self.blocks.get(&height)
    }

    /// Block by hash.
    pub fn block_by_hash(&self, hash: &[u8; 32]) -> Option<&StoredBlock> {
        self.height_by_hash
            .get(hash)
            .and_then(|h| self.blocks.get(h))
    }

    /// Blocks in inclusive height range.
    pub fn block_range(&self, from: u64, to: u64) -> Vec<StoredBlock> {
        self.blocks
            .range(from..=to)
            .map(|(_, b)| b.clone())
            .collect()
    }

    /// Tip height (highest committed block).
    pub fn tip_height(&self) -> Option<u64> {
        self.blocks.keys().next_back().copied()
    }

    /// Tip block.
    pub fn tip_block(&self) -> Option<&StoredBlock> {
        self.blocks.values().next_back()
    }

    /// Confirmation index lookup by txid (never wtxid).
    pub fn tx_height(&self, txid: &[u8; 32]) -> Option<u64> {
        self.tx_index.get(txid).copied()
    }

    /// True if txid is indexed.
    pub fn has_txid(&self, txid: &[u8; 32]) -> bool {
        self.tx_index.contains_key(txid)
    }

    /// Subtree roots paged by index.
    pub fn subtree_roots(&self, start: u32, max: u16) -> Vec<SubtreeRootRecord> {
        self.subtree_index
            .values()
            .filter(|s| s.subtree_index >= start)
            .take(max as usize)
            .cloned()
            .collect()
    }

    /// Finalized checkpoint.
    pub fn finalized(&self) -> Option<&FinalizedRecord> {
        self.finalized.as_ref()
    }

    /// Finalized height (0 when no finalized record exists).
    pub fn finalized_height(&self) -> u64 {
        self.finalized.as_ref().map(|f| f.height).unwrap_or(0)
    }

    /// Number of stored blocks.
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// Directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// WAL path.
    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    /// Verify internal index consistency (used by `status`/`doctor`).
    pub fn verify_integrity(&self) -> Result<(), StorageError> {
        for (h, b) in &self.blocks {
            if b.height != *h {
                return Err(StorageError::Corrupt("block map key mismatch".into()));
            }
            if self.height_by_hash.get(&b.hash) != Some(h) {
                return Err(StorageError::Corrupt("height_by_hash mismatch".into()));
            }
            for txid in &b.txids {
                if self.tx_index.get(txid) != Some(h) {
                    return Err(StorageError::Corrupt("tx_index mismatch".into()));
                }
            }
        }
        if let Some(fin) = &self.finalized {
            if let Some(b) = self.blocks.get(&fin.height) {
                if b.hash != fin.hash {
                    return Err(StorageError::Corrupt("finalized hash mismatch".into()));
                }
            }
        }
        Ok(())
    }
}

fn parse_snapshot_height(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("snap-")?;
    let mut parts = rest.split('-');
    parts.next()?.parse::<u64>().ok()
}

/// Domain helper kept public for node txindex/audit contexts.
pub fn tx_index_domain() -> [u8; 32] {
    hash::domain_key("LEC-v1-tx-index")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_block() -> StoredBlock {
        StoredBlock {
            height: 7,
            hash: [0xAB; 32],
            epoch: 0,
            timestamp: 1_800_000_000,
            chainwork: 12345,
            header_bytes: vec![1, 2, 3, 4],
            body_bytes: vec![5, 6, 7],
            txids: vec![[0x11; 32], [0x22; 32]],
            subtree_roots: vec![SubtreeRootRecord {
                pool_id: 1,
                subtree_index: 0,
                root: [0x99; 32],
                completing_height: 3,
                completing_hash: [0x03; 32],
                leaf_count: 65_536,
            }],
            snapshot: Some(SnapshotRef {
                file_name: "snap-7.bin".into(),
                checksum: [0x77; 32],
            }),
        }
    }

    #[test]
    fn stored_block_decode_roundtrip_and_checked_lengths() {
        let b = sample_block();
        let enc = b.encode();
        let dec = StoredBlock::decode(&enc).unwrap();
        assert_eq!(dec, b);

        // Trailing byte rejected.
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(StoredBlock::decode(&trailing).is_err());

        // Corrupted header_len = u32::MAX: must fail with Err, never panic/overflow.
        // Offsets: height 8 + hash 32 + epoch 4 + timestamp 8 + chainwork 16 = 68.
        let mut huge_header = enc.clone();
        huge_header[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = StoredBlock::decode(&huge_header).unwrap_err();
        assert!(matches!(err, StorageError::Corrupt(_)));

        // Corrupted tx_count = u32::MAX: fails before allocating a huge Vec.
        // offset 68: header_len(4) + header(4) + body_len(4) + body(3) = 15 → 83.
        let mut huge_tx = enc.clone();
        huge_tx[83..87].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = StoredBlock::decode(&huge_tx).unwrap_err();
        assert!(matches!(err, StorageError::Corrupt(_)));

        // Corrupted sub_count = u32::MAX: bounded before allocation.
        let sub_off = 83 + 4 + 2 * 32; // tx_count(4) + 2 txids
        let mut huge_sub = enc.clone();
        huge_sub[sub_off..sub_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = StoredBlock::decode(&huge_sub).unwrap_err();
        assert!(matches!(err, StorageError::Corrupt(_)));

        // Truncated at every prefix must fail cleanly (never panic).
        for cut in 0..enc.len() {
            assert!(StoredBlock::decode(&enc[..cut]).is_err(), "cut={cut}");
        }
    }

    #[test]
    fn snapshot_payload_decode_checked_lengths() {
        let snap = SnapshotPayload {
            height: 1,
            hash: [1; 32],
            state_blob: vec![2; 10],
            finality_blob: vec![3; 4],
        };
        let enc = snap.encode();
        let dec = SnapshotPayload::decode(&enc).unwrap();
        assert_eq!(dec, snap);
        // Huge state length with short buffer → Err (checked_add, no overflow).
        let mut bad = enc.clone();
        bad[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(SnapshotPayload::decode(&bad).is_err());
        // Huge finality length → checked_add overflow guard.
        let mut bad = enc.clone();
        let fin_len_off = 52 + 10;
        bad[fin_len_off..fin_len_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(SnapshotPayload::decode(&bad).is_err());
        for cut in 0..enc.len() {
            assert!(SnapshotPayload::decode(&enc[..cut]).is_err(), "cut={cut}");
        }
    }
}
