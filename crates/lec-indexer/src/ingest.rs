//! Indexer ingest + `Fetch == State` parity gate (`E-0801` on any byte mismatch).

use crate::error::IndexError;
use crate::model::{BlockRecord, FinalityState, Provenance};
use crate::source::BlockSource;
use crate::store::IndexStore;
use lec_node::node::IndexBlockData;
use lec_pow::header::BlockHeader;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReport {
    pub blocks_ingested: usize,
    pub tip_height: u64,
    pub subtree_roots_indexed: usize,
    pub nullifiers_indexed: usize,
    pub source_rpc_calls: u64,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParityReport {
    pub heights_compared: usize,
    pub fetch_rpc_calls: u64,
    pub state_rpc_calls: u64,
}

/// Validate consensus header/PoW/linkage over fetched index data and build a record.
pub fn validate_block_data(
    data: IndexBlockData,
    parent: Option<&BlockHeader>,
    provenance: Provenance,
) -> Result<BlockRecord, IndexError> {
    let height = data.height;
    let header =
        BlockHeader::from_bytes(&data.header_bytes).map_err(|e| IndexError::InvalidBlock {
            height,
            reason: format!("header decode: {e}"),
        })?;
    if header.height != height || header.epoch != data.epoch || header.timestamp != data.timestamp {
        return Err(IndexError::InvalidBlock {
            height,
            reason: "header height/epoch/timestamp mismatch with index data".into(),
        });
    }
    if header.hash() != data.hash {
        return Err(IndexError::InvalidBlock {
            height,
            reason: "header hash != index hash".into(),
        });
    }
    if header.prev_hash != data.prev_hash
        || header.tx_commitment != data.tx_commitment
        || header.note_root != data.note_root
        || header.nullifier_root != data.nullifier_root
        || header.turnstile_root != data.turnstile_root
        || header.value_pools_root != data.value_pools_root
        || header.validator_set_root != data.validator_set_root
        || header.subtree_roots_digest != data.subtree_roots_digest
        || header.finalized_epoch != data.finalized_epoch
        || header.finalized_hash != data.finalized_hash
    {
        return Err(IndexError::InvalidBlock {
            height,
            reason: "header commitments != index data".into(),
        });
    }
    if let Some(p) = parent {
        header
            .validate_link(p)
            .map_err(|e| IndexError::InvalidBlock {
                height,
                reason: format!("header link: {e}"),
            })?;
    } else if height == 0 {
        if header.prev_hash != [0u8; 32] {
            return Err(IndexError::InvalidBlock {
                height,
                reason: "genesis prev_hash not zero".into(),
            });
        }
    } else {
        return Err(IndexError::InvalidBlock {
            height,
            reason: "non-genesis block without parent".into(),
        });
    }
    // Genesis has no PoW solution in Phase B; all height > 0 validate real Equihash PoW.
    if height > 0 {
        header
            .validate_pow(&header.target)
            .map_err(|e| IndexError::InvalidBlock {
                height,
                reason: format!("PoW: {e}"),
            })?;
    }
    let mut rec = BlockRecord::from_index_data(data, provenance)?;
    if let Some(fr) = &rec.finalized_record {
        if fr.height > 0
            && rec.height <= fr.height
            && (rec.height < fr.height || rec.hash == fr.hash)
        {
            rec.finality_state = FinalityState::FinalizedQc;
        }
    }
    Ok(rec)
}

#[derive(Clone, Debug, Default)]
pub struct Indexer {
    pub store: IndexStore,
}

impl Indexer {
    pub fn new() -> Self {
        Indexer {
            store: IndexStore::new(),
        }
    }

    /// Sync from genesis (or incrementally if the local tip still matches the source).
    pub fn sync_from(&mut self, source: &dyn BlockSource) -> Result<SyncReport, IndexError> {
        let tip = source.tip_height()?;
        let mut rebuild = self.store.block_count() == 0;
        if !rebuild {
            let local_tip = self.store.tip().unwrap().height;
            if tip < local_tip {
                rebuild = true;
            } else {
                let src_tip = source.fetch_block(local_tip)?;
                if src_tip.hash != self.store.tip().unwrap().hash {
                    rebuild = true;
                }
            }
        }
        if rebuild {
            self.store.clear();
        }
        let start = self.store.block_count() as u64;
        let mut prev_header = if start > 0 {
            Some(
                BlockHeader::from_bytes(&self.store.tip().unwrap().header_bytes).map_err(|e| {
                    IndexError::InvalidBlock {
                        height: start - 1,
                        reason: e.to_string(),
                    }
                })?,
            )
        } else {
            None
        };
        let mut ingested = 0usize;
        let mut last_finalized = None;
        for h in start..=tip {
            let data = source.fetch_block(h)?;
            let rec = validate_block_data(data, prev_header.as_ref(), source.provenance())?;
            prev_header = Some(BlockHeader::from_bytes(&rec.header_bytes).map_err(|e| {
                IndexError::InvalidBlock {
                    height: h,
                    reason: e.to_string(),
                }
            })?);
            last_finalized = rec.finalized_record.clone();
            self.store.push_block(rec)?;
            ingested += 1;
        }
        if let Some(fr) = last_finalized {
            self.store.apply_finalized(Some(&fr));
        }
        Ok(SyncReport {
            blocks_ingested: ingested,
            tip_height: tip,
            subtree_roots_indexed: self.store.subtree_count(),
            nullifiers_indexed: self.store.nullifier_count(),
            source_rpc_calls: source.rpc_calls(),
            provenance: source.provenance(),
        })
    }

    pub fn sync_strict(&mut self, source: &dyn BlockSource) -> Result<SyncReport, IndexError> {
        self.store.clear();
        self.sync_from(source)
    }
}

/// Compare two independent sources byte-for-byte across `[from, to]`. Any difference
/// yields `E-0801` and aborts ingestion.
pub fn parity_check(
    fetch: &dyn BlockSource,
    state: &dyn BlockSource,
    from: u64,
    to: u64,
) -> Result<ParityReport, IndexError> {
    let mut compared = 0usize;
    let mut fetch_parent: Option<BlockHeader> = if from > 0 {
        let d = fetch.fetch_block(from - 1)?;
        Some(
            BlockHeader::from_bytes(&d.header_bytes).map_err(|_| IndexError::ParityMismatch {
                height: from - 1,
                field: "header_bytes",
            })?,
        )
    } else {
        None
    };
    let mut state_parent: Option<BlockHeader> = fetch_parent.clone();
    for h in from..=to {
        let fd = fetch.fetch_block(h)?;
        let sd = state.fetch_block(h)?;
        let fr =
            validate_block_data(fd, fetch_parent.as_ref(), Provenance::Fetch).map_err(|_| {
                IndexError::ParityMismatch {
                    height: h,
                    field: "fetch_validation",
                }
            })?;
        let sr =
            validate_block_data(sd, state_parent.as_ref(), Provenance::State).map_err(|_| {
                IndexError::ParityMismatch {
                    height: h,
                    field: "state_validation",
                }
            })?;
        compare_records(&fr, &sr, h)?;
        fetch_parent = Some(BlockHeader::from_bytes(&fr.header_bytes).map_err(|_| {
            IndexError::ParityMismatch {
                height: h,
                field: "header_bytes",
            }
        })?);
        state_parent = Some(BlockHeader::from_bytes(&sr.header_bytes).map_err(|_| {
            IndexError::ParityMismatch {
                height: h,
                field: "header_bytes",
            }
        })?);
        compared += 1;
    }
    Ok(ParityReport {
        heights_compared: compared,
        fetch_rpc_calls: fetch.rpc_calls(),
        state_rpc_calls: state.rpc_calls(),
    })
}

fn compare_records(a: &BlockRecord, b: &BlockRecord, height: u64) -> Result<(), IndexError> {
    let checks: [(&'static str, bool); 17] = [
        ("header_bytes", a.header_bytes == b.header_bytes),
        ("hash", a.hash == b.hash),
        ("prev_hash", a.prev_hash == b.prev_hash),
        ("timestamp", a.timestamp == b.timestamp),
        ("epoch", a.epoch == b.epoch),
        ("note_root", a.note_root == b.note_root),
        ("nullifier_root", a.nullifier_root == b.nullifier_root),
        ("turnstile_root", a.turnstile_root == b.turnstile_root),
        ("value_pools_root", a.value_pools_root == b.value_pools_root),
        (
            "validator_set_root",
            a.validator_set_root == b.validator_set_root,
        ),
        (
            "subtree_roots_digest",
            a.subtree_roots_digest == b.subtree_roots_digest,
        ),
        ("subtree_roots", a.subtree_roots == b.subtree_roots),
        (
            "turnstile",
            a.turnstile.snapshot_bytes() == b.turnstile.snapshot_bytes(),
        ),
        (
            "fee_schedule",
            a.fee_schedule.snapshot_bytes() == b.fee_schedule.snapshot_bytes(),
        ),
        ("finalized", a.finalized_record == b.finalized_record),
        ("finality_state", a.finality_state == b.finality_state),
        ("compact_block", a.compact.encode() == b.compact.encode()),
    ];
    for (field, ok) in checks {
        if !ok {
            return Err(IndexError::ParityMismatch { height, field });
        }
    }
    if a.parity_bytes() != b.parity_bytes() {
        return Err(IndexError::ParityMismatch {
            height,
            field: "canonical_bytes",
        });
    }
    Ok(())
}
