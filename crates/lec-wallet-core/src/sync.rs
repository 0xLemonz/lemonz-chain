//! Wallet compact-block sync engine, `/v1/compact` + `/v1/subtrees` JSON codecs and the
//! strict privacy allowlist (Blueprint §7.2, §7.5, §7.6).
//!
//! **Strict privacy rule:** the wallet syncs ONLY via `/v1/compact` and `/v1/subtrees`.
//! It never calls `/v1/tx/{txid}`, never puts a view key / address / seed in any URL,
//! and every transport request path is checked by [`assert_wallet_sync_path`].

use crate::balance::{compute_balance, BalanceContext, BalanceView, WalletFinality, WalletNote};
use crate::error::WalletError;
use crate::frontier::{GraftFrontier, GraftReport, SubtreeRootEntry};
use crate::viewtag::{quick_view_tag_match, scan_action, ScanCounters, ViewTagOutcome};
use lec_crypto::encryption::{EncryptedNote, NoteContext};
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::keys::DecryptionMaterial;
use lec_crypto::note::{compute_nf, NotePlaintext};
use lec_json::{parse as json_parse, JsonValue};
use lec_primitives::constants::{Network, ENC_CIPHERTEXT_BYTES, OUT_CIPHERTEXT_BYTES};
use pasta_curves::Fp;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Paths the wallet sync transport is allowed to touch.
pub const ALLOWED_SYNC_PATHS: [&str; 2] = ["/v1/compact", "/v1/subtrees"];

/// Enforce the wallet privacy rule on a request path.
pub fn assert_wallet_sync_path(path: &str) -> Result<(), WalletError> {
    let base = path.split('?').next().unwrap_or(path);
    if !ALLOWED_SYNC_PATHS.contains(&base) {
        return Err(WalletError::Transport(
            "wallet sync may only use /v1/compact and /v1/subtrees (never /v1/tx/{txid})",
        ));
    }
    let lower = path.to_ascii_lowercase();
    for forbidden in [
        "viewkey",
        "view_key",
        "ivk",
        "ovk",
        "spend_key",
        "seed",
        "mnemonic",
        "address=",
        "txid=",
    ] {
        if lower.contains(forbidden) {
            return Err(WalletError::Transport(
                "wallet sync URL must never contain keys, addresses or txids",
            ));
        }
    }
    Ok(())
}

/// A transport closure that is gated by [`assert_wallet_sync_path`] before every call.
pub struct PrivacySyncTransport<F: Fn(&str) -> Result<Vec<u8>, WalletError>> {
    inner: F,
    log: RefCell<Vec<String>>,
}

impl<F: Fn(&str) -> Result<Vec<u8>, WalletError>> PrivacySyncTransport<F> {
    pub fn new(inner: F) -> Self {
        PrivacySyncTransport {
            inner,
            log: RefCell::new(Vec::new()),
        }
    }

    /// Fetch `path` (must pass the allowlist) and return raw JSON bytes.
    pub fn get(&self, path: &str) -> Result<Vec<u8>, WalletError> {
        assert_wallet_sync_path(path)?;
        self.log.borrow_mut().push(path.to_string());
        (self.inner)(path)
    }

    /// Fetch `/v1/compact?start=<start>&count=<count>`.
    pub fn fetch_compact(&self, start: u64, count: u32) -> Result<Vec<u8>, WalletError> {
        let path = format!("/v1/compact?start={start}&count={count}");
        self.get(&path)
    }

    /// Fetch `/v1/subtrees?pool=1&start=<start>&count=<count>`.
    pub fn fetch_subtrees(&self, start: u32, count: u16) -> Result<Vec<u8>, WalletError> {
        let path = format!("/v1/subtrees?pool=1&start={start}&count={count}");
        self.get(&path)
    }

    /// Request log (for privacy tests: every path ever requested).
    pub fn requested_paths(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

// ---------------------------------------------------------------------------------------------
// CompactBlock model
// ---------------------------------------------------------------------------------------------

/// Snapshot pin returned alongside `/v1/compact` and `/v1/subtrees`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub height: u64,
    pub hash: [u8; 32],
    pub tree_size: u64,
    pub checkpoint_epoch: u32,
}

/// One action inside a compact transaction. `enc_ciphertext` may be the full 2,104-byte
/// hybrid ciphertext (Blueprint §7.2) or a shorter indexer prefix (`< 2,104` bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactAction {
    pub cmx: [u8; 32],
    pub nullifier: [u8; 32],
    pub ephemeral_key: [u8; 32],
    pub view_tag: u8,
    pub enc_ciphertext: Vec<u8>,
    pub out_ciphertext: Option<[u8; OUT_CIPHERTEXT_BYTES]>,
    pub rk: Option<[u8; 32]>,
    pub cv: Option<[u8; 32]>,
}

impl CompactAction {
    pub fn has_full_ciphertext(&self) -> bool {
        self.enc_ciphertext.len() == ENC_CIPHERTEXT_BYTES
    }
}

/// One compact transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactTx {
    pub txid: [u8; 32],
    pub wtxid: [u8; 32],
    pub fee_lem: u64,
    pub action_slots: u32,
    pub actions: Vec<CompactAction>,
    pub nullifiers: Vec<[u8; 32]>,
    pub transparent_inputs: u32,
    pub transparent_outputs: u32,
}

/// One compact block with finality state pinned at scan time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBlock {
    pub height: u64,
    pub hash: [u8; 32],
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub note_tree_size: u64,
    pub note_root: [u8; 32],
    pub nullifier_tree_size: u64,
    pub nullifier_root: [u8; 32],
    pub finality: WalletFinality,
    pub txs: Vec<CompactTx>,
}

/// A page of `/v1/compact`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactPage {
    pub snapshot: Option<SnapshotInfo>,
    pub blocks: Vec<CompactBlock>,
}

// ---------------------------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------------------------

fn hex_err<T>() -> Result<T, WalletError> {
    Err(WalletError::Codec("invalid hex in compact response"))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, WalletError> {
    if s.len() % 2 != 0 {
        return hex_err();
    }
    hex::decode(s).map_err(|_| WalletError::Codec("invalid hex in compact response"))
}

fn parse_hex32(s: &str) -> Result<[u8; 32], WalletError> {
    let b = decode_hex(s)?;
    if b.len() != 32 {
        return Err(WalletError::Codec("expected 32-byte hex"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn parse_hex_vec_exact<const N: usize>(s: &str) -> Result<[u8; N], WalletError> {
    let b = decode_hex(s)?;
    if b.len() != N {
        return Err(WalletError::Codec("unexpected hex length"));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&b);
    Ok(out)
}

fn req<'a>(v: &'a JsonValue, key: &str) -> Result<&'a JsonValue, WalletError> {
    v.get(key)
        .ok_or(WalletError::Codec("missing required field in compact JSON"))
}

fn req_str<'a>(v: &'a JsonValue, key: &str) -> Result<&'a str, WalletError> {
    req(v, key)?
        .as_str()
        .ok_or(WalletError::Codec("expected string field in compact JSON"))
}

fn req_u64(v: &JsonValue, key: &str) -> Result<u64, WalletError> {
    req(v, key)?
        .as_u64()
        .ok_or(WalletError::Codec("expected integer field in compact JSON"))
}

fn opt_u64(v: &JsonValue, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

fn opt_array<'a>(v: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    v.get(key).and_then(|x| x.as_array()).unwrap_or(&[])
}

fn parse_snapshot(v: &JsonValue) -> Option<SnapshotInfo> {
    let s = v.get("snapshot")?;
    Some(SnapshotInfo {
        height: opt_u64(s, "height")?,
        hash: s
            .get("hash")
            .and_then(|h| h.as_str())
            .and_then(|h| parse_hex32(h).ok())
            .unwrap_or([0u8; 32]),
        tree_size: opt_u64(s, "tree_size").unwrap_or(0),
        checkpoint_epoch: opt_u64(s, "checkpoint_epoch").unwrap_or(0) as u32,
    })
}

fn parse_action(v: &JsonValue) -> Result<CompactAction, WalletError> {
    let cmx = parse_hex32(req_str(v, "cmx")?)?;
    let nullifier = parse_hex32(req_str(v, "nullifier")?)?;
    let ephemeral_key = parse_hex32(
        v.get("ephemeral_key")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("epk_x25519").and_then(|x| x.as_str()))
            .ok_or(WalletError::Codec("missing ephemeral_key"))?,
    )?;
    let view_tag = match v.get("view_tag") {
        Some(JsonValue::Int(n)) => (*n & 0xff) as u8,
        Some(JsonValue::Str(s)) => decode_hex(s)?.first().copied().unwrap_or(0),
        _ => return Err(WalletError::Codec("missing view_tag")),
    };
    // Prefer the full `enc_ciphertext`, fall back to `enc_ciphertext_prefix`.
    let enc_ciphertext = if let Some(s) = v.get("enc_ciphertext").and_then(|x| x.as_str()) {
        decode_hex(s)?
    } else if let Some(s) = v.get("enc_ciphertext_prefix").and_then(|x| x.as_str()) {
        decode_hex(s)?
    } else {
        return Err(WalletError::Codec("missing enc_ciphertext"));
    };
    let out_ciphertext = match v.get("out_ciphertext").and_then(|x| x.as_str()) {
        Some(s) => Some(parse_hex_vec_exact::<64>(s)?),
        None => None,
    };
    let rk = match v.get("rk").and_then(|x| x.as_str()) {
        Some(s) => Some(parse_hex32(s)?),
        None => None,
    };
    let cv = match v.get("cv").and_then(|x| x.as_str()) {
        Some(s) => Some(parse_hex32(s)?),
        None => None,
    };
    Ok(CompactAction {
        cmx,
        nullifier,
        ephemeral_key,
        view_tag,
        enc_ciphertext,
        out_ciphertext,
        rk,
        cv,
    })
}

fn parse_tx(v: &JsonValue) -> Result<CompactTx, WalletError> {
    let txid = parse_hex32(req_str(v, "txid")?)?;
    let wtxid = match v.get("wtxid").and_then(|x| x.as_str()) {
        Some(s) => parse_hex32(s)?,
        None => [0u8; 32],
    };
    let fee_lem = opt_u64(v, "fee_lem").unwrap_or(0);
    let action_slots = opt_u64(v, "action_slots").unwrap_or(0) as u32;
    let mut actions = Vec::new();
    for a in opt_array(v, "actions") {
        actions.push(parse_action(a)?);
    }
    let mut nullifiers = Vec::new();
    if let Some(arr) = v.get("nullifiers").and_then(|x| x.as_array()) {
        for n in arr {
            if let Some(s) = n.as_str() {
                nullifiers.push(parse_hex32(s)?);
            }
        }
    }
    let (transparent_inputs, transparent_outputs) = match v.get("transparent") {
        Some(t) => (
            opt_u64(t, "vin_count").unwrap_or(0) as u32,
            opt_u64(t, "vout_count").unwrap_or(0) as u32,
        ),
        None => (
            opt_u64(v, "transparent_inputs").unwrap_or(0) as u32,
            opt_u64(v, "transparent_outputs").unwrap_or(0) as u32,
        ),
    };
    Ok(CompactTx {
        txid,
        wtxid,
        fee_lem,
        action_slots,
        actions,
        nullifiers,
        transparent_inputs,
        transparent_outputs,
    })
}

fn parse_block(v: &JsonValue) -> Result<CompactBlock, WalletError> {
    let meta = v.get("metadata").unwrap_or(v);
    let height = req_u64(v, "height")?;
    let hash = parse_hex32(req_str(v, "hash")?)?;
    let prev_hash = parse_hex32(req_str(v, "prev_hash")?)?;
    let timestamp = opt_u64(v, "timestamp").unwrap_or(0);
    let note_tree_size = req_u64(meta, "note_tree_size")?;
    let note_root = parse_hex32(req_str(meta, "note_root")?)?;
    let nullifier_tree_size = opt_u64(meta, "nullifier_tree_size").unwrap_or(0);
    let nullifier_root = meta
        .get("nullifier_root")
        .and_then(|x| x.as_str())
        .and_then(|s| parse_hex32(s).ok())
        .unwrap_or([0u8; 32]);
    let finality = v
        .get("finality_state")
        .and_then(|x| x.as_str())
        .and_then(WalletFinality::parse)
        .unwrap_or(WalletFinality::PowUnfinalized);
    let mut txs = Vec::new();
    for t in opt_array(v, "txs") {
        txs.push(parse_tx(t)?);
    }
    Ok(CompactBlock {
        height,
        hash,
        prev_hash,
        timestamp,
        note_tree_size,
        note_root,
        nullifier_tree_size,
        nullifier_root,
        finality,
        txs,
    })
}

/// Parse a `/v1/compact` JSON response (indexer or full-ciphertext format).
pub fn parse_compact_response(json: &str) -> Result<CompactPage, WalletError> {
    let v =
        json_parse(json).map_err(|_| WalletError::Codec("compact response is not valid JSON"))?;
    let snapshot = parse_snapshot(&v);
    let blocks_val = req(&v, "blocks")?;
    let arr = blocks_val
        .as_array()
        .ok_or(WalletError::Codec("compact.blocks must be an array"))?;
    let mut blocks = Vec::with_capacity(arr.len());
    for b in arr {
        blocks.push(parse_block(b)?);
    }
    Ok(CompactPage { snapshot, blocks })
}

/// Parse a `/v1/subtrees` JSON response.
pub fn parse_subtrees_response(json: &str) -> Result<Vec<SubtreeRootEntry>, WalletError> {
    let v =
        json_parse(json).map_err(|_| WalletError::Codec("subtrees response is not valid JSON"))?;
    let arr = req(&v, "entries")?
        .as_array()
        .ok_or(WalletError::Codec("subtrees.entries must be an array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for e in arr {
        let pool_id = opt_u64(e, "pool_id").unwrap_or(1) as u8;
        let subtree_index = req_u64(e, "subtree_index")? as u32;
        let root = parse_hex32(req_str(e, "root")?)?;
        let completing_height = opt_u64(e, "completing_height").unwrap_or(0);
        let completing_hash = e
            .get("completing_hash")
            .and_then(|x| x.as_str())
            .and_then(|s| parse_hex32(s).ok())
            .unwrap_or([0u8; 32]);
        let leaf_count = opt_u64(e, "leaf_count").unwrap_or(0);
        out.push(SubtreeRootEntry {
            pool_id,
            subtree_index,
            root,
            completing_height,
            completing_hash,
            leaf_count,
        });
    }
    Ok(out)
}

/// Serialize a [`CompactPage`] to the same JSON shape (used by tests and the WASM export).
pub fn compact_page_to_json(page: &CompactPage) -> String {
    let mut blocks = Vec::new();
    for b in &page.blocks {
        let mut txs = Vec::new();
        for t in &b.txs {
            let mut actions = Vec::new();
            for a in &t.actions {
                let mut fields = vec![
                    ("cmx".to_string(), JsonValue::Str(hex::encode(a.cmx))),
                    (
                        "nullifier".to_string(),
                        JsonValue::Str(hex::encode(a.nullifier)),
                    ),
                    (
                        "ephemeral_key".to_string(),
                        JsonValue::Str(hex::encode(a.ephemeral_key)),
                    ),
                    ("view_tag".to_string(), JsonValue::Int(a.view_tag as i128)),
                ];
                if a.has_full_ciphertext() {
                    fields.push((
                        "enc_ciphertext".to_string(),
                        JsonValue::Str(hex::encode(&a.enc_ciphertext)),
                    ));
                } else {
                    fields.push((
                        "enc_ciphertext_prefix".to_string(),
                        JsonValue::Str(hex::encode(&a.enc_ciphertext)),
                    ));
                }
                if let Some(out) = &a.out_ciphertext {
                    fields.push((
                        "out_ciphertext".to_string(),
                        JsonValue::Str(hex::encode(out)),
                    ));
                }
                if let Some(rk) = &a.rk {
                    fields.push(("rk".to_string(), JsonValue::Str(hex::encode(rk))));
                }
                if let Some(cv) = &a.cv {
                    fields.push(("cv".to_string(), JsonValue::Str(hex::encode(cv))));
                }
                actions.push(JsonValue::Object(fields));
            }
            txs.push(JsonValue::Object(vec![
                ("txid".to_string(), JsonValue::Str(hex::encode(t.txid))),
                ("wtxid".to_string(), JsonValue::Str(hex::encode(t.wtxid))),
                ("fee_lem".to_string(), JsonValue::Int(t.fee_lem as i128)),
                (
                    "action_slots".to_string(),
                    JsonValue::Int(t.action_slots as i128),
                ),
                ("actions".to_string(), JsonValue::Array(actions)),
                (
                    "transparent".to_string(),
                    JsonValue::Object(vec![
                        (
                            "vin_count".to_string(),
                            JsonValue::Int(t.transparent_inputs as i128),
                        ),
                        (
                            "vout_count".to_string(),
                            JsonValue::Int(t.transparent_outputs as i128),
                        ),
                    ]),
                ),
            ]));
        }
        blocks.push(JsonValue::Object(vec![
            ("height".to_string(), JsonValue::Int(b.height as i128)),
            ("hash".to_string(), JsonValue::Str(hex::encode(b.hash))),
            (
                "prev_hash".to_string(),
                JsonValue::Str(hex::encode(b.prev_hash)),
            ),
            ("timestamp".to_string(), JsonValue::Int(b.timestamp as i128)),
            (
                "finality_state".to_string(),
                JsonValue::Str(b.finality.as_str().to_string()),
            ),
            (
                "metadata".to_string(),
                JsonValue::Object(vec![
                    (
                        "note_tree_size".to_string(),
                        JsonValue::Int(b.note_tree_size as i128),
                    ),
                    (
                        "note_root".to_string(),
                        JsonValue::Str(hex::encode(b.note_root)),
                    ),
                    (
                        "nullifier_tree_size".to_string(),
                        JsonValue::Int(b.nullifier_tree_size as i128),
                    ),
                    (
                        "nullifier_root".to_string(),
                        JsonValue::Str(hex::encode(b.nullifier_root)),
                    ),
                ]),
            ),
            ("txs".to_string(), JsonValue::Array(txs)),
        ]));
    }
    let mut root_fields = vec![("blocks".to_string(), JsonValue::Array(blocks))];
    if let Some(s) = &page.snapshot {
        root_fields.push((
            "snapshot".to_string(),
            JsonValue::Object(vec![
                ("height".to_string(), JsonValue::Int(s.height as i128)),
                ("hash".to_string(), JsonValue::Str(hex::encode(s.hash))),
                ("tree_size".to_string(), JsonValue::Int(s.tree_size as i128)),
                (
                    "checkpoint_epoch".to_string(),
                    JsonValue::Int(s.checkpoint_epoch as i128),
                ),
            ]),
        ));
    }
    JsonValue::Object(root_fields).encode()
}

/// Serialize `/v1/subtrees` entries to JSON.
pub fn subtrees_to_json(entries: &[SubtreeRootEntry]) -> String {
    let arr: Vec<JsonValue> = entries
        .iter()
        .map(|e| {
            JsonValue::Object(vec![
                ("pool_id".to_string(), JsonValue::Int(e.pool_id as i128)),
                (
                    "subtree_index".to_string(),
                    JsonValue::Int(e.subtree_index as i128),
                ),
                ("root".to_string(), JsonValue::Str(hex::encode(e.root))),
                (
                    "completing_height".to_string(),
                    JsonValue::Int(e.completing_height as i128),
                ),
                (
                    "completing_hash".to_string(),
                    JsonValue::Str(hex::encode(e.completing_hash)),
                ),
                (
                    "leaf_count".to_string(),
                    JsonValue::Int(e.leaf_count as i128),
                ),
            ])
        })
        .collect();
    JsonValue::Object(vec![("entries".to_string(), JsonValue::Array(arr))]).encode()
}

// ---------------------------------------------------------------------------------------------
// Sync progress & state machine
// ---------------------------------------------------------------------------------------------

/// Sync progress shown by the wallet UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncProgress {
    pub height: u64,
    pub target_height: u64,
    pub blocks_left: u64,
    pub pct: u8,
    /// ETA is hidden during the first 3 s and when fewer than 100 blocks remain.
    pub eta_seconds: Option<u64>,
    /// True during the first 3 s → UI shows "Blocks remaining" only.
    pub show_blocks_only: bool,
}

/// Compute progress fields with the UX rules: first 3 s → blocks remaining only;
/// `blocks_left < 100` → hide ETA; otherwise `pct — ETA`.
pub fn compute_progress(
    height: u64,
    target_height: u64,
    started_ms: u64,
    now_ms: u64,
) -> SyncProgress {
    let blocks_left = target_height.saturating_sub(height);
    let pct = if target_height == 0 {
        0
    } else {
        ((height.min(target_height) as u128 * 100 / target_height as u128) as u8).min(100)
    };
    let elapsed_ms = now_ms.saturating_sub(started_ms);
    let show_blocks_only = elapsed_ms < 3_000;
    let eta_seconds = if show_blocks_only || blocks_left < 100 || height == 0 || elapsed_ms == 0 {
        None
    } else {
        let scanned = height;
        let per_block_ms = elapsed_ms as u128 / scanned.max(1) as u128;
        Some(((blocks_left as u128 * per_block_ms) / 1000) as u64)
    };
    SyncProgress {
        height,
        target_height,
        blocks_left,
        pct,
        eta_seconds,
        show_blocks_only,
    }
}

/// Wallet sync state machine (Blueprint §8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncPhase {
    Unprepared,
    Syncing(SyncProgress),
    Decoding { progress: u8, total: u32 },
    Ready,
    Error { code: &'static str, retryable: bool },
}

impl SyncPhase {
    /// Whether Send/Shield must be disabled in this state.
    pub fn blocks_spending(&self) -> bool {
        matches!(self, SyncPhase::Unprepared | SyncPhase::Decoding { .. })
    }

    /// True only in `Ready` (note: Spend-before-Sync is surfaced separately and never
    /// turns `Syncing` into `Ready`).
    pub fn is_ready(&self) -> bool {
        matches!(self, SyncPhase::Ready)
    }
}

// ---------------------------------------------------------------------------------------------
// WalletScanner
// ---------------------------------------------------------------------------------------------

/// Result of scanning one page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageReport {
    pub blocks_scanned: usize,
    pub actions_scanned: u64,
    pub view_tag_matches: u64,
    pub notes_found: u64,
    pub decrypt_failures: u64,
    pub incomplete_matches: u64,
    pub new_last_height: u64,
    pub frontier_root: [u8; 32],
    pub frontier_size: u64,
}

/// Wallet sync scanner: frontier + notes + view-tag counters.
pub struct WalletScanner {
    material: DecryptionMaterial,
    nk: Fp,
    network: Network,
    consensus_branch: u32,
    pub frontier: GraftFrontier,
    pub notes: Vec<WalletNote>,
    pub counters: ScanCounters,
    pub incomplete_candidates: u64,
    pub last_height: Option<u64>,
    pub last_hash: [u8; 32],
    pub last_time: u64,
    pub scan_complete: bool,
    pub target_height: u64,
    seen_nullifiers: HashSet<[u8; 32]>,
}

impl WalletScanner {
    /// Construct a scanner from viewing material and the nullifier key `nk`.
    pub fn new(
        material: DecryptionMaterial,
        nk: Fp,
        network: Network,
        consensus_branch: u32,
    ) -> Self {
        WalletScanner {
            material,
            nk,
            network,
            consensus_branch,
            frontier: GraftFrontier::new(),
            notes: Vec::new(),
            counters: ScanCounters::default(),
            incomplete_candidates: 0,
            last_height: None,
            last_hash: [0u8; 32],
            last_time: 0,
            scan_complete: false,
            target_height: 0,
            seen_nullifiers: HashSet::new(),
        }
    }

    /// Apply a `/v1/subtrees` page to the frontier (grafting with `VERIFY_EVERY=16`).
    pub fn apply_subtrees(
        &mut self,
        entries: &[SubtreeRootEntry],
        dirty: &BTreeSet<u32>,
        local_leaves: &BTreeMap<u32, Vec<[u8; 32]>>,
    ) -> Result<GraftReport, WalletError> {
        self.frontier
            .apply_subtree_roots(entries, dirty, local_leaves)
    }

    /// Mark subtrees that contain wallet notes (never graftable).
    pub fn dirty_subtrees(&self) -> BTreeSet<u32> {
        let leaves = self.frontier.leaves_per_subtree();
        self.notes
            .iter()
            .map(|n| (n.leaf_index / leaves) as u32)
            .collect()
    }

    fn context(&self) -> NoteContext {
        NoteContext {
            network_id: self.network.network_id(),
            consensus_branch: self.consensus_branch,
        }
    }

    /// Scan a parsed compact-block page: appends every `cmx` to the frontier in order,
    /// runs the 1-byte view-tag fast trial decryption, records found notes with their
    /// block finality (`FINALIZED_QC` / `POW_UNFINALIZED`) and marks spent notes.
    pub fn scan_page(&mut self, page: &CompactPage) -> Result<PageReport, WalletError> {
        let mut report = PageReport::default();
        let ctx = self.context();
        for block in &page.blocks {
            if let Some(last) = self.last_height {
                if block.height != last + 1 {
                    return Err(WalletError::IncompleteData(
                        "compact blocks are not contiguous — resume from the checkpoint",
                    ));
                }
                if block.prev_hash != self.last_hash {
                    return Err(WalletError::IncompleteData(
                        "compact block prev_hash mismatch — rescan from checkpoint",
                    ));
                }
            }
            // Batch-append every action commitment of this block through the same
            // bottom-up recompute as `lec_state::BatchFrontier` (one Poseidon hash per
            // changed parent instead of 32 hashes per leaf). Leaf indices assigned to
            // each action are identical to single-leaf appends in scan order.
            let block_cms: Vec<[u8; 32]> = block
                .txs
                .iter()
                .flat_map(|tx| tx.actions.iter().map(|a| a.cmx))
                .collect();
            let block_start = self.frontier.append_batch(&block_cms)?;
            let mut next_leaf_index = block_start;
            for tx in &block.txs {
                for nf in &tx.nullifiers {
                    self.seen_nullifiers.insert(*nf);
                }
                for action in &tx.actions {
                    let leaf_index = next_leaf_index;
                    next_leaf_index += 1;
                    self.counters.actions_scanned += 1;
                    report.actions_scanned += 1;

                    if action.has_full_ciphertext() {
                        let mut enc_ciphertext = [0u8; ENC_CIPHERTEXT_BYTES];
                        enc_ciphertext.copy_from_slice(&action.enc_ciphertext);
                        let enc = EncryptedNote {
                            epk_x25519: action.ephemeral_key,
                            view_tag: action.view_tag,
                            enc_ciphertext,
                            out_ciphertext: action.out_ciphertext.unwrap_or([0u8; 64]),
                        };
                        match scan_action(&self.material, &enc, &action.cmx, &ctx) {
                            ViewTagOutcome::NoMatch => {}
                            ViewTagOutcome::DecryptFailed => {
                                self.counters.view_tag_matches += 1;
                                self.counters.decrypt_failures += 1;
                                report.view_tag_matches += 1;
                                report.decrypt_failures += 1;
                            }
                            ViewTagOutcome::Decrypted(note) => {
                                self.counters.view_tag_matches += 1;
                                self.counters.notes_decrypted += 1;
                                report.view_tag_matches += 1;
                                report.notes_found += 1;
                                let cm_fp = fp_from_repr(&action.cmx).map_err(|_| {
                                    WalletError::Codec("non-canonical note commitment")
                                })?;
                                let nf_fp = compute_nf(self.nk, &note, cm_fp)
                                    .map_err(|_| WalletError::DecryptionFailed)?;
                                let nullifier = fp_to_repr(nf_fp);
                                // If the nullifier already appeared as spent, mark spent.
                                let already_spent = self.seen_nullifiers.contains(&nullifier)
                                    || tx.nullifiers.contains(&nullifier)
                                    || tx.actions.iter().any(|a| a.nullifier == nullifier);
                                self.notes.push(WalletNote {
                                    cm: action.cmx,
                                    leaf_index,
                                    value_lem: note.value_lem,
                                    rho: note.rho,
                                    rseed: note.rseed,
                                    diversifier: note.diversifier,
                                    pk_d: note.pk_d,
                                    nullifier,
                                    height: block.height,
                                    finality: block.finality,
                                    spent: already_spent,
                                    restricted: false,
                                    spendable_anchor_ok: true,
                                    coinbase: false,
                                });
                            }
                        }
                    } else {
                        // Prefix-only compact action: view tag can still be evaluated
                        // cheaply, but full note decryption is impossible (`E-0403`).
                        if quick_view_tag_match(
                            &self.material,
                            &action.ephemeral_key,
                            action.view_tag,
                            &action.cmx,
                        ) {
                            self.counters.view_tag_matches += 1;
                            self.counters.incomplete_matches += 1;
                            self.incomplete_candidates += 1;
                            report.view_tag_matches += 1;
                            report.incomplete_matches += 1;
                        }
                    }

                    // Mark any owned note whose nullifier is revealed as spent.
                    if action.nullifier != [0u8; 32] {
                        self.seen_nullifiers.insert(action.nullifier);
                        for n in self.notes.iter_mut() {
                            if !n.spent && n.nullifier == action.nullifier {
                                n.spent = true;
                            }
                        }
                    }
                }
            }
            if self.frontier.size() != block.note_tree_size {
                return Err(WalletError::IncompleteData(
                    "compact block note_tree_size does not match the wallet frontier — start from a grafted checkpoint",
                ));
            }
            if self.frontier.root() != block.note_root {
                return Err(WalletError::GraftMismatch(
                    "local frontier root does not match the compact block note_root — rescan required",
                ));
            }
            self.last_height = Some(block.height);
            self.last_hash = block.hash;
            self.last_time = block.timestamp;
            if block.height >= self.target_height && self.target_height > 0 {
                self.scan_complete = true;
            }
            report.blocks_scanned += 1;
        }
        report.new_last_height = self.last_height.unwrap_or(0);
        report.frontier_root = self.frontier.root();
        report.frontier_size = self.frontier.size();
        Ok(report)
    }

    /// Refresh per-note anchor eligibility from a selected anchor and tip.
    pub fn refresh_anchor_flags(
        &mut self,
        anchor: Option<&lec_state::anchor::AnchorRef>,
        tip_height: u64,
        tip_time: u64,
    ) {
        let anchor_ok = anchor
            .map(|a| !crate::anchor::anchor_expired(a, tip_height, tip_time))
            .unwrap_or(false);
        let anchor_height = anchor.map(|a| a.height).unwrap_or(0);
        for n in self.notes.iter_mut() {
            n.spendable_anchor_ok = anchor_ok && n.height <= anchor_height;
        }
    }

    /// Current 4-state `Observed` balance.
    pub fn balance(
        &self,
        tip_height: u64,
        tip_time: u64,
        tip_hash: Option<[u8; 32]>,
    ) -> BalanceView {
        let ctx = BalanceContext {
            tip_height,
            tip_time,
            scan_complete: self.scan_complete,
            decrypt_failures: self.counters.decrypt_failures,
            incomplete_candidates: self.incomplete_candidates,
        };
        compute_balance(&self.notes, &ctx, tip_hash)
    }

    /// Unspent notes regardless of status (for UI lists; secrets are redacted in Debug).
    pub fn unspent_notes(&self) -> Vec<&WalletNote> {
        self.notes.iter().filter(|n| !n.spent).collect()
    }

    /// Build spendable inputs for the transaction builder with real Merkle paths from
    /// the local frontier (`Spend-before-Sync` capable).
    pub fn spendable_inputs(
        &self,
        tip_height: u64,
        tip_time: u64,
    ) -> Result<Vec<crate::tx::SpendableInput>, WalletError> {
        let mut out = Vec::new();
        for n in &self.notes {
            if n.spent || n.restricted || !n.spendable_anchor_ok || n.coinbase {
                continue;
            }
            if n.finality != WalletFinality::FinalizedQc {
                continue;
            }
            if tip_height.saturating_sub(n.height) < lec_primitives::constants::FINALITY_LAG_BLOCKS
            {
                continue;
            }
            let Some(path) = self.frontier.witness(n.leaf_index) else {
                continue;
            };
            let _ = tip_time;
            let note =
                NotePlaintext::new_with_rseed(n.value_lem, n.rseed, n.rho, n.diversifier, n.pk_d)
                    .map_err(|_| WalletError::DecryptionFailed)?;
            out.push(crate::tx::SpendableInput {
                note,
                cm: n.cm,
                leaf_index: n.leaf_index,
                merkle_path: path.siblings,
                nullifier: n.nullifier,
                height: n.height,
            });
        }
        Ok(out)
    }
}
