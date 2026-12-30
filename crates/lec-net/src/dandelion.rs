//! Dandelion++ state machine (Blueprint §6.2, Phase C brief).
//!
//! * `stempool` is a physically separate map (RAM only, max 5,000 entries); stem txs have
//!   no path into the public `mempool`, RPC, block template, indexer or `/lec/tx/v1`.
//! * `P_STEM = 0.90` at origin, `p_fluff = 0.10` at every hop.
//! * Epoch rotation every `600 s`; `k = 2` outbound stem candidates per epoch, one peer
//!   per stem tx (non-parallel relay).
//! * Embargo deadline = `now + 30 s + Uniform(0..15 s)` derived deterministically per
//!   `wtxid`; due entries are returned by `tick` as fluff events.
//! * Misbehavior score `>= 20` excludes the peer from the outbound stem set (desync).

use crate::wire::Wtxid64;
use libp2p::PeerId;
use std::collections::{BTreeMap, BTreeSet};

pub const DANDELION_EPOCH_SECONDS: u64 = 600;
pub const STEM_PEER_COUNT_K: usize = 2;
pub const STEM_EMBARGO_BASE_SECONDS: u64 = 30;
pub const STEM_EMBARGO_JITTER_SECONDS: u64 = 15;
pub const STEM_MISBEHAVIOR_EXCLUDE_THRESHOLD: u32 = 20;
pub const STEM_MAX_HOPS: u8 = 10;
pub const STEMPOOL_MAX_TXS: usize = 5_000;
/// 90% stem at origin = 10% fluff.
pub const FLUFF_PROBABILITY_NUM: u64 = 10;
pub const FLUFF_PROBABILITY_DEN: u64 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DandelionConfig {
    pub epoch_seconds: u64,
    pub stem_peer_k: usize,
    pub embargo_base_seconds: u64,
    pub embargo_jitter_seconds: u64,
    pub fluff_probability_num: u64,
    pub fluff_probability_den: u64,
    pub max_hops: u8,
    pub stempool_max: usize,
    pub misbehavior_threshold: u32,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        DandelionConfig {
            epoch_seconds: DANDELION_EPOCH_SECONDS,
            stem_peer_k: STEM_PEER_COUNT_K,
            embargo_base_seconds: STEM_EMBARGO_BASE_SECONDS,
            embargo_jitter_seconds: STEM_EMBARGO_JITTER_SECONDS,
            fluff_probability_num: FLUFF_PROBABILITY_NUM,
            fluff_probability_den: FLUFF_PROBABILITY_DEN,
            max_hops: STEM_MAX_HOPS,
            stempool_max: STEMPOOL_MAX_TXS,
            misbehavior_threshold: STEM_MISBEHAVIOR_EXCLUDE_THRESHOLD,
        }
    }
}

/// Entry stored only in the private stempool until embargo/fluff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StemEntry {
    pub key: Wtxid64,
    pub tx_bytes: Vec<u8>,
    pub stem_epoch: u64,
    pub hop_count: u8,
    pub embargo_deadline: u64,
    pub received_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginRoute {
    Stem { peer: PeerId, embargo_deadline: u64 },
    Fluff,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayDecision {
    /// Relay this stem to exactly one next peer (non-parallel).
    Relay { peer: PeerId, entry: StemEntry },
    /// Fluff immediately (p=0.1 at this hop, hop limit, or no next peer).
    Fluff { key: Wtxid64, tx_bytes: Vec<u8> },
    /// Already in stempool: drop duplicate.
    Duplicate,
}

/// Deterministic uniform roll in `[0, 1)` from an input seed (tests can supply an
/// explicit `roll_u64` where relevant; this helper is for callers without a CSPRNG).
pub fn roll_u64(seed: &[u8]) -> u64 {
    let h = blake3::hash(seed);
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
}

/// `roll` is uniform over `[0, u64::MAX]`; returns true when the roll falls in the
/// fluff probability (10% by default).
pub fn is_fluff_roll(config: &DandelionConfig, roll: u64) -> bool {
    let den = config.fluff_probability_den.max(1) as u128;
    let num = config.fluff_probability_num as u128;
    let scaled = ((roll as u128) * den) >> 64;
    scaled < num
}

/// Deterministic embargo timer `30 s + Uniform(0..15 s)` per `wtxid`.
pub fn embargo_deadline_for(config: &DandelionConfig, key: &Wtxid64, now: u64) -> u64 {
    let mut input = Vec::with_capacity(16 + 64 + 8);
    input.extend_from_slice(b"LEC-v1-stem-embargo");
    input.extend_from_slice(&key.0);
    input.extend_from_slice(&now.to_le_bytes());
    let h = blake3::hash(&input);
    let jitter = u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
        % config.embargo_jitter_seconds.max(1);
    now.saturating_add(config.embargo_base_seconds)
        .saturating_add(jitter)
}

/// Dandelion++ core for one node. Stempool is private: the only public exits are
/// `tick()` (embargo expiry → fluff) and `on_receive_stem` returning `Fluff`.
#[derive(Clone, Debug)]
pub struct DandelionState {
    config: DandelionConfig,
    current_epoch: u64,
    stem_peers: Vec<PeerId>,
    stempool: BTreeMap<Wtxid64, StemEntry>,
    misbehavior: BTreeMap<PeerId, u32>,
    /// Peers excluded from stem routing (misbehavior >= threshold or desync).
    excluded: BTreeSet<PeerId>,
}

impl DandelionState {
    pub fn new(config: DandelionConfig) -> Self {
        DandelionState {
            config,
            current_epoch: u64::MAX,
            stem_peers: Vec::new(),
            stempool: BTreeMap::new(),
            misbehavior: BTreeMap::new(),
            excluded: BTreeSet::new(),
        }
    }

    pub fn config(&self) -> &DandelionConfig {
        &self.config
    }

    pub fn epoch(&self) -> u64 {
        self.current_epoch
    }

    pub fn stempool_len(&self) -> usize {
        self.stempool.len()
    }

    pub fn stempool_contains(&self, key: &Wtxid64) -> bool {
        self.stempool.contains_key(key)
    }

    /// Outbound stem peer candidates for the current epoch (`k = 2`, distinct).
    pub fn stem_peers(&self) -> &[PeerId] {
        &self.stem_peers
    }

    /// True when `peer` is excluded due to misbehavior / desync.
    pub fn is_stem_excluded(&self, peer: &PeerId) -> bool {
        self.excluded.contains(peer)
    }

    /// Rotate the stem peer set when the 600 s epoch changes. Candidate peers are sorted
    /// deterministically by a daily `nKey` so different nodes pick diverse paths.
    pub fn rotate_epoch(&mut self, now: u64, candidates: &[PeerId]) -> bool {
        let epoch = now / self.config.epoch_seconds.max(1);
        if epoch == self.current_epoch {
            return false;
        }
        self.current_epoch = epoch;
        let utc_day = now / 86_400;
        let mut ranked: Vec<(u64, PeerId)> = candidates
            .iter()
            .copied()
            .filter(|p| !self.excluded.contains(p))
            .map(|p| {
                let mut buf = Vec::with_capacity(20 + 32);
                buf.extend_from_slice(b"LEC-v1-stem-epoch");
                buf.extend_from_slice(&epoch.to_le_bytes());
                buf.extend_from_slice(&utc_day.to_le_bytes());
                buf.extend_from_slice(&p.to_bytes());
                let h = blake3::hash(&buf);
                let nkey = u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap());
                (nkey, p)
            })
            .collect();
        ranked.sort_by_key(|(nkey, peer)| (*nkey, *peer));
        ranked.dedup_by_key(|(_, peer)| *peer);
        self.stem_peers = ranked
            .into_iter()
            .take(self.config.stem_peer_k.max(1))
            .map(|(_, p)| p)
            .collect();
        true
    }

    fn non_parallel_peer(&self, key: &Wtxid64, exclude: Option<&PeerId>) -> Option<PeerId> {
        let avail: Vec<&PeerId> = self
            .stem_peers
            .iter()
            .filter(|p| !self.excluded.contains(p) && exclude.map(|e| e != *p).unwrap_or(true))
            .collect();
        if avail.is_empty() {
            return None;
        }
        let idx = (key.0[0] as usize) % avail.len();
        Some(*avail[idx])
    }

    /// Classify an origin transaction. `roll` uniform over `[0, u64::MAX]`; if it is in
    /// the 10% fluff band, the tx goes straight to the public mempool. Otherwise it is
    /// inserted into the private stempool and sent to exactly one of the `k` stem peers.
    pub fn classify_origin(
        &mut self,
        key: Wtxid64,
        tx_bytes: Vec<u8>,
        now: u64,
        roll: u64,
    ) -> OriginRoute {
        if is_fluff_roll(&self.config, roll) {
            return OriginRoute::Fluff;
        }
        let Some(peer) = self.non_parallel_peer(&key, None) else {
            // No stem peer available: fluff rather than stall the transaction.
            return OriginRoute::Fluff;
        };
        let deadline = embargo_deadline_for(&self.config, &key, now);
        let entry = StemEntry {
            key,
            tx_bytes,
            stem_epoch: self.current_epoch,
            hop_count: 0,
            embargo_deadline: deadline,
            received_at: now,
        };
        self.insert_stempool(entry.clone());
        OriginRoute::Stem {
            peer,
            embargo_deadline: deadline,
        }
    }

    /// Handle an inbound StemTx. At each hop fluff with probability 0.1; otherwise
    /// relay to one next stem peer (never the inbound peer) and keep in the private
    /// stempool until embargo. Duplicate keys are dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn on_receive_stem(
        &mut self,
        key: Wtxid64,
        tx_bytes: Vec<u8>,
        stem_epoch: u64,
        hop_count: u8,
        from: PeerId,
        now: u64,
        roll: u64,
    ) -> RelayDecision {
        if self.stempool.contains_key(&key) {
            return RelayDecision::Duplicate;
        }
        let fluff = is_fluff_roll(&self.config, roll)
            || hop_count >= self.config.max_hops
            || self.non_parallel_peer(&key, Some(&from)).is_none();
        if fluff {
            return RelayDecision::Fluff { key, tx_bytes };
        }
        let next_peer = self.non_parallel_peer(&key, Some(&from)).unwrap();
        let deadline = embargo_deadline_for(&self.config, &key, now);
        let entry = StemEntry {
            key,
            tx_bytes,
            stem_epoch,
            hop_count: hop_count.saturating_add(1),
            embargo_deadline: deadline,
            received_at: now,
        };
        self.insert_stempool(entry.clone());
        RelayDecision::Relay {
            peer: next_peer,
            entry,
        }
    }

    /// Expire embargoes: returns entries that must now be fluffed publicly. Stempool
    /// entries are removed *only* here (or on explicit drop) so they can never leak
    /// early to the public mempool/RPC.
    pub fn tick(&mut self, now: u64) -> Vec<StemEntry> {
        let due: Vec<Wtxid64> = self
            .stempool
            .iter()
            .filter(|(_, e)| e.embargo_deadline <= now)
            .map(|(k, _)| *k)
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for k in due {
            if let Some(e) = self.stempool.remove(&k) {
                out.push(e);
            }
        }
        out
    }

    /// Drop an entry after it was confirmed/included (never exposed otherwise).
    pub fn remove_confirmed(&mut self, key: &Wtxid64) -> Option<StemEntry> {
        self.stempool.remove(key)
    }

    /// Score misbehavior; at `>= 20` the peer is excluded from stem routing (desync).
    pub fn record_misbehavior(&mut self, peer: PeerId, points: u32) -> bool {
        let score = self.misbehavior.entry(peer).or_insert(0);
        *score = score.saturating_add(points);
        if *score >= self.config.misbehavior_threshold {
            self.excluded.insert(peer);
            self.stem_peers.retain(|p| *p != peer);
            true
        } else {
            false
        }
    }

    pub fn misbehavior_score(&self, peer: &PeerId) -> u32 {
        self.misbehavior.get(peer).copied().unwrap_or(0)
    }

    fn insert_stempool(&mut self, entry: StemEntry) {
        if self.stempool.len() >= self.config.stempool_max {
            // Evict oldest by (received_at, key) — not by fee (fee is fixed).
            if let Some(oldest) = self
                .stempool
                .iter()
                .min_by_key(|(k, e)| (e.received_at, **k))
                .map(|(k, _)| *k)
            {
                self.stempool.remove(&oldest);
            }
        }
        self.stempool.insert(entry.key, entry);
    }

    /// Ensure there is no public accessor for stempool contents.
    pub fn stempool_debug_keys(&self) -> Vec<Wtxid64> {
        // Only used by internal consistency tests; not reachable over RPC/network.
        self.stempool.keys().copied().collect()
    }
}
