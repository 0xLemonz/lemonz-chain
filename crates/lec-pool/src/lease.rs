//! Cloud worker lease state machine and pool accounting (real capacity only).
//!
//! * `LeaseAccepted` is issued **only** when real worker slots exist in the requested
//!   pool: capacity is `worker_count × worker_hps`, and an allocation that cannot be
//!   backed by real workers returns `CAPACITY_REJECTED` (`E-0802`). No virtual hashrate
//!   is ever fabricated.
//! * `effective_hps_5m` is computed from **accepted, Equihash-verified shares** in the
//!   trailing 5-minute window — never from a client self-report.
//! * Leases move through `Requested → Active → (Degraded ↔ Active) → Stopping → Stopped`
//!   (or `Expired` at `expires_at`). A lease with no heartbeat/shares for 3 poll periods
//!   is `Degraded` and earns nothing until shares resume.
//! * Block rewards found by the pool are credited to active leases pro-rata by accepted
//!   share work in the window; the contractual `pool_fee_bps ∈ [0, 500]` is deducted
//!   from each lease's gross share (never from consensus issuance).

use crate::error::PoolError;
use lec_primitives::constants::{BLOCK_TIME_SECONDS, EPOCH_BLOCKS, MAX_CLOUD_LEASE_HPS};
use lec_primitives::hash;
use lec_primitives::tokenomics::split_reward;
use std::collections::{BTreeMap, VecDeque};

/// Seconds per consensus epoch (60 blocks × 60 s = 1 hour).
pub const EPOCH_SECONDS: u64 = EPOCH_BLOCKS * BLOCK_TIME_SECONDS;
/// Effective hashrate averaging window (5 minutes).
pub const EFFECTIVE_HPS_WINDOW_SECONDS: u64 = 300;
/// Number of missed poll periods before a lease becomes `Degraded`.
pub const DEGRADED_AFTER_POLLS: u32 = 3;
/// Client dashboard poll period (30 s).
pub const POLL_PERIOD_SECONDS: u64 = 30;
/// Maximum lease duration (epochs).
pub const MAX_LEASE_EPOCHS: u32 = 24 * 31;

/// Lease lifecycle status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseStatus {
    Requested,
    Active,
    Degraded,
    Stopping,
    Stopped,
    Expired,
    Rejected,
}

impl LeaseStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            LeaseStatus::Requested => "requested",
            LeaseStatus::Active => "active",
            LeaseStatus::Degraded => "degraded",
            LeaseStatus::Stopping => "stopping",
            LeaseStatus::Stopped => "stopped",
            LeaseStatus::Expired => "expired",
            LeaseStatus::Rejected => "rejected",
        }
    }

    pub const fn is_live(self) -> bool {
        matches!(
            self,
            LeaseStatus::Requested
                | LeaseStatus::Active
                | LeaseStatus::Degraded
                | LeaseStatus::Stopping
        )
    }
}

/// One real worker slot in a pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerSlot {
    pub worker_id: String,
    pub worker_pool_id: String,
    pub nominal_hps: u64,
    pub lease_id: Option<String>,
    pub last_share_at: u64,
}

/// Configured worker pool (real capacity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerPoolConfig {
    pub worker_pool_id: String,
    pub worker_count: u32,
    pub worker_hps: u64,
}

impl WorkerPoolConfig {
    pub fn total_hps(&self) -> u128 {
        self.worker_count as u128 * self.worker_hps as u128
    }
}

/// One cloud lease.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub lease_id: String,
    pub device_id: String,
    pub worker_pool_id: String,
    pub requested_hps: u64,
    pub nominal_hps: u64,
    pub allocated_workers: Vec<String>,
    pub allocated_hps: u128,
    pub duration_epochs: u32,
    pub payout_address: String,
    pub pool_fee_bps: u32,
    pub status: LeaseStatus,
    pub created_at: u64,
    pub started_at: u64,
    pub expires_at: u64,
    pub last_heartbeat_at: u64,
    pub last_poll_at: u64,
    pub effective_hps_5m: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub est_lec_lem: u64,
    /// Net accrued payout balance (after pool fee) in lem.
    pub accrued_lem: u128,
    /// Gross credited before pool fee (lem).
    pub gross_lem: u128,
    /// (timestamp, work_hashes) of accepted shares within the window.
    pub share_window: VecDeque<(u64, u128)>,
}

impl Lease {
    /// Sum of accepted share work hashes in the trailing window at `now`.
    pub fn window_work(&mut self, now: u64) -> u128 {
        let cutoff = now.saturating_sub(EFFECTIVE_HPS_WINDOW_SECONDS);
        while self.share_window.front().is_some_and(|(t, _)| *t < cutoff) {
            self.share_window.pop_front();
        }
        self.share_window.iter().map(|(_, w)| *w).sum()
    }

    /// Recompute `effective_hps_5m` from accepted share work (never client-reported).
    pub fn refresh_effective_hps(&mut self, now: u64) -> u64 {
        let work = self.window_work(now);
        let hps = work / EFFECTIVE_HPS_WINDOW_SECONDS as u128;
        self.effective_hps_5m = u64::try_from(hps).unwrap_or(u64::MAX);
        self.effective_hps_5m
    }
}

/// Lease manager: worker slots + leases + reward accounting.
#[derive(Clone, Debug)]
pub struct LeaseManager {
    pub fee_bps: u32,
    pub min_lease_epochs: u32,
    pub max_lease_epochs: u32,
    pub workers: BTreeMap<String, WorkerSlot>,
    pub leases: BTreeMap<String, Lease>,
    pub pools: BTreeMap<String, WorkerPoolConfig>,
    /// Total accepted work hashes credited to reward accounting (for the labeled estimate).
    pub accounted_work_hashes: u128,
    /// Total miner rewards credited by found blocks (gross, lem).
    pub accounted_rewards_lem: u128,
    pub blocks_found: u64,
    seq: u64,
}

impl LeaseManager {
    pub fn new(
        fee_bps: u32,
        min_lease_epochs: u32,
        max_lease_epochs: u32,
        pools: &[WorkerPoolConfig],
    ) -> Result<Self, PoolError> {
        if fee_bps > crate::payout::MAX_POOL_FEE_BPS {
            return Err(PoolError::InvalidRequest("pool_fee_bps must be ≤ 500"));
        }
        let max_lease_epochs = max_lease_epochs.min(MAX_LEASE_EPOCHS);
        if min_lease_epochs == 0 || min_lease_epochs > max_lease_epochs {
            return Err(PoolError::InvalidRequest("invalid lease epoch bounds"));
        }
        let mut workers = BTreeMap::new();
        let mut map = BTreeMap::new();
        for p in pools {
            if p.worker_pool_id.is_empty() || p.worker_count == 0 || p.worker_hps == 0 {
                return Err(PoolError::InvalidRequest(
                    "worker pool has no real capacity",
                ));
            }
            if p.total_hps() > MAX_CLOUD_LEASE_HPS {
                return Err(PoolError::InvalidRequest(
                    "worker pool exceeds MAX_CLOUD_LEASE_HPS",
                ));
            }
            for i in 0..p.worker_count {
                let worker_id = format!("w-{}-{i:04}", p.worker_pool_id);
                workers.insert(
                    worker_id.clone(),
                    WorkerSlot {
                        worker_id,
                        worker_pool_id: p.worker_pool_id.clone(),
                        nominal_hps: p.worker_hps,
                        lease_id: None,
                        last_share_at: 0,
                    },
                );
            }
            map.insert(p.worker_pool_id.clone(), p.clone());
        }
        Ok(LeaseManager {
            fee_bps,
            min_lease_epochs,
            max_lease_epochs,
            workers,
            leases: BTreeMap::new(),
            pools: map,
            accounted_work_hashes: 0,
            accounted_rewards_lem: 0,
            blocks_found: 0,
            seq: 0,
        })
    }

    fn next_lease_id(&mut self, device_id: &str, now: u64) -> String {
        self.seq += 1;
        let d = hash::domain_hash(
            "LEC-pool-v1-lease-id",
            &[
                device_id.as_bytes(),
                &now.to_le_bytes(),
                &self.seq.to_le_bytes(),
            ],
        );
        format!("ls_{}", hex::encode(&d[..12]))
    }

    /// Free capacity for a worker pool (hps and free worker list).
    pub fn free_capacity(
        &self,
        worker_pool_id: &str,
    ) -> Result<(u128, Vec<&WorkerSlot>), PoolError> {
        if !self.pools.contains_key(worker_pool_id) {
            return Err(PoolError::CapacityRejected);
        }
        let free: Vec<&WorkerSlot> = self
            .workers
            .values()
            .filter(|w| w.worker_pool_id == worker_pool_id && w.lease_id.is_none())
            .collect();
        let hps: u128 = free.iter().map(|w| w.nominal_hps as u128).sum();
        Ok((hps, free))
    }

    /// Request a lease. Fails with `CAPACITY_REJECTED` (`E-0802`) unless real free
    /// workers can back the requested hashrate.
    #[allow(clippy::too_many_arguments)]
    pub fn request_lease(
        &mut self,
        device_id: &str,
        worker_pool_id: &str,
        requested_hps: u64,
        duration_epochs: u32,
        payout_address: &str,
        ack_pool_fee_bps: u32,
        now: u64,
    ) -> Result<Lease, PoolError> {
        if requested_hps == 0 || requested_hps as u128 > MAX_CLOUD_LEASE_HPS {
            return Err(PoolError::InvalidRequest("requested_hps out of range"));
        }
        if duration_epochs < self.min_lease_epochs || duration_epochs > self.max_lease_epochs {
            return Err(PoolError::InvalidRequest("duration_epochs out of range"));
        }
        if ack_pool_fee_bps != self.fee_bps {
            return Err(PoolError::InvalidRequest(
                "ack_pool_fee_bps must equal the pool's contractual fee",
            ));
        }
        // One live lease per device at a time.
        if self
            .leases
            .values()
            .any(|l| l.device_id == device_id && l.status.is_live())
        {
            return Err(PoolError::InvalidStateTransition(
                "device already has a live lease",
            ));
        }
        let _ = self
            .pools
            .get(worker_pool_id)
            .ok_or(PoolError::CapacityRejected)?;
        let (free_hps, free_workers) = self.free_capacity(worker_pool_id)?;
        if free_hps < requested_hps as u128 || free_workers.is_empty() {
            return Err(PoolError::CapacityRejected);
        }
        // Assign the smallest number of real workers whose combined nominal hps covers the request.
        let mut needed = requested_hps as u128;
        let mut chosen: Vec<String> = Vec::new();
        let mut allocated_hps: u128 = 0;
        for w in &free_workers {
            if needed == 0 {
                break;
            }
            chosen.push(w.worker_id.clone());
            allocated_hps += w.nominal_hps as u128;
            needed = needed.saturating_sub(w.nominal_hps as u128);
        }
        let nominal_hps = u64::try_from(allocated_hps.min(u64::MAX as u128)).unwrap_or(u64::MAX);
        let lease_id = self.next_lease_id(device_id, now);
        for wid in &chosen {
            if let Some(slot) = self.workers.get_mut(wid) {
                slot.lease_id = Some(lease_id.clone());
            }
        }
        let lease = Lease {
            lease_id: lease_id.clone(),
            device_id: device_id.to_string(),
            worker_pool_id: worker_pool_id.to_string(),
            requested_hps,
            nominal_hps,
            allocated_workers: chosen,
            allocated_hps,
            duration_epochs,
            payout_address: payout_address.to_string(),
            pool_fee_bps: self.fee_bps,
            status: LeaseStatus::Active,
            created_at: now,
            started_at: now,
            expires_at: now + duration_epochs as u64 * EPOCH_SECONDS,
            last_heartbeat_at: now,
            last_poll_at: now,
            effective_hps_5m: 0,
            accepted_shares: 0,
            rejected_shares: 0,
            est_lec_lem: 0,
            accrued_lem: 0,
            gross_lem: 0,
            share_window: VecDeque::new(),
        };
        self.leases.insert(lease_id, lease.clone());
        Ok(lease)
    }

    /// Record a lease heartbeat. Returns the updated lease status.
    pub fn heartbeat(
        &mut self,
        lease_id: &str,
        device_id: &str,
        now: u64,
    ) -> Result<LeaseStatus, PoolError> {
        self.tick(now);
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or(PoolError::LeaseNotFound)?;
        if lease.device_id != device_id {
            return Err(PoolError::LeaseNotFound);
        }
        if !lease.status.is_live() {
            return Err(PoolError::LeaseNotActive);
        }
        lease.last_heartbeat_at = now;
        if lease.status == LeaseStatus::Degraded {
            // Heartbeat alone does not restore effective hashrate; shares do.
            lease.last_heartbeat_at = now;
        }
        Ok(lease.status)
    }

    /// Record an accepted share's work for a lease and refresh effective hashrate.
    pub fn record_accepted_share(
        &mut self,
        lease_id: &str,
        device_id: &str,
        work_hashes: u128,
        now: u64,
    ) -> Result<(), PoolError> {
        self.tick(now);
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or(PoolError::LeaseNotFound)?;
        if lease.device_id != device_id {
            return Err(PoolError::LeaseNotFound);
        }
        if !lease.status.is_live() {
            return Err(PoolError::LeaseNotActive);
        }
        lease.accepted_shares += 1;
        lease.share_window.push_back((now, work_hashes));
        lease.last_heartbeat_at = lease.last_heartbeat_at.max(now);
        lease.last_poll_at = now;
        if lease.status == LeaseStatus::Degraded {
            lease.status = LeaseStatus::Active;
        }
        lease.refresh_effective_hps(now);
        self.accounted_work_hashes = self.accounted_work_hashes.saturating_add(work_hashes);
        // Labeled forecast: realized LEC per hash over the pool's accounted history × 1 h.
        let rate_num = self.accounted_rewards_lem.saturating_mul(1_000_000_000);
        let rate = rate_num
            .checked_div(self.accounted_work_hashes)
            .unwrap_or(0);
        let est = (lease.effective_hps_5m as u128)
            .saturating_mul(3_600)
            .saturating_mul(rate)
            / 1_000_000_000;
        lease.est_lec_lem = u64::try_from(est).unwrap_or(u64::MAX);
        Ok(())
    }

    /// Record a rejected share against the lease (never affects effective hashrate).
    pub fn record_rejected_share(
        &mut self,
        lease_id: &str,
        device_id: &str,
    ) -> Result<(), PoolError> {
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or(PoolError::LeaseNotFound)?;
        if lease.device_id != device_id {
            return Err(PoolError::LeaseNotFound);
        }
        lease.rejected_shares += 1;
        Ok(())
    }

    /// Stop a lease (`Stopping → Stopped`), releasing its worker slots.
    pub fn stop_lease(
        &mut self,
        lease_id: &str,
        device_id: &str,
        now: u64,
    ) -> Result<LeaseStatus, PoolError> {
        self.tick(now);
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or(PoolError::LeaseNotFound)?;
        if lease.device_id != device_id {
            return Err(PoolError::LeaseNotFound);
        }
        if matches!(
            lease.status,
            LeaseStatus::Stopped | LeaseStatus::Expired | LeaseStatus::Rejected
        ) {
            return Err(PoolError::InvalidStateTransition("lease already terminal"));
        }
        lease.status = LeaseStatus::Stopping;
        lease.refresh_effective_hps(now);
        let workers = lease.allocated_workers.clone();
        lease.status = LeaseStatus::Stopped;
        for wid in workers {
            if let Some(slot) = self.workers.get_mut(&wid) {
                slot.lease_id = None;
            }
        }
        Ok(LeaseStatus::Stopped)
    }

    /// Refresh all leases: expire overdue leases, release workers, mark degraded leases,
    /// and refresh the 5-minute effective hashrate windows.
    pub fn tick(&mut self, now: u64) {
        let degraded_after = POLL_PERIOD_SECONDS * DEGRADED_AFTER_POLLS as u64;
        let mut release: Vec<String> = Vec::new();
        for lease in self.leases.values_mut() {
            if matches!(
                lease.status,
                LeaseStatus::Stopped | LeaseStatus::Expired | LeaseStatus::Rejected
            ) {
                continue;
            }
            if now >= lease.expires_at && lease.status != LeaseStatus::Stopping {
                lease.status = LeaseStatus::Expired;
                release.extend(lease.allocated_workers.iter().cloned());
                continue;
            }
            lease.refresh_effective_hps(now);
            if lease.status == LeaseStatus::Active {
                let last_activity = lease
                    .last_heartbeat_at
                    .max(lease.share_window.back().map(|(t, _)| *t).unwrap_or(0));
                if now > lease.started_at + degraded_after && now > last_activity + degraded_after {
                    lease.status = LeaseStatus::Degraded;
                }
            }
        }
        for wid in release {
            if let Some(slot) = self.workers.get_mut(&wid) {
                if slot.lease_id.as_deref().is_some_and(|l| {
                    self.leases
                        .get(l)
                        .is_some_and(|lease| lease.status == LeaseStatus::Expired)
                }) {
                    slot.lease_id = None;
                }
            }
        }
    }

    /// Credit a found block's miner reward to live leases pro-rata by window share work,
    /// deducting the contractual pool fee from each lease's gross share.
    ///
    /// Returns the total amount credited to leases (net) and the pool fee retained.
    pub fn credit_block_reward(&mut self, subsidy_lem: u64, now: u64) -> (u128, u128) {
        self.blocks_found += 1;
        let miner_reward = split_reward(subsidy_lem).miner_lem as u128;
        self.tick(now);
        let mut work_by_lease: Vec<(String, u128)> = Vec::new();
        let mut total_work: u128 = 0;
        for (id, lease) in self.leases.iter_mut() {
            if !matches!(lease.status, LeaseStatus::Active | LeaseStatus::Degraded) {
                continue;
            }
            let w = lease.window_work(now);
            if w > 0 {
                total_work = total_work.saturating_add(w);
                work_by_lease.push((id.clone(), w));
            }
        }
        if total_work == 0 {
            // Nobody has accepted shares yet: the pool treasury retains the reward.
            self.accounted_rewards_lem = self.accounted_rewards_lem.saturating_add(miner_reward);
            return (0, miner_reward);
        }
        self.accounted_rewards_lem = self.accounted_rewards_lem.saturating_add(miner_reward);
        let mut net_total: u128 = 0;
        let mut fee_total: u128 = 0;
        for (id, work) in work_by_lease {
            let gross = miner_reward.saturating_mul(work) / total_work;
            let fee_bps = self
                .leases
                .get(&id)
                .map(|l| l.pool_fee_bps)
                .unwrap_or(self.fee_bps);
            let fee = gross.saturating_mul(fee_bps as u128) / 10_000;
            let net = gross.saturating_sub(fee);
            if let Some(lease) = self.leases.get_mut(&id) {
                lease.gross_lem = lease.gross_lem.saturating_add(gross);
                lease.accrued_lem = lease.accrued_lem.saturating_add(net);
            }
            net_total = net_total.saturating_add(net);
            fee_total = fee_total.saturating_add(fee);
        }
        (net_total, fee_total)
    }

    /// Sum of net accrued balances for a device across all its leases.
    pub fn device_accrued_lem(&self, device_id: &str) -> u128 {
        self.leases
            .values()
            .filter(|l| l.device_id == device_id)
            .map(|l| l.accrued_lem)
            .sum()
    }

    /// Deduct an amount paid out from a device's accrued lease balances (oldest first).
    pub fn deduct_device_accrual(&mut self, device_id: &str, amount_lem: u128) {
        let mut remaining = amount_lem;
        let mut ids: Vec<String> = self
            .leases
            .values()
            .filter(|l| l.device_id == device_id && l.accrued_lem > 0)
            .map(|l| l.lease_id.clone())
            .collect();
        ids.sort();
        for id in ids {
            if remaining == 0 {
                break;
            }
            if let Some(lease) = self.leases.get_mut(&id) {
                let take = lease.accrued_lem.min(remaining);
                lease.accrued_lem -= take;
                remaining -= take;
            }
        }
    }

    /// Refund a reserved payout amount back to a device's lease accrual (used when a
    /// payout batch fails before broadcast).
    pub fn refund_device_accrual(&mut self, device_id: &str, amount_lem: u128) {
        if amount_lem == 0 {
            return;
        }
        let mut ids: Vec<String> = self
            .leases
            .values()
            .filter(|l| l.device_id == device_id)
            .map(|l| l.lease_id.clone())
            .collect();
        ids.sort();
        if let Some(first) = ids.first() {
            if let Some(lease) = self.leases.get_mut(first) {
                lease.accrued_lem = lease.accrued_lem.saturating_add(amount_lem);
            }
        }
    }

    /// Update the payout address on all live leases of a device (after 24 h cooldown promotion).
    pub fn update_device_payout_address(&mut self, device_id: &str, new_address: &str) {
        for lease in self.leases.values_mut() {
            if lease.device_id == device_id && lease.status.is_live() {
                lease.payout_address = new_address.to_string();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mgr() -> LeaseManager {
        LeaseManager::new(
            200,
            1,
            100,
            &[WorkerPoolConfig {
                worker_pool_id: "pool-a".into(),
                worker_count: 4,
                worker_hps: 100_000_000_000,
            }],
        )
        .unwrap()
    }

    #[test]
    fn capacity_rejection_allocates_real_workers_only() {
        let mut m = mgr();
        let l = m
            .request_lease("dev1", "pool-a", 250_000_000_000, 2, "zud1x", 200, 1_000)
            .unwrap();
        // 3 × 100 GH/s workers cover 250 GH/s (smallest covering set).
        assert_eq!(l.allocated_workers.len(), 3);
        assert_eq!(l.nominal_hps, 300_000_000_000);
        assert_eq!(l.status, LeaseStatus::Active);
        // Only 1 worker (100 GH/s) left → 150 GH/s request is CAPACITY_REJECTED.
        assert_eq!(
            m.request_lease("dev2", "pool-a", 150_000_000_000, 2, "zud1y", 200, 1_001),
            Err(PoolError::CapacityRejected)
        );
        // 50 GH/s fits the real remaining worker.
        let l2 = m
            .request_lease("dev2", "pool-a", 50_000_000_000, 2, "zud1y", 200, 1_001)
            .unwrap();
        assert_eq!(l2.allocated_workers.len(), 1);
        // Unknown pool / fee mismatch rejected.
        assert_eq!(
            m.request_lease("dev3", "pool-x", 10, 1, "zud1z", 200, 1_002),
            Err(PoolError::CapacityRejected)
        );
        assert!(m
            .request_lease("dev3", "pool-a", 10, 1, "zud1z", 201, 1_002)
            .is_err());
        // Fee cap 501 rejected at construction.
        assert!(LeaseManager::new(501, 1, 10, &[]).is_err());
    }

    #[test]
    fn effective_hps_from_accepted_shares_and_reward_credit() {
        let mut m = mgr();
        let l = m
            .request_lease("dev1", "pool-a", 100_000_000_000, 1, "zud1x", 200, 1_000)
            .unwrap();
        // 300 × 1,000 hashes in the 300 s window → 1,000 H/s effective.
        m.record_accepted_share(&l.lease_id, "dev1", 300 * 1_000, 1_000)
            .unwrap();
        let lease = m.leases.get(&l.lease_id).unwrap();
        assert_eq!(lease.effective_hps_5m, 1_000);
        assert_eq!(lease.accepted_shares, 1);
        assert_eq!(lease.est_lec_lem, 0); // no rewards realized yet
                                          // Block reward 5 LEC → miner 3.5 LEC gross; fee 200 bps → 3.43 LEC net.
        let (net, fee) = m.credit_block_reward(500_000_000, 1_010);
        assert_eq!(net, 343_000_000);
        assert_eq!(fee, 7_000_000);
        assert_eq!(m.leases.get(&l.lease_id).unwrap().accrued_lem, 343_000_000);
        assert_eq!(m.device_accrued_lem("dev1"), 343_000_000);
        // 501 s after the share, the 5-minute window is empty → 0 H/s, lease degraded.
        m.tick(1_500);
        let lease = m.leases.get(&l.lease_id).unwrap();
        assert_eq!(lease.effective_hps_5m, 0);
        assert_eq!(lease.status, LeaseStatus::Degraded);
        // A new accepted share restores Active and effective hashrate.
        m.record_accepted_share(&l.lease_id, "dev1", 300 * 2_000, 1_510)
            .unwrap();
        let lease = m.leases.get(&l.lease_id).unwrap();
        assert_eq!(lease.status, LeaseStatus::Active);
        assert_eq!(lease.effective_hps_5m, 2_000);
        // Stop frees workers; lease becomes Stopped.
        assert_eq!(
            m.stop_lease(&l.lease_id, "dev1", 1_520).unwrap(),
            LeaseStatus::Stopped
        );
        assert_eq!(m.free_capacity("pool-a").unwrap().0, 400_000_000_000);
        // Deduct / refund accrual.
        m.deduct_device_accrual("dev1", 100_000_000);
        assert_eq!(m.device_accrued_lem("dev1"), 243_000_000);
        m.refund_device_accrual("dev1", 100_000_000);
        assert_eq!(m.device_accrued_lem("dev1"), 343_000_000);
    }

    #[test]
    fn lease_expiry_releases_workers() {
        let mut m = mgr();
        let l = m
            .request_lease("dev1", "pool-a", 100_000_000_000, 1, "zud1x", 200, 0)
            .unwrap();
        m.tick(l.expires_at - 1);
        // No heartbeat/shares for > 3 poll periods → Degraded (still live, not expired).
        assert_eq!(
            m.leases.get(&l.lease_id).unwrap().status,
            LeaseStatus::Degraded
        );
        assert!(m.leases.get(&l.lease_id).unwrap().status.is_live());
        m.tick(l.expires_at);
        assert_eq!(
            m.leases.get(&l.lease_id).unwrap().status,
            LeaseStatus::Expired
        );
        assert_eq!(m.free_capacity("pool-a").unwrap().0, 400_000_000_000);
    }
}
