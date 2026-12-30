//! Pool coordinator: device registry, authenticated leases, Equihash share accounting,
//! real block submission to `lemonzd`, shielded batched payouts and payout receipts.

use crate::device::{
    derive_device_id, registration_digest, request_digest, validate_public_key,
    verify_digest_signature, DeviceNonceState, DeviceScheme, RateLimiter, SignedRequestAuth,
    DEFAULT_DEVICE_RPS, DEFAULT_GLOBAL_RPS, DEFAULT_MAX_DEVICES, TIMESTAMP_WINDOW_SECONDS,
};
use crate::error::PoolError;
use crate::lease::{
    Lease, LeaseManager, LeaseStatus, WorkerPoolConfig, EFFECTIVE_HPS_WINDOW_SECONDS,
};
use crate::log::PoolLog;
use crate::node_client::NodeClient;
use crate::payout::{
    build_payout_batch, validate_zu_address, BuiltPayout, PayoutBatchParams, PayoutReceipt,
    PayoutRecipient, DEFAULT_MIN_PAYOUT_LEM, PAYOUT_ADDRESS_COOLDOWN_SECONDS,
};
use crate::pins::PinnedManifest;
use crate::share::{verify_share_timed, MiningJob, ShareSubmission, VerifiedShare, MAX_LIVE_JOBS};
use lec_json::JsonValue;
use lec_node::tx_codec::encode_tx_hex;
use lec_primitives::constants::Network;
use lec_primitives::fee::FeeSchedule;
use lec_primitives::hash;
use lec_primitives::tokenomics::split_reward;
use lec_state::anchor::AnchorRef;
use pasta_curves::Fq;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds per consensus epoch (60 blocks × 60 s).
pub const EPOCH_SECONDS_POOL: u64 = 3_600;
/// Default share-target scaling (share_target = block_target × share_ratio).
pub const DEFAULT_SHARE_RATIO: u32 = 1;
/// Default invalid-share threshold before a device public key is suspended.
pub const DEFAULT_MAX_INVALID_SHARES: u32 = 3;
/// Default lease expiry height delta (blocks) for payout transactions.
pub const DEFAULT_EXPIRY_HEIGHT_DELTA: u64 = 60;

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pool configuration.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    pub network: Network,
    pub consensus_branch: u32,
    /// Contractual pool fee in bps (`0..=500`).
    pub pool_fee_bps: u32,
    /// Minimum payout amount in lem (default 0.05 LEC = 5,000,000 lem).
    pub min_payout_lem: u64,
    /// Share target = block target × share_ratio.
    pub share_ratio: u32,
    pub max_devices: usize,
    pub device_rps: u32,
    pub global_rps: u32,
    pub max_invalid_shares: u32,
    pub min_lease_epochs: u32,
    pub max_lease_epochs: u32,
    pub worker_pools: Vec<WorkerPoolConfig>,
    /// Transparent pool treasury metadata address passed to `getblocktemplate` (never a payout).
    pub template_payout_address: Option<String>,
    /// Fee schedule used to price shield payouts (must match the node's active schedule).
    pub fee_schedule: FeeSchedule,
    pub expiry_height_delta: u64,
    /// Optional signed pin manifest served at `/v1/pool/pins`.
    pub pins: Option<PinnedManifest>,
}

impl PoolConfig {
    pub fn new(network: Network, worker_pools: Vec<WorkerPoolConfig>) -> Self {
        PoolConfig {
            network,
            consensus_branch: 1,
            pool_fee_bps: 200,
            min_payout_lem: DEFAULT_MIN_PAYOUT_LEM,
            share_ratio: DEFAULT_SHARE_RATIO,
            max_devices: DEFAULT_MAX_DEVICES,
            device_rps: DEFAULT_DEVICE_RPS,
            global_rps: DEFAULT_GLOBAL_RPS,
            max_invalid_shares: DEFAULT_MAX_INVALID_SHARES,
            min_lease_epochs: 1,
            max_lease_epochs: 24 * 7,
            worker_pools,
            template_payout_address: None,
            fee_schedule: FeeSchedule::initial(),
            expiry_height_delta: DEFAULT_EXPIRY_HEIGHT_DELTA,
            pins: None,
        }
    }
}

/// Pool payout authority (server-side only; never sent to clients).
pub struct PoolPayoutKeys {
    /// Pool spend-authority secret scalar (`ask`) used for RedPallas signatures.
    pub ask: Fq,
    /// Pool outgoing viewing key for `out_ciphertext` sender recovery.
    pub ovk: [u8; 32],
    /// Treasury transparent UTXO funding shield payouts.
    pub treasury_prev_txid: [u8; 32],
    pub treasury_prev_vout: u32,
    /// Ed25519 key signing payout receipts.
    pub receipt_key: ed25519_dalek::SigningKey,
}

impl std::fmt::Debug for PoolPayoutKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolPayoutKeys")
            .field("ask", &"<redacted>")
            .field("ovk", &"<redacted>")
            .field("treasury_prev_vout", &self.treasury_prev_vout)
            .finish()
    }
}

impl PoolPayoutKeys {
    /// Deterministic dev/test keys from a 32-byte seed. Never use in production.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let wide = hash::domain_hash("LEC-pool-v1-ask-wide", &[seed]);
        let wide2 = hash::domain_hash("LEC-pool-v1-ask-wide2", &[seed, &wide]);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&wide);
        buf[32..].copy_from_slice(&wide2);
        let ask_scalar = lec_crypto::field::fq_from_uniform_bytes(&buf);
        let ovk = hash::domain_hash("LEC-pool-v1-ovk", &[seed]);
        let treasury = hash::domain_hash("LEC-pool-v1-treasury", &[seed]);
        let receipt_seed = hash::domain_hash("LEC-pool-v1-receipt-key", &[seed]);
        let receipt_key = ed25519_dalek::SigningKey::from_bytes(&receipt_seed);
        PoolPayoutKeys {
            ask: ask_scalar,
            ovk,
            treasury_prev_txid: treasury,
            treasury_prev_vout: 0,
            receipt_key,
        }
    }

    pub fn receipt_public_key(&self) -> [u8; 32] {
        self.receipt_key.verifying_key().to_bytes()
    }
}

/// Device registry entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub scheme: DeviceScheme,
    pub public_key: Vec<u8>,
    pub device_name: String,
    /// Currently effective shielded payout address (`zu…`).
    pub payout_address: String,
    pub pending_payout_address: Option<PendingAddressChange>,
    pub status: DeviceStatus,
    pub suspension_reason: Option<&'static str>,
    pub registered_at: u64,
    pub last_nonce: u64,
    pub last_seen_at: u64,
    pub invalid_shares: u32,
    pub accepted_shares_total: u64,
    pub rejected_shares_total: u64,
    pub paid_lem: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Suspended,
}

impl DeviceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            DeviceStatus::Active => "ACTIVE",
            DeviceStatus::Suspended => "SUSPENDED",
        }
    }
}

/// Pending payout-address change (24 h cooldown lock; old address stays effective).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAddressChange {
    pub new_address: String,
    pub requested_at: u64,
    pub effective_at: u64,
}

/// Registration request payload (`POST /v1/pool/register`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterDeviceRequest {
    pub device_name: String,
    pub scheme: String,
    pub public_key_hex: String,
    pub payout_address: String,
    pub nonce: u64,
    pub timestamp: u64,
    pub signature_hex: String,
}

/// Lease request payload (`POST /v1/pool/lease`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRequest {
    pub worker_pool_id: String,
    pub requested_hps: u64,
    pub duration_epochs: u32,
    pub payout_address: String,
    pub ack_pool_fee_bps: u32,
}

/// Successful share outcome returned to the worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareOutcome {
    pub accepted: bool,
    pub block_candidate: bool,
    pub block_accepted: bool,
    pub pow_hash: [u8; 32],
    pub work_hashes: u128,
    pub share_weight: u128,
    pub effective_hps_5m: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
}

/// Merged same-address recipient: `(address, total_lem, [(device_id, device_amount)])`.
type MergedPayout = (String, u64, Vec<(String, u64)>);

/// A queued (reserved) payout request waiting to be batched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutTicket {
    pub ticket_id: String,
    pub device_id: String,
    pub payout_address: String,
    pub amount_lem: u64,
    pub requested_at: u64,
}

/// Result of flushing queued payouts into one batched `ActionBundle`.
#[derive(Clone, Debug)]
pub struct FlushedPayout {
    pub payout_id: [u8; 32],
    pub txid: [u8; 32],
    pub total_lem: u64,
    pub fee_lem: u64,
    pub action_count: u8,
    pub built: BuiltPayout,
    pub receipts: Vec<PayoutReceipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayoutState {
    Queued,
    Broadcast,
    ConfirmedUnfinalized,
    Finalized,
    Unknown,
}

impl PayoutState {
    pub const fn as_str(self) -> &'static str {
        match self {
            PayoutState::Queued => "QUEUED",
            PayoutState::Broadcast => "BROADCAST",
            PayoutState::ConfirmedUnfinalized => "POW_UNFINALIZED",
            PayoutState::Finalized => "FINALIZED_QC",
            PayoutState::Unknown => "PAYOUT_UNKNOWN",
        }
    }
}

/// One recipient line of a broadcast payout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutLine {
    pub device_id: String,
    pub zu_address: String,
    pub amount_lem: u64,
    pub receipt: PayoutReceipt,
}

/// Broadcast payout record with finality tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayoutRecord {
    pub payout_id: [u8; 32],
    pub txid: [u8; 32],
    pub total_lem: u64,
    pub fee_lem: u64,
    pub action_count: u8,
    pub lines: Vec<PayoutLine>,
    pub created_at: u64,
    pub broadcast_height: u64,
    pub state: PayoutState,
    pub confirmations: u64,
    pub finalized_height: Option<u64>,
}

/// Pool/device status snapshot for `PoolStatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolStatus {
    pub network: String,
    pub height: u64,
    pub epoch: u32,
    pub pool_fee_bps: u32,
    pub min_payout_lem: u64,
    pub pool_hps: u64,
    pub active_leases: usize,
    pub workers_total: usize,
    pub workers_busy: usize,
    pub accepted_shares_total: u64,
    pub rejected_shares_total: u64,
    pub blocks_found: u64,
    pub share_verify_avg_micros: u64,
    pub device: Option<DeviceView>,
    pub payouts: Vec<PayoutRecord>,
    pub accrued_lem: u128,
    pub paid_lem: u128,
    pub pending_payout_lem: u128,
    pub finalized_lem: u128,
    pub unfinalized_lem: u128,
    pub now: u64,
}

/// Per-device view in `PoolStatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceView {
    pub device_id: String,
    pub status: DeviceStatus,
    pub payout_address: String,
    pub pending_payout_address: Option<PendingAddressChange>,
    pub accrued_lem: u128,
    pub paid_lem: u128,
    pub leases: Vec<Lease>,
    pub accepted_shares_total: u64,
    pub rejected_shares_total: u64,
}

/// The pool coordinator.
pub struct PoolCoordinator {
    pub config: PoolConfig,
    pub leases: LeaseManager,
    pub devices: BTreeMap<String, DeviceRecord>,
    by_pubkey: HashMap<Vec<u8>, String>,
    pub replay: HashMap<String, DeviceNonceState>,
    pub rate: RateLimiter,
    pub jobs: VecDeque<MiningJob>,
    accepted_shares: HashSet<([u8; 16], [u8; 32], String)>,
    pub pending_payouts: VecDeque<PayoutTicket>,
    pub payouts: Vec<PayoutRecord>,
    pub node: Option<NodeClient>,
    pub log: PoolLog,
    pub keys: PoolPayoutKeys,
    pub total_accepted_shares: u64,
    pub total_rejected_shares: u64,
    pub blocks_found: u64,
    pub share_verify_total_micros: u128,
    pub share_verify_count: u64,
    ticket_seq: u64,
}

/// Secret/forbidden field names that must never appear in any pool API request body.
pub const FORBIDDEN_SECRET_FIELDS: &[&str] = &[
    "spending_key",
    "spend_key",
    "view_key",
    "viewing_key",
    "seed",
    "mnemonic",
    "passphrase",
    "ask",
    "ivk",
    "ovk",
    "qsk",
    "nsk",
    "ak",
    "nk",
    "secret",
    "secret_key",
    "private_key",
    "privkey",
    "sk",
];

/// Recursively reject any request JSON that carries a spend/view/seed key field.
pub fn reject_secret_fields(v: &JsonValue) -> Result<(), PoolError> {
    match v {
        JsonValue::Object(fields) => {
            for (k, child) in fields {
                let norm = k.to_ascii_lowercase().replace('-', "_");
                if FORBIDDEN_SECRET_FIELDS.contains(&norm.as_str()) {
                    return Err(PoolError::InvalidRequest(
                        "secret key fields (spending_key/view_key/seed) are forbidden",
                    ));
                }
                reject_secret_fields(child)?;
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                reject_secret_fields(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl PoolCoordinator {
    pub fn new(config: PoolConfig, keys: PoolPayoutKeys) -> Result<Self, PoolError> {
        if config.pool_fee_bps > crate::payout::MAX_POOL_FEE_BPS {
            return Err(PoolError::InvalidRequest("pool_fee_bps must be ≤ 500"));
        }
        if config.min_payout_lem == 0 {
            return Err(PoolError::InvalidRequest("min_payout_lem must be > 0"));
        }
        let leases = LeaseManager::new(
            config.pool_fee_bps,
            config.min_lease_epochs,
            config.max_lease_epochs,
            &config.worker_pools,
        )?;
        let rate = RateLimiter::new(60, config.device_rps.max(1), config.global_rps.max(1));
        Ok(PoolCoordinator {
            config,
            leases,
            devices: BTreeMap::new(),
            by_pubkey: HashMap::new(),
            replay: HashMap::new(),
            rate,
            jobs: VecDeque::new(),
            accepted_shares: HashSet::new(),
            pending_payouts: VecDeque::new(),
            payouts: Vec::new(),
            node: None,
            log: PoolLog::new(),
            keys,
            total_accepted_shares: 0,
            total_rejected_shares: 0,
            blocks_found: 0,
            share_verify_total_micros: 0,
            share_verify_count: 0,
            ticket_seq: 0,
        })
    }

    pub fn with_node(mut self, node: NodeClient) -> Self {
        self.node = Some(node);
        self
    }

    fn node(&self) -> Result<&NodeClient, PoolError> {
        self.node
            .as_ref()
            .ok_or(PoolError::NodeRpc("coordinator has no node client".into()))
    }

    // ------------------------------------------------------------------------------------
    // Device registration / authentication
    // ------------------------------------------------------------------------------------

    /// `RegisterDevice`: verify the device-bound key signature, enforce `zu…` payout only,
    /// and record the device.
    pub fn register_device(
        &mut self,
        req: &RegisterDeviceRequest,
        now: u64,
    ) -> Result<DeviceRecord, PoolError> {
        if self.devices.len() >= self.config.max_devices {
            return Err(PoolError::QuotaExceeded("max registered devices reached"));
        }
        let name_len = req.device_name.chars().count();
        if name_len == 0
            || name_len > crate::device::MAX_DEVICE_NAME_LEN
            || req.device_name.chars().any(|c| c.is_control())
        {
            return Err(PoolError::InvalidRequest("invalid device_name"));
        }
        let scheme = DeviceScheme::parse(&req.scheme)?;
        let pubkey = hex::decode(&req.public_key_hex)
            .map_err(|_| PoolError::InvalidRequest("device public key must be hex"))?;
        validate_public_key(scheme, &pubkey)?;
        // Payout address rules: zu… only (E-0401 for tu…), verified before any registration.
        validate_zu_address(&req.payout_address, self.config.network)?;
        let device_id = derive_device_id(scheme, &pubkey);
        if self.devices.contains_key(&device_id) || self.by_pubkey.contains_key(&pubkey) {
            return Err(PoolError::DeviceAlreadyRegistered);
        }
        // Replay/TTL window on the registration nonce.
        if req.timestamp > now.saturating_add(TIMESTAMP_WINDOW_SECONDS)
            || now > req.timestamp && now - req.timestamp > TIMESTAMP_WINDOW_SECONDS
        {
            return Err(PoolError::ReplayDetected);
        }
        if req.nonce == 0 {
            return Err(PoolError::ReplayDetected);
        }
        let signature = hex::decode(&req.signature_hex)
            .map_err(|_| PoolError::InvalidRequest("signature must be hex"))?;
        let digest = registration_digest(
            self.config.network,
            scheme,
            &pubkey,
            &req.payout_address,
            &req.device_name,
            req.nonce,
            req.timestamp,
        );
        if !verify_digest_signature(scheme, &pubkey, &digest, &signature) {
            self.log.warn("register_signature_invalid");
            return Err(PoolError::InvalidSignature);
        }
        // Rate limit on the new device identity (never on an IP).
        self.rate.check(&device_id, now)?;
        let record = DeviceRecord {
            device_id: device_id.clone(),
            scheme,
            public_key: pubkey.clone(),
            device_name: req.device_name.clone(),
            payout_address: req.payout_address.clone(),
            pending_payout_address: None,
            status: DeviceStatus::Active,
            suspension_reason: None,
            registered_at: now,
            last_nonce: req.nonce,
            last_seen_at: now,
            invalid_shares: 0,
            accepted_shares_total: 0,
            rejected_shares_total: 0,
            paid_lem: 0,
        };
        self.devices.insert(device_id.clone(), record.clone());
        self.by_pubkey.insert(pubkey, device_id.clone());
        self.replay.insert(
            device_id,
            DeviceNonceState {
                last_nonce: req.nonce,
                last_seen_at: now,
            },
        );
        self.log.info("device_registered");
        Ok(record)
    }

    /// Authenticate a signed request against the registered device public key:
    /// signature over `request_digest(method, path, body, nonce, timestamp)`, strict
    /// monotonic nonce + ±300 s TTL window. A replay or bad signature suspends **only**
    /// that device public key (`SUSPENDED`), never a shared IP.
    pub fn authenticate(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        auth: &SignedRequestAuth,
        now: u64,
    ) -> Result<String, PoolError> {
        self.rate.check(&auth.device_id, now)?;
        let Some(device) = self.devices.get(&auth.device_id).cloned() else {
            return Err(PoolError::DeviceNotFound);
        };
        if device.status == DeviceStatus::Suspended {
            return Err(PoolError::DeviceSuspended(
                device.suspension_reason.unwrap_or("suspended"),
            ));
        }
        let signature = hex::decode(&auth.signature).map_err(|_| PoolError::InvalidSignature)?;
        let digest = request_digest(method, path, body, auth.nonce, auth.timestamp);
        if !verify_digest_signature(device.scheme, &device.public_key, &digest, &signature) {
            self.suspend_device(&auth.device_id, "invalid_signature");
            return Err(PoolError::InvalidSignature);
        }
        let state = self.replay.entry(auth.device_id.clone()).or_default();
        if state
            .check_and_record(auth.nonce, auth.timestamp, now, TIMESTAMP_WINDOW_SECONDS)
            .is_err()
        {
            self.suspend_device(&auth.device_id, "replay");
            return Err(PoolError::ReplayDetected);
        }
        if let Some(d) = self.devices.get_mut(&auth.device_id) {
            d.last_nonce = auth.nonce.max(d.last_nonce);
            d.last_seen_at = now;
        }
        Ok(auth.device_id.clone())
    }

    /// Suspend a single device public key (`SUSPENDED`). Other devices (including any
    /// behind the same IP) are unaffected.
    pub fn suspend_device(&mut self, device_id: &str, reason: &'static str) {
        if let Some(d) = self.devices.get_mut(device_id) {
            d.status = DeviceStatus::Suspended;
            d.suspension_reason = Some(reason);
        }
        self.log.warn("device_suspended");
    }

    /// Resume a suspended device (operator action).
    pub fn resume_device(&mut self, device_id: &str) -> Result<(), PoolError> {
        let d = self
            .devices
            .get_mut(device_id)
            .ok_or(PoolError::DeviceNotFound)?;
        if d.status == DeviceStatus::Suspended {
            d.status = DeviceStatus::Active;
            d.suspension_reason = None;
            d.invalid_shares = 0;
            // Require a fresh nonce greater than the last seen to prevent replay after resume.
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------
    // Mining jobs & shares
    // ------------------------------------------------------------------------------------

    /// Fetch a fresh `getblocktemplate` from `lemonzd` and register a new mining job.
    pub fn refresh_job(&mut self, now: u64) -> Result<MiningJob, PoolError> {
        let node = self.node()?.clone();
        let tpl = node.get_block_template(self.config.template_payout_address.as_deref())?;
        // Mark older jobs for other parents stale.
        for j in self.jobs.iter_mut() {
            if j.prev_hash != tpl.prev_hash || j.height != tpl.height {
                j.stale = true;
            }
        }
        let job = MiningJob::from_template(
            tpl.height,
            tpl.epoch,
            tpl.prev_hash,
            tpl.header_prefix,
            tpl.nonce_offset,
            tpl.timestamp,
            tpl.target,
            self.config.share_ratio,
            tpl.txs_hex,
            tpl.subsidy_lem,
            now,
        )?;
        if let Some(existing) = self.jobs.iter().find(|j| j.job_id == job.job_id) {
            return Ok(existing.clone());
        }
        while self.jobs.len() >= MAX_LIVE_JOBS {
            self.jobs.pop_front();
        }
        self.jobs.push_back(job.clone());
        Ok(job)
    }

    /// Latest job (refreshing from the node when stale or missing).
    pub fn current_job(&mut self, now: u64) -> Result<MiningJob, PoolError> {
        if let Some(last) = self.jobs.back() {
            if !last.stale && now.saturating_sub(last.created_at) < 30 {
                return Ok(last.clone());
            }
        }
        self.refresh_job(now)
    }

    fn find_job(&self, job_id: &[u8; 16]) -> Option<&MiningJob> {
        self.jobs.iter().find(|j| &j.job_id == job_id)
    }

    /// Verify and account one worker share. Invalid shares count against the submitting
    /// device only and (after `max_invalid_shares`) suspend that device public key.
    pub fn submit_share(
        &mut self,
        device_id: &str,
        lease_id: Option<&str>,
        sub: &ShareSubmission,
        now: u64,
    ) -> Result<ShareOutcome, PoolError> {
        let Some(device) = self.devices.get(device_id).cloned() else {
            return Err(PoolError::DeviceNotFound);
        };
        if device.status == DeviceStatus::Suspended {
            return Err(PoolError::DeviceSuspended(
                device.suspension_reason.unwrap_or("suspended"),
            ));
        }
        // Lease, when given, must belong to this device.
        if let Some(lid) = lease_id {
            let lease = self
                .leases
                .leases
                .get(lid)
                .ok_or(PoolError::LeaseNotFound)?;
            if lease.device_id != device_id {
                return Err(PoolError::LeaseNotFound);
            }
        }
        let job = self
            .find_job(&sub.job_id)
            .cloned()
            .ok_or(PoolError::StaleShare)?;
        let dedupe_key = (sub.job_id, sub.nonce, device_id.to_string());
        if self.accepted_shares.contains(&dedupe_key) {
            return Err(PoolError::DuplicateShare);
        }
        if job.stale {
            return Err(PoolError::StaleShare);
        }
        let (result, elapsed) = verify_share_timed(&job, &sub.nonce, &sub.solution);
        self.share_verify_count += 1;
        self.share_verify_total_micros += elapsed.as_micros();

        let verified: VerifiedShare = match result {
            Ok(v) => v,
            Err(e) => {
                self.total_rejected_shares += 1;
                if let Some(lid) = lease_id {
                    let _ = self.leases.record_rejected_share(lid, device_id);
                }
                if let Some(d) = self.devices.get_mut(device_id) {
                    d.rejected_shares_total += 1;
                    d.invalid_shares += 1;
                    let threshold = self.config.max_invalid_shares.max(1);
                    if d.invalid_shares >= threshold {
                        self.suspend_device(device_id, "invalid_share_threshold");
                    }
                }
                self.log.warn("share_rejected");
                return Err(e);
            }
        };
        self.accepted_shares.insert(dedupe_key);
        self.total_accepted_shares += 1;
        // Limit the dedupe set size (jobs roll over; keep bounded memory).
        if self.accepted_shares.len() > 200_000 {
            self.accepted_shares.clear();
        }
        if let Some(d) = self.devices.get_mut(device_id) {
            d.accepted_shares_total += 1;
            d.last_seen_at = now;
        }
        let mut effective_hps_5m = 0u64;
        let mut accepted_shares = 0u64;
        let mut rejected_shares = 0u64;
        if let Some(lid) = lease_id {
            self.leases
                .record_accepted_share(lid, device_id, verified.work_hashes, now)?;
            if let Some(l) = self.leases.leases.get(lid) {
                effective_hps_5m = l.effective_hps_5m;
                accepted_shares = l.accepted_shares;
                rejected_shares = l.rejected_shares;
            }
        } else if let Some(l) = self
            .leases
            .leases
            .values()
            .find(|l| l.device_id == device_id && l.status.is_live())
        {
            effective_hps_5m = l.effective_hps_5m;
            accepted_shares = l.accepted_shares;
            rejected_shares = l.rejected_shares;
        }

        let mut block_accepted = false;
        if verified.block_candidate {
            if let Some(full_header) = &verified.full_header {
                let node = self.node()?.clone();
                let submitted = node.submit_block(full_header, &job.txs_hex)?;
                let ok = submitted
                    .get("accepted")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if ok {
                    block_accepted = true;
                    self.blocks_found += 1;
                    let _ = self.leases.credit_block_reward(job.subsidy_lem, now);
                    // Tip moved: every job built on the previous parent is now stale.
                    for j in self.jobs.iter_mut() {
                        j.stale = true;
                    }
                    self.log.info("block_accepted");
                } else {
                    self.log.warn("block_rejected");
                }
            }
        }
        Ok(ShareOutcome {
            accepted: true,
            block_candidate: verified.block_candidate,
            block_accepted,
            pow_hash: verified.pow_hash,
            work_hashes: verified.work_hashes,
            share_weight: verified.work_hashes,
            effective_hps_5m,
            accepted_shares,
            rejected_shares,
        })
    }

    // ------------------------------------------------------------------------------------
    // Leases
    // ------------------------------------------------------------------------------------

    /// `RequestLease`: only real free worker capacity is allocated; otherwise
    /// `CAPACITY_REJECTED`.
    pub fn request_lease(
        &mut self,
        device_id: &str,
        req: &LeaseRequest,
        now: u64,
    ) -> Result<Lease, PoolError> {
        let device = self
            .devices
            .get(device_id)
            .cloned()
            .ok_or(PoolError::DeviceNotFound)?;
        if device.status == DeviceStatus::Suspended {
            return Err(PoolError::DeviceSuspended(
                device.suspension_reason.unwrap_or("suspended"),
            ));
        }
        self.promote_payout_changes(now);
        let device = self
            .devices
            .get(device_id)
            .cloned()
            .ok_or(PoolError::DeviceNotFound)?;
        // A lease may only pay to the device's registered effective zu address.
        validate_zu_address(&req.payout_address, self.config.network)?;
        if req.payout_address != device.payout_address {
            return Err(PoolError::InvalidPayoutAddress(
                "lease payout_address must equal the device's registered zu address",
            ));
        }
        let lease = self.leases.request_lease(
            device_id,
            &req.worker_pool_id,
            req.requested_hps,
            req.duration_epochs,
            &device.payout_address,
            req.ack_pool_fee_bps,
            now,
        )?;
        self.log.info("lease_created");
        Ok(lease)
    }

    /// `LeaseHeartbeat`: refresh lease liveness and return the live accounting view.
    pub fn lease_heartbeat(
        &mut self,
        device_id: &str,
        lease_id: &str,
        now: u64,
    ) -> Result<Lease, PoolError> {
        self.leases.heartbeat(lease_id, device_id, now)?;
        let lease = self
            .leases
            .leases
            .get(lease_id)
            .cloned()
            .ok_or(PoolError::LeaseNotFound)?;
        Ok(lease)
    }

    pub fn stop_lease(
        &mut self,
        device_id: &str,
        lease_id: &str,
        now: u64,
    ) -> Result<LeaseStatus, PoolError> {
        let status = self.leases.stop_lease(lease_id, device_id, now)?;
        self.log.info("lease_stopped");
        Ok(status)
    }

    // ------------------------------------------------------------------------------------
    // Payout address change (24 h cooldown lock)
    // ------------------------------------------------------------------------------------

    /// Request a payout-address change (new `zu…` only). During the **24 h cooldown**
    /// the old address remains effective and receives all payouts.
    pub fn request_payout_address_change(
        &mut self,
        device_id: &str,
        new_address: &str,
        now: u64,
    ) -> Result<PendingAddressChange, PoolError> {
        validate_zu_address(new_address, self.config.network)?;
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(PoolError::DeviceNotFound)?;
        if device.status == DeviceStatus::Suspended {
            return Err(PoolError::DeviceSuspended(
                device.suspension_reason.unwrap_or("suspended"),
            ));
        }
        if new_address == device.payout_address {
            return Err(PoolError::InvalidRequest(
                "new payout address equals current address",
            ));
        }
        let change = PendingAddressChange {
            new_address: new_address.to_string(),
            requested_at: now,
            effective_at: now + PAYOUT_ADDRESS_COOLDOWN_SECONDS,
        };
        device.pending_payout_address = Some(change.clone());
        self.log.info("payout_address_change_requested");
        Ok(change)
    }

    /// Cancel a pending payout-address change (old address retained).
    pub fn cancel_payout_address_change(&mut self, device_id: &str) -> Result<(), PoolError> {
        let device = self
            .devices
            .get_mut(device_id)
            .ok_or(PoolError::DeviceNotFound)?;
        device.pending_payout_address = None;
        self.log.info("payout_address_change_cancelled");
        Ok(())
    }

    /// Promote any pending address changes whose 24 h cooldown has elapsed.
    pub fn promote_payout_changes(&mut self, now: u64) -> usize {
        let mut promoted: Vec<(String, String)> = Vec::new();
        for (id, d) in self.devices.iter_mut() {
            if let Some(p) = &d.pending_payout_address {
                if now >= p.effective_at {
                    promoted.push((id.clone(), p.new_address.clone()));
                    d.payout_address = p.new_address.clone();
                    d.pending_payout_address = None;
                }
            }
        }
        for (id, addr) in &promoted {
            self.leases.update_device_payout_address(id, addr);
        }
        if !promoted.is_empty() {
            self.log.info("payout_address_change_effective");
        }
        promoted.len()
    }

    // ------------------------------------------------------------------------------------
    // Payouts
    // ------------------------------------------------------------------------------------

    /// `RequestPayout`: reserve an amount from the device's accrued lease balance down to
    /// its registered effective `zu…` address. The ticket is queued for the next batch
    /// (up to 8 recipients → padded 8-action `ActionBundle`, 32,768 B bucket).
    pub fn request_payout(
        &mut self,
        device_id: &str,
        amount_lem: Option<u64>,
        now: u64,
    ) -> Result<PayoutTicket, PoolError> {
        self.promote_payout_changes(now);
        let device = self
            .devices
            .get(device_id)
            .cloned()
            .ok_or(PoolError::DeviceNotFound)?;
        if device.status == DeviceStatus::Suspended {
            return Err(PoolError::DeviceSuspended(
                device.suspension_reason.unwrap_or("suspended"),
            ));
        }
        // Shielded-only payout: re-validate the registered address every time.
        validate_zu_address(&device.payout_address, self.config.network)?;
        let accrued = self.leases.device_accrued_lem(device_id);
        let amount = amount_lem.map(|a| a as u128).unwrap_or(accrued);
        if accrued < self.config.min_payout_lem as u128
            || amount < self.config.min_payout_lem as u128
        {
            return Err(PoolError::PayoutBelowThreshold {
                accrued_lem: u64::try_from(accrued).unwrap_or(u64::MAX),
                threshold_lem: self.config.min_payout_lem,
            });
        }
        if amount > accrued {
            return Err(PoolError::InsufficientBalance {
                available_lem: u64::try_from(accrued).unwrap_or(u64::MAX),
                requested_lem: u64::try_from(amount).unwrap_or(u64::MAX),
            });
        }
        let amount_u64 =
            u64::try_from(amount).map_err(|_| PoolError::InvalidRequest("amount overflow"))?;
        // Reserve the amount so it cannot be double-requested.
        self.leases.deduct_device_accrual(device_id, amount);
        self.ticket_seq += 1;
        let tid = hash::domain_hash(
            "LEC-pool-v1-ticket",
            &[
                device_id.as_bytes(),
                &amount_u64.to_le_bytes(),
                &now.to_le_bytes(),
                &self.ticket_seq.to_le_bytes(),
            ],
        );
        let ticket = PayoutTicket {
            ticket_id: format!("pt_{}", hex::encode(&tid[..12])),
            device_id: device_id.to_string(),
            payout_address: device.payout_address.clone(),
            amount_lem: amount_u64,
            requested_at: now,
        };
        self.pending_payouts.push_back(ticket.clone());
        self.log.info("payout_requested");
        Ok(ticket)
    }

    /// Flush up to 8 queued payout tickets into one batched, signed `ActionBundle` and
    /// broadcast it via `sendrawtransaction`.
    pub fn flush_payouts(&mut self, now: u64) -> Result<Option<FlushedPayout>, PoolError> {
        if self.pending_payouts.is_empty() {
            return Ok(None);
        }
        // Take up to 8 tickets; merge same-address amounts (still ≤ 8 recipients).
        let take_n = self.pending_payouts.len().min(8);
        let tickets: Vec<PayoutTicket> = self.pending_payouts.drain(..take_n).collect();
        let mut merged: Vec<MergedPayout> = Vec::new();
        for t in &tickets {
            if let Some(entry) = merged
                .iter_mut()
                .find(|(addr, _, _)| addr == &t.payout_address)
            {
                entry.1 = entry.1.saturating_add(t.amount_lem);
                entry.2.push((t.device_id.clone(), t.amount_lem));
            } else {
                merged.push((
                    t.payout_address.clone(),
                    t.amount_lem,
                    vec![(t.device_id.clone(), t.amount_lem)],
                ));
            }
        }
        let recipients: Vec<PayoutRecipient> = merged
            .iter()
            .map(|(addr, amount, _)| PayoutRecipient {
                address: addr.clone(),
                amount_lem: *amount,
            })
            .collect();

        let refund_all = |leases: &mut LeaseManager, tickets: &[PayoutTicket]| {
            for t in tickets {
                leases.refund_device_accrual(&t.device_id, t.amount_lem as u128);
            }
        };

        let node = match self.node.clone() {
            Some(n) => n,
            None => {
                refund_all(&mut self.leases, &tickets);
                return Err(PoolError::NodeRpc("coordinator has no node client".into()));
            }
        };
        let anchor: AnchorRef = match node.get_tip_anchor() {
            Ok(a) => a,
            Err(e) => {
                refund_all(&mut self.leases, &tickets);
                return Err(e);
            }
        };
        let params = PayoutBatchParams {
            network: self.config.network,
            consensus_branch: self.config.consensus_branch,
            anchor,
            fee_schedule: self.config.fee_schedule,
            expiry_height: anchor
                .height
                .saturating_add(self.config.expiry_height_delta),
            treasury_prev_txid: self.keys.treasury_prev_txid,
            treasury_prev_vout: self.keys.treasury_prev_vout,
            pool_ask: self.keys.ask,
            pool_ovk: self.keys.ovk,
            rng_seed: None,
        };
        let built = match build_payout_batch(&recipients, &params) {
            Ok(b) => b,
            Err(e) => {
                refund_all(&mut self.leases, &tickets);
                return Err(e);
            }
        };
        let tx_hex = encode_tx_hex(&built.state_tx);
        let txid = match node.send_raw_transaction_hex(&tx_hex) {
            Ok(t) => t,
            Err(e) => {
                refund_all(&mut self.leases, &tickets);
                return Err(e);
            }
        };
        if txid != built.txid {
            self.log.warn("payout_txid_mismatch");
        }
        let broadcast_height = node
            .get_info()
            .ok()
            .and_then(|i| i.get("height").and_then(|v| v.as_u64()))
            .unwrap_or(anchor.height);

        // Build per-device signed receipts.
        let mut receipts: Vec<PayoutReceipt> = Vec::new();
        let mut lines: Vec<PayoutLine> = Vec::new();
        for (addr, _total, device_amounts) in &merged {
            for (device_id, dev_amount) in device_amounts {
                let mut r = PayoutReceipt {
                    payout_id: built.payout_id,
                    txid,
                    total_lem: built.total_lem,
                    fee_lem: built.fee_lem,
                    action_count: built.padded_count,
                    payout_address: addr.clone(),
                    amount_lem: *dev_amount,
                    created_at: now,
                    pool_signature: Vec::new(),
                };
                r.sign(&self.keys.receipt_key);
                receipts.push(r.clone());
                if let Some(d) = self.devices.get_mut(device_id) {
                    d.paid_lem = d.paid_lem.saturating_add(*dev_amount as u128);
                }
                lines.push(PayoutLine {
                    device_id: device_id.clone(),
                    zu_address: addr.clone(),
                    amount_lem: *dev_amount,
                    receipt: r,
                });
            }
        }
        let record = PayoutRecord {
            payout_id: built.payout_id,
            txid,
            total_lem: built.total_lem,
            fee_lem: built.fee_lem,
            action_count: built.padded_count,
            lines: lines.clone(),
            created_at: now,
            broadcast_height,
            state: PayoutState::Broadcast,
            confirmations: 0,
            finalized_height: None,
        };
        self.payouts.push(record);
        self.log.info("payout_broadcast");
        Ok(Some(FlushedPayout {
            payout_id: built.payout_id,
            txid,
            total_lem: built.total_lem,
            fee_lem: built.fee_lem,
            action_count: built.padded_count,
            built,
            receipts,
        }))
    }

    /// Refresh payout finality states from `getinfo` (`FINALIZED_QC` vs `POW_UNFINALIZED`).
    pub fn sync_payouts(&mut self, _now: u64) -> Result<(), PoolError> {
        let node = self.node()?.clone();
        let info = node.get_info()?;
        let tip = info.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
        let fin = info
            .get("finalized_height")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        for p in self.payouts.iter_mut() {
            if p.state == PayoutState::Finalized {
                continue;
            }
            if fin >= p.broadcast_height && fin > 0 {
                p.state = PayoutState::Finalized;
                p.finalized_height = Some(fin);
                p.confirmations = tip.saturating_sub(p.broadcast_height) + 1;
            } else if tip > p.broadcast_height {
                p.state = PayoutState::ConfirmedUnfinalized;
                p.confirmations = tip.saturating_sub(p.broadcast_height) + 1;
            } else {
                p.state = PayoutState::Broadcast;
                p.confirmations = 0;
            }
        }
        Ok(())
    }

    /// `PoolStatus` snapshot. `device_id = None` returns pool-wide stats only.
    pub fn pool_status(
        &mut self,
        device_id: Option<&str>,
        now: u64,
    ) -> Result<PoolStatus, PoolError> {
        self.promote_payout_changes(now);
        self.leases.tick(now);
        let _ = self.sync_payouts(now);
        let (height, epoch) = self
            .jobs
            .back()
            .map(|j| (j.height.saturating_sub(1), j.epoch))
            .unwrap_or((0, 0));
        let pool_hps: u64 = self
            .leases
            .leases
            .values()
            .filter(|l| matches!(l.status, LeaseStatus::Active | LeaseStatus::Degraded))
            .map(|l| l.effective_hps_5m)
            .sum();
        let active_leases = self
            .leases
            .leases
            .values()
            .filter(|l| l.status.is_live())
            .count();
        let workers_total = self.leases.workers.len();
        let workers_busy = self
            .leases
            .workers
            .values()
            .filter(|w| w.lease_id.is_some())
            .count();
        let avg_micros = if self.share_verify_count > 0 {
            (self.share_verify_total_micros / self.share_verify_count as u128) as u64
        } else {
            0
        };
        let mut finalized_lem: u128 = 0;
        let mut unfinalized_lem: u128 = 0;
        for p in &self.payouts {
            match p.state {
                PayoutState::Finalized => {
                    finalized_lem = finalized_lem.saturating_add(p.total_lem as u128)
                }
                PayoutState::ConfirmedUnfinalized
                | PayoutState::Broadcast
                | PayoutState::Unknown => {
                    unfinalized_lem = unfinalized_lem.saturating_add(p.total_lem as u128)
                }
                PayoutState::Queued => {}
            }
        }
        let pending_payout_lem: u128 = if device_id.is_some() {
            self.pending_payouts
                .iter()
                .filter(|t| Some(t.device_id.as_str()) == device_id)
                .map(|t| t.amount_lem as u128)
                .sum()
        } else {
            self.pending_payouts
                .iter()
                .map(|t| t.amount_lem as u128)
                .sum()
        };
        let device = match device_id {
            Some(id) => {
                let d = self.devices.get(id).ok_or(PoolError::DeviceNotFound)?;
                let leases: Vec<Lease> = self
                    .leases
                    .leases
                    .values()
                    .filter(|l| l.device_id == id)
                    .cloned()
                    .collect();
                Some(DeviceView {
                    device_id: d.device_id.clone(),
                    status: d.status,
                    payout_address: d.payout_address.clone(),
                    pending_payout_address: d.pending_payout_address.clone(),
                    accrued_lem: self.leases.device_accrued_lem(id),
                    paid_lem: d.paid_lem,
                    leases,
                    accepted_shares_total: d.accepted_shares_total,
                    rejected_shares_total: d.rejected_shares_total,
                })
            }
            None => None,
        };
        let payouts = match device_id {
            Some(id) => self
                .payouts
                .iter()
                .filter(|p| p.lines.iter().any(|l| l.device_id == id))
                .cloned()
                .collect(),
            None => self.payouts.clone(),
        };
        let accrued = device_id
            .map(|id| self.leases.device_accrued_lem(id))
            .unwrap_or_else(|| self.leases.leases.values().map(|l| l.accrued_lem).sum());
        let paid = device_id
            .and_then(|id| self.devices.get(id))
            .map(|d| d.paid_lem)
            .unwrap_or_else(|| self.devices.values().map(|d| d.paid_lem).sum());
        Ok(PoolStatus {
            network: format!("{:?}", self.config.network).to_ascii_lowercase(),
            height,
            epoch,
            pool_fee_bps: self.config.pool_fee_bps,
            min_payout_lem: self.config.min_payout_lem,
            pool_hps,
            active_leases,
            workers_total,
            workers_busy,
            accepted_shares_total: self.total_accepted_shares,
            rejected_shares_total: self.total_rejected_shares,
            blocks_found: self.blocks_found,
            share_verify_avg_micros: avg_micros,
            device,
            payouts,
            accrued_lem: accrued,
            paid_lem: paid,
            pending_payout_lem,
            finalized_lem,
            unfinalized_lem,
            now,
        })
    }
}

/// Format a `PoolStatus` as JSON for the API.
pub fn pool_status_json(s: &PoolStatus) -> JsonValue {
    let leases = |list: &[Lease]| {
        JsonValue::Array(
            list.iter()
                .map(|l| {
                    JsonValue::Object(vec![
                        ("lease_id".into(), JsonValue::Str(l.lease_id.clone())),
                        ("status".into(), JsonValue::Str(l.status.as_str().into())),
                        (
                            "worker_pool_id".into(),
                            JsonValue::Str(l.worker_pool_id.clone()),
                        ),
                        (
                            "requested_hps".into(),
                            JsonValue::Int(l.requested_hps as i128),
                        ),
                        ("nominal_hps".into(), JsonValue::Int(l.nominal_hps as i128)),
                        (
                            "allocated_workers".into(),
                            JsonValue::Array(
                                l.allocated_workers
                                    .iter()
                                    .map(|w| JsonValue::Str(w.clone()))
                                    .collect(),
                            ),
                        ),
                        (
                            "effective_hps_5m".into(),
                            JsonValue::Int(l.effective_hps_5m as i128),
                        ),
                        (
                            "accepted_shares".into(),
                            JsonValue::Int(l.accepted_shares as i128),
                        ),
                        (
                            "rejected_shares".into(),
                            JsonValue::Int(l.rejected_shares as i128),
                        ),
                        ("est_lec_lem".into(), JsonValue::Int(l.est_lec_lem as i128)),
                        (
                            "accrued_lem".into(),
                            JsonValue::Int(l.accrued_lem.min(i128::MAX as u128) as i128),
                        ),
                        (
                            "pool_fee_bps".into(),
                            JsonValue::Int(l.pool_fee_bps as i128),
                        ),
                        (
                            "duration_epochs".into(),
                            JsonValue::Int(l.duration_epochs as i128),
                        ),
                        ("started_at".into(), JsonValue::Int(l.started_at as i128)),
                        ("expires_at".into(), JsonValue::Int(l.expires_at as i128)),
                        (
                            "payout_address".into(),
                            JsonValue::Str(l.payout_address.clone()),
                        ),
                    ])
                })
                .collect(),
        )
    };
    let payouts = |list: &[PayoutRecord]| {
        JsonValue::Array(
            list.iter()
                .map(|p| {
                    JsonValue::Object(vec![
                        ("payout_id".into(), JsonValue::Str(hex::encode(p.payout_id))),
                        ("txid".into(), JsonValue::Str(hex::encode(p.txid))),
                        ("total_lem".into(), JsonValue::Int(p.total_lem as i128)),
                        ("fee_lem".into(), JsonValue::Int(p.fee_lem as i128)),
                        (
                            "action_count".into(),
                            JsonValue::Int(p.action_count as i128),
                        ),
                        ("state".into(), JsonValue::Str(p.state.as_str().into())),
                        (
                            "confirmations".into(),
                            JsonValue::Int(p.confirmations as i128),
                        ),
                        (
                            "finalized_height".into(),
                            p.finalized_height
                                .map(|h| JsonValue::Int(h as i128))
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "lines".into(),
                            JsonValue::Array(
                                p.lines
                                    .iter()
                                    .map(|l| {
                                        JsonValue::Object(vec![
                                            (
                                                "zu_address".into(),
                                                JsonValue::Str(l.zu_address.clone()),
                                            ),
                                            (
                                                "amount_lem".into(),
                                                JsonValue::Int(l.amount_lem as i128),
                                            ),
                                            (
                                                "receipt_signature".into(),
                                                JsonValue::Str(hex::encode(
                                                    &l.receipt.pool_signature,
                                                )),
                                            ),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect(),
        )
    };
    let dev = match &s.device {
        Some(d) => JsonValue::Object(vec![
            ("device_id".into(), JsonValue::Str(d.device_id.clone())),
            (
                "device_status".into(),
                JsonValue::Str(d.status.as_str().into()),
            ),
            (
                "payout_address".into(),
                JsonValue::Str(d.payout_address.clone()),
            ),
            (
                "pending_payout_address".into(),
                match &d.pending_payout_address {
                    Some(p) => JsonValue::Object(vec![
                        ("new_address".into(), JsonValue::Str(p.new_address.clone())),
                        (
                            "effective_at".into(),
                            JsonValue::Int(p.effective_at as i128),
                        ),
                    ]),
                    None => JsonValue::Null,
                },
            ),
            (
                "accrued_lem".into(),
                JsonValue::Int(d.accrued_lem.min(i128::MAX as u128) as i128),
            ),
            (
                "paid_lem".into(),
                JsonValue::Int(d.paid_lem.min(i128::MAX as u128) as i128),
            ),
            (
                "accepted_shares_total".into(),
                JsonValue::Int(d.accepted_shares_total as i128),
            ),
            (
                "rejected_shares_total".into(),
                JsonValue::Int(d.rejected_shares_total as i128),
            ),
            ("leases".into(), leases(&d.leases)),
        ]),
        None => JsonValue::Null,
    };
    JsonValue::Object(vec![
        ("network".into(), JsonValue::Str(s.network.clone())),
        ("height".into(), JsonValue::Int(s.height as i128)),
        ("epoch".into(), JsonValue::Int(s.epoch as i128)),
        (
            "pool_fee_bps".into(),
            JsonValue::Int(s.pool_fee_bps as i128),
        ),
        (
            "min_payout_lem".into(),
            JsonValue::Int(s.min_payout_lem as i128),
        ),
        ("pool_hps".into(), JsonValue::Int(s.pool_hps as i128)),
        (
            "active_leases".into(),
            JsonValue::Int(s.active_leases as i128),
        ),
        (
            "workers_total".into(),
            JsonValue::Int(s.workers_total as i128),
        ),
        (
            "workers_busy".into(),
            JsonValue::Int(s.workers_busy as i128),
        ),
        (
            "accepted_shares_total".into(),
            JsonValue::Int(s.accepted_shares_total as i128),
        ),
        (
            "rejected_shares_total".into(),
            JsonValue::Int(s.rejected_shares_total as i128),
        ),
        (
            "blocks_found".into(),
            JsonValue::Int(s.blocks_found as i128),
        ),
        (
            "share_verify_avg_micros".into(),
            JsonValue::Int(s.share_verify_avg_micros as i128),
        ),
        ("device".into(), dev),
        ("payouts".into(), payouts(&s.payouts)),
        (
            "accrued_lem".into(),
            JsonValue::Int(s.accrued_lem.min(i128::MAX as u128) as i128),
        ),
        (
            "paid_lem".into(),
            JsonValue::Int(s.paid_lem.min(i128::MAX as u128) as i128),
        ),
        (
            "pending_payout_lem".into(),
            JsonValue::Int(s.pending_payout_lem.min(i128::MAX as u128) as i128),
        ),
        (
            "finalized_lem".into(),
            JsonValue::Int(s.finalized_lem.min(i128::MAX as u128) as i128),
        ),
        (
            "unfinalized_lem".into(),
            JsonValue::Int(s.unfinalized_lem.min(i128::MAX as u128) as i128),
        ),
        ("now".into(), JsonValue::Int(s.now as i128)),
    ])
}

/// Helper used by tests/API: current effective hashrate window length in seconds.
pub const fn effective_hps_window_seconds() -> u64 {
    EFFECTIVE_HPS_WINDOW_SECONDS
}

/// Helper: the miner reward of a block of `subsidy_lem` (informational).
pub fn miner_reward_lem(subsidy_lem: u64) -> u64 {
    split_reward(subsidy_lem).miner_lem
}
