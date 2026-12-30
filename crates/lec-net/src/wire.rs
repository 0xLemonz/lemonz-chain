//! Canonical LEC1 P2P wire messages and strict per-channel message kinds.

use crate::error::NetError;
use crate::frame::WireFrame;
use core::fmt;

pub const PROTO_PEER: &str = "/lec/peer/v1";
pub const PROTO_TX: &str = "/lec/tx/v1";
pub const PROTO_BLOCK: &str = "/lec/block/v1";
pub const PROTO_FINALITY: &str = "/lec/finality/v1";
pub const PROTO_ENCMEMPOOL: &str = "/lec/encmempool/v1";
pub const PROTO_DANDELION: &str = "/lec/dandelion/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Channel {
    Peer,
    Tx,
    Block,
    Finality,
    EncMempool,
    Dandelion,
}

impl Channel {
    pub const fn id(self) -> u8 {
        match self {
            Channel::Peer => 1,
            Channel::Tx => 2,
            Channel::Block => 3,
            Channel::Finality => 4,
            Channel::EncMempool => 5,
            Channel::Dandelion => 6,
        }
    }

    pub const fn from_id(id: u8) -> Option<Channel> {
        match id {
            1 => Some(Channel::Peer),
            2 => Some(Channel::Tx),
            3 => Some(Channel::Block),
            4 => Some(Channel::Finality),
            5 => Some(Channel::EncMempool),
            6 => Some(Channel::Dandelion),
            _ => None,
        }
    }

    pub const fn protocol(self) -> &'static str {
        match self {
            Channel::Peer => PROTO_PEER,
            Channel::Tx => PROTO_TX,
            Channel::Block => PROTO_BLOCK,
            Channel::Finality => PROTO_FINALITY,
            Channel::EncMempool => PROTO_ENCMEMPOOL,
            Channel::Dandelion => PROTO_DANDELION,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Channel::Peer => "peer",
            Channel::Tx => "tx",
            Channel::Block => "block",
            Channel::Finality => "finality",
            Channel::EncMempool => "encmempool",
            Channel::Dandelion => "dandelion",
        }
    }
}

pub const fn channel_name(channel: Channel) -> &'static str {
    channel.name()
}

/// Message kind tags. Each channel only accepts its own whitelist (`E-0702` otherwise).
pub mod kinds {
    // Peer
    pub const PING: u8 = 1;
    pub const PONG: u8 = 2;
    pub const STATUS: u8 = 3;
    // Shared
    pub const ACK: u8 = 4;
    pub const ERROR: u8 = 255;
    // Tx (fluffed/public mempool only)
    pub const TX_INV: u8 = 10;
    pub const TX_GETDATA: u8 = 11;
    pub const TX_PUSH: u8 = 12;
    pub const TX_BATCH: u8 = 13;
    // Block (full/compact block payloads, never tx-only on this channel)
    pub const GET_BLOCK: u8 = 20;
    pub const BLOCK_DATA: u8 = 21;
    pub const BLOCK_ANNOUNCE: u8 = 22;
    pub const GET_HEADERS: u8 = 23;
    pub const HEADERS: u8 = 24;
    // Finality
    pub const FINALITY_CERT: u8 = 30;
    pub const GET_FINALITY: u8 = 31;
    pub const FINALITY_DATA: u8 = 32;
    // Encrypted mempool
    pub const ENC_SUBMIT: u8 = 40;
    pub const ENC_SHARE: u8 = 41;
    pub const ENC_ACK: u8 = 42;
    // Dandelion (stem)
    pub const STEM_TX: u8 = 50;
    pub const FLUFF_TX: u8 = 51;
    pub const STEM_ACK: u8 = 52;
}

/// Allowed message kinds per channel (strict isolation).
pub fn kind_allowed(channel: Channel, kind: u8) -> bool {
    use kinds::*;
    match channel {
        Channel::Peer => matches!(kind, PING | PONG | STATUS | ACK | ERROR),
        Channel::Tx => matches!(kind, TX_INV | TX_GETDATA | TX_PUSH | TX_BATCH | ACK | ERROR),
        Channel::Block => matches!(
            kind,
            GET_BLOCK | BLOCK_DATA | BLOCK_ANNOUNCE | GET_HEADERS | HEADERS | ACK | ERROR
        ),
        Channel::Finality => matches!(
            kind,
            FINALITY_CERT | GET_FINALITY | FINALITY_DATA | ACK | ERROR
        ),
        Channel::EncMempool => matches!(kind, ENC_SUBMIT | ENC_SHARE | ENC_ACK | ACK | ERROR),
        Channel::Dandelion => matches!(kind, STEM_TX | FLUFF_TX | STEM_ACK | ACK | ERROR),
    }
}

/// Validate message kind for channel and return `E-0702` on mismatch.
pub fn validate_kind(channel: Channel, kind: u8) -> Result<(), NetError> {
    if kind_allowed(channel, kind) {
        Ok(())
    } else {
        Err(NetError::ChannelViolation(
            "message kind not permitted on this protocol channel",
        ))
    }
}

/// 64-byte transaction identity: `txid (32 B) || wtxid (32 B)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Wtxid64(pub [u8; 64]);

impl Wtxid64 {
    pub fn from_txid_wtxid(txid: [u8; 32], wtxid: [u8; 32]) -> Self {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&txid);
        b[32..].copy_from_slice(&wtxid);
        Wtxid64(b)
    }

    pub fn txid(&self) -> [u8; 32] {
        self.0[..32].try_into().unwrap()
    }

    pub fn wtxid(&self) -> [u8; 32] {
        self.0[32..].try_into().unwrap()
    }

    /// Deterministic 64-byte identity from opaque transaction bytes (used by the node
    /// adapter: `txid` is bound into the encoded tx; the wtxid half is domain-hashed).
    pub fn from_tx_bytes(txid: [u8; 32], tx_bytes: &[u8]) -> Self {
        let wtxid = lec_primitives::hash::domain_hash("LEC-v1-wtxid", &[tx_bytes]);
        Self::from_txid_wtxid(txid, wtxid)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, NetError> {
        let bytes = hex::decode(s).map_err(|_| NetError::InvalidInput("bad wtxid hex"))?;
        if bytes.len() != 64 {
            return Err(NetError::InvalidInput("wtxid must be 64 bytes"));
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&bytes);
        Ok(Wtxid64(out))
    }
}

impl fmt::Display for Wtxid64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// `wtxid`-keyed dedup set with a capacity ceiling.
#[derive(Clone, Debug, Default)]
pub struct TxDedup {
    seen: std::collections::HashSet<Wtxid64>,
    max_entries: usize,
}

impl TxDedup {
    pub fn new(max_entries: usize) -> Self {
        TxDedup {
            seen: std::collections::HashSet::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Insert; returns true if this was new.
    pub fn insert(&mut self, key: Wtxid64) -> bool {
        if self.seen.len() >= self.max_entries {
            if self.seen.contains(&key) {
                return false;
            }
            // deterministic age-out is handled by node storage; keep bounded deterministically
            if let Some(oldest) = self.seen.iter().min().copied() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key)
    }

    pub fn contains(&self, key: &Wtxid64) -> bool {
        self.seen.contains(key)
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Compute missing keys from an inventory message.
    pub fn missing(&self, keys: &[Wtxid64]) -> Vec<Wtxid64> {
        keys.iter().filter(|k| !self.contains(k)).copied().collect()
    }
}

/// A decoded wire message (kind + canonical payload). Channel is carried by the frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireMessage {
    pub kind: u8,
    pub payload: Vec<u8>,
    /// Optional explicit bucket size (16,384 or 32,768). For tx frames this is chosen
    /// from the padded action count (2 -> 16,384, 8 -> 32,768).
    pub bucket_hint: Option<usize>,
}

impl WireMessage {
    pub fn new(kind: u8, payload: Vec<u8>) -> Self {
        WireMessage {
            kind,
            payload,
            bucket_hint: None,
        }
    }

    pub fn with_bucket(mut self, bucket: usize) -> Self {
        self.bucket_hint = Some(bucket);
        self
    }

    pub fn to_frame(
        &self,
        channel: Channel,
        bucket_hint: Option<usize>,
    ) -> Result<WireFrame, NetError> {
        validate_kind(channel, self.kind)?;
        WireFrame::new(
            channel,
            self.kind,
            self.payload.clone(),
            self.bucket_hint.or(bucket_hint),
        )
    }

    pub fn from_frame(channel: Channel, frame: &WireFrame) -> Result<Self, NetError> {
        if frame.channel() != channel {
            return Err(NetError::ChannelViolation("frame channel != expected"));
        }
        validate_kind(channel, frame.kind())?;
        let bucket_hint = match frame {
            WireFrame::Bucket(b) => Some(b.bucket),
            WireFrame::Plain(_) => None,
        };
        Ok(WireMessage {
            kind: frame.kind(),
            payload: frame.payload().to_vec(),
            bucket_hint,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Payload codecs (strict, no trailing bytes)
// ---------------------------------------------------------------------------------------------

pub fn encode_ping() -> Vec<u8> {
    Vec::new()
}

pub fn encode_status(height: u64, hash: [u8; 32], finalized_height: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&finalized_height.to_le_bytes());
    out
}

pub fn decode_status(p: &[u8]) -> Result<(u64, [u8; 32], u64), NetError> {
    if p.len() != 48 {
        return Err(NetError::InvalidInput("status payload length"));
    }
    let height = u64::from_le_bytes(p[0..8].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&p[8..40]);
    let fh = u64::from_le_bytes(p[40..48].try_into().unwrap());
    Ok((height, hash, fh))
}

pub fn encode_inv(keys: &[Wtxid64]) -> Result<Vec<u8>, NetError> {
    if keys.len() > 1024 {
        return Err(NetError::InvalidInput("too many inv keys"));
    }
    let mut out = Vec::with_capacity(2 + keys.len() * 64);
    out.extend_from_slice(&(keys.len() as u16).to_le_bytes());
    for k in keys {
        out.extend_from_slice(&k.0);
    }
    Ok(out)
}

pub fn decode_inv(p: &[u8]) -> Result<Vec<Wtxid64>, NetError> {
    if p.len() < 2 {
        return Err(NetError::InvalidInput("truncated inv"));
    }
    let count = u16::from_le_bytes([p[0], p[1]]) as usize;
    if count > 1024 || p.len() != 2 + count * 64 {
        return Err(NetError::InvalidInput("inv length/count mismatch"));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut b = [0u8; 64];
        b.copy_from_slice(&p[2 + i * 64..2 + (i + 1) * 64]);
        out.push(Wtxid64(b));
    }
    Ok(out)
}

pub fn encode_tx_push(key: Wtxid64, tx_bytes: &[u8]) -> Result<Vec<u8>, NetError> {
    if tx_bytes.len() > 32_768 {
        return Err(NetError::PayloadTooLarge {
            bucket: 32_768,
            needed: tx_bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(64 + 4 + tx_bytes.len());
    out.extend_from_slice(&key.0);
    out.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(tx_bytes);
    Ok(out)
}

pub fn decode_tx_push(p: &[u8]) -> Result<(Wtxid64, Vec<u8>), NetError> {
    if p.len() < 68 {
        return Err(NetError::InvalidInput("truncated tx push"));
    }
    let key = Wtxid64(p[..64].try_into().unwrap());
    let len = u32::from_le_bytes(p[64..68].try_into().unwrap()) as usize;
    if len > 32_768 || p.len() != 68 + len {
        return Err(NetError::InvalidInput("tx push length mismatch"));
    }
    Ok((key, p[68..].to_vec()))
}

pub fn encode_tx_batch(items: &[(Wtxid64, Vec<u8>)]) -> Result<Vec<u8>, NetError> {
    if items.len() > 16 {
        return Err(NetError::InvalidInput("too many batch txs"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for (k, tx) in items {
        out.extend_from_slice(&k.0);
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(tx);
    }
    Ok(out)
}

pub fn decode_tx_batch(p: &[u8]) -> Result<Vec<(Wtxid64, Vec<u8>)>, NetError> {
    if p.len() < 2 {
        return Err(NetError::InvalidInput("truncated tx batch"));
    }
    let count = u16::from_le_bytes([p[0], p[1]]) as usize;
    if count > 16 {
        return Err(NetError::InvalidInput("too many batch txs"));
    }
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 68 > p.len() {
            return Err(NetError::InvalidInput("truncated tx batch entry"));
        }
        let key = Wtxid64(p[pos..pos + 64].try_into().unwrap());
        let len = u32::from_le_bytes(p[pos + 64..pos + 68].try_into().unwrap()) as usize;
        pos += 68;
        if len > 32_768 || pos + len > p.len() {
            return Err(NetError::InvalidInput("tx batch entry length"));
        }
        out.push((key, p[pos..pos + len].to_vec()));
        pos += len;
    }
    if pos != p.len() {
        return Err(NetError::InvalidInput("trailing tx batch bytes"));
    }
    Ok(out)
}

/// Dandelion StemTx does **not** carry txid/wtxid in the clear.
pub fn encode_stem_tx(
    tx_bytes: &[u8],
    stem_epoch: u64,
    hop_count: u8,
    embargo_deadline: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + tx_bytes.len() + 17);
    out.extend_from_slice(&(tx_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(tx_bytes);
    out.extend_from_slice(&stem_epoch.to_le_bytes());
    out.push(hop_count);
    out.extend_from_slice(&embargo_deadline.to_le_bytes());
    out
}

pub fn decode_stem_tx(p: &[u8]) -> Result<(Vec<u8>, u64, u8, u64), NetError> {
    if p.len() < 4 + 17 {
        return Err(NetError::InvalidInput("truncated stem tx"));
    }
    let len = u32::from_le_bytes(p[0..4].try_into().unwrap()) as usize;
    if len > 32_768 || p.len() != 4 + len + 17 {
        return Err(NetError::InvalidInput("stem tx length mismatch"));
    }
    let tx = p[4..4 + len].to_vec();
    let pos = 4 + len;
    let stem_epoch = u64::from_le_bytes(p[pos..pos + 8].try_into().unwrap());
    let hop = p[pos + 8];
    let deadline = u64::from_le_bytes(p[pos + 9..pos + 17].try_into().unwrap());
    Ok((tx, stem_epoch, hop, deadline))
}

pub fn encode_fluff_tx(key: Wtxid64, tx_bytes: &[u8]) -> Result<Vec<u8>, NetError> {
    encode_tx_push(key, tx_bytes)
}

pub fn decode_fluff_tx(p: &[u8]) -> Result<(Wtxid64, Vec<u8>), NetError> {
    decode_tx_push(p)
}

pub fn encode_get_block(height: u64) -> Vec<u8> {
    height.to_le_bytes().to_vec()
}

pub fn decode_get_block(p: &[u8]) -> Result<u64, NetError> {
    if p.len() != 8 {
        return Err(NetError::InvalidInput("getblock length"));
    }
    Ok(u64::from_le_bytes(p.try_into().unwrap()))
}

pub fn encode_block_data(height: u64, header: &[u8], body: &[u8]) -> Result<Vec<u8>, NetError> {
    let mut out = Vec::with_capacity(8 + 4 + header.len() + 4 + body.len());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(header);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn decode_block_data(p: &[u8]) -> Result<(u64, Vec<u8>, Vec<u8>), NetError> {
    if p.len() < 16 {
        return Err(NetError::InvalidInput("truncated block data"));
    }
    let height = u64::from_le_bytes(p[0..8].try_into().unwrap());
    let hlen = u32::from_le_bytes(p[8..12].try_into().unwrap()) as usize;
    if p.len() < 12 + hlen + 4 {
        return Err(NetError::InvalidInput("block data header len"));
    }
    let header = p[12..12 + hlen].to_vec();
    let blen = u32::from_le_bytes(p[12 + hlen..16 + hlen].try_into().unwrap()) as usize;
    if p.len() != 16 + hlen + blen {
        return Err(NetError::InvalidInput("block data body len"));
    }
    Ok((height, header, p[16 + hlen..].to_vec()))
}

pub fn encode_block_announce(height: u64, hash: [u8; 32], prev_hash: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&hash);
    out.extend_from_slice(&prev_hash);
    out
}

pub fn decode_block_announce(p: &[u8]) -> Result<(u64, [u8; 32], [u8; 32]), NetError> {
    if p.len() != 72 {
        return Err(NetError::InvalidInput("block announce length"));
    }
    let height = u64::from_le_bytes(p[0..8].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&p[8..40]);
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&p[40..72]);
    Ok((height, hash, prev))
}

pub fn encode_get_finality(epoch: u32) -> Vec<u8> {
    epoch.to_le_bytes().to_vec()
}

pub fn decode_get_finality(p: &[u8]) -> Result<u32, NetError> {
    if p.len() != 4 {
        return Err(NetError::InvalidInput("getfinality length"));
    }
    Ok(u32::from_le_bytes(p.try_into().unwrap()))
}

pub fn encode_ack(code: u8) -> Vec<u8> {
    vec![code]
}

pub fn decode_ack(p: &[u8]) -> Result<u8, NetError> {
    if p.len() != 1 {
        return Err(NetError::InvalidInput("ack payload must be 1 byte"));
    }
    Ok(p[0])
}

pub fn encode_error(code: &str, message: &str) -> Vec<u8> {
    let c = code.as_bytes();
    let m = message.as_bytes();
    let mut out = Vec::with_capacity(2 + c.len() + 2 + m.len());
    out.extend_from_slice(&(c.len().min(31) as u8).to_le_bytes());
    out.extend_from_slice(&c[..c.len().min(31)]);
    out.extend_from_slice(&(m.len().min(512) as u16).to_le_bytes());
    out.extend_from_slice(&m[..m.len().min(512)]);
    out
}

pub fn decode_error(p: &[u8]) -> Result<(String, String), NetError> {
    if p.is_empty() {
        return Err(NetError::InvalidInput("empty error payload"));
    }
    let clen = p[0] as usize;
    if clen > 31 || p.len() < 1 + clen + 2 {
        return Err(NetError::InvalidInput("truncated error payload"));
    }
    let code = String::from_utf8_lossy(&p[1..1 + clen]).to_string();
    let mlen = u16::from_le_bytes(p[1 + clen..3 + clen].try_into().unwrap()) as usize;
    if mlen > 512 || p.len() != 3 + clen + mlen {
        return Err(NetError::InvalidInput("error message length"));
    }
    let msg = String::from_utf8_lossy(&p[3 + clen..]).to_string();
    Ok((code, msg))
}
