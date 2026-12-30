//! Strict single-frame bucket framing (Phase C brief, D-03).
//!
//! * Every tx-sensitive frame (`/lec/tx/v1`, `/lec/dandelion/v1`, `/lec/encmempool/v1`
//!   and OHTTP tx frames) is padded with zero bytes to **exactly** 16,384 B or
//!   32,768 B in **one** frame.
//! * Any other byte size is rejected with `E-0201`; splitting/continuation frames are
//!   forbidden by construction (`BucketFrame::decode` accepts exactly one bucket).
//! * General streams (`/lec/block/v1`, `/lec/finality/v1`, `/lec/peer/v1`) use the
//!   canonical `LEC1` length-prefixed frame with a hard 8 MiB ceiling.

use crate::error::NetError;
use crate::wire::{channel_name, Channel};
use lec_primitives::constants::{FRAME_BUCKET_2_BYTES, FRAME_BUCKET_8_BYTES};

/// The only two legal bucket sizes.
pub const BUCKET_SIZES: [usize; 2] = [FRAME_BUCKET_2_BYTES, FRAME_BUCKET_8_BYTES];

pub const FRAME_MAGIC: &[u8; 8] = b"LECFRM1\0";
pub const PLAIN_MAGIC: &[u8; 8] = b"LECPLN1\0";
/// magic(8) + channel(1) + kind(1) + payload_len(2) + reserved(4)
pub const BUCKET_HEADER_BYTES: usize = 16;
/// magic(8) + channel(1) + kind(1) + payload_len(4) + reserved(2)
pub const PLAIN_HEADER_BYTES: usize = 16;
/// Maximum general P2P frame (block/sync channels, blueprint §6.4).
pub const MAX_P2P_FRAME: usize = 8 * 1024 * 1024;

/// True if `size` is one of the two strict bucket sizes.
pub const fn is_bucket_size(size: usize) -> bool {
    size == FRAME_BUCKET_2_BYTES || size == FRAME_BUCKET_8_BYTES
}

/// True if the channel requires strict bucket framing.
pub const fn channel_requires_bucket(channel: Channel) -> bool {
    matches!(
        channel,
        Channel::Tx | Channel::Dandelion | Channel::EncMempool
    )
}

/// Pick the canonical bucket for a payload: smallest legal bucket that fits, or
/// `E-0201` when it needs splitting (>32,768 B).
pub fn bucket_for_payload(
    channel: Channel,
    kind: u8,
    payload_len: usize,
) -> Result<usize, NetError> {
    let needed = BUCKET_HEADER_BYTES + payload_len + 2; // +2 bytes kind-safe slack
    let _ = (channel, kind);
    if needed <= FRAME_BUCKET_2_BYTES {
        Ok(FRAME_BUCKET_2_BYTES)
    } else if needed <= FRAME_BUCKET_8_BYTES {
        Ok(FRAME_BUCKET_8_BYTES)
    } else {
        Err(NetError::PayloadTooLarge {
            bucket: FRAME_BUCKET_8_BYTES,
            needed,
        })
    }
}

/// Map padded action count (`2` → 16,384 B, `8` → 32,768 B) for tx frames.
pub fn bucket_for_actions(action_slots: u32) -> Result<usize, NetError> {
    match action_slots {
        0 | 2 => Ok(FRAME_BUCKET_2_BYTES),
        8 => Ok(FRAME_BUCKET_8_BYTES),
        _ => Err(NetError::InvalidInput("action_slots must be 0, 2 or 8")),
    }
}

/// A strict, canonical, single-frame bucket message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketFrame {
    pub channel: Channel,
    pub kind: u8,
    pub payload: Vec<u8>,
    pub bucket: usize,
}

impl BucketFrame {
    /// Construct and validate a bucket frame. `bucket` must be exactly 16,384 or
    /// 32,768; otherwise `E-0201`.
    pub fn new(
        channel: Channel,
        kind: u8,
        payload: Vec<u8>,
        bucket: usize,
    ) -> Result<Self, NetError> {
        if !is_bucket_size(bucket) {
            return Err(NetError::InvalidFrameSize { got: bucket });
        }
        let needed = BUCKET_HEADER_BYTES + payload.len();
        if needed > bucket {
            return Err(NetError::PayloadTooLarge { bucket, needed });
        }
        Ok(BucketFrame {
            channel,
            kind,
            payload,
            bucket,
        })
    }

    /// Choose the smallest bucket that fits and construct the frame.
    pub fn fit(channel: Channel, kind: u8, payload: Vec<u8>) -> Result<Self, NetError> {
        let bucket = bucket_for_payload(channel, kind, payload.len())?;
        Self::new(channel, kind, payload, bucket)
    }

    /// Encode to exactly `self.bucket` bytes; unused tail is zero padding.
    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        if !is_bucket_size(self.bucket) {
            return Err(NetError::InvalidFrameSize { got: self.bucket });
        }
        let needed = BUCKET_HEADER_BYTES + self.payload.len();
        if needed > self.bucket {
            return Err(NetError::PayloadTooLarge {
                bucket: self.bucket,
                needed,
            });
        }
        if self.payload.len() > u16::MAX as usize {
            return Err(NetError::InvalidFrame("payload_len > u16"));
        }
        let mut out = vec![0u8; self.bucket];
        out[..8].copy_from_slice(FRAME_MAGIC);
        out[8] = self.channel.id();
        out[9] = self.kind;
        out[10..12].copy_from_slice(&(self.payload.len() as u16).to_le_bytes());
        // reserved 12..16 stays zero
        out[BUCKET_HEADER_BYTES..BUCKET_HEADER_BYTES + self.payload.len()]
            .copy_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode exactly one bucket frame. Rejects:
    /// * any length other than 16,384 / 32,768 (`E-0201`);
    /// * trailing/concatenated frames;
    /// * non-zero padding bytes;
    /// * unknown channel / reserved bits.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetError> {
        if !is_bucket_size(bytes.len()) {
            return Err(NetError::InvalidFrameSize { got: bytes.len() });
        }
        if bytes.len() < BUCKET_HEADER_BYTES || &bytes[..8] != FRAME_MAGIC {
            return Err(NetError::InvalidFrame("bad bucket frame magic"));
        }
        let channel =
            Channel::from_id(bytes[8]).ok_or(NetError::InvalidFrame("unknown channel id"))?;
        let kind = bytes[9];
        let payload_len = u16::from_le_bytes([bytes[10], bytes[11]]) as usize;
        if bytes[12..16] != [0, 0, 0, 0] {
            return Err(NetError::InvalidFrame("non-zero reserved bucket header"));
        }
        let end = BUCKET_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(NetError::InvalidFrame("payload length overflow"))?;
        if end > bytes.len() {
            return Err(NetError::InvalidFrame("payload length beyond bucket"));
        }
        if bytes[end..].iter().any(|&b| b != 0) {
            return Err(NetError::InvalidFrame("non-zero bucket padding"));
        }
        Ok(BucketFrame {
            channel,
            kind,
            payload: bytes[BUCKET_HEADER_BYTES..end].to_vec(),
            bucket: bytes.len(),
        })
    }

    /// Decode and require the expected channel (strict topic isolation).
    pub fn decode_on(channel: Channel, bytes: &[u8]) -> Result<Self, NetError> {
        let f = Self::decode(bytes)?;
        if f.channel != channel {
            return Err(NetError::ChannelViolation("bucket frame channel mismatch"));
        }
        Ok(f)
    }
}

/// General-length `LEC1` frame for non-tx streams (peer/block/finality/sync).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainFrame {
    pub channel: Channel,
    pub kind: u8,
    pub payload: Vec<u8>,
}

impl PlainFrame {
    pub fn new(channel: Channel, kind: u8, payload: Vec<u8>) -> Result<Self, NetError> {
        if channel_requires_bucket(channel) {
            return Err(NetError::ChannelViolation(
                "tx-sensitive channel must use strict bucket frames",
            ));
        }
        if PLAIN_HEADER_BYTES + payload.len() > MAX_P2P_FRAME {
            return Err(NetError::PayloadTooLarge {
                bucket: MAX_P2P_FRAME,
                needed: PLAIN_HEADER_BYTES + payload.len(),
            });
        }
        Ok(PlainFrame {
            channel,
            kind,
            payload,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        if channel_requires_bucket(self.channel) {
            return Err(NetError::ChannelViolation(
                "tx-sensitive channel must use strict bucket frames",
            ));
        }
        let total = PLAIN_HEADER_BYTES + self.payload.len();
        if total > MAX_P2P_FRAME {
            return Err(NetError::PayloadTooLarge {
                bucket: MAX_P2P_FRAME,
                needed: total,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(PLAIN_MAGIC);
        out.push(self.channel.id());
        out.push(self.kind);
        out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&[0u8, 0u8]);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NetError> {
        if bytes.len() < PLAIN_HEADER_BYTES || &bytes[..8] != PLAIN_MAGIC {
            return Err(NetError::InvalidFrame("bad plain frame magic"));
        }
        let channel =
            Channel::from_id(bytes[8]).ok_or(NetError::InvalidFrame("unknown channel id"))?;
        if channel_requires_bucket(channel) {
            return Err(NetError::ChannelViolation(
                "tx-sensitive channel received plain frame",
            ));
        }
        let kind = bytes[9];
        let payload_len = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
        if bytes[14..16] != [0, 0] {
            return Err(NetError::InvalidFrame("non-zero reserved plain header"));
        }
        let end = PLAIN_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(NetError::InvalidFrame("payload length overflow"))?;
        if end != bytes.len() {
            return Err(NetError::InvalidFrame(
                "plain frame length mismatch or trailing bytes",
            ));
        }
        if bytes.len() > MAX_P2P_FRAME {
            return Err(NetError::PayloadTooLarge {
                bucket: MAX_P2P_FRAME,
                needed: bytes.len(),
            });
        }
        Ok(PlainFrame {
            channel,
            kind,
            payload: bytes[PLAIN_HEADER_BYTES..].to_vec(),
        })
    }

    pub fn decode_on(channel: Channel, bytes: &[u8]) -> Result<Self, NetError> {
        let f = Self::decode(bytes)?;
        if f.channel != channel {
            return Err(NetError::ChannelViolation("plain frame channel mismatch"));
        }
        Ok(f)
    }
}

/// Channel-aware wire frame: bucket for tx-sensitive channels, plain otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireFrame {
    Bucket(BucketFrame),
    Plain(PlainFrame),
}

impl WireFrame {
    pub fn new(
        channel: Channel,
        kind: u8,
        payload: Vec<u8>,
        bucket_hint: Option<usize>,
    ) -> Result<Self, NetError> {
        crate::wire::validate_kind(channel, kind)?;
        if channel_requires_bucket(channel) {
            let bucket = match bucket_hint {
                Some(b) => b,
                None => bucket_for_payload(channel, kind, payload.len())?,
            };
            Ok(WireFrame::Bucket(BucketFrame::new(
                channel, kind, payload, bucket,
            )?))
        } else {
            if let Some(b) = bucket_hint {
                if !is_bucket_size(b) {
                    return Err(NetError::InvalidFrameSize { got: b });
                }
            }
            Ok(WireFrame::Plain(PlainFrame::new(channel, kind, payload)?))
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, NetError> {
        match self {
            WireFrame::Bucket(b) => b.encode(),
            WireFrame::Plain(p) => p.encode(),
        }
    }

    pub fn decode_for_channel(channel: Channel, bytes: &[u8]) -> Result<Self, NetError> {
        if channel_requires_bucket(channel) {
            Ok(WireFrame::Bucket(BucketFrame::decode_on(channel, bytes)?))
        } else {
            Ok(WireFrame::Plain(PlainFrame::decode_on(channel, bytes)?))
        }
    }

    pub fn channel(&self) -> Channel {
        match self {
            WireFrame::Bucket(b) => b.channel,
            WireFrame::Plain(p) => p.channel,
        }
    }

    pub fn kind(&self) -> u8 {
        match self {
            WireFrame::Bucket(b) => b.kind,
            WireFrame::Plain(p) => p.kind,
        }
    }

    pub fn payload(&self) -> &[u8] {
        match self {
            WireFrame::Bucket(b) => &b.payload,
            WireFrame::Plain(p) => &p.payload,
        }
    }
}

/// Read a single length-prefixed frame from a complete byte slice (used by codecs and
/// tests). Any extra bytes after the first frame are rejected: no fragmentation, no
/// continuation, no concatenated frames.
pub fn decode_single_wire_frame(channel: Channel, bytes: &[u8]) -> Result<WireFrame, NetError> {
    if channel_requires_bucket(channel) {
        // Complete slice must itself be exactly one bucket.
        WireFrame::decode_for_channel(channel, bytes)
    } else {
        WireFrame::decode_for_channel(channel, bytes)
    }
}

/// Debug string for error context.
pub fn describe_frame(bytes: &[u8]) -> String {
    format!(
        "{} bytes on channel {}",
        bytes.len(),
        if bytes.len() >= 9 {
            channel_name(Channel::from_id(bytes[8]).unwrap_or(Channel::Peer))
        } else {
            "?"
        }
    )
}
