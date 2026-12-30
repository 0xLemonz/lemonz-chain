//! ZIP-231/302/321-style Memo Bundles (Blueprint §3.7.1).
//!
//! A memo bundle is canonical LEC1 bytes:
//! `version(1) || chunk_count(1) || chunks[chunk_count * 512] || aead_tag(16)`.
//! `chunk_count` is only `2` (1,024 raw bytes, 2-Action bucket) or `8` (4,096 raw bytes,
//! 8-Action bucket). The memo type lives inside the AEAD, never outside.

use crate::constants::*;
use crate::hash;
use core::fmt;

/// Memo bundle size for 2 chunks: 1 + 1 + 1,024 + 16 = 1,042 B.
pub const MEMO_BUNDLE_2_BYTES: usize = 2 + MEMO_CHUNKS_2_BUCKET * MEMO_CHUNK_BYTES + 16;
/// Memo bundle size for 8 chunks: 1 + 1 + 4,096 + 16 = 4,114 B.
pub const MEMO_BUNDLE_8_BYTES: usize = 2 + MEMO_CHUNKS_8_BUCKET * MEMO_CHUNK_BYTES + 16;
/// Memo bundle version.
pub const MEMO_BUNDLE_VERSION: u8 = 1;
/// Memo types (inside AEAD).
pub const MEMO_TYPE_NONE: u16 = 0;
pub const MEMO_TYPE_TEXT: u16 = 1;
pub const MEMO_TYPE_BINARY: u16 = 2;

/// Memo error (`E-0104` / canonical codec).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoError {
    /// Unsupported version byte.
    UnsupportedVersion(u8),
    /// `chunk_count` not in `{2, 8}`.
    InvalidChunkCount(u8),
    /// Wrong byte length / trailing bytes.
    InvalidLength,
    /// Raw body larger than the bundle capacity.
    BodyTooLarge { max: usize, got: usize },
}

impl MemoError {
    pub const fn code(&self) -> &'static str {
        match self {
            MemoError::UnsupportedVersion(_)
            | MemoError::InvalidChunkCount(_)
            | MemoError::InvalidLength => "E-0201",
            MemoError::BodyTooLarge { .. } => "E-0104",
        }
    }
}

impl fmt::Display for MemoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoError::UnsupportedVersion(v) => write!(f, "memo: unsupported version {v}"),
            MemoError::InvalidChunkCount(c) => write!(f, "memo: invalid chunk_count {c}"),
            MemoError::InvalidLength => write!(f, "memo: invalid length / trailing bytes"),
            MemoError::BodyTooLarge { max, got } => {
                write!(f, "E-0104: memo body {got} bytes exceeds capacity {max}")
            }
        }
    }
}

impl std::error::Error for MemoError {}

/// Canonical memo bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoBundle {
    pub version: u8,
    pub chunk_count: u8,
    pub chunks: Vec<[u8; MEMO_CHUNK_BYTES]>,
    pub aead_tag: [u8; 16],
}

impl MemoBundle {
    /// Build a bundle from a raw body by zero-padding inside the AEAD record.
    pub fn from_body(chunk_count: u8, body: &[u8], aead_tag: [u8; 16]) -> Result<Self, MemoError> {
        if chunk_count != MEMO_CHUNKS_2_BUCKET as u8 && chunk_count != MEMO_CHUNKS_8_BUCKET as u8 {
            return Err(MemoError::InvalidChunkCount(chunk_count));
        }
        let capacity = chunk_count as usize * MEMO_CHUNK_BYTES;
        if body.len() > capacity {
            return Err(MemoError::BodyTooLarge {
                max: capacity,
                got: body.len(),
            });
        }
        let mut chunks = vec![[0u8; MEMO_CHUNK_BYTES]; chunk_count as usize];
        for (i, b) in body.iter().enumerate() {
            chunks[i / MEMO_CHUNK_BYTES][i % MEMO_CHUNK_BYTES] = *b;
        }
        Ok(MemoBundle {
            version: MEMO_BUNDLE_VERSION,
            chunk_count,
            chunks,
            aead_tag,
        })
    }

    /// Canonical LEC1 encoding.
    pub fn to_bytes(&self) -> Result<Vec<u8>, MemoError> {
        if self.version != MEMO_BUNDLE_VERSION {
            return Err(MemoError::UnsupportedVersion(self.version));
        }
        if self.chunk_count != MEMO_CHUNKS_2_BUCKET as u8
            && self.chunk_count != MEMO_CHUNKS_8_BUCKET as u8
        {
            return Err(MemoError::InvalidChunkCount(self.chunk_count));
        }
        if self.chunks.len() != self.chunk_count as usize {
            return Err(MemoError::InvalidLength);
        }
        let mut out = Vec::with_capacity(2 + self.chunks.len() * MEMO_CHUNK_BYTES + 16);
        out.push(self.version);
        out.push(self.chunk_count);
        for c in &self.chunks {
            out.extend_from_slice(c);
        }
        out.extend_from_slice(&self.aead_tag);
        Ok(out)
    }

    /// Canonical strict decode (rejects wrong lengths and trailing bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MemoError> {
        if bytes.len() < 2 {
            return Err(MemoError::InvalidLength);
        }
        let version = bytes[0];
        if version != MEMO_BUNDLE_VERSION {
            return Err(MemoError::UnsupportedVersion(version));
        }
        let chunk_count = bytes[1];
        let expected = match chunk_count {
            2 => MEMO_BUNDLE_2_BYTES,
            8 => MEMO_BUNDLE_8_BYTES,
            other => return Err(MemoError::InvalidChunkCount(other)),
        };
        if bytes.len() != expected {
            return Err(MemoError::InvalidLength);
        }
        let mut chunks = Vec::with_capacity(chunk_count as usize);
        let mut pos = 2;
        for _ in 0..chunk_count {
            let mut c = [0u8; MEMO_CHUNK_BYTES];
            c.copy_from_slice(&bytes[pos..pos + MEMO_CHUNK_BYTES]);
            chunks.push(c);
            pos += MEMO_CHUNK_BYTES;
        }
        let mut aead_tag = [0u8; 16];
        aead_tag.copy_from_slice(&bytes[pos..pos + 16]);
        Ok(MemoBundle {
            version,
            chunk_count,
            chunks,
            aead_tag,
        })
    }

    /// Raw concatenated chunk bytes (never includes the AEAD tag).
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.chunks.len() * MEMO_CHUNK_BYTES);
        for c in &self.chunks {
            out.extend_from_slice(c);
        }
        out
    }

    /// `memo_commitment` included in `txid`: `BLAKE3(D_MEMO_COMMIT || canonical_bytes)`.
    pub fn memo_commitment(&self) -> Result<[u8; 32], MemoError> {
        let b = self.to_bytes()?;
        Ok(hash::domain_hash(hash::D_MEMO_COMMIT, &[&b]))
    }

    /// `memo_body_digest` included in `auth_digest`: `BLAKE3(D_MEMO_BODY || chunk_count ||
    /// chunks || aead_tag)`.
    pub fn memo_body_digest(&self) -> Result<[u8; 32], MemoError> {
        if self.version != MEMO_BUNDLE_VERSION {
            return Err(MemoError::UnsupportedVersion(self.version));
        }
        if self.chunk_count != MEMO_CHUNKS_2_BUCKET as u8
            && self.chunk_count != MEMO_CHUNKS_8_BUCKET as u8
        {
            return Err(MemoError::InvalidChunkCount(self.chunk_count));
        }
        if self.chunks.len() != self.chunk_count as usize {
            return Err(MemoError::InvalidLength);
        }
        let mut parts: Vec<Vec<u8>> = Vec::with_capacity(self.chunks.len() + 2);
        parts.push(vec![self.chunk_count]);
        for c in &self.chunks {
            parts.push(c.to_vec());
        }
        parts.push(self.aead_tag.to_vec());
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        Ok(hash::domain_hash(hash::D_MEMO_BODY, &refs))
    }

    /// Byte size of the canonical wire encoding.
    pub fn wire_size(&self) -> usize {
        2 + self.chunks.len() * MEMO_CHUNK_BYTES + 16
    }
}
