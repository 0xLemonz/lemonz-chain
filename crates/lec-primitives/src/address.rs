//! `zu` (Unified Shielded Address) and `tu` (Transparent Address) canonical bech32m codecs
//! (Blueprint §3.3).
//!
//! * `zu`: bech32m with HRP `{zu,zut,zud,zur}`; payload = `version(1) || network_id(1) || TLV receivers`.
//!   Receivers appear in strictly ascending type order:
//!   `1` OrchardShieldedV1 (43 B), `2` PqHybridKem1024 (1602 B), `3` PqRecoveryKeyV1 (32 B),
//!   `4` Transparent (20 B, optional, must be last). Types 1, 2, 3 are mandatory.
//! * `tu`: bech32m with HRP `{tu,tut,tud,tur}`; payload = `version(1) || network_id(1) || account_id(20)`.
//!
//! Parsing is strict and canonical: lowercase only, no trailing bytes, re-encode must equal input.

use crate::constants::*;
use core::fmt;

/// Address codec error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// Generic bech32m encoding failure (`E-0101`).
    InvalidEncoding(&'static str),
    /// Bech32m checksum mismatch (`E-0101`).
    InvalidChecksum,
    /// HRP / network id mismatch (`E-0102`).
    WrongNetwork,
    /// Receiver set invalid (missing, duplicate, out-of-order, unknown, wrong length) (`E-0106`).
    InvalidReceivers(&'static str),
    /// Payload exceeds the canonical address size limit (`E-0101`).
    TooLong,
}

impl AddressError {
    pub const fn code(&self) -> &'static str {
        match self {
            AddressError::InvalidEncoding(_)
            | AddressError::InvalidChecksum
            | AddressError::TooLong => "E-0101",
            AddressError::WrongNetwork => "E-0102",
            AddressError::InvalidReceivers(_) => "E-0106",
        }
    }
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::InvalidEncoding(s) => write!(f, "E-0101: invalid bech32m encoding: {s}"),
            AddressError::InvalidChecksum => write!(f, "E-0101: invalid bech32m checksum"),
            AddressError::WrongNetwork => write!(f, "E-0102: wrong network / HRP"),
            AddressError::InvalidReceivers(s) => write!(f, "E-0106: invalid receiver set: {s}"),
            AddressError::TooLong => write!(f, "E-0101: address too long"),
        }
    }
}

impl std::error::Error for AddressError {}

// ---------------------------------------------------------------------------------------------
// bech32m
// ---------------------------------------------------------------------------------------------

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Maximum canonical address string length accepted by the codec.
pub const MAX_ADDRESS_CHARS: usize = 4_096;

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if ((b >> i) & 1) == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for &b in hrp {
        out.push(b >> 5);
    }
    out.push(0);
    for &b in hrp {
        out.push(b & 31);
    }
    out
}

fn charset_rev(c: u8) -> Option<u8> {
    CHARSET.iter().position(|&x| x == c).map(|p| p as u8)
}

/// Convert bits between groups; `pad` controls whether trailing zero bits are permitted.
fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Result<Vec<u8>, AddressError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &value in data {
        let v = value as u32;
        if (v >> from) != 0 {
            return Err(AddressError::InvalidEncoding("value out of range"));
        }
        acc = (acc << from) | v;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return Err(AddressError::InvalidEncoding("non-canonical padding"));
    }
    Ok(out)
}

/// Bech32m-encode a payload with the given HRP (lowercase output).
pub fn bech32m_encode(hrp: &str, payload: &[u8]) -> Result<String, AddressError> {
    if hrp.is_empty() || hrp.len() > 83 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(AddressError::InvalidEncoding("invalid hrp"));
    }
    if hrp.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(AddressError::InvalidEncoding("uppercase hrp"));
    }
    let data = convert_bits(payload, 8, 5, true)?;
    let mut values: Vec<u8> = Vec::with_capacity(hrp.len() * 2 + 1 + data.len() + 6);
    values.extend_from_slice(&hrp_expand(hrp.as_bytes()));
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in &data {
        out.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    if out.len() > MAX_ADDRESS_CHARS {
        return Err(AddressError::TooLong);
    }
    Ok(out)
}

/// Strict bech32m decode returning `(hrp, payload_bytes)`.
pub fn bech32m_decode(s: &str) -> Result<(String, Vec<u8>), AddressError> {
    if s.len() > MAX_ADDRESS_CHARS {
        return Err(AddressError::TooLong);
    }
    if s.is_empty() || !s.is_ascii() {
        return Err(AddressError::InvalidEncoding("non-ascii"));
    }
    // Canonical: lowercase only (no mixed case).
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(AddressError::InvalidEncoding("uppercase characters"));
    }
    if s.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(AddressError::InvalidEncoding("invalid character"));
    }
    let sep = s
        .rfind('1')
        .ok_or(AddressError::InvalidEncoding("missing separator"))?;
    if sep == 0 || sep + 7 > s.len() {
        return Err(AddressError::InvalidEncoding("bad separator position"));
    }
    let hrp = &s[..sep];
    let data_part = &s[sep + 1..];
    let mut data = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let v = charset_rev(b).ok_or(AddressError::InvalidEncoding("invalid charset char"))?;
        data.push(v);
    }
    let mut check = hrp_expand(hrp.as_bytes());
    check.extend_from_slice(&data);
    if polymod(&check) != BECH32M_CONST {
        return Err(AddressError::InvalidChecksum);
    }
    let payload5 = &data[..data.len() - 6];
    let payload = convert_bits(payload5, 5, 8, false)?;
    // Idempotent canonical check.
    let re = bech32m_encode(hrp, &payload)?;
    if re != s {
        return Err(AddressError::InvalidEncoding("non-canonical encoding"));
    }
    Ok((hrp.to_string(), payload))
}

// ---------------------------------------------------------------------------------------------
// Address structures
// ---------------------------------------------------------------------------------------------

/// Orchard shielded receiver: `d` (11 B) + `pk_d` (32 B compressed Pallas).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrchardReceiver {
    pub d: [u8; DIVERSIFIER_BYTES],
    pub pk_d: [u8; FIELD_BYTES],
}

/// Post-quantum hybrid KEM receiver: X25519 pk + Kemeleon-encoded ML-KEM-1024 ek + suite id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqHybridReceiver {
    pub x25519_pk: [u8; X25519_PK_BYTES],
    pub mlkem_ek: Vec<u8>, // exactly MLKEM_EK_BYTES (1568)
    pub kem_suite_id: u16,
}

/// Unified Shielded Address (`zu...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedAddress {
    pub network_id: u8,
    pub orchard: OrchardReceiver,
    pub pq: PqHybridReceiver,
    pub qk: [u8; 32],
    pub transparent: Option<[u8; ACCOUNT_ID_BYTES]>,
}

/// Transparent Address (`tu...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransparentAddress {
    pub network_id: u8,
    pub account_id: [u8; ACCOUNT_ID_BYTES],
}

/// Unified address receiver type tags.
pub const RECEIVER_ORCHARD_SHIELDED_V1: u8 = 1;
pub const RECEIVER_PQ_HYBRID_KEM1024: u8 = 2;
pub const RECEIVER_PQ_RECOVERY_KEY_V1: u8 = 3;
pub const RECEIVER_TRANSPARENT: u8 = 4;
/// Address version.
pub const ADDRESS_VERSION: u8 = 1;

impl UnifiedAddress {
    /// Canonical payload bytes: `version || network_id || TLV receivers`.
    pub fn payload(&self) -> Result<Vec<u8>, AddressError> {
        if self.pq.mlkem_ek.len() != MLKEM_EK_BYTES {
            return Err(AddressError::InvalidReceivers("mlkem_ek length"));
        }
        let mut out = Vec::with_capacity(1711);
        out.push(ADDRESS_VERSION);
        out.push(self.network_id);
        // 1: Orchard
        out.push(RECEIVER_ORCHARD_SHIELDED_V1);
        out.extend_from_slice(&43u16.to_le_bytes());
        out.extend_from_slice(&self.orchard.d);
        out.extend_from_slice(&self.orchard.pk_d);
        // 2: PQ hybrid
        let pq_len = (X25519_PK_BYTES + MLKEM_EK_BYTES + 2) as u16;
        out.push(RECEIVER_PQ_HYBRID_KEM1024);
        out.extend_from_slice(&pq_len.to_le_bytes());
        out.extend_from_slice(&self.pq.x25519_pk);
        out.extend_from_slice(&self.pq.mlkem_ek);
        out.extend_from_slice(&self.pq.kem_suite_id.to_le_bytes());
        // 3: PQ recovery key
        out.push(RECEIVER_PQ_RECOVERY_KEY_V1);
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&self.qk);
        // 4: Transparent (optional, last)
        if let Some(acct) = &self.transparent {
            out.push(RECEIVER_TRANSPARENT);
            out.extend_from_slice(&(ACCOUNT_ID_BYTES as u16).to_le_bytes());
            out.extend_from_slice(acct);
        }
        Ok(out)
    }

    /// Encode to canonical bech32m string for the given network.
    /// The network id embedded in the address must match `network`.
    pub fn encode(&self, network: Network) -> Result<String, AddressError> {
        if self.network_id != network.network_id() {
            return Err(AddressError::WrongNetwork);
        }
        let payload = self.payload()?;
        bech32m_encode(network.zu_hrp(), &payload)
    }

    /// Strict parse of a `zu`/`zut`/`zud`/`zur` address for `network`.
    pub fn parse(s: &str, network: Network) -> Result<Self, AddressError> {
        let (hrp, payload) = bech32m_decode(s)?;
        if hrp != network.zu_hrp() {
            return Err(AddressError::WrongNetwork);
        }
        Self::from_payload(&payload, network)
    }

    /// Parse a unified address payload, enforcing version, network id and receiver order.
    pub fn from_payload(payload: &[u8], network: Network) -> Result<Self, AddressError> {
        if payload.len() < 2 {
            return Err(AddressError::InvalidEncoding("payload too short"));
        }
        if payload[0] != ADDRESS_VERSION {
            return Err(AddressError::InvalidEncoding("unsupported address version"));
        }
        if payload[1] != network.network_id() {
            return Err(AddressError::WrongNetwork);
        }
        let mut pos = 2;
        let mut last_type: u8 = 0;
        let mut orchard: Option<OrchardReceiver> = None;
        let mut pq: Option<PqHybridReceiver> = None;
        let mut qk: Option<[u8; 32]> = None;
        let mut transparent: Option<[u8; ACCOUNT_ID_BYTES]> = None;
        while pos < payload.len() {
            if pos + 3 > payload.len() {
                return Err(AddressError::InvalidReceivers("truncated TLV header"));
            }
            let ty = payload[pos];
            let len = u16::from_le_bytes([payload[pos + 1], payload[pos + 2]]) as usize;
            pos += 3;
            if pos + len > payload.len() {
                return Err(AddressError::InvalidReceivers("truncated TLV value"));
            }
            let val = &payload[pos..pos + len];
            pos += len;
            if ty <= last_type {
                return Err(AddressError::InvalidReceivers("receiver order/duplicate"));
            }
            last_type = ty;
            match ty {
                RECEIVER_ORCHARD_SHIELDED_V1 => {
                    if len != DIVERSIFIER_BYTES + FIELD_BYTES {
                        return Err(AddressError::InvalidReceivers("orchard receiver length"));
                    }
                    let mut d = [0u8; DIVERSIFIER_BYTES];
                    d.copy_from_slice(&val[..DIVERSIFIER_BYTES]);
                    let mut pk_d = [0u8; FIELD_BYTES];
                    pk_d.copy_from_slice(&val[DIVERSIFIER_BYTES..]);
                    orchard = Some(OrchardReceiver { d, pk_d });
                }
                RECEIVER_PQ_HYBRID_KEM1024 => {
                    if len != X25519_PK_BYTES + MLKEM_EK_BYTES + 2 {
                        return Err(AddressError::InvalidReceivers("pq receiver length"));
                    }
                    let mut x25519_pk = [0u8; X25519_PK_BYTES];
                    x25519_pk.copy_from_slice(&val[..X25519_PK_BYTES]);
                    let mlkem_ek = val[X25519_PK_BYTES..X25519_PK_BYTES + MLKEM_EK_BYTES].to_vec();
                    let suite_off = X25519_PK_BYTES + MLKEM_EK_BYTES;
                    let kem_suite_id = u16::from_le_bytes([val[suite_off], val[suite_off + 1]]);
                    pq = Some(PqHybridReceiver {
                        x25519_pk,
                        mlkem_ek,
                        kem_suite_id,
                    });
                }
                RECEIVER_PQ_RECOVERY_KEY_V1 => {
                    if len != 32 {
                        return Err(AddressError::InvalidReceivers("qk receiver length"));
                    }
                    let mut k = [0u8; 32];
                    k.copy_from_slice(val);
                    qk = Some(k);
                }
                RECEIVER_TRANSPARENT => {
                    if len != ACCOUNT_ID_BYTES {
                        return Err(AddressError::InvalidReceivers(
                            "transparent receiver length",
                        ));
                    }
                    let mut a = [0u8; ACCOUNT_ID_BYTES];
                    a.copy_from_slice(val);
                    transparent = Some(a);
                }
                _ => return Err(AddressError::InvalidReceivers("unknown receiver type")),
            }
        }
        let orchard = orchard.ok_or(AddressError::InvalidReceivers("missing orchard receiver"))?;
        let pq = pq.ok_or(AddressError::InvalidReceivers("missing pq receiver"))?;
        let qk = qk.ok_or(AddressError::InvalidReceivers("missing qk receiver"))?;
        Ok(UnifiedAddress {
            network_id: payload[1],
            orchard,
            pq,
            qk,
            transparent,
        })
    }
}

impl TransparentAddress {
    /// Canonical payload: `version || network_id || account_id[20]`.
    pub fn payload(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = ADDRESS_VERSION;
        out[1] = self.network_id;
        out[2..].copy_from_slice(&self.account_id);
        out
    }

    /// Encode to canonical bech32m `tu` string.
    pub fn encode(&self, network: Network) -> Result<String, AddressError> {
        if self.network_id != network.network_id() {
            return Err(AddressError::WrongNetwork);
        }
        bech32m_encode(network.tu_hrp(), &self.payload())
    }

    /// Strict parse of a `tu`/`tut`/`tud`/`tur` address for `network`.
    pub fn parse(s: &str, network: Network) -> Result<Self, AddressError> {
        let (hrp, payload) = bech32m_decode(s)?;
        if hrp != network.tu_hrp() {
            return Err(AddressError::WrongNetwork);
        }
        if payload.len() != 22 {
            return Err(AddressError::InvalidEncoding("tu payload length"));
        }
        if payload[0] != ADDRESS_VERSION {
            return Err(AddressError::InvalidEncoding("tu version"));
        }
        if payload[1] != network.network_id() {
            return Err(AddressError::WrongNetwork);
        }
        let mut account_id = [0u8; ACCOUNT_ID_BYTES];
        account_id.copy_from_slice(&payload[2..]);
        Ok(TransparentAddress {
            network_id: payload[1],
            account_id,
        })
    }
}

/// Either address kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Unified(UnifiedAddress),
    Transparent(TransparentAddress),
}

impl Address {
    /// Parse a `zu...` or `tu...` address for `network`.
    pub fn parse(s: &str, network: Network) -> Result<Self, AddressError> {
        let (hrp, _) = bech32m_decode(s)?;
        if hrp == network.zu_hrp() {
            Ok(Address::Unified(UnifiedAddress::parse(s, network)?))
        } else if hrp == network.tu_hrp() {
            Ok(Address::Transparent(TransparentAddress::parse(s, network)?))
        } else {
            Err(AddressError::WrongNetwork)
        }
    }

    /// Encode back to canonical bech32m.
    pub fn encode(&self, network: Network) -> Result<String, AddressError> {
        match self {
            Address::Unified(u) => u.encode(network),
            Address::Transparent(t) => t.encode(network),
        }
    }

    pub fn is_unified(&self) -> bool {
        matches!(self, Address::Unified(_))
    }

    pub fn is_transparent(&self) -> bool {
        matches!(self, Address::Transparent(_))
    }
}
