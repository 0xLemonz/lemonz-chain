//! ML-KEM-1024 (FIPS 203) wrapped with **real Kemeleon** encoding (IETF
//! `draft-irtf-cfrg-kemeleon-02`, `t = 76`, non-rejecting):
//!
//! * `EncodeEk(t=76)`: each of the `k = 4` NTT polynomials (256 coefficients in `Z_q`,
//!   `q = 3329`) is mapped to a 384-byte block via `VectorEncode` (`b = 2996`, `b + t = 3072`
//!   bits); the 32-byte seed `ρ` is appended → exactly **1,568 bytes** (zero byte overhead).
//! * `EncodeCtxt`: the ciphertext `(u_0..u_3, v)` is decoded (`du = 11`, `dv = 5`), each
//!   compressed coefficient is replaced by a **uniform random preimage** in its rounding
//!   interval (`SamplePreimage`), then each of the `k + 1 = 5` polynomials is `VectorEncode`d
//!   to 384 bytes → exactly **1,920 bytes**.
//! * `DecodeCtxt`: `VectorDecode` each 384-byte block (mod `q^n`), `Compress_d` each
//!   coefficient, and re-pack → 1,568-byte ML-KEM ciphertext. Every 1,920-byte string
//!   decodes without rejection.
//!
//! Randomness for `m` (Kemeleon mask) and `SamplePreimage` comes from the OS CSPRNG only.

use crate::domains::{xof, D_KEMELEON};
use crate::error::CryptoError;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey1024, EncapsulationKey1024, Kem, KeyExport, MlKem1024,
};
use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};
use rand_core06::{OsRng, RngCore};
use std::sync::OnceLock;

/// ML-KEM modulus.
pub const MLKEM_Q: u32 = 3329;
/// Polynomial degree.
pub const MLKEM_N: usize = 256;
/// ML-KEM-1024 module rank `k`.
pub const MLKEM_K: usize = 4;
/// Compression bits for `u` in ML-KEM-1024.
pub const DU: u32 = 11;
/// Compression bits for `v` in ML-KEM-1024.
pub const DV: u32 = 5;
/// Plain ML-KEM-1024 ciphertext bytes.
pub const MLKEM_CT_BYTES: usize = 1_568;
/// Plain ML-KEM-1024 encapsulation key bytes.
pub const MLKEM_EK_BYTES: usize = 1_568;
/// Kemeleon statistical distance parameter.
pub const KEMELEON_T: usize = 76;
/// `ceil(256 * log2(3329))`.
pub const KEMELEON_B: usize = 2_996;
/// `b + t` bits per polynomial block.
pub const KEMELEON_BLOCK_BITS: usize = 3_072;
/// Bytes per Kemeleon polynomial block.
pub const KEMELEON_BLOCK_BYTES: usize = 384;
/// Uniform Kemeleon-encoded encapsulation key size (`4 × 384 + 32`).
pub const KEMELEON_EK_BYTES: usize = MLKEM_K * KEMELEON_BLOCK_BYTES + 32;
/// Uniform Kemeleon-encoded ciphertext size (`5 × 384`).
pub const KEMELEON_CT_BYTES: usize = (MLKEM_K + 1) * KEMELEON_BLOCK_BYTES;

// Compile-time size checks.
const _: () = assert!(KEMELEON_EK_BYTES == 1_568);
const _: () = assert!(KEMELEON_CT_BYTES == 1_920);
const _: () = assert!(KEMELEON_BLOCK_BITS == KEMELEON_B + KEMELEON_T);
const _: () = assert!(KEMELEON_BLOCK_BITS == 8 * KEMELEON_BLOCK_BYTES);

fn q() -> &'static BigUint {
    static CACHE: OnceLock<BigUint> = OnceLock::new();
    CACHE.get_or_init(|| BigUint::from(MLKEM_Q))
}

fn q_n() -> &'static BigUint {
    static CACHE: OnceLock<BigUint> = OnceLock::new();
    CACHE.get_or_init(|| q().pow(MLKEM_N as u32))
}

fn max_block_value() -> &'static BigUint {
    static CACHE: OnceLock<BigUint> = OnceLock::new();
    CACHE.get_or_init(|| (BigUint::one() << KEMELEON_BLOCK_BITS) - BigUint::one())
}

/// `r = Σ_{i=0}^{n-1} q^i · a_i`.
fn poly_to_biguint(poly: &[u16; MLKEM_N]) -> BigUint {
    let mut r = BigUint::zero();
    let mut pow = BigUint::one();
    let qb = q();
    for &a in poly.iter() {
        debug_assert!((a as u32) < MLKEM_Q);
        r += &pow * (a as u32);
        pow *= qb;
    }
    r
}

/// Extract the base-`q` digits of `r mod q^n` (all coefficients in `[0, q)`).
fn biguint_to_poly(mut r: BigUint) -> [u16; MLKEM_N] {
    let qb = q();
    let mut poly = [0u16; MLKEM_N];
    for c in poly.iter_mut() {
        let (quot, rem) = r.div_rem(qb);
        let digit: u32 = rem.iter_u32_digits().next().unwrap_or(0);
        debug_assert!(digit < MLKEM_Q);
        *c = digit as u16;
        r = quot;
    }
    poly
}

/// Uniform integer in `[0, max]` from the OS CSPRNG (rejection sampling).
fn sample_uniform_below(max: &BigUint, rng: &mut dyn RngCore) -> BigUint {
    let bits = max.bits() as usize;
    if bits == 0 {
        return BigUint::zero();
    }
    let nbytes = bits.div_ceil(8);
    let top_bits = bits % 8;
    let mut buf = vec![0u8; nbytes];
    loop {
        rng.fill_bytes(&mut buf);
        if top_bits != 0 {
            buf[nbytes - 1] &= (1u8 << top_bits) - 1;
        }
        let v = BigUint::from_bytes_le(&buf);
        if &v <= max {
            return v;
        }
    }
}

fn sample_u32_below(bound: u32, rng: &mut dyn RngCore) -> u32 {
    debug_assert!(bound > 0);
    let max = bound - 1;
    let bits = 32 - max.leading_zeros();
    let mask = if bits == 32 {
        u32::MAX
    } else {
        (1u32 << bits) - 1
    };
    loop {
        let mut b = [0u8; 4];
        rng.fill_bytes(&mut b);
        let v = u32::from_le_bytes(b) & mask;
        if v <= max {
            return v;
        }
    }
}

/// `VectorEncode(a)`: `r = Σ q^i a_i + m·q^n` with uniform `m` such that `r < 2^(b+t)`.
/// Output is a fixed 384-byte little-endian block.
pub fn vector_encode_with_rng(
    poly: &[u16; MLKEM_N],
    rng: &mut dyn RngCore,
) -> [u8; KEMELEON_BLOCK_BYTES] {
    let r = poly_to_biguint(poly);
    let qn = q_n();
    let max_m = (max_block_value() - &r) / qn;
    let m = sample_uniform_below(&max_m, rng);
    let x = r + m * qn;
    debug_assert!(x.bits() <= KEMELEON_BLOCK_BITS as u64);
    let bytes = x.to_bytes_le();
    let mut out = [0u8; KEMELEON_BLOCK_BYTES];
    let n = bytes.len().min(KEMELEON_BLOCK_BYTES);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// `VectorDecode(block)`: `r = block mod q^n`, extract base-`q` coefficients.
/// Never rejects; every 384-byte block maps to a valid polynomial over `Z_q`.
pub fn vector_decode(block: &[u8; KEMELEON_BLOCK_BYTES]) -> [u16; MLKEM_N] {
    let x = BigUint::from_bytes_le(block);
    let r = x % q_n();
    biguint_to_poly(r)
}

/// FIPS 203 `Compress_d(x) = floor((x·2^d + floor(q/2)) / q) mod 2^d`.
pub fn compress_d(x: u16, d: u32) -> u16 {
    let v = (((x as u32) << d) + (MLKEM_Q / 2)) / MLKEM_Q;
    (v & ((1u32 << d) - 1)) as u16
}

/// Complete preimage set `{x ∈ [0, q) : Compress_d(x, d) == y}` as inclusive integer intervals.
///
/// `Compress_d(x) = floor((x·2^d + floor(q/2)) / q) mod 2^d`. Because of the `mod 2^d`
/// the function wraps: for `d = 5` (ML-KEM-1024 `dv`), `y = 0` has preimages in BOTH
/// `[0, 52]` and `[3277, 3328]` (105 values). The old sampler only covered the first
/// interval, which produced a ~98.22% single-sample distinguisher (C-1). This function
/// enumerates every target value `t = y + k·2^d ≤ max_f`.
pub fn preimage_intervals(y: u16, d: u32) -> Vec<(u16, u16)> {
    let qq = MLKEM_Q as i64;
    let denom = 1i64 << d;
    let c = (MLKEM_Q / 2) as i64;
    let max_f = (((qq - 1) << d) + c) / qq;
    let mut out = Vec::new();
    let mut t = y as i64;
    while t <= max_f {
        let lo_num = t * qq - c;
        let lo = if lo_num <= 0 {
            0
        } else {
            (lo_num + denom - 1) / denom
        };
        let hi_num = (t + 1) * qq - c; // exclusive upper bound on denom*x
        let hi = ((hi_num + denom - 1) / denom - 1).min(qq - 1);
        let lo = lo.max(0).min(qq - 1);
        if hi >= lo {
            out.push((lo as u16, hi as u16));
        }
        t += denom;
    }
    out
}

/// Sample a uniformly random preimage `x ∈ [0, q)` such that `Compress_d(x) == y`.
///
/// C-1 fix: samples uniformly over the **complete** preimage set (union of all intervals
/// returned by [`preimage_intervals`]), so the encoded coefficient distribution is uniform
/// over `[0, q)` as Kemeleon requires.
pub fn sample_preimage_with_rng(y: u16, d: u32, rng: &mut dyn RngCore) -> u16 {
    let intervals = preimage_intervals(y, d);
    let total: u32 = intervals
        .iter()
        .map(|&(lo, hi)| hi as u32 - lo as u32 + 1)
        .sum();
    assert!(total > 0, "empty preimage set for y={y} d={d}");
    let mut pick = sample_u32_below(total, rng);
    for (lo, hi) in intervals {
        let len = hi as u32 - lo as u32 + 1;
        if pick < len {
            let x = lo + pick as u16;
            debug_assert_eq!(compress_d(x, d), y);
            return x;
        }
        pick -= len;
    }
    unreachable!("preimage interval count covers total")
}

/// FIPS 203 `ByteEncode_d`.
fn byte_encode_d(vals: &[u16], d: u32) -> Vec<u8> {
    let total_bits = vals.len() * d as usize;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    let mut bit_pos = 0usize;
    for &v in vals {
        let v = v as u32;
        for j in 0..d {
            if ((v >> j) & 1) == 1 {
                out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
            }
            bit_pos += 1;
        }
    }
    out
}

/// FIPS 203 `ByteDecode_d` (for `d < 12`, the `mod 2^d` step is the identity).
fn byte_decode_d(bytes: &[u8], d: u32, count: usize) -> Option<Vec<u16>> {
    let need_bits = count * d as usize;
    if bytes.len() * 8 < need_bits {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut bit_pos = 0usize;
    for _ in 0..count {
        let mut v: u32 = 0;
        for j in 0..d {
            let bit = (bytes[bit_pos / 8] >> (bit_pos % 8)) & 1;
            v |= (bit as u32) << j;
            bit_pos += 1;
        }
        out.push(v as u16);
    }
    Some(out)
}

/// `EncodeEk` with explicit RNG (test helper): raw 1,568-byte ML-KEM-1024 ek →
/// Kemeleon 1,568-byte uniform ek.
pub fn kemeleon_encode_ek_with_rng(
    ek_raw: &[u8; MLKEM_EK_BYTES],
    rng: &mut dyn RngCore,
) -> Result<[u8; KEMELEON_EK_BYTES], CryptoError> {
    let mut out = [0u8; KEMELEON_EK_BYTES];
    for poly_idx in 0..MLKEM_K {
        let start = poly_idx * KEMELEON_BLOCK_BYTES;
        let raw_block = &ek_raw[start..start + KEMELEON_BLOCK_BYTES];
        let coeffs = byte_decode_d(raw_block, 12, MLKEM_N)
            .ok_or(CryptoError::KemeleonInvalid("ek block short"))?;
        // FIPS 203 ByteDecode_12 applies mod q; require canonical < q.
        let mut poly = [0u16; MLKEM_N];
        for (i, &c) in coeffs.iter().enumerate() {
            if (c as u32) >= MLKEM_Q {
                return Err(CryptoError::KemeleonInvalid("ek coefficient >= q"));
            }
            poly[i] = c;
        }
        let block = vector_encode_with_rng(&poly, rng);
        out[start..start + KEMELEON_BLOCK_BYTES].copy_from_slice(&block);
    }
    // ρ appended unchanged (already 32 random bytes).
    out[MLKEM_K * KEMELEON_BLOCK_BYTES..]
        .copy_from_slice(&ek_raw[MLKEM_K * KEMELEON_BLOCK_BYTES..]);
    Ok(out)
}

/// `DecodeEk`: Kemeleon 1,568-byte uniform ek → raw 1,568-byte ML-KEM-1024 ek.
/// Never rejects at the Kemeleon layer; always yields coefficients < q.
pub fn kemeleon_decode_ek(ek_kemeleon: &[u8; KEMELEON_EK_BYTES]) -> [u8; MLKEM_EK_BYTES] {
    let mut out = [0u8; MLKEM_EK_BYTES];
    for poly_idx in 0..MLKEM_K {
        let start = poly_idx * KEMELEON_BLOCK_BYTES;
        let mut block = [0u8; KEMELEON_BLOCK_BYTES];
        block.copy_from_slice(&ek_kemeleon[start..start + KEMELEON_BLOCK_BYTES]);
        let poly = vector_decode(&block);
        let raw = byte_encode_d(&poly, 12);
        out[start..start + KEMELEON_BLOCK_BYTES].copy_from_slice(&raw);
    }
    out[MLKEM_K * KEMELEON_BLOCK_BYTES..]
        .copy_from_slice(&ek_kemeleon[MLKEM_K * KEMELEON_BLOCK_BYTES..]);
    out
}

/// `EncodeCtxt` with explicit RNG: raw 1,568-byte ML-KEM-1024 ciphertext →
/// 1,920-byte uniform Kemeleon ciphertext.
pub fn kemeleon_encode_ct_with_rng(
    ct_raw: &[u8; MLKEM_CT_BYTES],
    rng: &mut dyn RngCore,
) -> Result<[u8; KEMELEON_CT_BYTES], CryptoError> {
    let mut out = [0u8; KEMELEON_CT_BYTES];
    // u: k polynomials, du = 11 bits → 352 bytes each.
    let u_block_bytes = (MLKEM_N * DU as usize) / 8; // 352
    debug_assert_eq!(u_block_bytes, 352);
    for poly_idx in 0..MLKEM_K {
        let src = &ct_raw[poly_idx * u_block_bytes..(poly_idx + 1) * u_block_bytes];
        let y = byte_decode_d(src, DU, MLKEM_N)
            .ok_or(CryptoError::KemeleonInvalid("ct u block short"))?;
        let mut x = [0u16; MLKEM_N];
        for i in 0..MLKEM_N {
            x[i] = sample_preimage_with_rng(y[i], DU, rng);
        }
        let block = vector_encode_with_rng(&x, rng);
        let dst_start = poly_idx * KEMELEON_BLOCK_BYTES;
        out[dst_start..dst_start + KEMELEON_BLOCK_BYTES].copy_from_slice(&block);
    }
    // v: 1 polynomial, dv = 5 bits → 160 bytes.
    let v_block_bytes = (MLKEM_N * DV as usize) / 8; // 160
    debug_assert_eq!(v_block_bytes, 160);
    let v_src = &ct_raw[MLKEM_K * u_block_bytes..MLKEM_K * u_block_bytes + v_block_bytes];
    let yv = byte_decode_d(v_src, DV, MLKEM_N)
        .ok_or(CryptoError::KemeleonInvalid("ct v block short"))?;
    let mut xv = [0u16; MLKEM_N];
    for i in 0..MLKEM_N {
        xv[i] = sample_preimage_with_rng(yv[i], DV, rng);
    }
    let v_block = vector_encode_with_rng(&xv, rng);
    let dst_start = MLKEM_K * KEMELEON_BLOCK_BYTES;
    out[dst_start..dst_start + KEMELEON_BLOCK_BYTES].copy_from_slice(&v_block);
    Ok(out)
}

/// `DecodeCtxt`: 1,920-byte Kemeleon ciphertext → raw 1,568-byte ML-KEM ciphertext.
/// Every 1,920-byte string decodes (no rejection).
pub fn kemeleon_decode_ct(ct_kemeleon: &[u8; KEMELEON_CT_BYTES]) -> [u8; MLKEM_CT_BYTES] {
    let mut out = [0u8; MLKEM_CT_BYTES];
    let u_block_bytes = (MLKEM_N * DU as usize) / 8; // 352
    for poly_idx in 0..MLKEM_K {
        let src_start = poly_idx * KEMELEON_BLOCK_BYTES;
        let mut block = [0u8; KEMELEON_BLOCK_BYTES];
        block.copy_from_slice(&ct_kemeleon[src_start..src_start + KEMELEON_BLOCK_BYTES]);
        let poly = vector_decode(&block);
        let compressed: Vec<u16> = poly.iter().map(|&c| compress_d(c, DU)).collect();
        let raw = byte_encode_d(&compressed, DU);
        let dst_start = poly_idx * u_block_bytes;
        out[dst_start..dst_start + u_block_bytes].copy_from_slice(&raw);
    }
    let src_start = MLKEM_K * KEMELEON_BLOCK_BYTES;
    let mut block = [0u8; KEMELEON_BLOCK_BYTES];
    block.copy_from_slice(&ct_kemeleon[src_start..src_start + KEMELEON_BLOCK_BYTES]);
    let poly = vector_decode(&block);
    let compressed: Vec<u16> = poly.iter().map(|&c| compress_d(c, DV)).collect();
    let raw = byte_encode_d(&compressed, DV);
    let dst_start = MLKEM_K * u_block_bytes;
    out[dst_start..dst_start + (MLKEM_N * DV as usize) / 8].copy_from_slice(&raw);
    out
}

/// `EncodeEk(t=76)` using the OS CSPRNG.
pub fn kemeleon_encode_ek(
    ek_raw: &[u8; MLKEM_EK_BYTES],
) -> Result<[u8; KEMELEON_EK_BYTES], CryptoError> {
    kemeleon_encode_ek_with_rng(ek_raw, &mut OsRng)
}

/// `EncodeCtxt` using the OS CSPRNG.
pub fn kemeleon_encode_ct(
    ct_raw: &[u8; MLKEM_CT_BYTES],
) -> Result<[u8; KEMELEON_CT_BYTES], CryptoError> {
    kemeleon_encode_ct_with_rng(ct_raw, &mut OsRng)
}

// ---------------------------------------------------------------------------------------------
// ML-KEM-1024 wrappers
// ---------------------------------------------------------------------------------------------

/// Parse a raw 1,568-byte ML-KEM-1024 encapsulation key.
pub fn mlkem_parse_ek(ek_raw: &[u8; MLKEM_EK_BYTES]) -> Result<EncapsulationKey1024, CryptoError> {
    let key = <ml_kem::Key<EncapsulationKey1024> as TryFrom<&[u8]>>::try_from(&ek_raw[..])
        .map_err(|_| CryptoError::InvalidRecipient("mlkem ek length"))?;
    EncapsulationKey1024::new(&key).map_err(|_| CryptoError::InvalidRecipient("invalid mlkem ek"))
}

/// Deterministic XOF-backed RNG used ONLY to make long-term key encodings
/// (`EncodeEk`) reproducible across derivations of the same seed. Ciphertext
/// encoding and encapsulation randomness always come from the OS CSPRNG.
pub struct XofRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 4096],
    pos: usize,
}

impl XofRng {
    /// Create the deterministic RNG from a 32-byte seed.
    pub fn new(seed: [u8; 32]) -> Self {
        XofRng {
            seed,
            counter: 0,
            buf: [0u8; 4096],
            pos: 4096,
        }
    }

    fn refill(&mut self) {
        let out = xof(D_KEMELEON, &[&self.seed, &self.counter.to_le_bytes()], 4096);
        self.buf.copy_from_slice(&out);
        self.pos = 0;
        self.counter = self.counter.wrapping_add(1);
    }
}

impl RngCore for XofRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0;
        while written < dest.len() {
            if self.pos == self.buf.len() {
                self.refill();
            }
            let take = (self.buf.len() - self.pos).min(dest.len() - written);
            dest[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Deterministic-encoding ML-KEM-1024 keypair from a 64-byte seed: the Kemeleon
/// `EncodeEk` mask is derived from the seed so that `unified_address()` is stable
/// across derivations (the mask is public in the encoded ek anyway; ciphertext
/// encoding never uses this RNG).
pub fn mlkem_keypair_from_seed_deterministic(
    seed: &[u8; 64],
) -> Result<([u8; KEMELEON_EK_BYTES], [u8; MLKEM_EK_BYTES]), CryptoError> {
    let seed_arr = <ml_kem::Seed as TryFrom<&[u8]>>::try_from(&seed[..])
        .map_err(|_| CryptoError::KemFailure)?;
    let dk = DecapsulationKey1024::from_seed(seed_arr);
    let ek_raw_arr = dk.encapsulation_key().to_bytes();
    let mut ek_raw = [0u8; MLKEM_EK_BYTES];
    let bytes: &[u8] = ek_raw_arr.as_ref();
    if bytes.len() != MLKEM_EK_BYTES {
        return Err(CryptoError::KemFailure);
    }
    ek_raw.copy_from_slice(bytes);
    let rng_seed_vec = xof(D_KEMELEON, &[&seed[..], b"encode-ek"], 32);
    let mut rng_seed = [0u8; 32];
    rng_seed.copy_from_slice(&rng_seed_vec);
    let mut rng = XofRng::new(rng_seed);
    let ek_kemeleon = kemeleon_encode_ek_with_rng(&ek_raw, &mut rng)?;
    Ok((ek_kemeleon, ek_raw))
}

/// Generate an ML-KEM-1024 keypair from a 64-byte seed `d || z`; returns
/// `(kemeleon_ek, raw_ek)`.
pub fn mlkem_keypair_from_seed(
    seed: &[u8; 64],
) -> Result<([u8; KEMELEON_EK_BYTES], [u8; MLKEM_EK_BYTES]), CryptoError> {
    let seed_arr = <ml_kem::Seed as TryFrom<&[u8]>>::try_from(&seed[..])
        .map_err(|_| CryptoError::KemFailure)?;
    let dk = DecapsulationKey1024::from_seed(seed_arr);
    let ek_raw_arr = dk.encapsulation_key().to_bytes();
    let mut ek_raw = [0u8; MLKEM_EK_BYTES];
    let bytes: &[u8] = ek_raw_arr.as_ref();
    if bytes.len() != MLKEM_EK_BYTES {
        return Err(CryptoError::KemFailure);
    }
    ek_raw.copy_from_slice(bytes);
    let ek_kemeleon = kemeleon_encode_ek(&ek_raw)?;
    Ok((ek_kemeleon, ek_raw))
}

/// Encapsulate to a **Kemeleon-encoded** ek: returns `(kemeleon_ct, shared_key)`.
pub fn mlkem_encaps(
    ek_kemeleon: &[u8; KEMELEON_EK_BYTES],
) -> Result<([u8; KEMELEON_CT_BYTES], [u8; 32]), CryptoError> {
    let ek_raw = kemeleon_decode_ek(ek_kemeleon);
    let ek = mlkem_parse_ek(&ek_raw)?;
    let mut m_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut m_bytes);
    let m = <ml_kem::B32 as TryFrom<&[u8]>>::try_from(&m_bytes[..])
        .map_err(|_| CryptoError::KemFailure)?;
    let (ct_arr, ss_arr) = ek.encapsulate_deterministic(&m);
    let ct_bytes: &[u8] = ct_arr.as_ref();
    if ct_bytes.len() != MLKEM_CT_BYTES {
        return Err(CryptoError::KemFailure);
    }
    let mut ct_raw = [0u8; MLKEM_CT_BYTES];
    ct_raw.copy_from_slice(ct_bytes);
    let ct_kemeleon = kemeleon_encode_ct(&ct_raw)?;
    let ss_bytes: &[u8] = ss_arr.as_ref();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&ss_bytes[..32]);
    Ok((ct_kemeleon, ss))
}

/// Decapsulate a **Kemeleon-encoded** ciphertext with the 64-byte ML-KEM seed.
pub fn mlkem_decaps(
    seed: &[u8; 64],
    ct_kemeleon: &[u8; KEMELEON_CT_BYTES],
) -> Result<[u8; 32], CryptoError> {
    let seed_arr = <ml_kem::Seed as TryFrom<&[u8]>>::try_from(&seed[..])
        .map_err(|_| CryptoError::KemFailure)?;
    let dk = DecapsulationKey1024::from_seed(seed_arr);
    let ct_raw = kemeleon_decode_ct(ct_kemeleon);
    let ct_arr = <Ciphertext<MlKem1024> as TryFrom<&[u8]>>::try_from(&ct_raw[..])
        .map_err(|_| CryptoError::KemFailure)?;
    let ss_arr = dk.decapsulate(&ct_arr);
    let ss_bytes: &[u8] = ss_arr.as_ref();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&ss_bytes[..32]);
    Ok(ss)
}

/// Compile-time check that the `MlKem1024` type alias is wired to the FIPS 203 parameter set.
const _: () = {
    fn _assert_kem_params<K: Kem<SharedKeySize = ml_kem::array::sizes::U32>>() {}
    fn _assert() {
        _assert_kem_params::<MlKem1024>();
    }
};

#[cfg(test)]
mod preimage_tests {
    use super::*;

    fn brute_preimage(y: u16, d: u32) -> Vec<u16> {
        (0..MLKEM_Q as u16)
            .filter(|&x| compress_d(x, d) == y)
            .collect()
    }

    #[test]
    fn preimage_intervals_are_exact_for_dv5_and_du11() {
        for d in [DV, DU] {
            for y in 0..(1u16 << d) {
                let mut from_ivs: Vec<u16> = Vec::new();
                for (lo, hi) in preimage_intervals(y, d) {
                    assert!(lo <= hi);
                    assert!(hi < MLKEM_Q as u16);
                    from_ivs.extend(lo..=hi);
                }
                let brute = brute_preimage(y, d);
                assert_eq!(from_ivs, brute, "preimage mismatch y={y} d={d}");
                assert!(
                    !brute.is_empty(),
                    "non-rejecting compress must cover y={y} d={d}"
                );
            }
        }
        // Exact dv=5 wrap structure documented in the audit (C-1):
        // y=0 preimages = [0,52] ∪ [3277,3328] (53 + 52 = 105 values).
        assert_eq!(preimage_intervals(0, 5), vec![(0, 52), (3277, 3328)]);
        assert_eq!(
            preimage_intervals(0, 5)
                .iter()
                .map(|&(lo, hi)| hi as u32 - lo as u32 + 1)
                .sum::<u32>(),
            105
        );
        // DU=11 has no wrap: every y has 1-2 preimages in one interval.
        assert_eq!(preimage_intervals(0, 11).len(), 1);
    }

    #[test]
    fn sample_preimage_dv5_is_uniform_over_full_preimage() {
        // Draw many samples for y=0, d=5 (105 preimages split 53/52 over two intervals).
        // Before the fix the wrap interval [3277,3328] was NEVER sampled (0%).
        let mut rng = XofRng::new([0x5Au8; 32]);
        let n = 20_000usize;
        let mut in_wrap = 0usize;
        let mut counts = vec![0u32; MLKEM_Q as usize];
        for _ in 0..n {
            let x = sample_preimage_with_rng(0, 5, &mut rng);
            assert_eq!(compress_d(x, 5), 0);
            counts[x as usize] += 1;
            if (3277..=3328).contains(&x) {
                in_wrap += 1;
            }
        }
        let frac = in_wrap as f64 / n as f64;
        let expected = 52.0 / 105.0;
        assert!(
            (frac - expected).abs() < 0.03,
            "wrap interval fraction {frac:.4} != expected {expected:.4}"
        );
        // Both intervals are populated; every x in each interval is hit (with 20k draws
        // over 105 values, expected ~190 per value; unseen probability is negligible).
        assert!(counts[0] > 0 && counts[52] > 0 && counts[3277] > 0 && counts[3328] > 0);
        // Simple chi-square over the 105 preimage values (df=104). A very generous bound
        // (~4.5 sigma) avoids any flake while catching gross bias.
        let exp = n as f64 / 105.0;
        let mut chi = 0.0f64;
        for (lo, hi) in preimage_intervals(0, 5) {
            for x in lo..=hi {
                let o = counts[x as usize] as f64;
                chi += (o - exp) * (o - exp) / exp;
            }
        }
        assert!(
            chi < 220.0,
            "chi-square {chi:.2} indicates non-uniform preimage sampling"
        );
    }

    #[test]
    fn encoded_ct_v_block_no_longer_distinguishable() {
        // Build a synthetic raw ML-KEM-1024 ciphertext whose dv=5 (v) block encodes all
        // y = 0. Before the fix the encoded v-block coefficients were all in [0,52];
        // after the fix ~49.5% must fall in the wrapped interval [3277,3328], matching the
        // uniform distribution (single-sample distinguisher destroyed).
        let ct_raw = [0u8; MLKEM_CT_BYTES];
        // v block is the last 160 bytes (256 * 5 bits); zero bytes => all y = 0.
        let mut rng = XofRng::new([0x7Cu8; 32]);
        let mut any_wrap = false;
        for trial in 0..8 {
            let ct_kem = kemeleon_encode_ct_with_rng(&ct_raw, &mut rng).unwrap();
            // The v polynomial is the 5th 384-byte block; VectorDecode recovers x ∈ Z_q^256.
            let mut block = [0u8; KEMELEON_BLOCK_BYTES];
            block.copy_from_slice(&ct_kem[MLKEM_K * KEMELEON_BLOCK_BYTES..]);
            let poly = vector_decode(&block);
            let wrap = poly.iter().filter(|&&x| (3277..=3328).contains(&x)).count();
            assert!(
                (60..=220).contains(&wrap),
                "trial {trial}: wrapped dv=5 coefficients {wrap}/256 not ~127 (mean 256*52/105)"
            );
            for &x in &poly {
                assert_eq!(compress_d(x, 5), 0);
                assert!((x as u32) < MLKEM_Q, "coefficient >= q");
            }
            if wrap > 0 {
                any_wrap = true;
            }
            // Re-decoding produces the same compressed ciphertext (correctness preserved).
            let decoded = kemeleon_decode_ct(&ct_kem);
            assert_eq!(&decoded[MLKEM_K * 352..], &ct_raw[MLKEM_K * 352..]);
        }
        assert!(any_wrap);
    }
}
