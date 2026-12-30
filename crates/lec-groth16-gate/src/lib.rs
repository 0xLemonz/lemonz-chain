//! **Cloud-LEC Groth16 verifier gate** (BN254) — the 7-point hardening contract from
//! Bob `#538` / Suçuk `#542`.
//!
//! Every proof and verifying key that enters the cloud verifier MUST pass through this
//! gate. It forbids unchecked deserialization and closes each documented attack class:
//!
//! 1. **Canonical deserialization only** — `CanonicalDeserialize::deserialize_compressed`
//!    (`Validate::Yes`, compressed); `deserialize_compressed_unchecked` is never used.
//! 2. **Trailing bytes rejected** — the cursor position must equal the buffer length for
//!    both the proof and the verifying key (`GateError::TrailingBytes`).
//! 3. **Subgroup + on-curve** — every proof element `{a, b, c}` and every verifying key
//!    point (`alpha_g1`, `beta_g2`, `gamma_g2`, `delta_g2`, `gamma_abc_g1[*]`) must be in
//!    the prime-order subgroup (`is_in_correct_subgroup_assuming_on_curve`).
//! 4. **No identity points** — `{a, b, c}`, `{alpha_g1, beta_g2, gamma_g2, delta_g2}` and
//!    every `gamma_abc_g1[*]` must be non-zero (`GateError::IdentityPoint`).
//! 5. **Exact public-input count** — `gamma_abc_g1` is non-empty, has at most
//!    [`MAX_PUBLIC_INPUTS`] + 1 elements, and `public_inputs.len() + 1 == gamma_abc_g1.len()`
//!    (`GateError::PublicInputCountMismatch`).
//! 6. **Degenerate key rejected** — `vk.gamma_g2 != vk.delta_g2`
//!    (`GateError::DegenerateVerifyingKey`, the snarkjs `#640` class).
//! 7. **Canonical `Fr` public inputs** — each input is exactly 32 little-endian bytes and
//!    decoded with `Fr::from_bigint` after an explicit `< FR_MODULUS` check. We never call
//!    `from_le_bytes_mod_order`, so `x + FR_MODULUS` cannot silently alias to `x`
//!    (`GateError::NonCanonicalScalar`).
//!
//! Plus a **runtime pinning interface** ([`PvkPinRegistry`]): the SHA-256 of the pinned
//! verifying-key artifact (`VerifyingKey` or `PreparedVerifyingKey` bytes) is compared in
//! constant time with the expected digest before any proof is accepted. Precomputed
//! `PreparedVerifyingKey` fields are never trusted: after strict decoding the prepared
//! key is recomputed from the validated `vk`.
//!
//! This crate is standalone and is **not** a dependency of the Halo2 circuits or the
//! wallet WASM build, so existing Halo2 paths and bundle sizes are untouched.

use ark_bn254::{Bn254, Fr, G1Projective};
use ark_ec::{AffineRepr, VariableBaseMSM};
use ark_ff::{BigInteger, BigInteger256, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Cursor;
use subtle::ConstantTimeEq;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// Little-endian byte length of a BN254 scalar field (`Fr`) public input.
pub const FR_BYTES: usize = 32;
/// Maximum accepted number of public inputs (`gamma_abc_g1.len() <= MAX_PUBLIC_INPUTS + 1`).
pub const MAX_PUBLIC_INPUTS: usize = 128;

/// Gate failure modes (every one has a dedicated adversarial test).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// Buffer failed canonical compressed deserialization (off-curve, invalid flags,
    /// truncated, unbounded, …).
    InvalidEncoding,
    /// Extra bytes after the canonical representation.
    TrailingBytes,
    /// A point is on the curve but outside the prime-order subgroup.
    SubgroupCheckFailed,
    /// A point that must be non-zero is the identity.
    IdentityPoint,
    /// `vk.gamma_g2 == vk.delta_g2` (degenerate key — snarkjs#640 class).
    DegenerateVerifyingKey,
    /// `gamma_abc_g1` is empty (no constant term).
    EmptyGammaAbc,
    /// `gamma_abc_g1` exceeds `MAX_PUBLIC_INPUTS + 1` (DoS bound).
    TooManyPublicInputs(usize),
    /// Public input is not exactly 32 bytes.
    MalformedPublicInput { index: usize, len: usize },
    /// Public input scalar is `>= FR_MODULUS` (non-canonical; would alias via mod-order).
    NonCanonicalScalar { index: usize },
    /// `public_inputs.len() + 1 != vk.gamma_abc_g1.len()`.
    PublicInputCountMismatch { expected: usize, got: usize },
    /// SHA-256 of the verifying-key artifact differs from the pinned digest.
    PvkHashMismatch,
    /// A pin for this circuit version is already registered.
    DuplicatePin(u32),
    /// No pin registered for this circuit version.
    UnknownCircuit(u32),
    /// The pairings did not verify (wrong proof / wrong public inputs).
    VerificationFailed,
    /// The arkworks verifier returned an error.
    VerifyError(&'static str),
}

impl GateError {
    /// Stable machine-readable reason tag.
    pub const fn tag(&self) -> &'static str {
        match self {
            GateError::InvalidEncoding => "InvalidEncoding",
            GateError::TrailingBytes => "TrailingBytes",
            GateError::SubgroupCheckFailed => "SubgroupCheckFailed",
            GateError::IdentityPoint => "IdentityPoint",
            GateError::DegenerateVerifyingKey => "DegenerateVerifyingKey",
            GateError::EmptyGammaAbc => "EmptyGammaAbc",
            GateError::TooManyPublicInputs(_) => "TooManyPublicInputs",
            GateError::MalformedPublicInput { .. } => "MalformedPublicInput",
            GateError::NonCanonicalScalar { .. } => "NonCanonicalScalar",
            GateError::PublicInputCountMismatch { .. } => "PublicInputCountMismatch",
            GateError::PvkHashMismatch => "PvkHashMismatch",
            GateError::DuplicatePin(_) => "DuplicatePin",
            GateError::UnknownCircuit(_) => "UnknownCircuit",
            GateError::VerificationFailed => "VerificationFailed",
            GateError::VerifyError(_) => "VerifyError",
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::InvalidEncoding => write!(f, "invalid canonical encoding"),
            GateError::TrailingBytes => write!(f, "trailing bytes after canonical object"),
            GateError::SubgroupCheckFailed => write!(f, "point not in prime-order subgroup"),
            GateError::IdentityPoint => write!(f, "identity point where non-zero is required"),
            GateError::DegenerateVerifyingKey => {
                write!(f, "degenerate verifying key (gamma_g2 == delta_g2)")
            }
            GateError::EmptyGammaAbc => write!(f, "verifying key gamma_abc_g1 is empty"),
            GateError::TooManyPublicInputs(n) => {
                write!(f, "verifying key has too many public inputs ({n})")
            }
            GateError::MalformedPublicInput { index, len } => {
                write!(f, "public input {index} has length {len} != {FR_BYTES}")
            }
            GateError::NonCanonicalScalar { index } => {
                write!(f, "public input {index} is a non-canonical Fr (>= modulus)")
            }
            GateError::PublicInputCountMismatch { expected, got } => {
                write!(f, "public input count mismatch: expected {expected}, got {got}")
            }
            GateError::PvkHashMismatch => write!(f, "verifying key SHA-256 does not match pin"),
            GateError::DuplicatePin(v) => write!(f, "duplicate pin for circuit version {v}"),
            GateError::UnknownCircuit(v) => write!(f, "unknown circuit version {v}"),
            GateError::VerificationFailed => write!(f, "Groth16 verification failed"),
            GateError::VerifyError(s) => write!(f, "Groth16 verifier error: {s}"),
        }
    }
}

impl std::error::Error for GateError {}

/// SHA-256 of a byte slice (pinning digest).
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Canonical little-endian 32-byte encoding of an `Fr` scalar.
pub fn fr_to_le_bytes(fr: &Fr) -> [u8; 32] {
    let mut out = [0u8; FR_BYTES];
    out.copy_from_slice(&fr.into_bigint().to_bytes_le());
    out
}

/// Parse a canonical `Fr` from exactly 32 little-endian bytes.
///
/// Rejects `value >= FR_MODULUS` — the critical difference from
/// `Fr::from_le_bytes_mod_order`, which silently reduces `x + r` to `x`.
pub fn parse_public_input(bytes: &[u8]) -> Result<Fr, GateError> {
    parse_public_input_at(bytes, 0)
}

fn parse_public_input_at(bytes: &[u8], index: usize) -> Result<Fr, GateError> {
    if bytes.len() != FR_BYTES {
        return Err(GateError::MalformedPublicInput {
            index,
            len: bytes.len(),
        });
    }
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let chunk: [u8; 8] = bytes[i * 8..(i + 1) * 8].try_into().unwrap();
        *limb = u64::from_le_bytes(chunk);
    }
    // `from_bigint` returns `None` when the integer is `>= FR_MODULUS` (no reduction).
    Fr::from_bigint(BigInteger256::new(limbs)).ok_or(GateError::NonCanonicalScalar { index })
}

/// Decode a slice of 32-byte little-endian public inputs into canonical `Fr` values.
pub fn decode_public_inputs(inputs: &[[u8; 32]]) -> Result<Vec<Fr>, GateError> {
    if inputs.len() > MAX_PUBLIC_INPUTS {
        return Err(GateError::TooManyPublicInputs(inputs.len()));
    }
    let mut out = Vec::with_capacity(inputs.len());
    for (i, raw) in inputs.iter().enumerate() {
        out.push(parse_public_input_at(raw, i)?);
    }
    Ok(out)
}

fn check_point_g1(p: &ark_bn254::G1Affine, what: &str) -> Result<(), GateError> {
    if p.is_zero() {
        let _ = what;
        return Err(GateError::IdentityPoint);
    }
    if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(GateError::SubgroupCheckFailed);
    }
    Ok(())
}

fn check_point_g2(p: &ark_bn254::G2Affine, what: &str) -> Result<(), GateError> {
    if p.is_zero() {
        let _ = what;
        return Err(GateError::IdentityPoint);
    }
    if !p.is_on_curve() || !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(GateError::SubgroupCheckFailed);
    }
    Ok(())
}

/// Full structural validation of a Groth16 `VerifyingKey<Bn254>` (points 3–6).
pub fn validate_verifying_key(vk: &VerifyingKey<Bn254>) -> Result<(), GateError> {
    check_point_g1(&vk.alpha_g1, "alpha_g1")?;
    check_point_g2(&vk.beta_g2, "beta_g2")?;
    check_point_g2(&vk.gamma_g2, "gamma_g2")?;
    check_point_g2(&vk.delta_g2, "delta_g2")?;
    if vk.gamma_g2 == vk.delta_g2 {
        return Err(GateError::DegenerateVerifyingKey);
    }
    if vk.gamma_abc_g1.is_empty() {
        return Err(GateError::EmptyGammaAbc);
    }
    if vk.gamma_abc_g1.len() > MAX_PUBLIC_INPUTS + 1 {
        return Err(GateError::TooManyPublicInputs(vk.gamma_abc_g1.len() - 1));
    }
    for p in &vk.gamma_abc_g1 {
        check_point_g1(p, "gamma_abc_g1")?;
    }
    Ok(())
}

/// Structural validation of a Groth16 `Proof<Bn254>` (points 3–4).
pub fn validate_proof(proof: &Proof<Bn254>) -> Result<(), GateError> {
    check_point_g1(&proof.a, "proof.a")?;
    check_point_g2(&proof.b, "proof.b")?;
    check_point_g1(&proof.c, "proof.c")?;
    Ok(())
}

/// Strictly decode a serialized `VerifyingKey<Bn254>` (`Validate::Yes`, no trailing bytes).
pub fn deserialize_vk_strict(bytes: &[u8]) -> Result<VerifyingKey<Bn254>, GateError> {
    let mut cursor = Cursor::new(bytes);
    let vk = VerifyingKey::<Bn254>::deserialize_compressed(&mut cursor)
        .map_err(|_| GateError::InvalidEncoding)?;
    if cursor.position() as usize != bytes.len() {
        return Err(GateError::TrailingBytes);
    }
    Ok(vk)
}

/// Strictly decode a serialized `PreparedVerifyingKey<Bn254>` and return its `vk`.
/// The precomputed prepared fields are discarded (never trusted); they are recomputed
/// from the validated `vk` by [`Groth16Gate`].
pub fn deserialize_pvk_strict(bytes: &[u8]) -> Result<VerifyingKey<Bn254>, GateError> {
    let mut cursor = Cursor::new(bytes);
    let pvk = PreparedVerifyingKey::<Bn254>::deserialize_compressed(&mut cursor)
        .map_err(|_| GateError::InvalidEncoding)?;
    if cursor.position() as usize != bytes.len() {
        return Err(GateError::TrailingBytes);
    }
    Ok(pvk.vk)
}

/// Strictly decode a serialized `Proof<Bn254>` and validate all elements.
pub fn deserialize_proof_strict(bytes: &[u8]) -> Result<Proof<Bn254>, GateError> {
    let proof = deserialize_proof_checked(bytes)?;
    validate_proof(&proof)?;
    Ok(proof)
}

/// Checked canonical decode (`Validate::Yes` ⇒ on-curve + prime-order subgroup checks
/// on `a`, `b`, `c` are performed by `deserialize_compressed`) plus trailing-byte and
/// non-identity enforcement. Avoids re-running the G2 subgroup check in `verify`.
fn deserialize_proof_checked(bytes: &[u8]) -> Result<Proof<Bn254>, GateError> {
    let mut cursor = Cursor::new(bytes);
    let proof = Proof::<Bn254>::deserialize_compressed(&mut cursor)
        .map_err(|_| GateError::InvalidEncoding)?;
    if cursor.position() as usize != bytes.len() {
        return Err(GateError::TrailingBytes);
    }
    if proof.a.is_zero() || proof.b.is_zero() || proof.c.is_zero() {
        return Err(GateError::IdentityPoint);
    }
    Ok(proof)
}

/// Which pinned artifact format the pin's SHA-256 covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinnedArtifact {
    /// `VerifyingKey<Bn254>` compressed serialization.
    VerifyingKey,
    /// `PreparedVerifyingKey<Bn254>` compressed serialization (precomputed fields are
    /// re-derived from `vk` after strict validation).
    PreparedVerifyingKey,
}

/// Runtime pin: circuit version → expected SHA-256 of the pinned verifying-key artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PvkPin {
    pub circuit_version: u32,
    pub sha256: [u8; 32],
    pub artifact: PinnedArtifact,
}

/// A verifying key that passed pinning + structural validation, with its prepared key
/// freshly recomputed from the validated `vk`.
#[derive(Clone)]
pub struct Groth16Gate {
    circuit_version: u32,
    vk_sha256: [u8; 32],
    pvk: PreparedVerifyingKey<Bn254>,
}

impl fmt::Debug for Groth16Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Groth16Gate")
            .field("circuit_version", &self.circuit_version)
            .field("vk_sha256", &hex::encode(self.vk_sha256))
            .field("n_public_inputs", &(self.pvk.vk.gamma_abc_g1.len() - 1))
            .finish()
    }
}

impl Groth16Gate {
    /// Build a gate from pinned `VerifyingKey<Bn254>` bytes.
    pub fn from_pinned_vk(
        circuit_version: u32,
        vk_bytes: &[u8],
        expected_vk_sha256: [u8; 32],
    ) -> Result<Self, GateError> {
        let digest = sha256(vk_bytes);
        if digest.ct_eq(&expected_vk_sha256).unwrap_u8() != 1 {
            return Err(GateError::PvkHashMismatch);
        }
        let vk = deserialize_vk_strict(vk_bytes)?;
        Self::from_strict_vk(circuit_version, digest, vk)
    }

    /// Build a gate from pinned `PreparedVerifyingKey<Bn254>` bytes. The supplied
    /// precomputed fields are ignored; the prepared key is rebuilt from the validated `vk`.
    pub fn from_pinned_pvk(
        circuit_version: u32,
        pvk_bytes: &[u8],
        expected_pvk_sha256: [u8; 32],
    ) -> Result<Self, GateError> {
        let digest = sha256(pvk_bytes);
        if digest.ct_eq(&expected_pvk_sha256).unwrap_u8() != 1 {
            return Err(GateError::PvkHashMismatch);
        }
        let vk = deserialize_pvk_strict(pvk_bytes)?;
        Self::from_strict_vk(circuit_version, digest, vk)
    }

    /// `deserialize_vk_strict` / `deserialize_pvk_strict` decode with `Validate::Yes`, so
    /// every G1/G2 point is already on-curve and in the prime-order subgroup; this step
    /// enforces the remaining gate rules (non-identity points, `gamma_g2 != delta_g2`,
    /// non-empty bounded `gamma_abc_g1`) and rebuilds the prepared key from the validated
    /// `vk` (precomputed fields supplied in a PVK artifact are never trusted).
    fn from_strict_vk(
        circuit_version: u32,
        vk_sha256: [u8; 32],
        vk: VerifyingKey<Bn254>,
    ) -> Result<Self, GateError> {
        if vk.alpha_g1.is_zero() { return Err(GateError::IdentityPoint); }
        if vk.beta_g2.is_zero() { return Err(GateError::IdentityPoint); }
        if vk.gamma_g2.is_zero() { return Err(GateError::IdentityPoint); }
        if vk.delta_g2.is_zero() { return Err(GateError::IdentityPoint); }
        if vk.gamma_g2 == vk.delta_g2 {
            return Err(GateError::DegenerateVerifyingKey);
        }
        if vk.gamma_abc_g1.is_empty() {
            return Err(GateError::EmptyGammaAbc);
        }
        if vk.gamma_abc_g1.len() > MAX_PUBLIC_INPUTS + 1 {
            return Err(GateError::TooManyPublicInputs(vk.gamma_abc_g1.len() - 1));
        }
        for p in &vk.gamma_abc_g1 {
            if p.is_zero() {
                return Err(GateError::IdentityPoint);
            }
        }
        let pvk = PreparedVerifyingKey::from(vk);
        Ok(Groth16Gate {
            circuit_version,
            vk_sha256,
            pvk,
        })
    }

    pub fn circuit_version(&self) -> u32 {
        self.circuit_version
    }

    pub fn vk_sha256(&self) -> [u8; 32] {
        self.vk_sha256
    }

    /// Number of public inputs the pinned circuit expects (`gamma_abc_g1.len() - 1`).
    pub fn n_public_inputs(&self) -> usize {
        self.pvk.vk.gamma_abc_g1.len().saturating_sub(1)
    }

    /// The validated verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey<Bn254> {
        &self.pvk.vk
    }

    /// Verify a serialized proof against 32-byte little-endian canonical public inputs.
    ///
    /// `deserialize_proof_strict` already performs the checked canonical decode
    /// (`Validate::Yes` → on-curve + prime-order subgroup on a/b/c), so only the
    /// non-identity check is repeated here (avoiding a duplicate G2 subgroup check).
    pub fn verify(&self, proof_bytes: &[u8], public_inputs: &[[u8; 32]]) -> Result<(), GateError> {
        let proof = deserialize_proof_checked(proof_bytes)?;
        self.verify_after_validation(&proof, public_inputs)
    }

    /// Verify an already-parsed proof (validated here as well, for defense in depth).
    pub fn verify_parsed(
        &self,
        proof: &Proof<Bn254>,
        public_inputs: &[[u8; 32]],
    ) -> Result<(), GateError> {
        validate_proof(proof)?;
        self.verify_after_validation(proof, public_inputs)
    }

    fn verify_after_validation(
        &self,
        proof: &Proof<Bn254>,
        public_inputs: &[[u8; 32]],
    ) -> Result<(), GateError> {
        let expected = self.pvk.vk.gamma_abc_g1.len() - 1;
        if public_inputs.len() != expected {
            return Err(GateError::PublicInputCountMismatch {
                expected,
                got: public_inputs.len(),
            });
        }
        let inputs = decode_public_inputs(public_inputs)?;
        // Pippenger multi-scalar multiplication replaces ark-groth16's naive
        // per-input scalar loop in `prepare_inputs` (23/71 inputs → 3–5× faster in
        // wasm; the exact-count check above already guards ark-groth16#101).
        let prepared = prepare_inputs_msm(self, &inputs)?;
        let ok = Groth16::<Bn254>::verify_proof_with_prepared_inputs(&self.pvk, proof, &prepared)
            .map_err(|_| GateError::VerifyError("verifier rejected inputs"))?;
        if ok {
            Ok(())
        } else {
            Err(GateError::VerificationFailed)
        }
    }
}

/// `prepare_inputs` via Pippenger MSM: `gamma_abc_g1[0] + Σ gamma_abc_g1[i+1] · input[i]`.
fn prepare_inputs_msm(gate: &Groth16Gate, inputs: &[Fr]) -> Result<G1Projective, GateError> {
    let vk = &gate.pvk.vk;
    let bases = &vk.gamma_abc_g1[1..];
    if bases.len() != inputs.len() {
        return Err(GateError::PublicInputCountMismatch {
            expected: bases.len(),
            got: inputs.len(),
        });
    }
    let acc = G1Projective::msm(bases, inputs).map_err(|_| GateError::VerifyError("msm length mismatch"))?;
    Ok(acc + vk.gamma_abc_g1[0].into_group())
}

/// Runtime registry of pinned verifying keys, keyed by circuit version.
#[derive(Clone, Debug, Default)]
pub struct PvkPinRegistry {
    pins: BTreeMap<u32, PvkPin>,
}

impl PvkPinRegistry {
    pub fn new() -> Self {
        Self {
            pins: BTreeMap::new(),
        }
    }

    /// Register a pin. Rejects duplicate circuit versions and all-zero digests.
    pub fn register(&mut self, pin: PvkPin) -> Result<(), GateError> {
        if pin.sha256 == [0u8; 32] {
            return Err(GateError::PvkHashMismatch);
        }
        if self.pins.contains_key(&pin.circuit_version) {
            return Err(GateError::DuplicatePin(pin.circuit_version));
        }
        self.pins.insert(pin.circuit_version, pin);
        Ok(())
    }

    pub fn pin(&self, circuit_version: u32) -> Option<PvkPin> {
        self.pins.get(&circuit_version).copied()
    }

    /// Initialize a gate for `circuit_version` from its pinned artifact bytes.
    pub fn init(&self, circuit_version: u32, artifact_bytes: &[u8]) -> Result<Groth16Gate, GateError> {
        let pin = self
            .pin(circuit_version)
            .ok_or(GateError::UnknownCircuit(circuit_version))?;
        match pin.artifact {
            PinnedArtifact::VerifyingKey => {
                Groth16Gate::from_pinned_vk(circuit_version, artifact_bytes, pin.sha256)
            }
            PinnedArtifact::PreparedVerifyingKey => {
                Groth16Gate::from_pinned_pvk(circuit_version, artifact_bytes, pin.sha256)
            }
        }
    }

    /// One-shot verify: pin check → strict decode → structural gate → pairing check.
    pub fn verify(
        &self,
        circuit_version: u32,
        artifact_bytes: &[u8],
        proof_bytes: &[u8],
        public_inputs: &[[u8; 32]],
    ) -> Result<(), GateError> {
        self.init(circuit_version, artifact_bytes)?
            .verify(proof_bytes, public_inputs)
    }
}
