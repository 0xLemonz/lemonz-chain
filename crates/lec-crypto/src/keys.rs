//! Key hierarchy (Blueprint §3.2): 256-bit seed → hardened-only children.
//!
//! ```text
//! m / 32' / 19525' / account' /
//!   0' spend authority (ask, nk, ak = [ask]P, qsk)
//!   1' viewing authority (ivk, ovk)
//!   2' X25519 static note-encryption key
//!   3' ML-KEM-1024 seed (d||z 64B)
//!   4' PQ recovery key (qsk; qk = H^qk(qsk))
//!   5' transparent/stake key (tu)
//! ```
//!
//! ZIP-2005 lock: `qsk = truncate_32(PRF^expand_sk([0x0C]))`,
//! `qk = BLAKE3.derive_key("Lemonz LEC ZIP-2005 qk-derivation v1", qsk, 32)`,
//! `rivk_ext = ToScalar(PRF^expand_qk([0x0D] || ak || nk))`.

use crate::domains::*;
use crate::error::CryptoError;
use crate::field::{
    fp_from_uniform_bytes, fp_to_repr, fq_from_uniform_bytes, point_to_bytes, scalar_mul_base,
};
use crate::kem::{mlkem_keypair_from_seed_deterministic, KEMELEON_EK_BYTES};
use crate::note::{compute_ivk, compute_pk_d, derive_diversifier};
use crate::redpallas::public_key;
use core::fmt;
use core::sync::atomic::{compiler_fence, Ordering};
use lec_primitives::address::{
    OrchardReceiver, PqHybridReceiver, TransparentAddress, UnifiedAddress,
    RECEIVER_ORCHARD_SHIELDED_V1,
};
use lec_primitives::constants::{Network, ACCOUNT_ID_BYTES};
use lec_primitives::hash;
use pasta_curves::{pallas, Fp, Fq};
use rand_core06::{OsRng, RngCore};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

/// x25519 suite id for the hybrid receiver.
pub const KEM_SUITE_HYBRID_X25519_MLKEM1024: u16 = 0x0001;

fn xof64(domain: &str, parts: &[&[u8]]) -> [u8; 64] {
    let v = xof(domain, parts, 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

fn xof32(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let v = xof(domain, parts, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

/// `PRF^expand_sk(domain_byte)`: 64-byte XOF from the master key; `qsk` takes the first 32.
pub fn prf_expand_sk(master: &[u8; 32], domain_byte: u8) -> [u8; 64] {
    xof64(D_PRF_EXPAND_SK, &[master, &[domain_byte]])
}

/// `PRF^expand_qk`: keyed by `qsk`.
pub fn prf_expand_qk(qsk: &[u8; 32], data: &[u8]) -> [u8; 64] {
    xof64(D_PRF_EXPAND_QK, &[qsk, data])
}

/// `qk = BLAKE3.derive_key("Lemonz LEC ZIP-2005 qk-derivation v1", qsk, 32)`.
pub fn zip2005_qk(qsk: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(D_ZIP2005_QK, qsk)
}

/// `rivk_ext = ToScalar(PRF^expand_qk([0x0D] || ak || nk))`.
pub fn rivk_ext(qsk: &[u8; 32], ak: &pallas::Point, nk: Fp) -> Fq {
    let ak_bytes = point_to_bytes(ak);
    let nk_bytes = fp_to_repr(nk);
    let mut data = Vec::with_capacity(1 + 32 + 32);
    data.push(0x0D);
    data.extend_from_slice(&ak_bytes);
    data.extend_from_slice(&nk_bytes);
    let wide = prf_expand_qk(qsk, &data);
    fq_from_uniform_bytes(&wide)
}

/// Master key from a 32-byte seed.
pub fn master_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(D_MASTER, seed)
}

/// Wipe a secret field-element scalar in place (canonical bytes zeroized + value reset).
fn wipe_fq(v: &mut Fq) {
    let mut repr = crate::field::fq_to_repr(*v);
    repr.zeroize();
    *v = Fq::zero();
}

/// Wipe a secret field-element base scalar in place.
fn wipe_fp(v: &mut Fp) {
    let mut repr = crate::field::fp_to_repr(*v);
    repr.zeroize();
    *v = Fp::zero();
}

/// Spending authority (signer-side). Debug is redacted.
pub struct SpendingKey {
    /// Spend authorization secret scalar `ask`.
    pub ask: Fq,
    /// Public spend authorization key `ak = [ask]·G`.
    pub ak: pallas::Point,
    /// Nullifier deriving key `nk`.
    pub nk: Fp,
    /// ZIP-2005 PQ recovery secret `qsk` (secret; 32 B).
    pub qsk: [u8; 32],
}

impl SpendingKey {
    /// Zeroize every secret field in place (idempotent). Called from `Drop`.
    pub fn zeroize_secrets(&mut self) {
        self.qsk.zeroize();
        wipe_fq(&mut self.ask);
        wipe_fp(&mut self.nk);
        compiler_fence(Ordering::SeqCst);
    }
}

impl fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendingKey")
            .field("ak", &point_to_bytes(&self.ak))
            .field("nk", &fp_to_repr(self.nk))
            .field("ask", &"<redacted>")
            .field("qsk", &"<redacted>")
            .finish()
    }
}

impl Drop for SpendingKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Viewing authority (scanner-side). Debug is redacted.
pub struct ViewingKey {
    /// Incoming viewing key scalar `ivk`.
    pub ivk: Fq,
    /// Outgoing viewing key `ovk` (32 B).
    pub ovk: [u8; 32],
    /// Nullifier deriving key `nk`.
    pub nk: Fp,
    /// X25519 static secret key (32 B).
    pub x25519_sk: [u8; 32],
    /// X25519 public key (32 B).
    pub x25519_pk: [u8; 32],
    /// ML-KEM-1024 seed `d || z` (64 B).
    pub mlkem_seed: [u8; 64],
    /// Kemeleon-encoded ML-KEM-1024 encapsulation key (1,568 B).
    pub mlkem_ek_kemeleon: [u8; KEMELEON_EK_BYTES],
    /// ZIP-2005 PQ recovery public key `qk` (32 B).
    pub qk: [u8; 32],
}

impl fmt::Debug for ViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewingKey")
            .field("ivk", &"<redacted>")
            .field("ovk", &"<redacted>")
            .field("nk", &"<redacted>")
            .field("x25519_pk", &self.x25519_pk)
            .field("mlkem_ek_kemeleon", &self.mlkem_ek_kemeleon)
            .field("qk", &self.qk)
            .finish()
    }
}

impl ViewingKey {
    /// Zeroize every secret field in place (idempotent). Called from `Drop`.
    pub fn zeroize_secrets(&mut self) {
        self.ovk.zeroize();
        self.x25519_sk.zeroize();
        self.mlkem_seed.zeroize();
        wipe_fq(&mut self.ivk);
        wipe_fp(&mut self.nk);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for ViewingKey {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Full account secret bundle derived from a 256-bit seed.
pub struct AccountKeys {
    pub spending: SpendingKey,
    pub viewing: ViewingKey,
    /// Transparent/stake secret scalar (key 5').
    pub transparent_sk: Fq,
    /// Transparent public key `[transparent_sk]·G`.
    pub transparent_pk: pallas::Point,
    /// `account_id = BLAKE3(D_TU_ADDR || pubkey)[0..20]`.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
}

impl fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKeys")
            .field("spending", &self.spending)
            .field("viewing", &self.viewing)
            .field("account_id", &self.account_id)
            .finish()
    }
}

impl AccountKeys {
    /// Zeroize all secret material in place (idempotent): spending authority (`ask`,
    /// `nk`, `qsk`), viewing authority (`ivk`, `nk`, `ovk`, `x25519_sk`, `mlkem_seed`) and
    /// the transparent/stake scalar. Called from `Drop`.
    ///
    /// Replaces the previous no-op Drop that only zeroized temporary copies returned by
    /// `fq_to_repr` (`#536`).
    pub fn zeroize_secrets(&mut self) {
        self.spending.zeroize_secrets();
        self.viewing.zeroize_secrets();
        wipe_fq(&mut self.transparent_sk);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for AccountKeys {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Derive account keys from a 32-byte seed (BIP39 24-word entropy or direct 32 B).
pub fn derive_account_keys(seed: &[u8; 32]) -> Result<AccountKeys, CryptoError> {
    let master = master_from_seed(seed);

    // 0' spend authority
    let mut spend_wide = xof64(D_KEY_SPEND, &[&master]);
    let ask = fq_from_uniform_bytes(&spend_wide);
    spend_wide.zeroize();
    let ak = public_key(ask);
    let mut nk_wide = xof64(D_KEY_NK, &[&master]);
    let nk = fp_from_uniform_bytes(&nk_wide);
    nk_wide.zeroize();
    // ZIP-2005 qsk/qk
    let mut qsk_wide = prf_expand_sk(&master, 0x0C);
    let mut qsk = [0u8; 32];
    qsk.copy_from_slice(&qsk_wide[..32]);
    qsk_wide.zeroize();
    let qk = zip2005_qk(&qsk);

    // 1' viewing authority
    let ivk = compute_ivk(&ak, nk)?;
    let mut ovk = xof32(D_KEY_OVK, &[&master]);
    // 2' X25519
    let mut x25519_sk = xof32(D_KEY_X25519, &[&master]);
    let x25519_pk = X25519PublicKey::from(&StaticSecret::from(x25519_sk)).to_bytes();
    // 3' ML-KEM-1024 seed (64 B)
    let mlkem_seed = xof64(D_KEY_MLKEM, &[&master]);
    let (mlkem_ek_kemeleon, _ek_raw) = mlkem_keypair_from_seed_deterministic(&mlkem_seed)?;

    // 5' transparent/stake key
    let mut tr_wide = xof64(D_KEY_TRANSPARENT, &[&master]);
    let transparent_sk = fq_from_uniform_bytes(&tr_wide);
    tr_wide.zeroize();
    let transparent_pk = scalar_mul_base(transparent_sk);
    let pk_bytes = point_to_bytes(&transparent_pk);
    let acct_hash = hash::domain_hash(hash::D_TU_ADDR, &[&pk_bytes]);
    let mut account_id = [0u8; ACCOUNT_ID_BYTES];
    account_id.copy_from_slice(&acct_hash[..ACCOUNT_ID_BYTES]);

    let keys = AccountKeys {
        spending: SpendingKey { ask, ak, nk, qsk },
        viewing: ViewingKey {
            ivk,
            ovk,
            nk,
            x25519_sk,
            x25519_pk,
            mlkem_seed,
            mlkem_ek_kemeleon,
            qk,
        },
        transparent_sk,
        transparent_pk,
        account_id,
    };
    // Wipe the master key copy.
    let mut m = master;
    m.zeroize();
    x25519_sk.zeroize();
    ovk.zeroize();
    Ok(keys)
}

impl AccountKeys {
    /// Unified shielded address for diversifier `index` on `network`.
    pub fn unified_address(
        &self,
        network: Network,
        index: u32,
    ) -> Result<UnifiedAddress, CryptoError> {
        let d = derive_diversifier(self.viewing.ivk, index);
        let pk_d = compute_pk_d(self.viewing.ivk, &d);
        Ok(UnifiedAddress {
            network_id: network.network_id(),
            orchard: OrchardReceiver { d, pk_d },
            pq: PqHybridReceiver {
                x25519_pk: self.viewing.x25519_pk,
                mlkem_ek: self.viewing.mlkem_ek_kemeleon.to_vec(),
                kem_suite_id: KEM_SUITE_HYBRID_X25519_MLKEM1024,
            },
            qk: self.viewing.qk,
            transparent: None,
        })
    }

    /// Transparent (`tu`) address for `network`.
    pub fn transparent_address(&self, network: Network) -> TransparentAddress {
        TransparentAddress {
            network_id: network.network_id(),
            account_id: self.account_id,
        }
    }

    /// Decryption material for note decryption (viewing-side only).
    pub fn decryption_material(&self) -> DecryptionMaterial {
        DecryptionMaterial {
            x25519_sk: self.viewing.x25519_sk,
            mlkem_seed: self.viewing.mlkem_seed,
            nk: self.viewing.nk,
            ovk: self.viewing.ovk,
        }
    }
}

/// Minimal viewing-side material needed to trial-decrypt notes.
#[derive(Clone)]
pub struct DecryptionMaterial {
    pub x25519_sk: [u8; 32],
    pub mlkem_seed: [u8; 64],
    pub nk: Fp,
    pub ovk: [u8; 32],
}

impl fmt::Debug for DecryptionMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionMaterial")
            .field("x25519_sk", &"<redacted>")
            .field("mlkem_seed", &"<redacted>")
            .field("nk", &"<redacted>")
            .field("ovk", &"<redacted>")
            .finish()
    }
}

impl Drop for DecryptionMaterial {
    fn drop(&mut self) {
        self.x25519_sk.zeroize();
        self.mlkem_seed.zeroize();
        self.ovk.zeroize();
    }
}

/// Generate a fresh random 32-byte seed from the OS CSPRNG.
pub fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

/// Assert the receiver tag constant is the one used in `zu` address layout.
pub const _ORCHARD_TAG: u8 = RECEIVER_ORCHARD_SHIELDED_V1;
