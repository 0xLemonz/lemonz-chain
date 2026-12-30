//! BIP-39 24-word recovery phrase (English wordlist) + PBKDF2-HMAC-SHA512 seed
//! (Blueprint §8.2.2 — recovery wrap).

use crate::error::WalletError;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

/// Standard BIP-39 English wordlist (2,048 words).
const WORDLIST_TXT: &str = include_str!("bip39-english.txt");

fn wordlist() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| WORDLIST_TXT.lines().map(|l| l.trim()).collect())
}

/// Encode 256-bit (or 128/160/192/224-bit) entropy into a BIP-39 mnemonic.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String, WalletError> {
    let ent_bits = entropy.len() * 8;
    if !matches!(ent_bits, 128 | 160 | 192 | 224 | 256) {
        return Err(WalletError::Crypto("E-0304: invalid mnemonic entropy size"));
    }
    let checksum_bits = ent_bits / 32;
    let words = (ent_bits + checksum_bits) / 11;
    let hash = Sha256::digest(entropy);
    let list = wordlist();
    if list.len() != 2048 {
        return Err(WalletError::Crypto("E-0304: wordlist unavailable"));
    }
    let mut out: Vec<&str> = Vec::with_capacity(words);
    for i in 0..words {
        let mut idx = 0usize;
        for b in 0..11 {
            let bit_pos = i * 11 + b;
            let bit = if bit_pos < ent_bits {
                (entropy[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1
            } else {
                let cs_pos = bit_pos - ent_bits;
                (hash[cs_pos / 8] >> (7 - (cs_pos % 8))) & 1
            };
            idx = (idx << 1) | bit as usize;
        }
        out.push(list[idx]);
    }
    Ok(out.join(" "))
}

/// Decode a BIP-39 mnemonic (12/15/18/21/24 words), validating the checksum.
pub fn mnemonic_to_entropy(phrase: &str) -> Result<Vec<u8>, WalletError> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        return Err(WalletError::Crypto(
            "E-0304: recovery phrase must have 12–24 words",
        ));
    }
    let total_bits = words.len() * 11;
    let ent_bits = (total_bits * 32) / 33;
    let checksum_bits = total_bits - ent_bits;
    let list = wordlist();
    let mut bits = Vec::with_capacity(total_bits);
    for w in &words {
        let lw = w.to_ascii_lowercase();
        let idx = list
            .binary_search_by(|probe| probe.cmp(&lw.as_str()))
            .map_err(|_| WalletError::Crypto("E-0304: unknown recovery word"))?;
        for b in (0..11).rev() {
            bits.push(((idx >> b) & 1) as u8);
        }
    }
    let mut entropy = vec![0u8; ent_bits / 8];
    for (i, bit) in bits[..ent_bits].iter().enumerate() {
        if *bit == 1 {
            entropy[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    let hash = Sha256::digest(&entropy);
    for i in 0..checksum_bits {
        let expected = (hash[i / 8] >> (7 - (i % 8))) & 1;
        if bits[ent_bits + i] != expected {
            return Err(WalletError::Crypto(
                "E-0304: recovery phrase checksum mismatch",
            ));
        }
    }
    Ok(entropy)
}

/// Generate a fresh 24-word mnemonic from 256 bits of OS randomness.
pub fn generate_24_words() -> Result<String, WalletError> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy)
        .map_err(|_| WalletError::Crypto("E-0304: OS RNG unavailable"))?;
    let phrase = entropy_to_mnemonic(&entropy)?;
    entropy.zeroize();
    Ok(phrase)
}

/// PBKDF2-HMAC-SHA512 (RFC 8018) with an arbitrary output length.
pub fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    type H = Hmac<Sha512>;
    let mut block_index: u32 = 1;
    for chunk in out.chunks_mut(64) {
        let mut mac = H::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut mac = H::new_from_slice(password).expect("HMAC accepts any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
        u.zeroize();
        t.zeroize();
        block_index = block_index.wrapping_add(1);
    }
}

/// BIP-39 seed: `PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" || passphrase, 2048, 64)`.
pub fn mnemonic_seed(phrase: &str, passphrase: &str) -> Result<[u8; 64], WalletError> {
    // Validate the phrase (and checksum) before deriving.
    let _ = mnemonic_to_entropy(phrase)?;
    let normalized: Vec<&str> = phrase.split_whitespace().collect();
    let sentence = normalized.join(" ");
    let salt = format!("mnemonic{passphrase}");
    let mut out = [0u8; 64];
    pbkdf2_hmac_sha512(sentence.as_bytes(), salt.as_bytes(), 2048, &mut out);
    Ok(out)
}

/// Derive the 32-byte wallet seed from a BIP-39 recovery phrase of any standard length
/// (12/15/18/21/24 words).
///
/// * 24-word phrases (256-bit entropy) keep the legacy mapping `seed = entropy[..32]`.
/// * 12/15/18/21-word phrases (128/160/192/224-bit entropy) use the standard BIP-39
///   PBKDF2-HMAC-SHA512 seed with an empty passphrase and take its first 32 bytes.
///   (Previously `&entropy[..32]` panicked for every non-24-word phrase — LW-1.)
pub fn wallet_seed_from_mnemonic(phrase: &str) -> Result<[u8; 32], WalletError> {
    let mut entropy = Zeroizing::new(mnemonic_to_entropy(phrase)?);
    if entropy.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&entropy[..32]);
        return Ok(seed);
    }
    // Standard BIP-39 PBKDF2 derivation for shorter phrases.
    let mut full = Zeroizing::new(mnemonic_seed(phrase, "")?);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&full[..32]);
    entropy.zeroize();
    full.zeroize();
    Ok(seed)
}
