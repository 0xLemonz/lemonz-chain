//! Dual SPKI pin / OHTTP HPKE config manifest (`GET /v1/pool/pins`).
//!
//! Rules (Blueprint §8.6.3, brief §1):
//! * Every TLS SPKI pin and OHTTP HPKE config is published as **current + next** with an
//!   overlap of at least **14 days** (`MIN_PIN_OVERLAP_SECONDS`).
//! * Operational pins are signed by the pool/compliance root key (Ed25519) and strictly
//!   sequenced: `config_sequence` must increase (no rollback) and `valid_until` must be
//!   in the future (otherwise the client must enter `BlockedTransport`).
//! * A newly scheduled pin cannot become effective for **24 h** (`PIN_COOLDOWN_SECONDS`).
//! * Pin mismatch / expired manifest / rollback ⇒ fail-closed (`E-0811` / `E-0202`).

use crate::error::PoolError;
use lec_json::{parse, JsonValue};
use lec_primitives::constants::Network;

/// Minimum overlap between current and next pin/HPKE epoch (14 days).
pub const MIN_PIN_OVERLAP_SECONDS: u64 = 14 * 86_400;
/// Cooldown before a newly scheduled pin may become effective (24 h).
pub const PIN_COOLDOWN_SECONDS: u64 = 86_400;
/// A manifest without at least this many SPKI pins is invalid (dual-pin requirement).
pub const MIN_SPKI_PINS: usize = 2;
/// A manifest without at least this many HPKE configs is invalid (current + next).
pub const MIN_HPKE_CONFIGS: usize = 2;

/// One TLS SPKI pin epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinEntry {
    pub epoch: u64,
    /// SHA-256 of the SubjectPublicKeyInfo DER bytes.
    pub spki_sha256: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
}

impl PinEntry {
    pub fn active_at(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

/// One OHTTP HPKE key configuration epoch (`hpke_key` = `application/ohttp-keys` list bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeEntry {
    pub config_id: u8,
    pub hpke_key: Vec<u8>,
    pub not_after: u64,
}

impl HpkeEntry {
    pub fn active_at(&self, now: u64) -> bool {
        now < self.not_after
    }
}

/// Signed pin manifest served at `/v1/pool/pins`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedManifest {
    pub config_sequence: u64,
    pub valid_until: u64,
    pub min_app_version: String,
    pub network: String,
    pub root_key_id: String,
    pub tls_spki_pins: Vec<PinEntry>,
    pub ohttp_hpke_configs: Vec<HpkeEntry>,
    pub gateway_urls: Vec<String>,
    pub relay_urls: Vec<String>,
    /// Ed25519 signature by the root key over [`Self::signing_digest`].
    pub signature: Vec<u8>,
}

impl PinnedManifest {
    /// Canonical digest of all manifest fields except `signature`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"LEC-pool-v1-pin-manifest");
        h.update(&self.config_sequence.to_le_bytes());
        h.update(&self.valid_until.to_le_bytes());
        h.update(&(self.min_app_version.len() as u32).to_le_bytes());
        h.update(self.min_app_version.as_bytes());
        h.update(&(self.network.len() as u32).to_le_bytes());
        h.update(self.network.as_bytes());
        h.update(&(self.root_key_id.len() as u32).to_le_bytes());
        h.update(self.root_key_id.as_bytes());
        h.update(&(self.tls_spki_pins.len() as u32).to_le_bytes());
        for p in &self.tls_spki_pins {
            h.update(&p.epoch.to_le_bytes());
            h.update(&p.spki_sha256);
            h.update(&p.not_before.to_le_bytes());
            h.update(&p.not_after.to_le_bytes());
        }
        h.update(&(self.ohttp_hpke_configs.len() as u32).to_le_bytes());
        for c in &self.ohttp_hpke_configs {
            h.update(&[c.config_id]);
            h.update(&(c.hpke_key.len() as u32).to_le_bytes());
            h.update(&c.hpke_key);
            h.update(&c.not_after.to_le_bytes());
        }
        for list in [&self.gateway_urls, &self.relay_urls] {
            h.update(&(list.len() as u32).to_le_bytes());
            for u in list.iter() {
                h.update(&(u.len() as u32).to_le_bytes());
                h.update(u.as_bytes());
            }
        }
        *h.finalize().as_bytes()
    }

    /// Sign the manifest with the root Ed25519 key.
    pub fn sign(&mut self, root_key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        let digest = self.signing_digest();
        self.signature = root_key.sign(&digest).to_bytes().to_vec();
    }

    /// Verify signature, expiry, sequence monotonicity and dual-pin invariants.
    ///
    /// * `last_sequence` — the highest `config_sequence` previously persisted by this
    ///   client (0 if none). Rollback (`config_sequence <= last_sequence`) is rejected.
    pub fn verify(
        &self,
        root_pubkey: &[u8; 32],
        now: u64,
        last_sequence: u64,
    ) -> Result<(), PoolError> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let vk = VerifyingKey::from_bytes(root_pubkey)
            .map_err(|_| PoolError::Transport("invalid root pin key"))?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| PoolError::Transport("manifest signature length"))?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&self.signing_digest(), &sig)
            .map_err(|_| PoolError::Transport("E-0510 pin manifest signature mismatch"))?;

        if self.config_sequence <= last_sequence {
            return Err(PoolError::Transport(
                "E-0510 config_sequence rollback rejected",
            ));
        }
        if now >= self.valid_until {
            return Err(PoolError::Expired("pinned config valid_until passed"));
        }
        if self.tls_spki_pins.len() < MIN_SPKI_PINS {
            return Err(PoolError::Transport(
                "dual SPKI pin manifest requires ≥2 pins",
            ));
        }
        if self.ohttp_hpke_configs.len() < MIN_HPKE_CONFIGS {
            return Err(PoolError::Transport(
                "OHTTP HPKE rotation requires current+next configs",
            ));
        }
        // Every pin window must be well formed and the first two must overlap ≥ 14 days.
        let mut sorted = self.tls_spki_pins.clone();
        sorted.sort_by_key(|p| p.not_before);
        for p in &sorted {
            if p.not_after <= p.not_before {
                return Err(PoolError::Transport("pin window not_after <= not_before"));
            }
        }
        let mut overlap_seen = false;
        let mut active_pins = 0usize;
        for p in &sorted {
            if p.active_at(now) {
                active_pins += 1;
            }
        }
        for w in sorted.windows(2) {
            let a = &w[0];
            let b = &w[1];
            if a.not_after > b.not_before {
                let overlap = a.not_after.min(b.not_after) - b.not_before;
                if overlap >= MIN_PIN_OVERLAP_SECONDS {
                    overlap_seen = true;
                }
            }
        }
        if !overlap_seen {
            return Err(PoolError::Transport(
                "dual SPKI pins lack ≥14-day current+next overlap",
            ));
        }
        if active_pins == 0 {
            return Err(PoolError::Expired("no active TLS SPKI pin at current time"));
        }
        let active_hpke = self
            .ohttp_hpke_configs
            .iter()
            .filter(|c| c.active_at(now))
            .count();
        if active_hpke == 0 {
            return Err(PoolError::Expired("no active OHTTP HPKE config"));
        }
        if self
            .ohttp_hpke_configs
            .iter()
            .any(|c| c.hpke_key.is_empty())
        {
            return Err(PoolError::Transport("empty HPKE config"));
        }
        Ok(())
    }

    /// The pin to use now: the active pin with the latest `not_before` (current epoch).
    pub fn active_pin(&self, now: u64) -> Option<&PinEntry> {
        self.tls_spki_pins
            .iter()
            .filter(|p| p.active_at(now))
            .max_by_key(|p| p.not_before)
    }

    /// The next (overlapping, not-yet-effective) pin, if any.
    pub fn next_pin(&self, now: u64) -> Option<&PinEntry> {
        self.tls_spki_pins
            .iter()
            .filter(|p| p.not_before > now)
            .min_by_key(|p| p.not_before)
    }

    /// Serialize to the canonical JSON served by `/v1/pool/pins`.
    pub fn to_json(&self) -> JsonValue {
        let pins = self
            .tls_spki_pins
            .iter()
            .map(|p| {
                JsonValue::Object(vec![
                    ("epoch".into(), JsonValue::Int(p.epoch as i128)),
                    (
                        "spki_sha256".into(),
                        JsonValue::Str(hex::encode(p.spki_sha256)),
                    ),
                    ("not_before".into(), JsonValue::Int(p.not_before as i128)),
                    ("not_after".into(), JsonValue::Int(p.not_after as i128)),
                ])
            })
            .collect();
        let hpke = self
            .ohttp_hpke_configs
            .iter()
            .map(|c| {
                JsonValue::Object(vec![
                    ("config_id".into(), JsonValue::Int(c.config_id as i128)),
                    (
                        "hpke_key_hex".into(),
                        JsonValue::Str(hex::encode(&c.hpke_key)),
                    ),
                    ("not_after".into(), JsonValue::Int(c.not_after as i128)),
                ])
            })
            .collect();
        let urls = |list: &[String]| {
            JsonValue::Array(list.iter().map(|u| JsonValue::Str(u.clone())).collect())
        };
        JsonValue::Object(vec![
            (
                "config_sequence".into(),
                JsonValue::Int(self.config_sequence as i128),
            ),
            (
                "valid_until".into(),
                JsonValue::Int(self.valid_until as i128),
            ),
            (
                "min_app_version".into(),
                JsonValue::Str(self.min_app_version.clone()),
            ),
            ("network".into(), JsonValue::Str(self.network.clone())),
            (
                "root_key_id".into(),
                JsonValue::Str(self.root_key_id.clone()),
            ),
            ("tls_spki_pins".into(), JsonValue::Array(pins)),
            ("ohttp_hpke_configs".into(), JsonValue::Array(hpke)),
            ("gateway_urls".into(), urls(&self.gateway_urls)),
            ("relay_urls".into(), urls(&self.relay_urls)),
            (
                "signature".into(),
                JsonValue::Str(hex::encode(&self.signature)),
            ),
        ])
    }

    /// Parse the canonical JSON form.
    pub fn from_json(v: &JsonValue) -> Result<Self, PoolError> {
        let err = || PoolError::InvalidRequest("malformed pin manifest JSON");
        let config_sequence = v
            .get("config_sequence")
            .and_then(|x| x.as_u64())
            .ok_or_else(err)?;
        let valid_until = v
            .get("valid_until")
            .and_then(|x| x.as_u64())
            .ok_or_else(err)?;
        let min_app_version = v
            .get("min_app_version")
            .and_then(|x| x.as_str())
            .ok_or_else(err)?
            .to_string();
        let network = v
            .get("network")
            .and_then(|x| x.as_str())
            .ok_or_else(err)?
            .to_string();
        let root_key_id = v
            .get("root_key_id")
            .and_then(|x| x.as_str())
            .ok_or_else(err)?
            .to_string();
        let mut tls_spki_pins = Vec::new();
        for p in v
            .get("tls_spki_pins")
            .and_then(|x| x.as_array())
            .ok_or_else(err)?
        {
            let epoch = p.get("epoch").and_then(|x| x.as_u64()).ok_or_else(err)?;
            let spki = hex::decode(
                p.get("spki_sha256")
                    .and_then(|x| x.as_str())
                    .ok_or_else(err)?,
            )
            .map_err(|_| err())?;
            let spki_sha256: [u8; 32] = spki.try_into().map_err(|_| err())?;
            let not_before = p
                .get("not_before")
                .and_then(|x| x.as_u64())
                .ok_or_else(err)?;
            let not_after = p
                .get("not_after")
                .and_then(|x| x.as_u64())
                .ok_or_else(err)?;
            tls_spki_pins.push(PinEntry {
                epoch,
                spki_sha256,
                not_before,
                not_after,
            });
        }
        let mut ohttp_hpke_configs = Vec::new();
        for c in v
            .get("ohttp_hpke_configs")
            .and_then(|x| x.as_array())
            .ok_or_else(err)?
        {
            let config_id = c
                .get("config_id")
                .and_then(|x| x.as_u64())
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(err)?;
            let hpke_key = hex::decode(
                c.get("hpke_key_hex")
                    .and_then(|x| x.as_str())
                    .ok_or_else(err)?,
            )
            .map_err(|_| err())?;
            let not_after = c
                .get("not_after")
                .and_then(|x| x.as_u64())
                .ok_or_else(err)?;
            ohttp_hpke_configs.push(HpkeEntry {
                config_id,
                hpke_key,
                not_after,
            });
        }
        let parse_urls = |key: &str| -> Result<Vec<String>, PoolError> {
            let mut out = Vec::new();
            for u in v.get(key).and_then(|x| x.as_array()).ok_or_else(err)? {
                out.push(u.as_str().ok_or_else(err)?.to_string());
            }
            Ok(out)
        };
        let gateway_urls = parse_urls("gateway_urls")?;
        let relay_urls = parse_urls("relay_urls")?;
        let signature = hex::decode(
            v.get("signature")
                .and_then(|x| x.as_str())
                .ok_or_else(err)?,
        )
        .map_err(|_| err())?;
        Ok(PinnedManifest {
            config_sequence,
            valid_until,
            min_app_version,
            network,
            root_key_id,
            tls_spki_pins,
            ohttp_hpke_configs,
            gateway_urls,
            relay_urls,
            signature,
        })
    }
}

/// Pending pin rotation scheduled with the mandatory 24 h cooldown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPinRotation {
    pub pin: PinEntry,
    pub requested_at: u64,
    pub effective_at: u64,
}

/// Manages current/next pin rotation with the 24 h cooldown.
#[derive(Clone, Debug)]
pub struct PinRotationManager {
    pub current: PinEntry,
    pub next: Option<PinEntry>,
    pub pending: Option<PendingPinRotation>,
}

impl PinRotationManager {
    pub fn new(current: PinEntry) -> Self {
        PinRotationManager {
            current,
            next: None,
            pending: None,
        }
    }

    /// Schedule the next epoch pin; it becomes effective no earlier than `now + 24h`.
    pub fn schedule_next(&mut self, mut pin: PinEntry, now: u64) -> Result<u64, PoolError> {
        if pin.epoch <= self.current.epoch {
            return Err(PoolError::InvalidRequest("pin epoch must increase"));
        }
        let effective_at = now + PIN_COOLDOWN_SECONDS;
        if pin.not_before < effective_at {
            pin.not_before = effective_at;
        }
        if pin.not_after < self.current.not_after {
            return Err(PoolError::InvalidRequest(
                "next pin must not shorten the current pin lifetime",
            ));
        }
        let overlap = self.current.not_after.min(pin.not_after) - pin.not_before;
        if pin.not_before >= self.current.not_after || overlap < MIN_PIN_OVERLAP_SECONDS {
            return Err(PoolError::InvalidRequest(
                "next pin must overlap current pin by ≥14 days",
            ));
        }
        self.pending = Some(PendingPinRotation {
            pin: pin.clone(),
            requested_at: now,
            effective_at,
        });
        self.next = Some(pin);
        Ok(effective_at)
    }

    /// Promote the pending pin to current once its 24 h cooldown has elapsed.
    pub fn promote_if_due(&mut self, now: u64) -> bool {
        let Some(p) = &self.pending else {
            return false;
        };
        if now < p.effective_at || now < p.pin.not_before {
            return false;
        }
        let promoted = p.pin.clone();
        self.current = promoted;
        self.pending = None;
        self.next = None;
        true
    }

    /// Build a signed manifest from the current (+ next) pins and HPKE configs.
    #[allow(clippy::too_many_arguments)]
    pub fn build_manifest(
        &self,
        config_sequence: u64,
        now: u64,
        valid_until: u64,
        min_app_version: &str,
        network: Network,
        root_key_id: &str,
        ohttp_hpke_configs: Vec<HpkeEntry>,
        gateway_urls: Vec<String>,
        relay_urls: Vec<String>,
        root_key: &ed25519_dalek::SigningKey,
    ) -> Result<PinnedManifest, PoolError> {
        let mut pins = vec![self.current.clone()];
        if let Some(next) = &self.next {
            pins.push(next.clone());
        }
        if pins.len() < MIN_SPKI_PINS {
            return Err(PoolError::Transport(
                "cannot publish manifest without next pin (dual-pin required)",
            ));
        }
        let mut m = PinnedManifest {
            config_sequence,
            valid_until: valid_until.max(now + 1),
            min_app_version: min_app_version.to_string(),
            network: format!("{network:?}").to_ascii_lowercase(),
            root_key_id: root_key_id.to_string(),
            tls_spki_pins: pins,
            ohttp_hpke_configs,
            gateway_urls,
            relay_urls,
            signature: Vec::new(),
        };
        m.sign(root_key);
        Ok(m)
    }
}

/// Parse a `/v1/pool/pins` JSON body.
pub fn parse_manifest_body(body: &[u8]) -> Result<PinnedManifest, PoolError> {
    let s =
        std::str::from_utf8(body).map_err(|_| PoolError::InvalidRequest("non-utf8 pins body"))?;
    let v = parse(s).map_err(|_| PoolError::InvalidRequest("invalid JSON in pins body"))?;
    PinnedManifest::from_json(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
    }

    fn manifest_at(now: u64, seq: u64) -> PinnedManifest {
        let sk = root_key();
        let current = PinEntry {
            epoch: 42,
            spki_sha256: [1u8; 32],
            not_before: now - 1000,
            not_after: now + 30 * 86_400,
        };
        let next = PinEntry {
            epoch: 43,
            spki_sha256: [2u8; 32],
            not_before: now + 10 * 86_400,
            not_after: now + 60 * 86_400,
        };
        let hpke = vec![
            HpkeEntry {
                config_id: 7,
                hpke_key: vec![0xaa; 40],
                not_after: now + 20 * 86_400,
            },
            HpkeEntry {
                config_id: 8,
                hpke_key: vec![0xbb; 40],
                not_after: now + 50 * 86_400,
            },
        ];
        let mut m = PinnedManifest {
            config_sequence: seq,
            valid_until: now + 7 * 86_400,
            min_app_version: "1.0.0".into(),
            network: "devnet".into(),
            root_key_id: "lec-pool-root-test".into(),
            tls_spki_pins: vec![current, next],
            ohttp_hpke_configs: hpke,
            gateway_urls: vec!["https://gw1.pool.lemonz.example".into()],
            relay_urls: vec!["https://relay1.pool.lemonz.example".into()],
            signature: Vec::new(),
        };
        m.sign(&sk);
        m
    }

    #[test]
    fn signed_dual_pin_manifest_verifies_and_roundtrips() {
        let now = 1_800_000_000u64;
        let m = manifest_at(now, 5);
        let pk = root_key().verifying_key().to_bytes();
        assert!(m.verify(&pk, now, 4).is_ok());
        let json = m.to_json();
        let back = PinnedManifest::from_json(&json).unwrap();
        assert_eq!(back, m);
        let body = json.encode().into_bytes();
        assert_eq!(parse_manifest_body(&body).unwrap(), m);
        assert_eq!(m.active_pin(now).unwrap().epoch, 42);
        assert_eq!(m.next_pin(now).unwrap().epoch, 43);
    }

    #[test]
    fn rollback_expiry_and_tamper_are_rejected() {
        let now = 1_800_000_000u64;
        let pk = root_key().verifying_key().to_bytes();
        let mut m = manifest_at(now, 5);
        // Rollback.
        assert!(matches!(
            m.verify(&pk, now, 5),
            Err(PoolError::Transport(_))
        ));
        // Expired.
        assert!(matches!(
            m.verify(&pk, now + 8 * 86_400, 4),
            Err(PoolError::Expired(_))
        ));
        // Tampered sequence invalidates signature.
        m.config_sequence = 9;
        assert!(matches!(
            m.verify(&pk, now, 4),
            Err(PoolError::Transport(_))
        ));
    }

    #[test]
    fn rotation_requires_24h_cooldown_and_14d_overlap() {
        let now = 1_800_000_000u64;
        let current = PinEntry {
            epoch: 42,
            spki_sha256: [1u8; 32],
            not_before: now - 1000,
            not_after: now + 30 * 86_400,
        };
        let mut mgr = PinRotationManager::new(current);
        let next = PinEntry {
            epoch: 43,
            spki_sha256: [2u8; 32],
            not_before: now,
            not_after: now + 60 * 86_400,
        };
        let effective_at = mgr.schedule_next(next, now).unwrap();
        assert_eq!(effective_at, now + PIN_COOLDOWN_SECONDS);
        assert!(!mgr.promote_if_due(now + PIN_COOLDOWN_SECONDS - 1));
        // Overlap of the clamped next pin: not_before = now+24h, current.not_after = now+30d → 29d ok.
        assert!(mgr.promote_if_due(now + PIN_COOLDOWN_SECONDS));
        assert_eq!(mgr.current.epoch, 43);
        // Too-short overlap rejected.
        let bad = PinEntry {
            epoch: 44,
            spki_sha256: [3u8; 32],
            not_before: mgr.current.not_after - 3 * 86_400,
            not_after: mgr.current.not_after + 10 * 86_400,
        };
        assert!(mgr.schedule_next(bad, now).is_err());
    }
}
