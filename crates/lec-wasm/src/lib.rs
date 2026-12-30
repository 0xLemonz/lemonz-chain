//! `lec-wasm` — Lemonz Chain WebAssembly bindings (`wasm32-unknown-unknown` +
//! `wasm-bindgen`, also testable natively).
//!
//! Exported JS API (all results are JSON strings; secrets are never returned):
//! * `lec_wasm_version()`
//! * `validate_address_json(address, network_id)` — actionable `zu`/`tu`/network errors
//! * `address_poisoning_json(candidate, history_json)` — prefix/suffix red diff
//! * `parse_uri_json(uri, network_id)` / `build_uri_json(...)` — ZIP-321
//! * `derive_keys_json(seed_hex, account_index, network_id, diversifier)` — addresses only
//! * `view_tag_scan_json(...)` — 1-byte view-tag fast scan + `Observed` result
//! * `subtree_root_hex(leaves_json, subtree_depth)` — local subtree root computation
//! * `scrub_diagnostics_json(message, env_json)` — scrubbed support data
//! * `LecWallet` — stateful wallet core: `zu_address`, `tu_address`,
//!   `scan_compact_page`, `apply_subtrees_json`, `frontier_status_json`,
//!   `balance_json`, `anchor_before_sync_json`, `build_transfer_2_json`.

use lec_crypto::encryption::{EncryptedNote, NoteContext};
use lec_json::JsonValue;
use lec_primitives::address::Address;
use lec_primitives::constants::{Network, ENC_CIPHERTEXT_BYTES};
use lec_wallet_core::address::{
    check_address_poisoning, validate_destination, Destination, PoolCrossing,
};
use lec_wallet_core::frontier::{
    compute_subtree_root, GraftFrontier, GraftReport, SubtreeRootEntry,
};
use lec_wallet_core::sync::{
    compact_page_to_json, compute_progress, parse_compact_response, parse_subtrees_response,
    WalletScanner,
};
use lec_wallet_core::tx::{verify_transfer_local, TransferParams};
use lec_wallet_core::uri::{build_zip321, parse_zip321, uri_error_action};
use lec_wallet_core::vault::{VaultFile, WrapType};
use lec_wallet_core::{support, Observed, WalletAccount, WalletError};

pub mod ohttp_export;
pub mod ohttp_support;
use std::collections::{BTreeMap, BTreeSet};
use wasm_bindgen::prelude::*;

fn network_from_id(id: u8) -> Result<Network, WalletError> {
    match id {
        0x4C => Ok(Network::Mainnet),
        0x54 => Ok(Network::Testnet),
        0x44 => Ok(Network::Devnet),
        0x52 => Ok(Network::Regtest),
        _ => Err(WalletError::InvalidAddress("unknown network id")),
    }
}

fn parse_seed_hex(seed_hex: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, WalletError> {
    // Both the decoded Vec and the fixed 32-byte seed are Zeroizing so no copy of the
    // seed survives on the heap/stack after use across the JS→WASM boundary.
    let b = zeroize::Zeroizing::new(
        hex::decode(seed_hex.trim())
            .map_err(|_| WalletError::Crypto("E-0304: seed must be hex"))?,
    );
    if b.len() != 32 {
        return Err(WalletError::Crypto("E-0304: seed must be 32 bytes"));
    }
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&b);
    Ok(out)
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, WalletError> {
    hex::decode(s.trim()).map_err(|_| WalletError::Codec("invalid hex"))
}

fn parse_hex32(s: &str) -> Result<[u8; 32], WalletError> {
    let b = parse_hex_bytes(s)?;
    if b.len() != 32 {
        return Err(WalletError::Codec("expected 32-byte hex"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn j_str(s: impl Into<String>) -> JsonValue {
    JsonValue::Str(s.into())
}

fn j_int(v: u128) -> JsonValue {
    JsonValue::Int(v as i128)
}

fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn ok_obj(fields: Vec<(&str, JsonValue)>) -> String {
    let mut v = vec![("ok".to_string(), JsonValue::Bool(true))];
    v.extend(fields.into_iter().map(|(k, val)| (k.to_string(), val)));
    JsonValue::Object(v).encode()
}

fn err_obj(e: &WalletError) -> String {
    JsonValue::Object(vec![
        ("ok".to_string(), JsonValue::Bool(false)),
        ("code".to_string(), j_str(e.code())),
        ("message".to_string(), j_str(e.to_string())),
        ("retryable".to_string(), JsonValue::Bool(e.retryable())),
    ])
    .encode()
}

fn destination_kind(d: &Destination) -> &'static str {
    match d {
        Destination::Shielded(_) => "shielded-zu",
        Destination::Transparent(_) => "transparent-tu",
    }
}

fn report_json(r: &GraftReport) -> JsonValue {
    JsonValue::Object(vec![
        (
            "grafted".to_string(),
            JsonValue::Array(r.grafted.iter().map(|i| j_int(*i as u128)).collect()),
        ),
        (
            "verified".to_string(),
            JsonValue::Array(r.verified.iter().map(|i| j_int(*i as u128)).collect()),
        ),
        (
            "total_complete".to_string(),
            j_int(r.total_complete as u128),
        ),
        ("total_grafted".to_string(), j_int(r.total_grafted as u128)),
        (
            "total_verified".to_string(),
            j_int(r.total_verified as u128),
        ),
    ])
}

/// Version string of the WASM core.
#[wasm_bindgen]
pub fn lec_wasm_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Validate a wallet destination (`zu…` shielded or `tu…` transparent) with actionable
/// errors: kind, wrong network, checksum, malformed.
#[wasm_bindgen]
pub fn validate_address_json(address: &str, network_id: u8) -> String {
    match network_from_id(network_id) {
        Err(e) => err_obj(&e),
        Ok(net) => match validate_destination(address, net) {
            Ok(dest) => {
                let (shielded, transparent) = (dest.is_shielded(), dest.is_transparent());
                let pooled = PoolCrossing::classify(true, &dest).crosses_pools();
                let mut fields = vec![
                    ("kind", j_str(destination_kind(&dest))),
                    ("shielded", JsonValue::Bool(shielded)),
                    ("transparent", JsonValue::Bool(transparent)),
                    ("memo_allowed", JsonValue::Bool(shielded)),
                    ("pool_crossing_with_shielded_input", JsonValue::Bool(pooled)),
                ];
                // Canonical re-encoding + network id for the UI.
                if let Ok(addr) = Address::parse(address, net) {
                    fields.push(("canonical", j_str(addr.encode(net).unwrap_or_default())));
                }
                ok_obj(fields)
            }
            Err(e) => {
                let mut out = err_obj(&e);
                // Enrich with a stable machine reason for UI actionability.
                let reason = if address.trim().is_empty() {
                    "empty"
                } else if address.bytes().any(|b| b.is_ascii_whitespace()) {
                    "whitespace"
                } else if address.bytes().any(|b| b.is_ascii_uppercase()) {
                    "uppercase"
                } else if address.to_ascii_lowercase().starts_with("tu")
                    || address.to_ascii_lowercase().starts_with("tut")
                {
                    "transparent-address"
                } else if address.to_ascii_lowercase().starts_with("zu")
                    || address.to_ascii_lowercase().starts_with("zut")
                {
                    "shielded-address-invalid"
                } else {
                    "malformed"
                };
                let extra = JsonValue::Object(vec![
                    ("ok".to_string(), JsonValue::Bool(false)),
                    ("code".to_string(), j_str(e.code())),
                    ("message".to_string(), j_str(e.to_string())),
                    ("retryable".to_string(), JsonValue::Bool(false)),
                    ("reason".to_string(), j_str(reason)),
                ])
                .encode();
                let _ = &mut out;
                extra
            }
        },
    }
}

/// Address poisoning defense: compare a candidate address against the history of
/// previously used addresses; returns the best lookalike with a side-by-side red diff.
#[wasm_bindgen]
pub fn address_poisoning_json(candidate: &str, history_json: &str) -> String {
    let parsed = match lec_json::parse(history_json) {
        Ok(v) => v,
        Err(_) => {
            return err_obj(&WalletError::Codec(
                "history must be a JSON array of strings",
            ))
        }
    };
    let history: Vec<String> = parsed
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    match check_address_poisoning(candidate, &history) {
        None => ok_obj(vec![("poisoning", JsonValue::Bool(false))]),
        Some(f) => {
            let diff: Vec<JsonValue> = f
                .side_by_side()
                .iter()
                .map(|d| {
                    JsonValue::Object(vec![
                        (
                            "candidate".to_string(),
                            d.candidate
                                .map(|c| j_str(c.to_string()))
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "previous".to_string(),
                            d.previous
                                .map(|c| j_str(c.to_string()))
                                .unwrap_or(JsonValue::Null),
                        ),
                        ("differs".to_string(), JsonValue::Bool(d.differs)),
                    ])
                })
                .collect();
            ok_obj(vec![
                ("poisoning", JsonValue::Bool(true)),
                ("previous", j_str(f.previous)),
                ("candidate", j_str(f.candidate)),
                ("shared_prefix", j_int(f.shared_prefix as u128)),
                ("shared_suffix", j_int(f.shared_suffix as u128)),
                ("reason", j_str(f.reason)),
                ("diff", JsonValue::Array(diff)),
            ])
        }
    }
}

/// Strict ZIP-321 (`lec-uri`) parser.
#[wasm_bindgen]
pub fn parse_uri_json(uri: &str, network_id: u8) -> String {
    let net = match network_from_id(network_id) {
        Ok(n) => n,
        Err(e) => return err_obj(&e),
    };
    match parse_zip321(uri, net) {
        Ok(u) => {
            let kind = if u.address.is_unified() {
                "shielded-zu"
            } else {
                "transparent-tu"
            };
            ok_obj(vec![
                ("kind", j_str(kind)),
                ("address", j_str(u.address.encode(net).unwrap_or_default())),
                (
                    "amount_lem",
                    u.amount_lem
                        .map(|a| j_int(a as u128))
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "memo_hex",
                    u.memo
                        .as_ref()
                        .map(|m| j_str(hex::encode(m)))
                        .unwrap_or(JsonValue::Null),
                ),
                (
                    "message",
                    u.message.clone().map(j_str).unwrap_or(JsonValue::Null),
                ),
            ])
        }
        Err(e) => {
            let code = e.code();
            let action = uri_error_action(&e);
            let w = lec_wallet_core::uri::map_uri_error(e);
            JsonValue::Object(vec![
                ("ok".to_string(), JsonValue::Bool(false)),
                ("code".to_string(), j_str(code)),
                ("message".to_string(), j_str(w.to_string())),
                ("action".to_string(), j_str(action)),
                ("retryable".to_string(), JsonValue::Bool(false)),
            ])
            .encode()
        }
    }
}

/// Canonical ZIP-321 URI builder. `amount_lem == 0` omits the amount; empty hex/message
/// omit those parameters.
#[wasm_bindgen]
pub fn build_uri_json(
    address: &str,
    network_id: u8,
    amount_lem: u64,
    memo_hex: &str,
    message: &str,
) -> String {
    let net = match network_from_id(network_id) {
        Ok(n) => n,
        Err(e) => return err_obj(&e),
    };
    let addr = match validate_destination(address, net) {
        Ok(Destination::Shielded(u)) => Address::Unified(u),
        Ok(Destination::Transparent(t)) => Address::Transparent(t),
        Err(e) => return err_obj(&e),
    };
    let memo = if memo_hex.is_empty() {
        None
    } else {
        match parse_hex_bytes(memo_hex) {
            Ok(b) => Some(b),
            Err(e) => return err_obj(&e),
        }
    };
    let msg = if message.is_empty() {
        None
    } else {
        Some(message)
    };
    match build_zip321(
        &addr,
        if amount_lem == 0 {
            None
        } else {
            Some(amount_lem)
        },
        memo.as_deref(),
        msg,
    ) {
        Ok(uri) => ok_obj(vec![("uri", j_str(uri))]),
        Err(e) => err_obj(&e),
    }
}

/// Derive addresses for a seed/account — returns **only public** addresses and the
/// path labels (never the seed, spend key or viewing key material).
#[wasm_bindgen]
pub fn derive_keys_json(
    seed_hex: &str,
    account_index: u32,
    network_id: u8,
    diversifier_index: u32,
) -> String {
    let net = match network_from_id(network_id) {
        Ok(n) => n,
        Err(e) => return err_obj(&e),
    };
    let seed = match parse_seed_hex(seed_hex) {
        Ok(s) => s,
        Err(e) => return err_obj(&e),
    };
    let result = (|| -> Result<String, WalletError> {
        let acc = WalletAccount::from_seed(&seed, account_index)?;
        let zu = acc.zu_address(net, diversifier_index)?;
        let tu = acc.tu_address(net)?;
        let acc2 = acc.zu_address(net, diversifier_index.wrapping_add(1))?;
        Ok(ok_obj(vec![
            ("zu", j_str(zu)),
            ("zu_next", j_str(acc2)),
            ("tu", j_str(tu)),
            ("path", j_str(acc.path().render())),
        ]))
    })();
    drop(seed); // Zeroizing: wiped on drop (also on error paths)
    match result {
        Ok(s) => s,
        Err(e) => err_obj(&e),
    }
}

/// One-shot 1-byte view tag fast scan + decrypt (`Observed`: never returns 0 on error).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn view_tag_scan_json(
    seed_hex: &str,
    account_index: u32,
    network_id: u8,
    consensus_branch: u32,
    epk_hex: &str,
    view_tag: u8,
    cmx_hex: &str,
    enc_ciphertext_hex: &str,
    out_ciphertext_hex: &str,
) -> String {
    let net = match network_from_id(network_id) {
        Ok(n) => n,
        Err(e) => return err_obj(&e),
    };
    let seed = match parse_seed_hex(seed_hex) {
        Ok(s) => s,
        Err(e) => return err_obj(&e),
    };
    let result = (|| -> Result<String, WalletError> {
        let acc = WalletAccount::from_seed(&seed, account_index)?;
        let mat = acc.viewing_handle().material;
        let epk = parse_hex32(epk_hex)?;
        let cmx = parse_hex32(cmx_hex)?;
        let ct = parse_hex_bytes(enc_ciphertext_hex)?;
        let mut enc_ciphertext = [0u8; ENC_CIPHERTEXT_BYTES];
        if ct.len() != ENC_CIPHERTEXT_BYTES {
            return Err(WalletError::IncompleteData(
                "compact action lacks full ciphertext",
            ));
        }
        enc_ciphertext.copy_from_slice(&ct);
        let mut out_ciphertext = [0u8; 64];
        if !out_ciphertext_hex.is_empty() {
            let ob = parse_hex_bytes(out_ciphertext_hex)?;
            if ob.len() == 64 {
                out_ciphertext.copy_from_slice(&ob);
            }
        }
        let enc = EncryptedNote {
            epk_x25519: epk,
            view_tag,
            enc_ciphertext,
            out_ciphertext,
        };
        let ctx = NoteContext {
            network_id: net.network_id(),
            consensus_branch,
        };
        let outcome = lec_wallet_core::viewtag::scan_action(&mat, &enc, &cmx, &ctx);
        Ok(match outcome {
            lec_wallet_core::viewtag::ViewTagOutcome::NoMatch => {
                ok_obj(vec![("result", j_str("nomatch"))])
            }
            lec_wallet_core::viewtag::ViewTagOutcome::DecryptFailed => ok_obj(vec![
                ("result", j_str("unknown")),
                ("code", j_str("E-0301")),
            ]),
            lec_wallet_core::viewtag::ViewTagOutcome::Decrypted(note) => ok_obj(vec![
                ("result", j_str("decrypted")),
                ("value_lem", j_int(note.value_lem as u128)),
                ("is_dummy", JsonValue::Bool(note.value_lem == 0)),
            ]),
        })
    })();
    drop(seed); // Zeroizing: wiped on drop (also on error paths)
    match result {
        Ok(s) => s,
        Err(e) => err_obj(&e),
    }
}

/// Compute a depth-`SUBTREE_D` subtree root from its leaves (local verification helper).
#[wasm_bindgen]
pub fn subtree_root_hex(leaves_json: &str, subtree_depth: u32) -> String {
    let parsed = match lec_json::parse(leaves_json) {
        Ok(v) => v,
        Err(_) => return err_obj(&WalletError::Codec("leaves must be a JSON array of hex")),
    };
    let Some(arr) = parsed.as_array() else {
        return err_obj(&WalletError::Codec("leaves must be a JSON array of hex"));
    };
    let mut leaves = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return err_obj(&WalletError::Codec("leaf must be hex string"));
        };
        match parse_hex32(s) {
            Ok(l) => leaves.push(l),
            Err(e) => return err_obj(&e),
        }
    }
    let out = match subtree_depth {
        16 => compute_subtree_root::<16>(&leaves),
        4 => compute_subtree_root::<4>(&leaves),
        8 => compute_subtree_root::<8>(&leaves),
        12 => compute_subtree_root::<12>(&leaves),
        _ => Err(WalletError::GraftMismatch("unsupported subtree depth")),
    };
    match out {
        Ok(root) => ok_obj(vec![("root", j_str(hex::encode(root)))]),
        Err(e) => err_obj(&e),
    }
}

/// `SupportDataGenerator`: build a scrubbed support report (only whitelisted fields).
#[wasm_bindgen]
pub fn scrub_diagnostics_json(message: &str, env_json: &str) -> String {
    let mut env = support::SupportEnvironment::default();
    if let Ok(v) = lec_json::parse(env_json) {
        if let Some(s) = v.get("app_version").and_then(|x| x.as_str()) {
            env.app_version = s.to_string();
        }
        if let Some(s) = v.get("os_version").and_then(|x| x.as_str()) {
            env.os_version = s.to_string();
        }
        if let Some(s) = v.get("device_model").and_then(|x| x.as_str()) {
            env.device_model = s.to_string();
        }
        if let Some(s) = v.get("locale").and_then(|x| x.as_str()) {
            env.locale = s.to_string();
        }
        env.free_disk_bytes = v
            .get("free_disk_bytes")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        env.tor_enabled = v
            .get("tor_enabled")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        if let Some(arr) = v.get("permissions").and_then(|x| x.as_array()) {
            env.permissions = arr
                .iter()
                .filter_map(|p| p.as_str().map(|s| s.to_string()))
                .collect();
        }
    }
    let error_code = lec_json::parse(env_json).ok().and_then(|v| {
        v.get("error_code")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string())
    });
    let report = support::SupportDataGenerator::generate(&env, 0, error_code.as_deref(), message);
    ok_obj(vec![(
        "report",
        j_str(support::SupportDataGenerator::render(&report)),
    )])
}

/// Stateful wasm wallet: holds the derived account and scanner in WASM linear memory.
#[wasm_bindgen]
pub struct LecWallet {
    network_id: u8,
    branch: u32,
    account: WalletAccount,
    scanner: Option<WalletScanner>,
}

#[wasm_bindgen]
impl LecWallet {
    /// Create a wallet handle from a 32-byte seed (hex). The seed itself is not stored.
    #[wasm_bindgen(constructor)]
    pub fn new(
        seed_hex: &str,
        account_index: u32,
        network_id: u8,
        consensus_branch: u32,
    ) -> Result<LecWallet, String> {
        let net = network_from_id(network_id).map_err(|e| e.to_string())?;
        let _ = net;
        let seed = parse_seed_hex(seed_hex).map_err(|e| e.to_string())?;
        let account = WalletAccount::from_seed(&seed, account_index).map_err(|e| e.to_string())?;
        drop(seed); // Zeroizing: wiped on drop (also when from_seed fails early)
        let _ = account_index;
        Ok(LecWallet {
            network_id,
            branch: consensus_branch,
            account,
            scanner: None,
        })
    }

    /// Create a wallet handle directly from a BIP-39 recovery phrase; the derived
    /// seed stays inside WASM memory and is zeroized after account derivation.
    #[wasm_bindgen(js_name = fromPhrase)]
    pub fn from_phrase(
        phrase: &str,
        account_index: u32,
        network_id: u8,
        consensus_branch: u32,
    ) -> Result<LecWallet, String> {
        let net = network_from_id(network_id).map_err(|e| e.to_string())?;
        let _ = net;
        let seed = zeroize::Zeroizing::new(
            lec_wallet_core::mnemonic::wallet_seed_from_mnemonic(phrase)
                .map_err(|e| e.to_string())?,
        );
        let account = WalletAccount::from_seed(&seed, account_index).map_err(|e| e.to_string())?;
        drop(seed); // Zeroizing: wiped on drop (also when from_seed fails early)
        Ok(LecWallet {
            network_id,
            branch: consensus_branch,
            account,
            scanner: None,
        })
    }

    /// Shielded address (`zu…`) at a diversifier index.
    pub fn zu_address(&self, diversifier_index: u32) -> Result<String, String> {
        let net = network_from_id(self.network_id).map_err(|e| e.to_string())?;
        self.account
            .zu_address(net, diversifier_index)
            .map_err(|e| e.to_string())
    }

    /// Transparent address (`tu…`).
    pub fn tu_address(&self) -> Result<String, String> {
        let net = network_from_id(self.network_id).map_err(|e| e.to_string())?;
        self.account.tu_address(net).map_err(|e| e.to_string())
    }

    /// Public account path label (`m/32'/19525'/account'/0'`).
    pub fn account_path(&self) -> String {
        self.account.path().render()
    }

    /// Network id byte.
    pub fn network_id(&self) -> u8 {
        self.network_id
    }

    /// Scan a `/v1/compact` response JSON page (compact block sync + view-tag scan).
    /// `target_height > 0` marks the scan complete once that height is scanned.
    pub fn scan_compact_page(&mut self, compact_json: &str, target_height: u64) -> String {
        let net = match network_from_id(self.network_id) {
            Ok(n) => n,
            Err(e) => return err_obj(&e),
        };
        let page = match parse_compact_response(compact_json) {
            Ok(p) => p,
            Err(e) => return err_obj(&e),
        };
        if self.scanner.is_none() {
            let vh = self.account.viewing_handle();
            let mut s = WalletScanner::new(vh.material.clone(), vh.material.nk, net, self.branch);
            s.target_height = target_height;
            self.scanner = Some(s);
        } else if target_height > 0 {
            if let Some(s) = self.scanner.as_mut() {
                s.target_height = target_height;
            }
        }
        let scanner = self.scanner.as_mut().unwrap();
        match scanner.scan_page(&page) {
            Ok(rep) => {
                let progress = lec_wallet_core::sync::compute_progress(
                    rep.new_last_height,
                    scanner.target_height,
                    0,
                    10_000,
                );
                ok_obj(vec![
                    ("blocks_scanned", j_int(rep.blocks_scanned as u128)),
                    ("actions_scanned", j_int(rep.actions_scanned as u128)),
                    ("view_tag_matches", j_int(rep.view_tag_matches as u128)),
                    ("notes_found", j_int(rep.notes_found as u128)),
                    ("decrypt_failures", j_int(rep.decrypt_failures as u128)),
                    ("incomplete_matches", j_int(rep.incomplete_matches as u128)),
                    ("last_height", j_int(rep.new_last_height as u128)),
                    ("frontier_size", j_int(rep.frontier_size as u128)),
                    ("frontier_root", j_str(hex::encode(rep.frontier_root))),
                    ("scan_complete", JsonValue::Bool(scanner.scan_complete)),
                    ("progress", progress_json(&progress)),
                ])
            }
            Err(e) => err_obj(&e),
        }
    }

    /// Apply a `/v1/subtrees` response JSON page with Subtree Grafting (`VERIFY_EVERY=16`).
    /// `dirty_json`: JSON array of subtree indexes containing wallet notes.
    /// `local_leaves_json`: `{"<index>":[hex leaves…]}` for mandatory verified subtrees.
    pub fn apply_subtrees_json(
        &mut self,
        entries_json: &str,
        dirty_json: &str,
        local_leaves_json: &str,
    ) -> String {
        let net = match network_from_id(self.network_id) {
            Ok(n) => n,
            Err(e) => return err_obj(&e),
        };
        let entries = match parse_subtrees_response(entries_json) {
            Ok(e) => e,
            Err(e) => return err_obj(&e),
        };
        let mut dirty = BTreeSet::new();
        if let Ok(v) = lec_json::parse(dirty_json) {
            if let Some(arr) = v.as_array() {
                for x in arr {
                    if let Some(n) = x.as_u64() {
                        dirty.insert(n as u32);
                    }
                }
            }
        }
        let mut local_leaves: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
        if !local_leaves_json.trim().is_empty() {
            match lec_json::parse(local_leaves_json) {
                Ok(v) => {
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj {
                            let Ok(idx) = k.parse::<u32>() else {
                                return err_obj(&WalletError::Codec("bad subtree index key"));
                            };
                            let Some(arr) = val.as_array() else {
                                return err_obj(&WalletError::Codec("leaves must be arrays"));
                            };
                            let mut leaves = Vec::with_capacity(arr.len());
                            for item in arr {
                                let Some(s) = item.as_str() else {
                                    return err_obj(&WalletError::Codec("leaf must be hex"));
                                };
                                match parse_hex32(s) {
                                    Ok(l) => leaves.push(l),
                                    Err(e) => return err_obj(&e),
                                }
                            }
                            local_leaves.insert(idx, leaves);
                        }
                    }
                }
                Err(_) => return err_obj(&WalletError::Codec("invalid local_leaves JSON")),
            }
        }
        if self.scanner.is_none() {
            let vh = self.account.viewing_handle();
            self.scanner = Some(WalletScanner::new(
                vh.material.clone(),
                vh.material.nk,
                net,
                self.branch,
            ));
        }
        let scanner = self.scanner.as_mut().unwrap();
        match scanner.apply_subtrees(&entries, &dirty, &local_leaves) {
            Ok(rep) => ok_obj(vec![("report", report_json(&rep))]),
            Err(e) => err_obj(&e),
        }
    }

    /// Frontier/grafting status for the sync UI.
    pub fn frontier_status_json(&self) -> String {
        match &self.scanner {
            None => ok_obj(vec![
                ("size", j_int(0)),
                ("complete_subtrees", j_int(0)),
                ("grafted", j_int(0)),
                ("verified", j_int(0)),
            ]),
            Some(s) => ok_obj(vec![
                ("size", j_int(s.frontier.size() as u128)),
                ("root", j_str(hex::encode(s.frontier.root()))),
                (
                    "complete_subtrees",
                    j_int(s.frontier.complete_subtrees() as u128),
                ),
                ("grafted", j_int(s.frontier.grafted_count() as u128)),
                ("verified", j_int(s.frontier.verified_count() as u128)),
                (
                    "next_subtree_index",
                    j_int(s.frontier.next_subtree_index() as u128),
                ),
                ("last_height", j_int(s.last_height.unwrap_or(0) as u128)),
                ("scan_complete", JsonValue::Bool(s.scan_complete)),
            ]),
        }
    }

    /// 4-state `Observed` balance + Spend-before-Sync anchor eligibility.
    pub fn balance_json(&mut self, tip_height: u64, tip_time: u64) -> String {
        let Some(scanner) = self.scanner.as_mut() else {
            // Unprepared: every bucket Unknown(E-0404), never 0.
            return ok_obj(vec![
                ("spendable", observed_unknown("E-0404")),
                ("pending", observed_unknown("E-0404")),
                ("incomplete", observed_unknown("E-0404")),
                ("restricted", observed_unknown("E-0404")),
                ("scan_complete", JsonValue::Bool(false)),
            ]);
        };
        let anchor = match scanner.last_height {
            Some(h) => lec_wallet_core::anchor::spend_anchor_before_sync(
                &scanner.frontier,
                h,
                scanner.last_time,
                tip_height,
                tip_time,
            )
            .ok(),
            None => None,
        };
        scanner.refresh_anchor_flags(anchor.as_ref(), tip_height, tip_time);
        let tip_hash = scanner.last_hash;
        let b = scanner.balance(tip_height, tip_time, Some(tip_hash));
        let mut fields = vec![
            ("spendable", observed_u64(&b.spendable)),
            ("pending", observed_u64(&b.pending)),
            ("incomplete", observed_u64(&b.incomplete)),
            ("restricted", observed_u64(&b.restricted)),
            ("scan_complete", JsonValue::Bool(scanner.scan_complete)),
            ("note_count", j_int(scanner.notes.len() as u128)),
        ];
        fields.push((
            "anchor",
            match &anchor {
                Some(a) => obj(vec![
                    ("root", j_str(hex::encode(a.root))),
                    ("height", j_int(a.height as u128)),
                    ("block_time", j_int(a.block_time as u128)),
                ]),
                None => JsonValue::Null,
            },
        ));
        ok_obj(fields)
    }

    /// Spend-before-Sync anchor selection result.
    pub fn anchor_before_sync_json(&self, tip_height: u64, tip_time: u64) -> String {
        let Some(scanner) = &self.scanner else {
            return err_obj(&WalletError::AnchorInvalid("wallet has not scanned yet"));
        };
        let Some(h) = scanner.last_height else {
            return err_obj(&WalletError::AnchorInvalid("wallet has not scanned yet"));
        };
        match lec_wallet_core::anchor::spend_anchor_before_sync(
            &scanner.frontier,
            h,
            scanner.last_time,
            tip_height,
            tip_time,
        ) {
            Ok(a) => ok_obj(vec![
                ("root", j_str(hex::encode(a.root))),
                ("height", j_int(a.height as u128)),
                ("block_time", j_int(a.block_time as u128)),
                (
                    "remaining_seconds",
                    j_int(lec_wallet_core::anchor::anchor_remaining_seconds(&a, tip_time) as u128),
                ),
            ]),
            Err(e) => err_obj(&e),
        }
    }

    /// Build a 2-Action (`k = 13`) shielded transfer locally in WASM and verify it.
    ///
    /// `params_json`: `{ "recipient": "zu1…", "amount_lem": u64, "tip_height": u64,
    /// "tip_time": u64, "expiry_height": u64, "change_index": u32, "memo": "text"? }`
    /// Returns txid/wtxid/fee/change/proof size and the envelope actions (hex) — never
    /// any key material.
    pub fn build_transfer_2_json(&mut self, params_json: &str) -> String {
        let net = match network_from_id(self.network_id) {
            Ok(n) => n,
            Err(e) => return err_obj(&e),
        };
        let parsed = match lec_json::parse(params_json) {
            Ok(v) => v,
            Err(_) => return err_obj(&WalletError::Codec("params must be JSON")),
        };
        let Some(scanner) = self.scanner.as_mut() else {
            return err_obj(&WalletError::Build("wallet has not scanned yet"));
        };
        let build_result: Result<String, WalletError> = (|| -> Result<String, WalletError> {
            let recipient_s = parsed
                .get("recipient")
                .and_then(|x| x.as_str())
                .ok_or(WalletError::Build("missing recipient"))?;
            let dest = validate_destination(recipient_s, net)?;
            let recipient = match dest {
                Destination::Shielded(u) => u,
                Destination::Transparent(_) => {
                    return Err(WalletError::InvalidAddress(
                        "shielded transfer requires a zu… recipient address",
                    ))
                }
            };
            let amount_lem = parsed
                .get("amount_lem")
                .and_then(|x| x.as_u64())
                .ok_or(WalletError::Build("missing amount_lem"))?;
            let tip_height = parsed
                .get("tip_height")
                .and_then(|x| x.as_u64())
                .ok_or(WalletError::Build("missing tip_height"))?;
            let tip_time = parsed
                .get("tip_time")
                .and_then(|x| x.as_u64())
                .ok_or(WalletError::Build("missing tip_time"))?;
            let expiry_height = parsed
                .get("expiry_height")
                .and_then(|x| x.as_u64())
                .unwrap_or(0);
            let change_index = parsed
                .get("change_index")
                .and_then(|x| x.as_u64())
                .unwrap_or(0) as u32;
            let memo = parsed
                .get("memo")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec());
            let Some(h) = scanner.last_height else {
                return Err(WalletError::Build("wallet has not scanned a block yet"));
            };
            let anchor = lec_wallet_core::anchor::spend_anchor_before_sync(
                &scanner.frontier,
                h,
                scanner.last_time,
                tip_height,
                tip_time,
            )?;
            scanner.refresh_anchor_flags(Some(&anchor), tip_height, tip_time);
            let inputs = scanner.spendable_inputs(tip_height, tip_time)?;
            if inputs.len() < 2 {
                return Err(WalletError::Build(
                    "need two spendable input notes for a 2-action transfer",
                ));
            }
            let two = vec![inputs[0].clone(), inputs[1].clone()];
            let fee_schedule = lec_primitives::fee::FeeSchedule::initial();
            let params = TransferParams {
                network: net,
                consensus_branch: self.branch,
                anchor,
                fee_schedule,
                expiry_height,
                recipient,
                recipient_address: recipient_s.to_string(),
                amount_lem,
                inputs: two,
                dummy_input: None,
                change: self.account.zu_unified(net, change_index)?,
                sender: lec_wallet_core::tx::SenderMaterial::from_account(&self.account),
                memo,
                rng_seed: None,
            };
            let built = lec_wallet_core::build_transfer_2(&params)?;
            verify_transfer_local(&built, Some((tip_height, tip_time)))?;
            let actions: Vec<JsonValue> = built
                .bundle
                .actions
                .iter()
                .map(|a| {
                    obj(vec![
                        ("cv", j_str(hex::encode(a.cv))),
                        ("nullifier", j_str(hex::encode(a.nullifier))),
                        ("rk", j_str(hex::encode(a.rk))),
                        ("cmx", j_str(hex::encode(a.cmx))),
                        ("epk", j_str(hex::encode(a.epk_x25519))),
                        ("view_tag", j_int(a.view_tag as u128)),
                        ("enc_ciphertext", j_str(hex::encode(a.enc_ciphertext))),
                        ("out_ciphertext", j_str(hex::encode(a.out_ciphertext))),
                    ])
                })
                .collect();
            Ok(ok_obj(vec![
                ("txid", j_str(hex::encode(built.txid))),
                ("wtxid", j_str(hex::encode(built.wtxid))),
                ("fee_lem", j_int(built.fee_lem as u128)),
                ("amount_lem", j_int(built.amount_lem as u128)),
                ("change_lem", j_int(built.change_lem as u128)),
                ("proof_bytes", j_int(built.proof_bytes as u128)),
                ("padded_count", j_int(built.padded_count as u128)),
                ("locally_verified", JsonValue::Bool(built.locally_verified)),
                ("actions", JsonValue::Array(actions)),
            ]))
        })();
        build_result.unwrap_or_else(|e| err_obj(&e))
    }
}

fn observed_unknown(code: &str) -> JsonValue {
    JsonValue::Object(vec![("unknown".to_string(), j_str(code))])
}

fn observed_u64(o: &Observed<u64>) -> JsonValue {
    match o {
        Observed::Known(v) => JsonValue::Object(vec![("known".to_string(), j_int(*v as u128))]),
        Observed::Unknown(c) => observed_unknown(c),
    }
}

fn progress_json(p: &lec_wallet_core::SyncProgress) -> JsonValue {
    JsonValue::Object(vec![
        ("height".to_string(), j_int(p.height as u128)),
        ("target_height".to_string(), j_int(p.target_height as u128)),
        ("blocks_left".to_string(), j_int(p.blocks_left as u128)),
        ("pct".to_string(), j_int(p.pct as u128)),
        (
            "eta_seconds".to_string(),
            p.eta_seconds
                .map(|v| j_int(v as u128))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "show_blocks_only".to_string(),
            JsonValue::Bool(p.show_blocks_only),
        ),
    ])
}

/// Generate a fresh BIP-39 24-word recovery phrase from OS randomness.
///
/// Fail-closed: returns `Err("E-0304: …")` if the OS CSPRNG is unavailable (never an
/// empty string or a predictable phrase). `wasm-bindgen` turns `Err` into a JS exception.
#[wasm_bindgen]
pub fn generate_recovery_phrase() -> Result<String, String> {
    lec_wallet_core::mnemonic::generate_24_words().map_err(|e| e.to_string())
}

/// Validate a recovery phrase (checksum + 24 words).
#[wasm_bindgen]
pub fn validate_recovery_phrase(phrase: &str) -> bool {
    phrase.split_whitespace().count() == 24
        && lec_wallet_core::mnemonic::mnemonic_to_entropy(phrase).is_ok()
}

/// Stateful vault session: keeps the DEK inside WASM linear memory only. JS sees
/// vault bytes (ciphertext) and the plaintext body after a successful unlock, never
/// the DEK. `lock()` zeroizes the DEK.
#[wasm_bindgen]
pub struct LecVault {
    vault: VaultFile,
    dek: Option<zeroize::Zeroizing<[u8; 32]>>,
}

fn parse_prf(prf_out_hex: &str) -> Result<[u8; 32], WalletError> {
    parse_hex32(prf_out_hex)
}

fn vault_info_fields(v: &VaultFile, unlocked: bool) -> Vec<(&'static str, JsonValue)> {
    let wraps: Vec<JsonValue> = v
        .wrap_types()
        .into_iter()
        .map(|t| {
            let label = match t {
                WrapType::Password => "password",
                WrapType::Recovery => "recovery",
                WrapType::WebAuthnPrf => "webauthn-prf",
                WrapType::Hardware => "hardware",
            };
            j_str(label)
        })
        .collect();
    let policy = v.policy_ok();
    vec![
        ("wraps", JsonValue::Array(wraps)),
        ("policy_ok", JsonValue::Bool(policy.is_ok())),
        (
            "policy_code",
            policy
                .err()
                .map(|e| j_str(e.code()))
                .unwrap_or(JsonValue::Null),
        ),
        ("has_recovery", JsonValue::Bool(v.has_recovery())),
        ("unlocked", JsonValue::Bool(unlocked)),
        ("vault_id", j_str(hex::encode(v.vault_id))),
        ("created_at", j_int(v.created_at as u128)),
    ]
}

#[wasm_bindgen]
impl LecVault {
    /// Create a new vault with OS-random DEK and the given wraps (empty strings skip
    /// a wrap). The body is encrypted with the DEK and the DEK stays in WASM memory.
    pub fn create(
        created_at: u64,
        password: &str,
        recovery_phrase: &str,
        prf_out_hex: &str,
        credential_id: &str,
        body_hex: &str,
    ) -> Result<LecVault, String> {
        let mut dek = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(dek.as_mut()).map_err(|_| "E-0304: OS RNG unavailable".to_string())?;
        let mut vault = VaultFile::new(created_at).map_err(|e| e.to_string())?;
        if !password.is_empty() {
            vault
                .add_password_wrap(&dek, password)
                .map_err(|e| e.to_string())?;
        }
        if !recovery_phrase.is_empty() {
            vault
                .add_recovery_wrap(&dek, recovery_phrase)
                .map_err(|e| e.to_string())?;
        }
        if !prf_out_hex.is_empty() {
            let prf = zeroize::Zeroizing::new(parse_prf(prf_out_hex).map_err(|e| e.to_string())?);
            vault
                .add_webauthn_prf_wrap(&dek, &prf, credential_id.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let body = parse_hex_bytes(body_hex).map_err(|e| e.to_string())?;
        vault.seal_body(&dek, &body).map_err(|e| e.to_string())?;
        Ok(LecVault {
            vault,
            dek: Some(dek),
        })
    }

    /// Load vault ciphertext bytes (starts locked).
    #[wasm_bindgen(js_name = fromBytesHex)]
    pub fn from_bytes_hex(vault_hex: &str) -> Result<LecVault, String> {
        let bytes = parse_hex_bytes(vault_hex).map_err(|e| e.to_string())?;
        let vault = VaultFile::from_bytes(&bytes).map_err(|e| e.to_string())?;
        Ok(LecVault { vault, dek: None })
    }

    /// Vault ciphertext bytes (safe to persist in OPFS/IndexedDB).
    #[wasm_bindgen(js_name = toBytesHex)]
    pub fn to_bytes_hex(&self) -> String {
        hex::encode(self.vault.to_bytes())
    }

    /// Inspect wrap slots + policy without secrets.
    pub fn info_json(&self) -> String {
        ok_obj(vault_info_fields(&self.vault, self.dek.is_some()))
    }

    pub fn is_unlocked(&self) -> bool {
        self.dek.is_some()
    }

    pub fn open_password(&mut self, password: &str) -> Result<(), String> {
        let dek = self
            .vault
            .open_with_password(password)
            .map_err(|e| e.to_string())?;
        self.dek = Some(dek);
        Ok(())
    }

    pub fn open_recovery(&mut self, phrase: &str) -> Result<(), String> {
        let dek = self
            .vault
            .open_with_recovery(phrase)
            .map_err(|e| e.to_string())?;
        self.dek = Some(dek);
        Ok(())
    }

    #[wasm_bindgen(js_name = openPrf)]
    pub fn open_prf(&mut self, prf_out_hex: &str, credential_id: &str) -> Result<(), String> {
        let prf = zeroize::Zeroizing::new(parse_prf(prf_out_hex).map_err(|e| e.to_string())?);
        let dek = self
            .vault
            .open_with_prf(&prf, credential_id.as_bytes())
            .map_err(|e| e.to_string())?;
        self.dek = Some(dek);
        Ok(())
    }

    pub fn add_password_wrap(&mut self, password: &str) -> Result<u16, String> {
        let dek = self
            .dek
            .clone()
            .ok_or_else(|| "E-0701: vault is locked".to_string())?;
        self.vault
            .add_password_wrap(&dek, password)
            .map_err(|e| e.to_string())
    }

    pub fn add_recovery_wrap(&mut self, phrase: &str) -> Result<u16, String> {
        let dek = self
            .dek
            .clone()
            .ok_or_else(|| "E-0701: vault is locked".to_string())?;
        self.vault
            .add_recovery_wrap(&dek, phrase)
            .map_err(|e| e.to_string())
    }

    #[wasm_bindgen(js_name = addPrfWrap)]
    pub fn add_prf_wrap(&mut self, prf_out_hex: &str, credential_id: &str) -> Result<u16, String> {
        let dek = self
            .dek
            .clone()
            .ok_or_else(|| "E-0701: vault is locked".to_string())?;
        let prf = zeroize::Zeroizing::new(parse_prf(prf_out_hex).map_err(|e| e.to_string())?);
        self.vault
            .add_webauthn_prf_wrap(&dek, &prf, credential_id.as_bytes())
            .map_err(|e| e.to_string())
    }

    /// Seal a new body plaintext (hex) with the unlocked DEK.
    pub fn seal_body(&mut self, body_hex: &str) -> Result<(), String> {
        let dek = self
            .dek
            .clone()
            .ok_or_else(|| "E-0701: vault is locked".to_string())?;
        let body = parse_hex_bytes(body_hex).map_err(|e| e.to_string())?;
        self.vault.seal_body(&dek, &body).map_err(|e| e.to_string())
    }

    /// Decrypt the body (hex) with the unlocked DEK.
    #[wasm_bindgen(js_name = decryptBodyHex)]
    pub fn decrypt_body_hex(&self) -> Result<String, String> {
        let dek = self
            .dek
            .as_ref()
            .ok_or_else(|| "E-0701: vault is locked".to_string())?;
        let pt = self.vault.decrypt_body(dek).map_err(|e| e.to_string())?;
        Ok(hex::encode(&*pt))
    }

    /// Zeroize the DEK and lock the vault.
    pub fn lock(&mut self) {
        self.dek = None;
    }
}

/// Vault helper (exposed for tests/UI): inspect a vault file's wrap slots without
/// returning secrets.
#[wasm_bindgen]
pub fn vault_wrap_info_json(vault_bytes_hex: &str) -> String {
    let bytes = match parse_hex_bytes(vault_bytes_hex) {
        Ok(b) => b,
        Err(e) => return err_obj(&e),
    };
    match VaultFile::from_bytes(&bytes) {
        Ok(v) => {
            let types: Vec<JsonValue> = v
                .wrap_types()
                .into_iter()
                .map(|t| {
                    let label = match t {
                        WrapType::Password => "password",
                        WrapType::Recovery => "recovery",
                        WrapType::WebAuthnPrf => "webauthn-prf",
                        WrapType::Hardware => "hardware",
                    };
                    j_str(label)
                })
                .collect();
            let policy_ok = v.policy_ok().is_ok();
            ok_obj(vec![
                ("wraps", JsonValue::Array(types)),
                ("policy_ok", JsonValue::Bool(policy_ok)),
                ("has_recovery", JsonValue::Bool(v.has_recovery())),
            ])
        }
        Err(e) => err_obj(&e),
    }
}

/// Re-export helpers used by JS glue for page serialization in tests.
#[wasm_bindgen]
pub fn echo_compact_page_json(json: &str) -> String {
    match parse_compact_response(json) {
        Ok(page) => compact_page_to_json(&page),
        Err(e) => err_obj(&e),
    }
}

/// Graft report builder for JS tests: apply subtrees to a fresh frontier.
#[wasm_bindgen]
pub fn graft_entries_json(entries_json: &str, dirty_json: &str, local_leaves_json: &str) -> String {
    let entries: Vec<SubtreeRootEntry> = if entries_json.trim().is_empty() {
        Vec::new()
    } else {
        match parse_subtrees_response(entries_json) {
            Ok(e) => e,
            Err(e) => return err_obj(&e),
        }
    };
    let mut dirty = BTreeSet::new();
    if let Ok(v) = lec_json::parse(dirty_json) {
        if let Some(arr) = v.as_array() {
            for x in arr {
                if let Some(n) = x.as_u64() {
                    dirty.insert(n as u32);
                }
            }
        }
    }
    let mut local_leaves: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
    if !local_leaves_json.trim().is_empty() {
        if let Ok(v) = lec_json::parse(local_leaves_json) {
            if let Some(obj) = v.as_object() {
                for (k, val) in obj {
                    let Ok(idx) = k.parse::<u32>() else {
                        return err_obj(&WalletError::Codec("bad subtree index key"));
                    };
                    if let Some(arr) = val.as_array() {
                        let mut leaves = Vec::new();
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                if let Ok(l) = parse_hex32(s) {
                                    leaves.push(l);
                                }
                            }
                        }
                        local_leaves.insert(idx, leaves);
                    }
                }
            }
        }
    }
    let mut frontier = GraftFrontier::new();
    match frontier.apply_subtree_roots(&entries, &dirty, &local_leaves) {
        Ok(rep) => ok_obj(vec![
            ("report", report_json(&rep)),
            ("root", j_str(hex::encode(frontier.root()))),
            ("size", j_int(frontier.size() as u128)),
        ]),
        Err(e) => err_obj(&e),
    }
}

/// Compute sync progress (`first 3 s blocks-only`, `blocks_left < 100 → no ETA`).
#[wasm_bindgen]
pub fn sync_progress_json(height: u64, target_height: u64, started_ms: u64, now_ms: u64) -> String {
    let p = compute_progress(height, target_height, started_ms, now_ms);
    ok_obj(vec![("progress", progress_json(&p))])
}

/// Seal one HTTP request into a single-frame OHTTP encapsulated request (16,384 or
/// 32,768 bytes). Returns `{ok, request_id, request_hex}` or `{ok:false, code}`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn ohttp_seal_request_json(
    config_list_hex: &str,
    bucket: u32,
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    payload_hex: &str,
) -> String {
    ohttp_export::ohttp_seal_request_json(
        config_list_hex,
        bucket,
        method,
        authority,
        path,
        content_type,
        payload_hex,
    )
}

/// Seal one HTTP request while pinning the gateway `key_id` (fail-closed `E-0510` on a
/// config list that does not advertise that key id).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn ohttp_seal_request_pinned_json(
    config_list_hex: &str,
    pinned_key_id: u8,
    bucket: u32,
    method: &str,
    authority: &str,
    path: &str,
    content_type: &str,
    payload_hex: &str,
) -> String {
    ohttp_export::ohttp_seal_request_pinned_json(
        config_list_hex,
        pinned_key_id,
        bucket,
        method,
        authority,
        path,
        content_type,
        payload_hex,
    )
}

/// Open a single-frame OHTTP response for `request_id` into `{ok, status, headers, body_hex}`.
#[wasm_bindgen]
pub fn ohttp_open_response_json(request_id: u32, enc_response_hex: &str) -> String {
    ohttp_export::ohttp_open_response_json(request_id, enc_response_hex)
}

/// Abort/discard the pending OHTTP exchange `request_id` (network timeout/cancel) so it
/// frees its slot (max 16 pending) and drops/zeroizes its HPKE context.
#[wasm_bindgen]
pub fn ohttp_abort_request(request_id: u32) -> bool {
    ohttp_export::ohttp_abort_request(request_id)
}

/// `Observed` view helper for the UI: format a balance bucket, `—` when unknown.
#[wasm_bindgen]
pub fn format_observed_json(known: bool, value: u64, code: &str) -> String {
    if known {
        ok_obj(vec![
            ("display", j_str(value.to_string())),
            ("known", JsonValue::Bool(true)),
        ])
    } else {
        ok_obj(vec![
            ("display", j_str("—")),
            ("known", JsonValue::Bool(false)),
            ("code", j_str(code)),
        ])
    }
}
