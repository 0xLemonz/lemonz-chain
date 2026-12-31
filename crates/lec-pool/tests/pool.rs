//! Integration tests for `lec-pool`: Equihash share verification, Ed25519/ECDSA-P256
//! device auth + replay/SUSPENDED semantics, lease capacity/lifecycle, `tu…` rejection,
//! 8-action batched shielded payouts (`ActionBundleCircuit<8>`, k=15, 32,768 B bucket),
//! pin manifest + stateless HTTP/OHTTP headers, and a full node-backed mining + payout flow.

use lec_crypto::encryption::{decrypt_note, EncryptedNote, NoteContext};
use lec_crypto::field::{fp_from_repr, fp_to_repr};
use lec_crypto::keys::derive_account_keys;
use lec_crypto::redpallas;
use lec_json::{parse, JsonValue};
use lec_net::ohttp::{derive_key_bundle, open_http_response, seal_http_request};
use lec_node::{Node, NodeConfig, RpcServer};
use lec_pool::api::handle_api_request;
use lec_pool::device::{derive_device_id, registration_digest, request_digest, DeviceScheme};
use lec_pool::lease::{LeaseStatus, WorkerPoolConfig};
use lec_pool::payout::{
    build_payout_batch, validate_zu_address, PayoutBatchParams, PayoutRecipient,
    DEFAULT_MIN_PAYOUT_LEM, PAYOUT_ADDRESS_COOLDOWN_SECONDS,
};
use lec_pool::pins::{HpkeEntry, PinEntry, PinnedManifest};
use lec_pool::share::{job_input, verify_share, verify_share_input, MiningJob, ShareSubmission};
use lec_pool::{
    now_unix, PoolConfig, PoolCoordinator, PoolError, PoolPayoutKeys, PoolServer,
    RegisterDeviceRequest,
};
use lec_primitives::constants::Network;
use lec_primitives::fee::{logical_actions, FeeSchedule};
use lec_primitives::frame::bucket_for_padded_count;
use lec_primitives::hash;
use lec_primitives::tx::ActionBundle;
use lec_state::anchor::AnchorRef;
use pasta_curves::{Fp, Fq};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-pool-{}-{}-{}",
        name,
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

// ---------------------------------------------------------------------------------------------
// Device key helpers (Ed25519 + real ECDSA P-256 signing built on p256 arithmetic)
// ---------------------------------------------------------------------------------------------

fn be_ge(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in 0..32 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn be_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        if d < 0 {
            out[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            out[i] = d as u8;
            borrow = 0;
        }
    }
    out
}

const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn p256_scalar_mod_n(bytes: &[u8; 32]) -> p256::Scalar {
    use p256::elliptic_curve::ff::PrimeField;
    use p256::{FieldBytes, Scalar};
    let mut v = *bytes;
    if be_ge(&v, &P256_N) {
        v = be_sub(&v, &P256_N);
    }
    let fb = FieldBytes::try_from(v.as_slice()).unwrap();
    Option::<Scalar>::from(Scalar::from_repr(fb)).unwrap()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let out = Sha256::digest(data);
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

fn p256_scalar_bytes(s: &p256::Scalar) -> [u8; 32] {
    use p256::elliptic_curve::ff::PrimeField;
    let rep = s.to_repr();
    rep.as_slice().try_into().unwrap()
}

fn p256_generate(seed: u8) -> (p256::Scalar, Vec<u8>) {
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::ProjectivePoint;
    let mut d = p256_scalar_mod_n(&sha256(&[seed, 0x5a]));
    if bool::from(p256::elliptic_curve::ff::Field::is_zero(&d)) {
        d = p256::Scalar::from(7u64);
    }
    let point = ProjectivePoint::GENERATOR * d;
    let sec1 = point.to_affine().to_sec1_point(false);
    (d, sec1.as_bytes().to_vec())
}

fn p256_sign(d: p256::Scalar, digest: &[u8; 32]) -> [u8; 64] {
    use p256::elliptic_curve::ff::Field;
    use p256::elliptic_curve::point::AffineCoordinates;
    use p256::{ProjectivePoint, Scalar};
    let z = p256_scalar_mod_n(&sha256(digest));
    let mut k_seed = Vec::new();
    k_seed.extend_from_slice(&p256_scalar_bytes(&d));
    k_seed.extend_from_slice(digest);
    let mut k = p256_scalar_mod_n(&sha256(&k_seed));
    if bool::from(k.is_zero()) {
        k = Scalar::from(11u64);
    }
    let r_point = (ProjectivePoint::GENERATOR * k).to_affine();
    let x: [u8; 32] = r_point.x().as_slice().try_into().unwrap();
    let r = p256_scalar_mod_n(&x);
    let k_inv = Option::<Scalar>::from(k.invert()).unwrap();
    let s = k_inv * (z + r * d);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&p256_scalar_bytes(&r));
    sig[32..].copy_from_slice(&p256_scalar_bytes(&s));
    sig
}

enum DevKey {
    Ed(ed25519_dalek::SigningKey),
    P256(p256::Scalar),
}

struct Dev {
    scheme_name: &'static str,
    scheme: DeviceScheme,
    pubkey: Vec<u8>,
    key: DevKey,
    device_id: String,
}

impl Dev {
    fn new_ed(seed: u8) -> Self {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let device_id = derive_device_id(DeviceScheme::Ed25519, &pk);
        Dev {
            scheme_name: "ed25519",
            scheme: DeviceScheme::Ed25519,
            pubkey: pk,
            key: DevKey::Ed(sk),
            device_id,
        }
    }

    fn new_p256(seed: u8) -> Self {
        let (d, pk) = p256_generate(seed);
        let device_id = derive_device_id(DeviceScheme::EcdsaP256, &pk);
        Dev {
            scheme_name: "ecdsa-p256",
            scheme: DeviceScheme::EcdsaP256,
            pubkey: pk,
            key: DevKey::P256(d),
            device_id,
        }
    }

    fn sign(&self, digest: &[u8; 32]) -> String {
        match &self.key {
            DevKey::Ed(sk) => {
                use ed25519_dalek::Signer;
                hex::encode(sk.sign(digest).to_bytes())
            }
            DevKey::P256(d) => hex::encode(p256_sign(*d, digest)),
        }
    }

    fn register_body(&self, name: &str, payout_address: &str, nonce: u64, ts: u64) -> Vec<u8> {
        let digest = registration_digest(
            Network::Devnet,
            self.scheme,
            &self.pubkey,
            payout_address,
            name,
            nonce,
            ts,
        );
        let sig = self.sign(&digest);
        format!(
            r#"{{"device_name":"{name}","scheme":"{}","public_key":"{}","payout_address":"{payout_address}","nonce":{nonce},"timestamp":{ts},"signature":"{sig}"}}"#,
            self.scheme_name,
            hex::encode(&self.pubkey)
        )
        .into_bytes()
    }

    fn signed_body(&self, path: &str, payload: JsonValue, nonce: u64, ts: u64) -> Vec<u8> {
        let payload_bytes = payload.encode().into_bytes();
        let digest = request_digest("POST", path, &payload_bytes, nonce, ts);
        let sig = self.sign(&digest);
        JsonValue::Object(vec![
            (
                "auth".into(),
                JsonValue::Object(vec![
                    ("device_id".into(), JsonValue::Str(self.device_id.clone())),
                    ("nonce".into(), JsonValue::Int(nonce as i128)),
                    ("timestamp".into(), JsonValue::Int(ts as i128)),
                    ("signature".into(), JsonValue::Str(sig)),
                ]),
            ),
            ("payload".into(), payload),
        ])
        .encode()
        .into_bytes()
    }
}

fn zu_address(seed: u8) -> String {
    let keys = derive_account_keys(&[seed.wrapping_add(100); 32]).unwrap();
    keys.unified_address(Network::Devnet, 0)
        .unwrap()
        .encode(Network::Devnet)
        .unwrap()
}

fn tu_address() -> String {
    lec_primitives::address::TransparentAddress {
        network_id: Network::Devnet.network_id(),
        account_id: [9u8; 20],
    }
    .encode(Network::Devnet)
    .unwrap()
}

fn make_coord() -> PoolCoordinator {
    let pools = vec![WorkerPoolConfig {
        worker_pool_id: "pool-eu-1".into(),
        worker_count: 8,
        worker_hps: 100_000_000_000,
    }];
    let cfg = PoolConfig::new(Network::Devnet, pools);
    let keys = PoolPayoutKeys::from_seed(&[42u8; 32]);
    PoolCoordinator::new(cfg, keys).unwrap()
}

fn api_json(resp: &lec_pool::ApiResponse) -> JsonValue {
    parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
}

fn err_code(resp: &lec_pool::ApiResponse) -> String {
    api_json(resp)
        .get("error")
        .and_then(|e| e.get("lec_code"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string()
}

fn register_via_api(
    coord: &mut PoolCoordinator,
    dev: &Dev,
    addr: &str,
    now: u64,
) -> lec_pool::ApiResponse {
    let body = dev.register_body(&format!("dev-{}", dev.device_id), addr, 1, now);
    handle_api_request(coord, "POST", "/v1/pool/register", &body, now)
}

// ---------------------------------------------------------------------------------------------
// 1. Equihash share verification (<1 ms, batch < 250 ms, tamper rejection)
// ---------------------------------------------------------------------------------------------

fn vector_input() -> Vec<u8> {
    let mut input = b"LemonzPoW_144_5 devnet benchmark input ".to_vec();
    input.extend_from_slice(&0u32.to_le_bytes());
    input
}

fn vector_solution() -> Vec<u8> {
    hex::decode(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e1504e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b7b3661a4",
    )
    .unwrap()
}

#[test]
fn equihash_share_verification_under_1ms_and_rejects_tampering() {
    let input = vector_input();
    let sol = vector_solution();
    let max = [0xffu8; 32];
    let ok = verify_share_input(&input, &sol, &max, &max, 1).unwrap();
    assert!(ok.block_candidate);
    assert_eq!(ok.full_header.as_ref().unwrap().len(), input.len() + 100);

    // Single verify < 1 ms.
    let t0 = Instant::now();
    verify_share_input(&input, &sol, &max, &max, 1).unwrap();
    let single = t0.elapsed();
    assert!(
        single < Duration::from_millis(1),
        "share verification took {:?}",
        single
    );
    // Batch 1000 < 250 ms.
    let t0 = Instant::now();
    for _ in 0..1_000 {
        verify_share_input(&input, &sol, &max, &max, 1).unwrap();
    }
    assert!(
        t0.elapsed() < Duration::from_millis(250),
        "1000 share verifications took {:?}",
        t0.elapsed()
    );

    // Tampered solution rejected.
    let mut bad = sol.clone();
    bad[99] ^= 0x01;
    assert!(matches!(
        verify_share_input(&input, &bad, &max, &max, 1),
        Err(PoolError::InvalidShare(_))
    ));
    // Wrong length rejected.
    assert!(matches!(
        verify_share_input(&input, &sol[..99], &max, &max, 1),
        Err(PoolError::InvalidShare(_))
    ));
    // Tighter share target than the pow hash rejects the share.
    let pow = lec_pow::pow_hash(&input, &sol);
    let mut tight = pow;
    if tight[31] > 0 {
        tight[31] -= 1;
    } else {
        tight[31] = 0;
    }
    assert!(verify_share_input(&input, &sol, &tight, &max, 1).is_err());
    // Same input with a different nonce bytes rejects the old solution.
    let mut input2 = input.clone();
    input2[0] ^= 0x01;
    assert!(verify_share_input(&input2, &sol, &max, &max, 1).is_err());
}

// ---------------------------------------------------------------------------------------------
// 2. Device registration: Ed25519 + ECDSA-P256, tu rejection, secret field rejection
// ---------------------------------------------------------------------------------------------

#[test]
fn device_registration_supports_ed25519_and_p256_and_rejects_tu_and_secret_fields() {
    let mut coord = make_coord();
    let now = now_unix();
    let addr = zu_address(1);

    // Ed25519 device registers.
    let ed = Dev::new_ed(1);
    let resp = register_via_api(&mut coord, &ed, &addr, now);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        coord.devices.get(&ed.device_id).unwrap().scheme,
        DeviceScheme::Ed25519
    );

    // Duplicate registration rejected.
    let resp = register_via_api(&mut coord, &ed, &addr, now);
    assert_eq!(err_code(&resp), "E-0803");

    // ECDSA P-256 (Android Keystore) device registers.
    let p256 = Dev::new_p256(2);
    let resp = register_via_api(&mut coord, &p256, &addr, now);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_eq!(
        coord.devices.get(&p256.device_id).unwrap().scheme,
        DeviceScheme::EcdsaP256
    );

    // Transparent `tu…` payout address rejected with E-0401 (Shielded Payout Only).
    let dev3 = Dev::new_ed(3);
    let resp = register_via_api(&mut coord, &dev3, &tu_address(), now);
    assert_eq!(resp.status, 400);
    assert_eq!(err_code(&resp), "E-0401");

    // Wrong-network zu address (mainnet `zu1…` on devnet pool) → E-0804.
    let mainnet_keys = derive_account_keys(&[77u8; 32]).unwrap();
    let mainnet_zu = mainnet_keys
        .unified_address(Network::Mainnet, 0)
        .unwrap()
        .encode(Network::Mainnet)
        .unwrap();
    let resp = register_via_api(&mut coord, &dev3, &mainnet_zu, now);
    assert_eq!(resp.status, 400);
    assert_eq!(err_code(&resp), "E-0804");

    // Bad signature rejected: flip the last hex char of the signature field.
    let body = dev3.register_body("dev-bad", &addr, 1, now);
    let parsed = parse(std::str::from_utf8(&body).unwrap()).unwrap();
    let sig = parsed
        .get("signature")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let mut chars: Vec<char> = sig.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    let bad_sig: String = chars.into_iter().collect();
    let body = String::from_utf8(body)
        .unwrap()
        .replace(&sig, &bad_sig)
        .into_bytes();
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/register", &body, now);
    assert_eq!(resp.status, 401);
    assert_eq!(err_code(&resp), "E-0701");

    // Secret key fields anywhere in the request body are rejected (E-0903).
    for field in [
        "spending_key",
        "view_key",
        "seed",
        "ivk",
        "ovk",
        "qsk",
        "private_key",
        "secret",
    ] {
        let payload = JsonValue::Object(vec![
            ("op".into(), JsonValue::Str("request".into())),
            (field.into(), JsonValue::Str("deadbeef".into())),
        ]);
        let body = p256.signed_body("/v1/pool/lease", payload, 1, now);
        let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now);
        assert_eq!(resp.status, 400, "field {field} must be rejected");
        assert_eq!(err_code(&resp), "E-0903", "field {field}");
    }
    // Direct registration struct path also enforces zu-only.
    let req = RegisterDeviceRequest {
        device_name: "x".into(),
        scheme: "ed25519".into(),
        public_key_hex: hex::encode(&dev3.pubkey),
        payout_address: tu_address(),
        nonce: 1,
        timestamp: now,
        signature_hex: "00".into(),
    };
    assert_eq!(
        coord.register_device(&req, now),
        Err(PoolError::TransparentPayoutRejected)
    );
    assert_eq!(
        validate_zu_address(&tu_address(), Network::Devnet),
        Err(PoolError::TransparentPayoutRejected)
    );
}

// ---------------------------------------------------------------------------------------------
// 3. Signed request auth: replay suspends only the device pubkey (not other devices)
// ---------------------------------------------------------------------------------------------

#[test]
fn replay_and_invalid_signature_suspend_only_the_device_public_key() {
    let mut coord = make_coord();
    let now = now_unix();
    let addr = zu_address(1);
    let dev_a = Dev::new_p256(10);
    let dev_b = Dev::new_ed(11);
    assert_eq!(register_via_api(&mut coord, &dev_a, &addr, now).status, 200);
    assert_eq!(register_via_api(&mut coord, &dev_b, &addr, now).status, 200);

    // Valid signed status request for A.
    let payload = JsonValue::Object(vec![]);
    let body = dev_a.signed_body("/v1/pool/status", payload.clone(), 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body, now);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Replay of the exact same nonce → E-0805 and device A is SUSPENDED.
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body, now);
    assert_eq!(resp.status, 409);
    assert_eq!(err_code(&resp), "E-0805");
    assert_eq!(
        coord.devices.get(&dev_a.device_id).unwrap().status,
        lec_pool::DeviceStatus::Suspended
    );
    assert_eq!(
        coord
            .devices
            .get(&dev_a.device_id)
            .unwrap()
            .suspension_reason,
        Some("replay")
    );
    // Any subsequent request from A → SUSPENDED (403, E-0701).
    let body2 = dev_a.signed_body("/v1/pool/status", payload.clone(), 3, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body2, now);
    assert_eq!(resp.status, 403);
    assert_eq!(err_code(&resp), "E-0701");
    assert!(String::from_utf8_lossy(&resp.body).contains("SUSPENDED"));

    // Device B (different pubkey, even behind the same IP) is unaffected.
    let body_b = dev_b.signed_body("/v1/pool/status", payload.clone(), 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body_b, now);
    assert_eq!(resp.status, 200);
    assert_eq!(
        coord.devices.get(&dev_b.device_id).unwrap().status,
        lec_pool::DeviceStatus::Active
    );

    // A bad signature suspends only the signer as well (device C).
    // Register device C, then tamper its signature.
    let dev_c = Dev::new_ed(12);
    assert_eq!(register_via_api(&mut coord, &dev_c, &addr, now).status, 200);
    let mut body_c = dev_c.signed_body("/v1/pool/status", payload.clone(), 2, now);
    // Flip a byte inside the signature hex (last text before the closing quote of "signature").
    let s = String::from_utf8(body_c.clone()).unwrap();
    let sig_marker = "\"signature\":\"";
    let pos = s.find(sig_marker).unwrap() + sig_marker.len();
    let mut bytes = s.into_bytes();
    bytes[pos] = if bytes[pos] == b'0' { b'1' } else { b'0' };
    body_c = bytes;
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body_c, now);
    assert_eq!(resp.status, 401);
    assert_eq!(err_code(&resp), "E-0701");
    assert_eq!(
        coord.devices.get(&dev_c.device_id).unwrap().status,
        lec_pool::DeviceStatus::Suspended
    );
    // B still active.
    let body_b2 = dev_b.signed_body("/v1/pool/status", payload, 3, now);
    assert_eq!(
        handle_api_request(&mut coord, "POST", "/v1/pool/status", &body_b2, now).status,
        200
    );

    // Out-of-window timestamp is rejected as replay as well (fresh device D).
    let dev_d = Dev::new_ed(13);
    assert_eq!(register_via_api(&mut coord, &dev_d, &addr, now).status, 200);
    let stale = now - 3_000;
    let body_d = dev_d.signed_body("/v1/pool/status", JsonValue::Object(vec![]), 2, stale);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body_d, now);
    assert_eq!(err_code(&resp), "E-0805");
    // WARN log entries exist and contain no payout address / device id.
    let log = coord.log.render();
    assert!(log.contains("device_suspended"));
    assert!(!log.contains(&addr));
    assert!(!log.contains(&dev_a.device_id));
    assert!(!log.contains(&dev_b.device_id));
}

// ---------------------------------------------------------------------------------------------
// 4. Node harness, leases, share submission, full mining + shielded payout flow
// ---------------------------------------------------------------------------------------------

struct NodeHarness {
    dir: std::path::PathBuf,
    node: Arc<Mutex<Node>>,
    server: RpcServer,
    client: lec_pool::NodeClient,
}

fn start_node(name: &str) -> NodeHarness {
    let dir = tmp_dir(name);
    let cfg = NodeConfig::new(Network::Devnet, &dir).with_genesis_time(now_unix() - 120);
    let cookie_path = cfg.cookie_path();
    let node = Arc::new(Mutex::new(Node::init(cfg).unwrap()));
    let server = RpcServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        cookie_path,
        node.clone(),
    )
    .unwrap();
    let client =
        lec_pool::NodeClient::new(&server.bind.to_string(), Some(server.token().to_string()))
            .unwrap();
    NodeHarness {
        dir,
        node,
        server,
        client,
    }
}

#[test]
fn lease_capacity_heartbeat_and_invalid_share_suspension() {
    let h = start_node("lease");
    let mut coord = make_coord().with_node(h.client.clone());
    let now = now_unix();
    let addr = zu_address(1);
    let dev = Dev::new_ed(21);
    assert_eq!(register_via_api(&mut coord, &dev, &addr, now).status, 200);

    // Lease request via API: 800 GH/s needs all 8 real workers.
    let payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("worker_pool_id".into(), JsonValue::Str("pool-eu-1".into())),
        ("requested_hps".into(), JsonValue::Int(800_000_000_000)),
        ("duration_epochs".into(), JsonValue::Int(2)),
        ("payout_address".into(), JsonValue::Str(addr.clone())),
        ("ack_pool_fee_bps".into(), JsonValue::Int(200)),
    ]);
    let body = dev.signed_body("/v1/pool/lease", payload.clone(), 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now);
    assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
    let v = api_json(&resp);
    let lease_id = v.get("lease_id").unwrap().as_str().unwrap().to_string();
    assert_eq!(
        v.get("nominal_hps").unwrap().as_u64(),
        Some(800_000_000_000)
    );
    assert_eq!(
        v.get("allocated_workers")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        8
    );

    // A second device cannot get real capacity now → CAPACITY_REJECTED (E-0802).
    let dev2 = Dev::new_ed(22);
    assert_eq!(register_via_api(&mut coord, &dev2, &addr, now).status, 200);
    let payload2 = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("worker_pool_id".into(), JsonValue::Str("pool-eu-1".into())),
        ("requested_hps".into(), JsonValue::Int(100_000_000_000)),
        ("duration_epochs".into(), JsonValue::Int(2)),
        ("payout_address".into(), JsonValue::Str(addr.clone())),
        ("ack_pool_fee_bps".into(), JsonValue::Int(200)),
    ]);
    let body2 = dev2.signed_body("/v1/pool/lease", payload2.clone(), 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body2, now);
    assert_eq!(resp.status, 422);
    assert_eq!(err_code(&resp), "E-0802");
    assert!(String::from_utf8_lossy(&resp.body).contains("CAPACITY_REJECTED"));

    // Ack with a wrong fee (201 bps != pool 200 bps) is rejected.
    let payload_fee = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("worker_pool_id".into(), JsonValue::Str("pool-eu-1".into())),
        ("requested_hps".into(), JsonValue::Int(100_000_000_000)),
        ("duration_epochs".into(), JsonValue::Int(2)),
        ("payout_address".into(), JsonValue::Str(addr.clone())),
        ("ack_pool_fee_bps".into(), JsonValue::Int(201)),
    ]);
    let bf = dev2.signed_body("/v1/pool/lease", payload_fee, 3, now);
    assert_eq!(
        handle_api_request(&mut coord, "POST", "/v1/pool/lease", &bf, now).status,
        400
    );

    // Heartbeat works for the lease owner only.
    let hb = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("heartbeat".into())),
        ("lease_id".into(), JsonValue::Str(lease_id.clone())),
    ]);
    let body_hb = dev.signed_body("/v1/pool/lease", hb.clone(), 4, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body_hb, now);
    assert_eq!(resp.status, 200);
    let body_hb_wrong = dev2.signed_body("/v1/pool/lease", hb, 4, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body_hb_wrong, now);
    assert_eq!(resp.status, 404);

    // Invalid shares: 3 bad shares suspend device2's public key only.
    let job = coord.refresh_job(now).unwrap();
    let bad_sub = ShareSubmission {
        job_id: job.job_id,
        nonce: [0u8; 32],
        solution: vec![0u8; 100],
    };
    for i in 0..3 {
        let r = coord.submit_share(&dev2.device_id, None, &bad_sub, now + i);
        assert!(matches!(r, Err(PoolError::InvalidShare(_))));
    }
    assert_eq!(
        coord.devices.get(&dev2.device_id).unwrap().status,
        lec_pool::DeviceStatus::Suspended
    );
    // Device 1 (lease owner) is still active.
    assert_eq!(
        coord.devices.get(&dev.device_id).unwrap().status,
        lec_pool::DeviceStatus::Active
    );
    // Suspend device 2's share retries rejected as SUSPENDED.
    let r = coord.submit_share(&dev2.device_id, None, &bad_sub, now + 10);
    assert_eq!(
        r,
        Err(PoolError::DeviceSuspended("invalid_share_threshold"))
    );

    // Stop lease via API frees capacity for a new request.
    let stop = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("stop".into())),
        ("lease_id".into(), JsonValue::Str(lease_id.clone())),
    ]);
    let body_stop = dev.signed_body("/v1/pool/lease", stop, 5, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body_stop, now);
    assert_eq!(resp.status, 200);
    assert_eq!(
        coord.leases.leases.get(&lease_id).unwrap().status,
        LeaseStatus::Stopped
    );
    assert_eq!(
        coord.leases.free_capacity("pool-eu-1").unwrap().0,
        800_000_000_000
    );

    drop(h.server);
    let _ = std::fs::remove_dir_all(&h.dir);
}

#[test]
fn end_to_end_pool_mining_share_credit_and_shielded_payout() {
    let h = start_node("e2e");
    let mut coord = make_coord().with_node(h.client.clone());
    let now = now_unix();
    let addr = zu_address(5);
    let dev = Dev::new_ed(31);
    assert_eq!(register_via_api(&mut coord, &dev, &addr, now).status, 200);

    // Lease 100 GH/s (1 real worker).
    let lease = coord
        .request_lease(
            &dev.device_id,
            &lec_pool::LeaseRequest {
                worker_pool_id: "pool-eu-1".into(),
                requested_hps: 100_000_000_000,
                duration_epochs: 2,
                payout_address: addr.clone(),
                ack_pool_fee_bps: 200,
            },
            now,
        )
        .unwrap();
    assert_eq!(lease.status, LeaseStatus::Active);
    assert_eq!(lease.allocated_workers.len(), 1);

    // Refresh job and mine a real Equihash(144,5) solution for it as the pool worker.
    let job: MiningJob = coord.refresh_job(now).unwrap();
    assert_eq!(job.height, 1);
    let mut nonce_val: u64 = 0;
    let (nonce, solution) = loop {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&nonce_val.to_le_bytes());
        let input = job_input(&job, &nonce).unwrap();
        if let Some(sol) = lec_pow::solve_with_threads(&input, 4).unwrap() {
            break (nonce, sol);
        }
        nonce_val += 1;
        // One probe finds a solution with probability ≈ 87% (~2 expected per nonce);
        // 1024 probes keep exhaustion negligible instead of flaking at 4.
        assert!(nonce_val < 1024, "solver failed to find a solution in 1024 nonces");
    };
    // Direct verify_share against the job also succeeds and is a block candidate.
    let verified = verify_share(&job, &nonce, &solution).unwrap();
    assert!(verified.block_candidate);

    let sub = ShareSubmission {
        job_id: job.job_id,
        nonce,
        solution: solution.clone(),
    };
    let out = coord
        .submit_share(&dev.device_id, Some(&lease.lease_id), &sub, now + 1)
        .unwrap();
    assert!(out.accepted && out.block_candidate && out.block_accepted);
    assert_eq!(out.accepted_shares, 1);
    assert!(out.effective_hps_5m > 0);
    assert_eq!(coord.blocks_found, 1);

    // Duplicate share rejected.
    let dup = coord.submit_share(&dev.device_id, Some(&lease.lease_id), &sub, now + 2);
    assert_eq!(dup, Err(PoolError::DuplicateShare));

    // Node accepted block 1 and the lease was credited: subsidy 5 LEC → miner 3.5 LEC,
    // pool fee 200 bps → 3.43 LEC net accrued.
    {
        let n = h.node.lock().unwrap();
        assert_eq!(n.storage.tip_height(), Some(1));
        assert_eq!(n.state.turnstile.transparent_supply, 350_000_000);
    }
    let lease_accrued = coord
        .leases
        .leases
        .get(&lease.lease_id)
        .unwrap()
        .accrued_lem;
    assert_eq!(lease_accrued, 343_000_000);
    assert_eq!(coord.leases.device_accrued_lem(&dev.device_id), 343_000_000);

    // Share verification metrics are recorded in microseconds (<1 ms average).
    assert!(coord.share_verify_count >= 1);
    let avg_micros = coord.share_verify_total_micros / coord.share_verify_count as u128;
    assert!(avg_micros < 1_000, "avg verify micros {avg_micros}");

    // Payout via API: request full accrued balance to the registered zu address.
    let payload = JsonValue::Object(vec![("op".into(), JsonValue::Str("request".into()))]);
    let body = dev.signed_body("/v1/pool/payout", payload, 2, now + 3);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body, now + 3);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let ticket = api_json(&resp);
    assert_eq!(
        ticket
            .get("payout_ticket")
            .and_then(|t| t.get("amount_lem"))
            .and_then(|a| a.as_u64()),
        Some(343_000_000)
    );
    // Accrued is reserved (0 left) and a second request is below threshold.
    assert_eq!(coord.leases.device_accrued_lem(&dev.device_id), 0);
    let body2 = dev.signed_body(
        "/v1/pool/payout",
        JsonValue::Object(vec![("op".into(), JsonValue::Str("request".into()))]),
        3,
        now + 3,
    );
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body2, now + 3);
    assert_eq!(resp.status, 422);
    assert_eq!(err_code(&resp), "E-0809");

    // Flush the payout batch (single recipient → padded 2-action ActionBundle).
    let flush_payload = JsonValue::Object(vec![("op".into(), JsonValue::Str("flush".into()))]);
    let body_flush = dev.signed_body("/v1/pool/payout", flush_payload, 4, now + 4);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body_flush, now + 4);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let flushed_all = api_json(&resp);
    assert_eq!(flushed_all.get("ok").and_then(|b| b.as_bool()), Some(true));
    let flushed = flushed_all.get("result").unwrap();
    let txid = flushed.get("txid").unwrap().as_str().unwrap().to_string();
    assert_eq!(txid.len(), 64);
    assert_eq!(flushed.get("action_count").unwrap().as_u64(), Some(2));
    let receipts = flushed.get("receipts").unwrap().as_array().unwrap();
    assert_eq!(receipts.len(), 1);
    let receipt_sig = receipts[0].get("pool_signature").unwrap().as_str().unwrap();
    assert_eq!(receipt_sig.len(), 128);

    // The payout StateTx is in the node mempool and validates against the real STF
    // (anchor window, exact ZIP-317 fee, value conservation, Turntile, NCT append).
    let payout_tx = {
        let n = h.node.lock().unwrap();
        assert_eq!(n.mempool.len(), 1);
        assert_eq!(hex::encode(n.mempool[0].txid), txid);
        n.mempool[0].clone()
    };
    {
        let n = h.node.lock().unwrap();
        let mut state = n.state.clone();
        let next_height = state.tip_height + 1;
        let block = state
            .build_block(next_height, state.tip_time + 1, vec![payout_tx.clone()])
            .expect("payout tx must build a valid block");
        state
            .apply_block(&block)
            .expect("payout tx must apply cleanly");
        assert_eq!(state.turnstile.shielded_pool_supply, 343_000_000);
        assert_eq!(payout_tx.fee_lem, 800_000); // exact ZIP-317: 160,000 × 5
        let subsidy = lec_primitives::tokenomics::block_subsidy_lem(next_height);
        let split = lec_primitives::tokenomics::split_reward(subsidy);
        let expected = 350_000_000u128 - (343_000_000 + payout_tx.fee_lem as u128)
            + (payout_tx.fee_lem as u128 * 90 / 100)
            + split.miner_lem as u128
            + split.validators_lem as u128;
        assert_eq!(state.turnstile.transparent_supply, expected);
        assert_eq!(state.note_tree.size(), 1);
        assert_eq!(state.note_tree.root(), block.header.note_root);
    }

    // Pool status shows finality split: the payout is unfinalized (not yet FINALIZED_QC).
    let status = {
        let now2 = now_unix();
        coord.pool_status(Some(&dev.device_id), now2).unwrap()
    };
    assert_eq!(status.finalized_lem, 0);
    assert_eq!(status.unfinalized_lem, 343_000_000);
    assert_eq!(status.paid_lem, 343_000_000);
    assert_eq!(status.payouts.len(), 1);
    assert_eq!(status.payouts[0].state.as_str(), "BROADCAST");

    // The signed receipt verifies under the pool receipt public key.
    let receipt = coord.payouts[0].lines[0].receipt.clone();
    assert!(receipt.verify(&coord.keys.receipt_public_key()));

    // WARN/info logs never contain the payout address or device id.
    let rendered = coord.log.render();
    assert!(!rendered.contains(&addr));
    assert!(!rendered.contains(&dev.device_id));

    drop(h.server);
    let _ = std::fs::remove_dir_all(&h.dir);
}

// ---------------------------------------------------------------------------------------------
// 5. 8-action batched shielded payouts (ActionBundleCircuit<8>, k=15, 32,768 B bucket)
// ---------------------------------------------------------------------------------------------

fn payout_params(anchor: AnchorRef, seed: [u8; 32]) -> PayoutBatchParams {
    let keys = PoolPayoutKeys::from_seed(&[42u8; 32]);
    PayoutBatchParams {
        network: Network::Devnet,
        consensus_branch: 1,
        anchor,
        fee_schedule: FeeSchedule::initial(),
        expiry_height: anchor.height + 60,
        treasury_prev_txid: keys.treasury_prev_txid,
        treasury_prev_vout: 0,
        pool_ask: keys.ask,
        pool_ovk: keys.ovk,
        rng_seed: Some(seed),
    }
}

#[test]
fn eight_action_batch_payout_uses_k15_circuit_layout_and_32768_bucket() {
    let anchor = AnchorRef {
        root: fp_to_repr(Fp::from(12345u64)),
        height: 10,
        block_time: 1_800_000_000,
    };
    let amounts: Vec<u64> = (0..8)
        .map(|i| 50_000_000u64 + i as u64 * 10_000_000)
        .collect();
    let recipients: Vec<PayoutRecipient> = (0..8)
        .map(|i| PayoutRecipient {
            address: zu_address(i as u8 + 1),
            amount_lem: amounts[i],
        })
        .collect();
    let total: u64 = amounts.iter().sum();
    let params = payout_params(anchor, [7u8; 32]);
    let built = build_payout_batch(&recipients, &params).unwrap();

    // Padded 8-action bundle → 32,768 B bucket (k=15 circuit).
    assert_eq!(built.padded_count, 8);
    assert_eq!(built.real_actions, 8);
    assert_eq!(built.bundle.actions.len(), 8);
    assert_eq!(bucket_for_padded_count(8).unwrap(), 32_768);
    assert!(built.bundle.wire_size() <= 32_768);
    built.envelope.check_frame_budget().unwrap();
    assert_eq!(
        built.bundle.value_balance,
        -((total + built.fee_lem) as i64)
    );
    let logical = logical_actions(8, 1, 0);
    assert_eq!(
        built.fee_lem,
        FeeSchedule::initial().required_fee(logical).unwrap()
    );
    assert_eq!(built.state_tx.fee_lem, built.fee_lem);
    assert_eq!(built.state_tx.action_slots, 8);
    assert_eq!(
        built.state_tx.transparent_in,
        (total + built.fee_lem) as u128
    );
    assert_eq!(built.state_tx.shielded_out, total as u128);
    assert_eq!(built.state_tx.value_balance, built.bundle.value_balance);
    assert_eq!(built.state_tx.note_commitments.len(), 8);
    assert_eq!(built.state_tx.txid, built.txid);
    assert_eq!(built.envelope.txid(), built.txid);

    // Every real action carries real, distinct commitments, points and valid RedPallas sigs.
    let mut cmxs = std::collections::HashSet::new();
    let pool_ak_bytes = lec_crypto::field::point_to_bytes(&redpallas::public_key(params.pool_ask));
    for (i, action) in built.bundle.actions.iter().enumerate() {
        assert!(cmxs.insert(action.cmx), "duplicate cmx");
        assert!(fp_from_repr(&action.cmx).is_ok());
        assert!(lec_crypto::pedersen::validate_commitment(&action.cv).is_ok());
        assert!(lec_crypto::field::point_from_bytes(&action.rk).is_ok());
        // Spend-auth signature verifies under the action's randomized rk.
        let msg = hash::domain_hash(
            hash::D_SPEND_AUTH,
            &[
                &action.rk,
                &action.cv,
                &action.cmx,
                &built.payout_id,
                &(i as u32).to_le_bytes(),
            ],
        );
        assert!(
            redpallas::verify(&action.rk, &msg, &action.spend_auth_sig).is_ok(),
            "action {i} spend_auth_sig invalid"
        );
        // Recipient can decrypt the note and sees the exact amount.
        let keys = derive_account_keys(&[i as u8 + 101; 32]).unwrap();
        let enc = EncryptedNote {
            epk_x25519: action.epk_x25519,
            view_tag: action.view_tag,
            enc_ciphertext: action.enc_ciphertext,
            out_ciphertext: action.out_ciphertext,
        };
        let note = decrypt_note(
            &keys.decryption_material(),
            &enc,
            &action.cmx,
            &NoteContext {
                network_id: Network::Devnet.network_id(),
                consensus_branch: 1,
            },
        )
        .expect("recipient must decrypt its payout note");
        assert_eq!(note.value_lem, amounts[i]);
    }
    // Binding signature verifies under the pool spend key.
    let effect = built.bundle.effecting_digest();
    let binding_msg = hash::domain_hash("LEC-v1-pool-binding", &[&effect, &built.payout_id]);
    assert!(redpallas::verify(&pool_ak_bytes, &binding_msg, &built.bundle.binding_sig).is_ok());

    // ActionBundleCircuit<8> (k=15) public instance layout matches the built batch.
    use group::Curve as _;
    use lec_circuits::{
        ActionPublic, ActionWitness, BundleWitness, HEADER_INSTANCE_FIELDS,
        NUM_ACTION_INSTANCE_FIELDS,
    };
    use pasta_curves::arithmetic::CurveAffine;
    let coord_of = |bytes: &[u8; 32]| -> (Fp, Fp) {
        let p = lec_crypto::field::point_from_bytes(bytes).unwrap();
        let aff = p.to_affine();
        let coords = aff.coordinates().unwrap();
        (*coords.x(), *coords.y())
    };
    let mut actions_w = Vec::new();
    for action in &built.bundle.actions {
        let (cv_x, cv_y) = coord_of(&action.cv);
        let (rk_x, rk_y) = coord_of(&action.rk);
        let epk_x = fp_from_repr(&action.epk_x25519).unwrap_or_else(|_| Fp::from(3u64));
        actions_w.push(ActionWitness {
            public: ActionPublic {
                cv_x,
                cv_y,
                nullifier: fp_from_repr(&action.nullifier).unwrap(),
                rk_x,
                rk_y,
                cmx: fp_from_repr(&action.cmx).unwrap(),
                epk_x,
                view_tag: Fp::from(action.view_tag as u64),
            },
            in_value: 0,
            in_rcm: Fp::zero(),
            in_d: Fp::zero(),
            in_pk_d_x: Fp::zero(),
            in_pk_d_y: Fp::zero(),
            in_ak_x: Fp::zero(),
            in_ak_y: Fp::zero(),
            alpha: Fq::zero(),
            in_rho: Fp::zero(),
            nk: Fp::zero(),
            merkle_path: [Fp::zero(); 32],
            merkle_index: 0,
            out_value: amounts[actions_w.len()],
            out_rcm: Fp::zero(),
            out_d: Fp::zero(),
            out_pk_d_x: Fp::zero(),
            out_pk_d_y: Fp::zero(),
            out_rcv: Fq::zero(),
            is_dummy: false,
        });
    }
    let witness = BundleWitness {
        network_id: Network::Devnet.network_id(),
        consensus_branch: 1,
        padded_count: 8,
        anchor: fp_from_repr(&anchor.root).unwrap(),
        fee_lem: built.fee_lem,
        value_balance_mag: total + built.fee_lem,
        value_balance_neg: true,
        actions: actions_w,
    };
    let inst = witness.instance_values();
    assert_eq!(
        inst.len(),
        HEADER_INSTANCE_FIELDS + 8 * NUM_ACTION_INSTANCE_FIELDS
    );
    assert_eq!(inst[0], Fp::from(Network::Devnet.network_id() as u64));
    assert_eq!(inst[1], Fp::from(1u64));
    assert_eq!(inst[2], Fp::from(8u64)); // padded_count = 8
    assert_eq!(inst[3], fp_from_repr(&anchor.root).unwrap());
    assert_eq!(inst[4], Fp::from(built.fee_lem));
    assert_eq!(inst[5], Fp::from(total + built.fee_lem));
    assert_eq!(inst[6], Fp::from(1u64)); // value_balance_neg
    assert_eq!(
        lec_circuits::prover::ACTION_BUNDLE_8_NAME,
        "action_bundle_8_v1"
    );

    // Deterministic core: same seed → same payout_id, note commitments and fees
    // (note ciphertexts and RedPallas nonces are fresh OS randomness by design).
    let again = build_payout_batch(&recipients, &params).unwrap();
    assert_eq!(again.payout_id, built.payout_id);
    assert_eq!(
        again.state_tx.note_commitments,
        built.state_tx.note_commitments
    );
    assert_eq!(again.fee_lem, built.fee_lem);
    assert_ne!(again.txid, built.txid);

    // 3..8 recipients pad to 8; 1..2 pad to 2.
    let three = build_payout_batch(&recipients[..3], &params).unwrap();
    assert_eq!(three.padded_count, 8);
    assert_eq!(three.real_actions, 3);
    assert_eq!(three.bundle.actions.len(), 8);
    let two = build_payout_batch(&recipients[..2], &params).unwrap();
    assert_eq!(two.padded_count, 2);
    assert_eq!(two.bundle.actions.len(), 2);
    let one = build_payout_batch(&recipients[..1], &params).unwrap();
    assert_eq!(one.padded_count, 2);

    // Negative: 9 recipients rejected (E-0810).
    let nine: Vec<PayoutRecipient> = (0..9)
        .map(|i| PayoutRecipient {
            address: zu_address(i as u8 + 1),
            amount_lem: 50_000_000,
        })
        .collect();
    assert_eq!(
        build_payout_batch(&nine, &params).unwrap_err().code(),
        "E-0810"
    );
    // Negative: transparent recipient → E-0401.
    let bad = vec![PayoutRecipient {
        address: tu_address(),
        amount_lem: 50_000_000,
    }];
    assert_eq!(
        build_payout_batch(&bad, &params).unwrap_err(),
        PoolError::TransparentPayoutRejected
    );
    // Negative: mainnet zu address on devnet pool → E-0804.
    let mainnet_zu = derive_account_keys(&[88u8; 32])
        .unwrap()
        .unified_address(Network::Mainnet, 0)
        .unwrap()
        .encode(Network::Mainnet)
        .unwrap();
    let bad_net = vec![PayoutRecipient {
        address: mainnet_zu,
        amount_lem: 50_000_000,
    }];
    assert_eq!(
        build_payout_batch(&bad_net, &params).unwrap_err(),
        PoolError::WrongNetwork
    );
    // Negative: tampered bech32m checksum → E-0804.
    let mut tweaked = zu_address(1);
    let last = tweaked.pop().unwrap();
    tweaked.push(if last == 'q' { 'p' } else { 'q' });
    let bad_addr = vec![PayoutRecipient {
        address: tweaked,
        amount_lem: 50_000_000,
    }];
    assert_eq!(
        build_payout_batch(&bad_addr, &params).unwrap_err().code(),
        "E-0804"
    );
    // Empty amount rejected.
    let zero = vec![PayoutRecipient {
        address: zu_address(1),
        amount_lem: 0,
    }];
    assert!(build_payout_batch(&zero, &params).is_err());
    // A 2-action bundle fits the 16,384 B bucket.
    assert_eq!(bucket_for_padded_count(2).unwrap(), 16_384);
    assert!(two.bundle.wire_size() < 7_000);
    let _ = ActionBundle::from_bytes(&built.bundle.to_bytes()).unwrap();
}

// ---------------------------------------------------------------------------------------------
// 6. Payout address change: 24 h cooldown lock; min payout 0.05 LEC; tu payout rejected
// ---------------------------------------------------------------------------------------------

#[test]
fn payout_address_change_has_24h_cooldown_and_min_payout_is_005_lec() {
    let h = start_node("cooldown");
    let mut coord = make_coord().with_node(h.client.clone());
    let now = now_unix();
    let addr_old = zu_address(1);
    let addr_new = zu_address(2);
    let dev = Dev::new_ed(41);
    assert_eq!(
        register_via_api(&mut coord, &dev, &addr_old, now).status,
        200
    );
    let lease = coord
        .request_lease(
            &dev.device_id,
            &lec_pool::LeaseRequest {
                worker_pool_id: "pool-eu-1".into(),
                requested_hps: 100_000_000_000,
                duration_epochs: 2,
                payout_address: addr_old.clone(),
                ack_pool_fee_bps: 200,
            },
            now,
        )
        .unwrap();
    // Simulate accepted share work and a block reward so the device accrues balance.
    coord
        .leases
        .record_accepted_share(&lease.lease_id, &dev.device_id, 300 * 1_000, now)
        .unwrap();
    coord.leases.credit_block_reward(500_000_000, now + 1);
    assert_eq!(coord.leases.device_accrued_lem(&dev.device_id), 343_000_000);

    // Default minimum payout is 0.05 LEC (5,000,000 lem).
    assert_eq!(DEFAULT_MIN_PAYOUT_LEM, 5_000_000);
    assert_eq!(coord.config.min_payout_lem, 5_000_000);

    // Change to a transparent address is rejected with E-0401.
    let payload_tu = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("change_payout_address".into())),
        ("new_payout_address".into(), JsonValue::Str(tu_address())),
    ]);
    let body = dev.signed_body("/v1/pool/lease", payload_tu, 2, now + 2);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now + 2);
    assert_eq!(resp.status, 400);
    assert_eq!(err_code(&resp), "E-0401");

    // Valid change → pending_change with effective_at = now + 24h.
    let payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("change_payout_address".into())),
        (
            "new_payout_address".into(),
            JsonValue::Str(addr_new.clone()),
        ),
    ]);
    let body = dev.signed_body("/v1/pool/lease", payload, 3, now + 2);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now + 2);
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let v = api_json(&resp);
    let effective_at = v
        .get("result")
        .and_then(|r| r.get("effective_at"))
        .and_then(|e| e.as_u64())
        .unwrap();
    assert_eq!(effective_at, now + 2 + PAYOUT_ADDRESS_COOLDOWN_SECONDS);

    // Inside the cooldown the OLD address is still effective (lease + payout).
    coord.promote_payout_changes(effective_at - 1);
    assert_eq!(
        coord.devices.get(&dev.device_id).unwrap().payout_address,
        addr_old
    );
    assert_eq!(
        coord
            .leases
            .leases
            .get(&lease.lease_id)
            .unwrap()
            .payout_address,
        addr_old
    );
    // A payout request naming the NEW address inside the cooldown is rejected.
    let payload_new_addr = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("payout_address".into(), JsonValue::Str(addr_new.clone())),
        ("amount_lem".into(), JsonValue::Int(10_000_000)),
    ]);
    let body = dev.signed_body("/v1/pool/payout", payload_new_addr, 4, effective_at - 1);
    let resp = handle_api_request(
        &mut coord,
        "POST",
        "/v1/pool/payout",
        &body,
        effective_at - 1,
    );
    assert_eq!(resp.status, 400);
    assert_eq!(err_code(&resp), "E-0804");
    // Amount below min payout (0.04 LEC) rejected with E-0809.
    let payload_small = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("amount_lem".into(), JsonValue::Int(4_000_000)),
    ]);
    let body = dev.signed_body("/v1/pool/payout", payload_small, 5, effective_at - 1);
    let resp = handle_api_request(
        &mut coord,
        "POST",
        "/v1/pool/payout",
        &body,
        effective_at - 1,
    );
    assert_eq!(resp.status, 422);
    assert_eq!(err_code(&resp), "E-0809");
    // Payout to a transparent address in the request is rejected with E-0401.
    let payload_tu_pay = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("payout_address".into(), JsonValue::Str(tu_address())),
        ("amount_lem".into(), JsonValue::Int(10_000_000)),
    ]);
    let body = dev.signed_body("/v1/pool/payout", payload_tu_pay, 6, effective_at - 1);
    let resp = handle_api_request(
        &mut coord,
        "POST",
        "/v1/pool/payout",
        &body,
        effective_at - 1,
    );
    assert_eq!(err_code(&resp), "E-0401");

    // After 24 h the change promotes: device and live lease use the NEW address.
    coord.promote_payout_changes(effective_at);
    assert_eq!(
        coord.devices.get(&dev.device_id).unwrap().payout_address,
        addr_new
    );
    assert_eq!(
        coord
            .leases
            .leases
            .get(&lease.lease_id)
            .unwrap()
            .payout_address,
        addr_new
    );
    // A payout request for 0.05 LEC now succeeds and queues a ticket to the new address.
    let ticket = coord
        .request_payout(&dev.device_id, Some(5_000_000), effective_at + 1)
        .unwrap();
    assert_eq!(ticket.payout_address, addr_new);
    assert_eq!(ticket.amount_lem, 5_000_000);
    // Cancel path: another change request, then cancel → old retained.
    coord
        .request_payout_address_change(&dev.device_id, &addr_old, effective_at + 2)
        .unwrap();
    coord.cancel_payout_address_change(&dev.device_id).unwrap();
    assert!(coord
        .devices
        .get(&dev.device_id)
        .unwrap()
        .pending_payout_address
        .is_none());
    assert_eq!(
        coord.devices.get(&dev.device_id).unwrap().payout_address,
        addr_new
    );

    // WARN/info log contains no payout address.
    let log = coord.log.render();
    assert!(!log.contains(&addr_old));
    assert!(!log.contains(&addr_new));

    drop(h.server);
    let _ = std::fs::remove_dir_all(&h.dir);
}

// ---------------------------------------------------------------------------------------------
// 7. Stateless HTTP API + OHTTP gateway + dual SPKI pin manifest
// ---------------------------------------------------------------------------------------------

fn http_request(
    bind: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(bind).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {bind}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let body = if split + 4 <= buf.len() {
        buf[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body)
}

fn signed_manifest(now: u64) -> (PinnedManifest, [u8; 32]) {
    let root = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
    let mut m = PinnedManifest {
        config_sequence: 7,
        valid_until: now + 7 * 86_400,
        min_app_version: "1.0.0".into(),
        network: "devnet".into(),
        root_key_id: "lec-pool-root-test".into(),
        tls_spki_pins: vec![
            PinEntry {
                epoch: 7,
                spki_sha256: [0x0a; 32],
                not_before: now - 3_600,
                not_after: now + 30 * 86_400,
            },
            PinEntry {
                epoch: 8,
                spki_sha256: [0x0b; 32],
                not_before: now + 14 * 86_400,
                not_after: now + 60 * 86_400,
            },
        ],
        ohttp_hpke_configs: vec![
            HpkeEntry {
                config_id: 1,
                hpke_key: vec![0xaa; 40],
                not_after: now + 20 * 86_400,
            },
            HpkeEntry {
                config_id: 2,
                hpke_key: vec![0xbb; 40],
                not_after: now + 50 * 86_400,
            },
        ],
        gateway_urls: vec!["https://gw1.pool.lemonz.example".into()],
        relay_urls: vec!["https://relay1.pool.lemonz.example".into()],
        signature: Vec::new(),
    };
    m.sign(&root);
    (m, root.verifying_key().to_bytes())
}

#[test]
fn stateless_http_ohttp_gateway_and_signed_pin_manifest() {
    let now = now_unix();
    let (manifest, root_pk) = signed_manifest(now);
    let mut coord = make_coord();
    coord.config.pins = Some(manifest.clone());
    let coord = Arc::new(Mutex::new(coord));
    let bundle = derive_key_bundle(1, &[9u8; 32]).unwrap();
    let encoded_list = bundle.encoded_list.clone();
    let mut server =
        PoolServer::start(SocketAddr::from(([127, 0, 0, 1], 0)), coord.clone(), bundle).unwrap();
    let bind = server.bind;

    // GET /v1/pool/pins → signed dual-pin manifest, no cookies, no-store.
    let (status, head, body) = http_request(
        bind,
        "GET",
        "/v1/pool/pins",
        &[("X-Forwarded-For", "203.0.113.9")],
        b"",
    );
    assert_eq!(status, 200);
    let lower_head = head.to_ascii_lowercase();
    assert!(!lower_head.contains("set-cookie"));
    assert!(!lower_head.contains("x-forwarded-for"));
    assert!(lower_head.contains("cache-control: no-store"));
    let m = lec_pool::parse_manifest_body(&body).unwrap();
    assert_eq!(m, manifest);
    m.verify(&root_pk, now, m.config_sequence - 1).unwrap();
    assert_eq!(m.tls_spki_pins.len(), 2);
    assert!(m.verify(&root_pk, now, m.config_sequence).is_err()); // rollback rejected

    // GET /v1/pool/health public.
    let (status, head, body) = http_request(bind, "GET", "/v1/pool/health", &[], b"");
    assert_eq!(status, 200);
    assert!(head
        .to_ascii_lowercase()
        .contains("cache-control: no-store"));
    let v = parse(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(
        v.get("result")
            .and_then(|r| r.get("config_sequence"))
            .and_then(|c| c.as_u64()),
        Some(7)
    );

    // OHTTP config endpoint serves the HPKE config list.
    let (status, _, ohttp_cfg) = http_request(bind, "GET", "/ohttp-config", &[], b"");
    assert_eq!(status, 200);
    assert_eq!(ohttp_cfg, encoded_list);

    // OHTTP encapsulated request in a single 16,384 B bucket → encapsulated 16,384 B response.
    let exchange =
        seal_http_request(&encoded_list, 16_384, "GET", "/v1/pool/health", &[], b"").unwrap();
    assert_eq!(exchange.enc_request.len(), 16_384);
    let (status, head, enc_resp) = http_request(bind, "POST", "/ohttp", &[], &exchange.enc_request);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&enc_resp));
    assert!(!head.to_ascii_lowercase().contains("set-cookie"));
    assert_eq!(enc_resp.len(), 16_384);
    let resp = open_http_response(exchange, &enc_resp).unwrap();
    assert_eq!(resp.status, 200);
    let inner = parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    assert_eq!(
        inner
            .get("result")
            .and_then(|r| r.get("ok"))
            .and_then(|b| b.as_bool()),
        Some(true)
    );
    // OHTTP response carries no-store too.
    assert!(resp
        .headers
        .iter()
        .any(|(k, v)| k == "cache-control" && v == "no-store"));

    // OHTTP request with a non-bucket body is rejected.
    let (status, _, _) = http_request(bind, "POST", "/ohttp", &[], &[0u8; 100]);
    assert_eq!(status, 400);

    // OHTTP POST /v1/pool/register: malformed JSON inside OHTTP returns a JSON error.
    let bad_exchange = seal_http_request(
        &encoded_list,
        16_384,
        "POST",
        "/v1/pool/register",
        &[],
        b"{bad",
    )
    .unwrap();
    let (status, _, enc_resp) =
        http_request(bind, "POST", "/ohttp", &[], &bad_exchange.enc_request);
    assert_eq!(status, 200);
    let resp = open_http_response(bad_exchange, &enc_resp).unwrap();
    assert_eq!(resp.status, 400);
    let inner = parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    assert_eq!(
        inner
            .get("error")
            .and_then(|e| e.get("lec_code"))
            .and_then(|c| c.as_str()),
        Some("E-0903")
    );

    // Signed API request over OHTTP: register → status roundtrip.
    let dev = Dev::new_ed(61);
    let addr = zu_address(6);
    let reg_body = dev.register_body("android-dev", &addr, 1, now);
    let ex = seal_http_request(
        &encoded_list,
        16_384,
        "POST",
        "/v1/pool/register",
        &[],
        &reg_body,
    )
    .unwrap();
    let (_, _, enc) = http_request(bind, "POST", "/ohttp", &[], &ex.enc_request);
    let resp = open_http_response(ex, &enc).unwrap();
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    server.shutdown();
}

#[test]
fn ohttp_disabled_or_missing_pins_is_fail_closed() {
    let mut coord = make_coord();
    coord.config.pins = None;
    let mut c = coord;
    let resp = handle_api_request(&mut c, "GET", "/v1/pool/pins", b"", now_unix());
    assert_eq!(resp.status, 410);
    assert_eq!(err_code(&resp), "E-0811");
    // Unknown route 400.
    let resp = handle_api_request(&mut c, "GET", "/v1/nope", b"", now_unix());
    assert_eq!(resp.status, 400);
}
