//! Phase F adversarial / fuzz tests for `lec-pool`:
//! nonce replay & clock-window suspension, rate limits, nested/hyphenated secret field
//! rejection (`E-0903`), and transparent `tu…` payout rejection (`E-0401`) on every path.

use ed25519_dalek::{Signer, SigningKey};
use lec_crypto::keys::derive_account_keys;
use lec_json::{parse, JsonValue};
use lec_pool::api::handle_api_request;
use lec_pool::device::{
    derive_device_id, registration_digest, request_digest, DeviceNonceState, DeviceScheme,
    RateLimiter, TIMESTAMP_WINDOW_SECONDS,
};
use lec_pool::lease::WorkerPoolConfig;
use lec_pool::payout::validate_zu_address;
use lec_pool::{now_unix, DeviceStatus, PoolConfig, PoolCoordinator, PoolError, PoolPayoutKeys};
use lec_primitives::constants::Network;

struct EdDev {
    sk: SigningKey,
    pubkey: Vec<u8>,
    device_id: String,
}

impl EdDev {
    fn new(seed: u8) -> Self {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let device_id = derive_device_id(DeviceScheme::Ed25519, &pk);
        EdDev {
            sk,
            pubkey: pk,
            device_id,
        }
    }

    fn sign(&self, digest: &[u8; 32]) -> String {
        hex::encode(self.sk.sign(digest).to_bytes())
    }

    fn register_body(&self, name: &str, payout_address: &str, nonce: u64, ts: u64) -> Vec<u8> {
        let digest = registration_digest(
            Network::Devnet,
            DeviceScheme::Ed25519,
            &self.pubkey,
            payout_address,
            name,
            nonce,
            ts,
        );
        let sig = self.sign(&digest);
        format!(
            r#"{{"device_name":"{name}","scheme":"ed25519","public_key":"{}","payout_address":"{payout_address}","nonce":{nonce},"timestamp":{ts},"signature":"{sig}"}}"#,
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

fn make_coord_with(device_rps: u32, global_rps: u32) -> PoolCoordinator {
    let pools = vec![WorkerPoolConfig {
        worker_pool_id: "pool-eu-1".into(),
        worker_count: 8,
        worker_hps: 100_000_000_000,
    }];
    let mut cfg = PoolConfig::new(Network::Devnet, pools);
    cfg.device_rps = device_rps;
    cfg.global_rps = global_rps;
    let keys = PoolPayoutKeys::from_seed(&[42u8; 32]);
    PoolCoordinator::new(cfg, keys).unwrap()
}

fn make_coord() -> PoolCoordinator {
    make_coord_with(60, 6_000)
}

fn err_code(resp: &lec_pool::ApiResponse) -> String {
    let v = parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
    v.get("error")
        .and_then(|e| e.get("lec_code"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string()
}

fn register(coord: &mut PoolCoordinator, dev: &EdDev, addr: &str, now: u64) -> u16 {
    let body = dev.register_body(&format!("dev-{}", dev.device_id), addr, 1, now);
    handle_api_request(coord, "POST", "/v1/pool/register", &body, now).status
}

fn status(
    coord: &mut PoolCoordinator,
    dev: &EdDev,
    nonce: u64,
    ts: u64,
    now: u64,
) -> lec_pool::ApiResponse {
    let body = dev.signed_body("/v1/pool/status", JsonValue::Object(vec![]), nonce, ts);
    handle_api_request(coord, "POST", "/v1/pool/status", &body, now)
}

#[test]
fn pool_replay_window_rate_and_secret_field_adversarial() {
    let mut coord = make_coord();
    let now = now_unix();
    let addr = zu_address(1);

    // ---- Nonce zero rejected & suspended ----
    let d0 = EdDev::new(40);
    assert_eq!(register(&mut coord, &d0, &addr, now), 200);
    let resp = status(&mut coord, &d0, 0, now, now);
    assert_eq!(resp.status, 409);
    assert_eq!(err_code(&resp), "E-0805");
    let dev = coord.devices.get(&d0.device_id).unwrap();
    assert_eq!(dev.status, DeviceStatus::Suspended);
    assert_eq!(dev.suspension_reason, Some("replay"));

    // ---- Timestamp window ±300 s boundaries (fresh device per case) ----
    let d_future = EdDev::new(41);
    assert_eq!(register(&mut coord, &d_future, &addr, now), 200);
    let resp = status(
        &mut coord,
        &d_future,
        2,
        now + TIMESTAMP_WINDOW_SECONDS + 1,
        now,
    );
    assert_eq!(err_code(&resp), "E-0805");
    assert_eq!(
        coord.devices.get(&d_future.device_id).unwrap().status,
        DeviceStatus::Suspended
    );

    let d_old = EdDev::new(42);
    assert_eq!(register(&mut coord, &d_old, &addr, now), 200);
    let resp = status(
        &mut coord,
        &d_old,
        2,
        now - TIMESTAMP_WINDOW_SECONDS - 1,
        now,
    );
    assert_eq!(err_code(&resp), "E-0805");

    let d_edge = EdDev::new(43);
    assert_eq!(register(&mut coord, &d_edge, &addr, now), 200);
    // Exactly +300 s is inside the window and accepted.
    assert_eq!(
        status(&mut coord, &d_edge, 2, now + TIMESTAMP_WINDOW_SECONDS, now).status,
        200
    );
    // Exactly -300 s is also inside the window (fresh nonce).
    assert_eq!(
        status(&mut coord, &d_edge, 3, now - TIMESTAMP_WINDOW_SECONDS, now).status,
        200
    );
    // Nonce going backwards (even with a valid timestamp) → replay.
    let resp = status(&mut coord, &d_edge, 2, now, now);
    assert_eq!(err_code(&resp), "E-0805");
    assert_eq!(
        coord.devices.get(&d_edge.device_id).unwrap().status,
        DeviceStatus::Suspended
    );

    // ---- Exact replay + resume with the same nonce still rejected ----
    let d_rep = EdDev::new(44);
    assert_eq!(register(&mut coord, &d_rep, &addr, now), 200);
    let payload = JsonValue::Object(vec![("op".into(), JsonValue::Str("x".into()))]);
    let body = d_rep.signed_body("/v1/pool/status", payload, 2, now);
    assert_eq!(
        handle_api_request(&mut coord, "POST", "/v1/pool/status", &body, now).status,
        200
    );
    // Replay exact bytes → E-0805 + SUSPENDED.
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body, now);
    assert_eq!(resp.status, 409);
    assert_eq!(err_code(&resp), "E-0805");
    // Operator resume: still cannot reuse nonce 2 (monotonic state preserved).
    coord.resume_device(&d_rep.device_id).unwrap();
    assert_eq!(
        coord.devices.get(&d_rep.device_id).unwrap().status,
        DeviceStatus::Active
    );
    let resp = status(&mut coord, &d_rep, 2, now, now);
    assert_eq!(err_code(&resp), "E-0805");
    assert_eq!(
        coord.devices.get(&d_rep.device_id).unwrap().status,
        DeviceStatus::Suspended
    );
    // After a second resume, a strictly higher nonce succeeds.
    coord.resume_device(&d_rep.device_id).unwrap();
    assert_eq!(status(&mut coord, &d_rep, 3, now, now).status, 200);

    // ---- Replay on a different path/body with an already-used nonce ----
    let d_path = EdDev::new(45);
    assert_eq!(register(&mut coord, &d_path, &addr, now), 200);
    assert_eq!(status(&mut coord, &d_path, 2, now, now).status, 200);
    let lease_body = d_path.signed_body(
        "/v1/pool/lease",
        JsonValue::Object(vec![("op".into(), JsonValue::Str("stop".into()))]),
        2,
        now,
    );
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &lease_body, now);
    assert_eq!(err_code(&resp), "E-0805");
    assert_eq!(
        coord.devices.get(&d_path.device_id).unwrap().status,
        DeviceStatus::Suspended
    );

    // ---- Per-device rate limit: 3rd request within 60 s → 429 E-0806, not suspended ----
    // (registration itself counts as the first rate-limited request for the device key.)
    let mut coord_small = make_coord_with(3, 100);
    let d_rl = EdDev::new(46);
    assert_eq!(register(&mut coord_small, &d_rl, &addr, now), 200);
    assert_eq!(status(&mut coord_small, &d_rl, 2, now, now).status, 200);
    assert_eq!(status(&mut coord_small, &d_rl, 3, now, now).status, 200);
    let resp = status(&mut coord_small, &d_rl, 4, now, now);
    assert_eq!(resp.status, 429);
    assert_eq!(err_code(&resp), "E-0806");
    assert_eq!(
        coord_small.devices.get(&d_rl.device_id).unwrap().status,
        DeviceStatus::Active
    );
    // After the 60 s window passes, the same device is allowed again.
    assert_eq!(
        status(&mut coord_small, &d_rl, 5, now + 61, now + 61).status,
        200
    );

    // ---- Global rate limit across distinct devices → 429 E-0806 ----
    // (two registrations + two status calls consume the global budget of 4.)
    let mut coord_glob = make_coord_with(10, 4);
    let d_g1 = EdDev::new(47);
    let d_g2 = EdDev::new(48);
    assert_eq!(register(&mut coord_glob, &d_g1, &addr, now), 200);
    assert_eq!(register(&mut coord_glob, &d_g2, &addr, now), 200);
    assert_eq!(status(&mut coord_glob, &d_g1, 2, now, now).status, 200);
    assert_eq!(status(&mut coord_glob, &d_g2, 2, now, now).status, 200);
    let resp = status(&mut coord_glob, &d_g1, 3, now, now);
    assert_eq!(resp.status, 429);
    assert_eq!(err_code(&resp), "E-0806");

    // ---- RateLimiter / DeviceNonceState unit-level boundary checks ----
    let mut rl = RateLimiter::new(60, 1, 2);
    assert!(rl.check("a", 100).is_ok());
    assert_eq!(rl.check("a", 101), Err(PoolError::RateLimited));
    assert!(rl.check("b", 101).is_ok());
    assert_eq!(rl.check("c", 102), Err(PoolError::RateLimited));
    assert!(rl.check("a", 161).is_ok());
    let mut st = DeviceNonceState::default();
    assert!(st.check_and_record(1, 1_000, 1_000, 300).is_ok());
    assert!(st.check_and_record(1, 1_000, 1_000, 300).is_err());
    assert!(st.check_and_record(0, 1_000, 1_000, 300).is_err());
    assert!(st.check_and_record(2, 1_301, 1_000, 300).is_err());
    assert!(st.check_and_record(2, 699, 1_000, 300).is_err());
    assert!(st.check_and_record(2, 700, 1_000, 300).is_ok());
    assert!(st.check_and_record(3, 1_300, 1_000, 300).is_ok());

    // ---- E-0903 secret-field rejection: nested / arrays / hyphen / uppercase ----
    let secret_payloads = vec![
        JsonValue::Object(vec![(
            "nested".into(),
            JsonValue::Object(vec![("seed".into(), JsonValue::Str("deadbeef".into()))]),
        )]),
        JsonValue::Object(vec![(
            "list".into(),
            JsonValue::Array(vec![JsonValue::Object(vec![(
                "view-key".into(),
                JsonValue::Str("x".into()),
            )])]),
        )]),
        JsonValue::Object(vec![(
            "list".into(),
            JsonValue::Array(vec![JsonValue::Object(vec![(
                "Private-Key".into(),
                JsonValue::Str("x".into()),
            )])]),
        )]),
        JsonValue::Object(vec![("SEED".into(), JsonValue::Str("x".into()))]),
        JsonValue::Object(vec![("spend-key".into(), JsonValue::Str("x".into()))]),
        JsonValue::Object(vec![("QSK".into(), JsonValue::Str("x".into()))]),
        JsonValue::Object(vec![("mnemonic".into(), JsonValue::Str("x".into()))]),
        JsonValue::Object(vec![("viewing-key".into(), JsonValue::Str("x".into()))]),
    ];
    let d_sec = EdDev::new(49);
    for payload in secret_payloads {
        let body = d_sec.signed_body("/v1/pool/status", payload, 2, now);
        let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", &body, now);
        assert_eq!(resp.status, 400, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(err_code(&resp), "E-0903");
    }
    // Malformed bodies still → E-0903 and never panic.
    for bad in [
        &b""[..],
        &b"{not json"[..],
        &b"[1,2,3]"[..],
        &b"\"string\""[..],
        &[0xffu8, 0xfe][..],
    ] {
        let resp = handle_api_request(&mut coord, "POST", "/v1/pool/status", bad, now);
        assert_eq!(resp.status, 400);
        assert_eq!(err_code(&resp), "E-0903");
    }
    // Unknown route / wrong method → E-0903.
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/nope", b"{}", now);
    assert_eq!(err_code(&resp), "E-0903");
}

#[test]
fn pool_tu_payout_rejected_everywhere() {
    // Direct validator: every transparent HRP is rejected with E-0401.
    for addr in [
        tu_address(),
        "tu1xyz".to_string(),
        "tut1xyz".to_string(),
        "tud1xyz".to_string(),
        "tur1xyz".to_string(),
    ] {
        let e = validate_zu_address(&addr, Network::Devnet).unwrap_err();
        assert_eq!(e.code(), "E-0401", "addr {addr}");
        assert_eq!(e, PoolError::TransparentPayoutRejected);
    }
    // Empty / whitespace / non-ASCII / malformed are rejected (never accepted).
    for addr in ["", " ", "zu1 ", "zu1\tx", "zü1abc", "notanaddress"] {
        assert!(
            validate_zu_address(addr, Network::Devnet).is_err(),
            "addr {addr:?} must be rejected"
        );
    }
    // A valid zu address is accepted.
    let zu = zu_address(3);
    assert!(validate_zu_address(&zu, Network::Devnet).is_ok());

    let mut coord = make_coord();
    let now = now_unix();

    // Registration with every transparent variant → 400 E-0401.
    for (i, addr) in [
        tu_address(),
        "tu1xyz".to_string(),
        "tut1xyz".to_string(),
        "tud1xyz".to_string(),
        "tur1xyz".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        let dev = EdDev::new(60 + i as u8);
        let body = dev.register_body("dev-tu", &addr, 1, now);
        let resp = handle_api_request(&mut coord, "POST", "/v1/pool/register", &body, now);
        assert_eq!(resp.status, 400, "addr {addr}");
        assert_eq!(err_code(&resp), "E-0401", "addr {addr}");
    }

    // Registered zu device: payout request naming a transparent address → E-0401.
    let dev = EdDev::new(70);
    let body = dev.register_body("dev-zu", &zu, 1, now);
    assert_eq!(
        handle_api_request(&mut coord, "POST", "/v1/pool/register", &body, now).status,
        200
    );
    let payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("payout_address".into(), JsonValue::Str(tu_address())),
        ("amount_lem".into(), JsonValue::Int(50_000_000)),
    ]);
    let body = dev.signed_body("/v1/pool/payout", payload, 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body, now);
    assert_eq!(resp.status, 400);
    assert_eq!(err_code(&resp), "E-0401");
    // Payout to a different (attacker) zu address is also rejected (must equal registered).
    let attacker_zu = zu_address(200);
    let payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("payout_address".into(), JsonValue::Str(attacker_zu)),
        ("amount_lem".into(), JsonValue::Int(50_000_000)),
    ]);
    let body = dev.signed_body("/v1/pool/payout", payload, 3, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body, now);
    assert_eq!(resp.status, 400);
    assert!(err_code(&resp).starts_with("E-08"));

    // Lease request with tu address → E-0401.
    let lease_payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("worker_pool_id".into(), JsonValue::Str("pool-eu-1".into())),
        ("requested_hps".into(), JsonValue::Int(100)),
        ("duration_epochs".into(), JsonValue::Int(1)),
        ("payout_address".into(), JsonValue::Str(tu_address())),
        ("ack_pool_fee_bps".into(), JsonValue::Int(200)),
    ]);
    let body = dev.signed_body("/v1/pool/lease", lease_payload, 4, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now);
    assert_eq!(err_code(&resp), "E-0401");

    // Address change to tu → E-0401; device stays with its original zu address.
    let chg_payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("change_payout_address".into())),
        ("new_payout_address".into(), JsonValue::Str(tu_address())),
    ]);
    let body = dev.signed_body("/v1/pool/lease", chg_payload, 5, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now);
    assert_eq!(err_code(&resp), "E-0401");
    assert_eq!(
        coord.devices.get(&dev.device_id).unwrap().payout_address,
        zu
    );
}
