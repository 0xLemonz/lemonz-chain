use ed25519_dalek::{Signer, SigningKey};
use lec_mobile_ffi::ffi::*;
use lec_mobile_ffi::manifest::{verify_ed25519, verify_manifest_json};
use lec_mobile_ffi::ohttp_ffi::{
    decode_config_list_hex, open_ohttp_response, seal_ohttp_request, validate_config_list_hex,
    BUCKET_16K, BUCKET_32K,
};
use lec_net::ohttp::{generate_key_bundle, OhttpGateway, OhttpHttpResponse};
use lec_primitives::address::Address;
use lec_primitives::constants::Network;

#[test]
fn ohttp_seal_open_roundtrip_real_hpke() {
    let bundle = generate_key_bundle(7).unwrap();
    let encoded_list = bundle.encoded_list.clone();
    let gateway = OhttpGateway::new(bundle).unwrap();
    let config_hex = hex::encode(&encoded_list);
    assert!(validate_config_list_hex(&config_hex).is_ok());
    assert_eq!(decode_config_list_hex(&config_hex).unwrap(), encoded_list);

    for bucket in [BUCKET_16K, BUCKET_32K] {
        let body = br#"{"worker_pool_id":"pool-eu-1","requested_hps":500000000000}"#;
        let sealed = seal_ohttp_request(
            &encoded_list,
            bucket,
            "POST",
            "pool.lemonz.example",
            "/v1/pool/lease",
            "application/json",
            body,
        )
        .unwrap();
        assert_eq!(sealed.len(), bucket);
        // The relay/gateway sees no plaintext request in the sealed bytes.
        let sealed_hex = hex::encode(&sealed);
        assert!(!sealed_hex.contains(&hex::encode("pool-eu-1")));

        // Gateway decapsulates with real HPKE, parses binary HTTP and answers.
        let mut observed_path = String::new();
        let mut observed_method = String::new();
        let mut observed_body = Vec::new();
        let mut observed_authority = String::new();
        let response = gateway
            .handle(&sealed, |req| {
                observed_path = req.path.clone();
                observed_method = req.method.clone();
                observed_body = req.body.clone();
                observed_authority = req
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                OhttpHttpResponse::json(200, br#"{"status":"active","lease_id":"ls_01"}"#.to_vec())
            })
            .unwrap();
        assert_eq!(response.len(), bucket);
        assert_eq!(observed_method, "POST");
        assert_eq!(observed_path, "/v1/pool/lease");
        assert_eq!(observed_body, body);
        assert_eq!(observed_authority, "pool.lemonz.example");

        // FFI opens the sealed response into plain HTTP/1.1 text.
        let plain = open_ohttp_response(&response).unwrap();
        let text = String::from_utf8(plain).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "got: {text:?}");
        assert!(text.contains("content-type: application/json"));
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("HTTP/1.1 200"));
        assert_eq!(resp_body, r#"{"status":"active","lease_id":"ls_01"}"#);
        // The single exchange slot is consumed.
        assert!(open_ohttp_response(&response).is_err());
    }
}

#[test]
fn ohttp_abort_clears_pending_exchange() {
    use lec_mobile_ffi::ohttp_ffi::abort_ohttp_request;
    let bundle = generate_key_bundle(11).unwrap();
    let sealed = seal_ohttp_request(
        &bundle.encoded_list,
        BUCKET_16K,
        "GET",
        "gw.example",
        "/v1/pool/health",
        "",
        b"",
    )
    .unwrap();
    assert_eq!(sealed.len(), BUCKET_16K);
    // AbortController equivalent clears the pending HPKE context (true once).
    assert!(abort_ohttp_request());
    assert!(!abort_ohttp_request());
    // Opening after abort is fail-closed (no pending exchange).
    assert!(open_ohttp_response(&vec![0u8; BUCKET_16K]).is_err());
    // C ABI abort returns 0 when nothing is pending.
    assert_eq!(lec_mobile_ffi_ohttp_abort(), 0);
    let _ = seal_ohttp_request(
        &bundle.encoded_list,
        BUCKET_16K,
        "GET",
        "gw.example",
        "/v1/pool/health",
        "",
        b"",
    )
    .unwrap();
    assert_eq!(lec_mobile_ffi_ohttp_abort(), 1);
    assert_eq!(lec_mobile_ffi_ohttp_abort(), 0);
}

#[test]
fn ohttp_fail_closed_cases() {
    let bundle = generate_key_bundle(9).unwrap();
    let list = bundle.encoded_list.clone();
    // Wrong bucket size.
    let e = seal_ohttp_request(&list, 1024, "GET", "a", "/x", "", b"").unwrap_err();
    assert_eq!(e.code, "E-0201");
    // Oversized payload for the 16K bucket.
    let big = vec![0x55u8; BUCKET_16K];
    let e = seal_ohttp_request(&list, BUCKET_16K, "POST", "a", "/x", "", &big).unwrap_err();
    assert_eq!(e.code, "E-0202");
    // Path must be absolute.
    let e = seal_ohttp_request(&list, BUCKET_16K, "GET", "a", "no-slash", "", b"").unwrap_err();
    assert_eq!(e.code, "E-0202");
    // Bad config list / hex.
    assert_eq!(decode_config_list_hex("zz").unwrap_err().code, "E-0510");
    assert_eq!(
        validate_config_list_hex(&"00".repeat(10)).unwrap_err().code,
        "E-0510"
    );
    assert_eq!(
        seal_ohttp_request(&[0u8; 4], BUCKET_16K, "GET", "a", "/x", "", b"")
            .unwrap_err()
            .code,
        "E-0510"
    );
    // Open without a pending exchange / tampered response.
    assert_eq!(
        open_ohttp_response(&vec![0u8; BUCKET_16K])
            .unwrap_err()
            .code,
        "E-0202"
    );

    let gateway = OhttpGateway::new(generate_key_bundle(11).unwrap()).unwrap();
    let list2 = gateway.encoded_config_list().to_vec();
    let sealed = seal_ohttp_request(&list2, BUCKET_16K, "GET", "a", "/v1/me", "", b"").unwrap();
    let mut resp = gateway
        .handle(&sealed, |_| OhttpHttpResponse::json(200, b"{}".to_vec()))
        .unwrap();
    // Tampering with the sealed response must fail decapsulation (fail-closed).
    resp[100] ^= 0xff;
    assert_eq!(open_ohttp_response(&resp).unwrap_err().code, "E-0202");
}

fn sample_manifest(signing_key: &SigningKey) -> String {
    let spki1 = "aa".repeat(32);
    let spki2 = "bb".repeat(32);
    let hpke_key = "cc".repeat(64);
    // Build the body first, compute the digest over the fields, then sign.
    let unsigned = format!(
        r#"{{"config_sequence":42,"valid_until":1800000000,"min_app_version":"1.0.0","network":"testnet","root_key_id":"lec-android-root-2026","tls_spki_pins":[{{"epoch":42,"spki_sha256":"{spki1}","not_before":1767225600,"not_after":1798761600}},{{"epoch":43,"spki_sha256":"{spki2}","not_before":1798761600,"not_after":1810000000}}],"ohttp_hpke_configs":[{{"config_id":7,"hpke_key_hex":"{hpke_key}","not_after":1800000000}},{{"config_id":8,"hpke_key_hex":"{hpke_key}","not_after":1810000000}}],"gateway_urls":["https://gw1.lemonz.example"],"relay_urls":["https://relay1.lemonz.example"],"signature":"{sig}"}}"#,
        sig = "00".repeat(64)
    );
    let parsed = lec_mobile_ffi::manifest::manifest_signing_digest(&unsigned).unwrap();
    let sig = signing_key.sign(&parsed.digest);
    unsigned.replace(&"00".repeat(64), &hex::encode(sig.to_bytes()))
}

#[test]
fn ed25519_manifest_verification_and_c_abi() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let manifest = sample_manifest(&sk);

    // Pure Rust verify: digest + strict Ed25519.
    let parsed = verify_manifest_json(&manifest, &pk).unwrap();
    assert_eq!(parsed.config_sequence, 42);
    assert_eq!(parsed.valid_until, 1_800_000_000);
    assert_eq!(parsed.tls_pin_count, 2);
    assert_eq!(parsed.ohttp_config_count, 2);

    // Raw verify_ed25519: good and bad message.
    let msg = b"hello manifest";
    let sig = sk.sign(msg);
    assert!(verify_ed25519(&pk, msg, &sig.to_bytes()).is_ok());
    assert!(verify_ed25519(&pk, b"other", &sig.to_bytes()).is_err());

    // Wrong root key / tampered manifest → rejected.
    let other_pk = SigningKey::from_bytes(&[8u8; 32])
        .verifying_key()
        .to_bytes();
    assert!(verify_manifest_json(&manifest, &other_pk).is_err());
    let tampered = manifest.replace("\"config_sequence\":42", "\"config_sequence\":43");
    assert!(verify_manifest_json(&tampered, &pk).is_err());
    let bad_sig = manifest.replace("\"signature\":\"", "\"signature\":\"ff");
    assert!(verify_manifest_json(&bad_sig, &pk).is_err());

    // C-ABI: version + verify_manifest + verify_ed25519.
    assert_eq!(lec_mobile_ffi_version(), 0x0001_0000);
    unsafe {
        let rc = lec_mobile_ffi_verify_manifest(manifest.as_ptr(), manifest.len(), pk.as_ptr());
        assert_eq!(rc, 0);
        let rc_bad = lec_mobile_ffi_verify_manifest(tampered.as_ptr(), tampered.len(), pk.as_ptr());
        assert_eq!(rc_bad, -1);
        let rc_ed = lec_mobile_ffi_verify_ed25519(
            pk.as_ptr(),
            msg.as_ptr(),
            msg.len(),
            sig.to_bytes().as_ptr(),
        );
        assert_eq!(rc_ed, 0);
        // Null pointer fails closed.
        assert_eq!(
            lec_mobile_ffi_verify_ed25519(
                std::ptr::null(),
                msg.as_ptr(),
                msg.len(),
                sig.to_bytes().as_ptr()
            ),
            -1
        );
    }
}

#[test]
fn c_abi_ohttp_and_zu_address_validation() {
    let bundle = generate_key_bundle(3).unwrap();
    let config_hex = hex::encode(&bundle.encoded_list);
    let gateway = OhttpGateway::new(bundle).unwrap();
    let method = "GET";
    let authority = "gw.lemonz.example";
    let path = "/v1/pool/health";
    let ct = "";
    let payload: &[u8] = b"";

    let mut out_len = 0usize;
    let sealed_ptr = unsafe {
        lec_mobile_ffi_ohttp_seal(
            config_hex.as_ptr(),
            config_hex.len(),
            BUCKET_16K as u32,
            method.as_ptr(),
            method.len(),
            authority.as_ptr(),
            authority.len(),
            path.as_ptr(),
            path.len(),
            ct.as_ptr(),
            0,
            payload.as_ptr(),
            0,
            &mut out_len,
        )
    };
    assert!(!sealed_ptr.is_null());
    assert_eq!(out_len, BUCKET_16K);
    let sealed = unsafe { std::slice::from_raw_parts(sealed_ptr, out_len).to_vec() };
    unsafe { lec_mobile_ffi_free(sealed_ptr, out_len) };

    let resp = gateway
        .handle(&sealed, |req| {
            assert_eq!(req.path, "/v1/pool/health");
            OhttpHttpResponse::json(200, br#"{"ok":true}"#.to_vec())
        })
        .unwrap();
    let mut plain_len = 0usize;
    let plain_ptr = unsafe { lec_mobile_ffi_ohttp_open(resp.as_ptr(), resp.len(), &mut plain_len) };
    assert!(!plain_ptr.is_null());
    let plain = unsafe { std::slice::from_raw_parts(plain_ptr, plain_len).to_vec() };
    unsafe { lec_mobile_ffi_free(plain_ptr, plain_len) };
    let text = String::from_utf8(plain).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.ends_with(r#"{"ok":true}"#));

    // `zu` validation via C-ABI (valid unified address vs transparent vs wrong network).
    let keys = lec_crypto::keys::derive_account_keys(&[0x42u8; 32]).unwrap();
    let zu = keys
        .unified_address(Network::Mainnet, 0)
        .unwrap()
        .encode(Network::Mainnet)
        .unwrap();
    let tu = keys
        .transparent_address(Network::Mainnet)
        .encode(Network::Mainnet)
        .unwrap();
    assert_eq!(
        unsafe { lec_mobile_ffi_validate_zu_address(zu.as_ptr(), zu.len(), 0x4C) },
        0
    );
    assert_eq!(
        unsafe { lec_mobile_ffi_validate_zu_address(zu.as_ptr(), zu.len(), 0x54) },
        -1
    );
    assert_eq!(
        unsafe { lec_mobile_ffi_validate_zu_address(tu.as_ptr(), tu.len(), 0x4C) },
        -1
    );
    // And `Address::parse` agrees the zu string is canonical.
    assert!(Address::parse(&zu, Network::Mainnet).unwrap().is_unified());

    // ABI version check.
    assert_eq!(lec_mobile_ffi_version(), FFI_ABI_VERSION);
}

#[test]
fn no_pow_or_miner_dependency_symbols() {
    // This crate must stay control-plane only: no PoW/hash/miner crates linked.
    let manifest = include_str!("../Cargo.toml");
    for forbidden in [
        "lec-pow",
        "lec-equihash",
        "lec-miner",
        "lec-circuits",
        "halo2",
        "oddyssey",
        "equihash",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "lec-mobile-ffi must not depend on {forbidden}"
        );
    }
    // Source must not reference PoW symbols (ignoring the doc comment that states the
    // prohibition itself): no `use lec_pow::`, no `equihash` identifier in code.
    for src in [
        include_str!("../src/ffi.rs"),
        include_str!("../src/ohttp_ffi.rs"),
        include_str!("../src/manifest.rs"),
        include_str!("../src/jni_bridge.rs"),
    ] {
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();
        assert!(!code.contains("equihash"));
        assert!(!code.contains("lec_pow"));
    }
}
