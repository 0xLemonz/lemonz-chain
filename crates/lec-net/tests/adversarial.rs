//! Phase F adversarial / fuzz tests for `lec-net`:
//! oversized OHTTP frames (> single-frame bucket), malformed bucket frames, OHTTP
//! gateway/client decapsulation errors, header stripping, and Dandelion++ stempool
//! isolation / embargo / misbehavior / eviction invariants.

use lec_net::dandelion::{
    embargo_deadline_for, is_fluff_roll, DandelionConfig, DandelionState, OriginRoute,
    RelayDecision,
};
use lec_net::frame::{decode_single_wire_frame, is_bucket_size, BucketFrame, BUCKET_HEADER_BYTES};
use lec_net::ohttp::{
    generate_key_bundle, open_http_response, seal_http_request, OhttpGateway, OhttpHttpResponse,
};
use lec_net::wire::{kinds, Channel, Wtxid64};
use lec_net::NetError;
use libp2p::identity::Keypair;
use libp2p::PeerId;
use std::sync::{Arc, Mutex};

fn peers(n: usize) -> Vec<PeerId> {
    (0..n)
        .map(|_| Keypair::generate_ed25519().public().to_peer_id())
        .collect()
}

#[test]
fn ohttp_oversized_and_malformed_frame_fuzz() {
    let bundle = generate_key_bundle(9).unwrap();
    let pinned = bundle.encoded_list.clone();
    let gw = OhttpGateway::new(bundle).unwrap();

    // Baseline valid 16,384 B request/response roundtrip.
    let ex = seal_http_request(&pinned, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
    assert_eq!(ex.enc_request.len(), 16_384);
    let resp = gw
        .handle(&ex.enc_request, |req| {
            assert_eq!(req.bucket, 16_384);
            assert_eq!(req.path, "/v1/tip");
            OhttpHttpResponse::json(200, b"{\"ok\":true}".to_vec())
        })
        .unwrap();
    assert_eq!(resp.len(), 16_384);
    let opened = open_http_response(ex, &resp).unwrap();
    assert_eq!(opened.status, 200);

    // Oversized / undersized raw requests to the gateway are rejected with E-0201.
    for bad in [0usize, 1, 16_383, 16_385, 32_767, 32_769, 65_536] {
        let e = gw
            .handle(&vec![0u8; bad], |_| OhttpHttpResponse::json(200, vec![]))
            .unwrap_err();
        assert_eq!(e.code(), "E-0201", "bad len {bad}");
        assert!(matches!(e, NetError::InvalidFrameSize { got } if got == bad));
    }

    // Body-size sweep across and beyond both buckets: every seal either produces exactly
    // `bucket` bytes and roundtrips through the gateway, or fails with E-0201 (never split).
    for bucket in [16_384usize, 32_768] {
        let mut ok_count = 0usize;
        for body_len in [
            0usize, 1, 100, 1_000, 8_000, 15_000, 16_000, 16_200, 16_300, 16_384, 24_000, 32_000,
            32_600, 32_768, 40_000, 100_000,
        ] {
            let body = vec![0x41u8; body_len];
            match seal_http_request(&pinned, bucket, "POST", "/v1/submit", &[], &body) {
                Ok(ex) => {
                    ok_count += 1;
                    assert_eq!(ex.enc_request.len(), bucket);
                    let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
                    let cap2 = captured.clone();
                    let resp = gw
                        .handle(&ex.enc_request, move |req| {
                            *cap2.lock().unwrap() = req.body;
                            OhttpHttpResponse::json(200, b"{}".to_vec())
                        })
                        .unwrap();
                    assert_eq!(resp.len(), bucket);
                    assert_eq!(*captured.lock().unwrap(), body);
                    let opened = open_http_response(ex, &resp).unwrap();
                    assert_eq!(opened.status, 200);
                }
                Err(e) => assert_eq!(
                    e.code(),
                    "E-0201",
                    "bucket={bucket} body_len={body_len}: {e:?}"
                ),
            }
        }
        assert!(ok_count > 0, "some bodies must fit bucket {bucket}");
    }
    // Explicitly oversized payload for the small bucket is rejected (no fragmentation).
    assert_eq!(
        seal_http_request(&pinned, 16_384, "POST", "/ohttp", &[], &vec![1u8; 16_300])
            .unwrap_err()
            .code(),
        "E-0201"
    );
    // Invalid bucket sizes are rejected.
    for bad_bucket in [0usize, 8_192, 16_383, 16_385, 32_767, 32_769] {
        let e = seal_http_request(&pinned, bad_bucket, "GET", "/v1/tip", &[], b"").unwrap_err();
        assert_eq!(e.code(), "E-0201", "bad bucket {bad_bucket}");
    }

    // Tampered encrypted request → gateway decapsulation error (never panic).
    let ex = seal_http_request(&pinned, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
    let mut bad_req = ex.enc_request.clone();
    bad_req[100] ^= 0x01;
    assert!(gw
        .handle(&bad_req, |_| OhttpHttpResponse::json(200, vec![]))
        .is_err());
    // Truncated / extended encrypted request → E-0201.
    assert_eq!(
        gw.handle(&ex.enc_request[..16_383], |_| OhttpHttpResponse::json(
            200,
            vec![]
        ))
        .unwrap_err()
        .code(),
        "E-0201"
    );
    let mut extended = ex.enc_request.clone();
    extended.push(0);
    assert_eq!(
        gw.handle(&extended, |_| OhttpHttpResponse::json(200, vec![]))
            .unwrap_err()
            .code(),
        "E-0201"
    );

    // Tampered encrypted response → client open fails (no panic); wrong bucket rejected.
    let resp = gw
        .handle(&ex.enc_request, |_| {
            OhttpHttpResponse::json(200, b"{}".to_vec())
        })
        .unwrap();
    for cut in [0usize, 16_383, 32_768] {
        let ex2 = seal_http_request(&pinned, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
        let bad = vec![0u8; cut];
        assert!(open_http_response(ex2, &bad).is_err());
    }
    let mut bad_resp = resp.clone();
    bad_resp[100] ^= 0x01;
    let ex2 = seal_http_request(&pinned, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
    assert!(open_http_response(ex2, &bad_resp).is_err());

    // Forbidden response headers are stripped; Cache-Control: no-store is enforced.
    let ex = seal_http_request(&pinned, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
    let resp = gw
        .handle(&ex.enc_request, |_| OhttpHttpResponse {
            status: 200,
            headers: vec![
                ("Set-Cookie".into(), "session=1".into()),
                ("X-Forwarded-For".into(), "1.2.3.4".into()),
                ("Forwarded".into(), "for=1.2.3.4".into()),
                ("X-Ok".into(), "1".into()),
            ],
            body: b"{}".to_vec(),
        })
        .unwrap();
    let opened = open_http_response(ex, &resp).unwrap();
    assert!(opened.status == 200);
    assert!(!opened.headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("set-cookie")
            || k.eq_ignore_ascii_case("x-forwarded-for")
            || k.eq_ignore_ascii_case("forwarded")
    }));
    assert!(opened
        .headers
        .iter()
        .any(|(k, v)| k == "cache-control" && v == "no-store"));
    assert!(opened.headers.iter().any(|(k, v)| k == "x-ok" && v == "1"));

    // Oversized gateway response → padded 413 in the same bucket (single frame).
    let ex = seal_http_request(&pinned, 16_384, "GET", "/v1/big", &[], b"").unwrap();
    let resp = gw
        .handle(&ex.enc_request, |_| {
            OhttpHttpResponse::json(200, vec![0x42; 17_500])
        })
        .unwrap();
    assert_eq!(resp.len(), 16_384);
    let opened = open_http_response(ex, &resp).unwrap();
    assert_eq!(opened.status, 413);
    assert!(String::from_utf8_lossy(&opened.body).contains("E-0201"));

    // ---- Bucket frame layer: wrong magic, non-zero padding, oversize, concatenation ----
    let frame = BucketFrame::new(Channel::Tx, kinds::TX_PUSH, b"hello".to_vec(), 16_384).unwrap();
    let enc = frame.encode().unwrap();
    assert!(is_bucket_size(enc.len()));
    let mut bad_magic = enc.clone();
    bad_magic[0] ^= 0x01;
    assert!(BucketFrame::decode(&bad_magic).is_err());
    let mut bad_pad = enc.clone();
    *bad_pad.last_mut().unwrap() = 1;
    assert_eq!(BucketFrame::decode(&bad_pad).unwrap_err().code(), "E-0201");
    for bad_len in [0usize, 1, 8_192, 16_383, 16_385, 32_767, 32_769, 65_536] {
        assert_eq!(
            BucketFrame::decode(&vec![0u8; bad_len]).unwrap_err().code(),
            "E-0201"
        );
    }
    // Payload exceeding a 32,768 bucket (even by one byte) is rejected.
    let e = BucketFrame::new(
        Channel::Tx,
        kinds::TX_PUSH,
        vec![0u8; 32_768 - BUCKET_HEADER_BYTES + 1],
        32_768,
    )
    .unwrap_err();
    assert_eq!(e.code(), "E-0201");
    assert!(matches!(e, NetError::PayloadTooLarge { .. }));
    // Two concatenated single-frame buckets are rejected by the single-frame decoder.
    let mut two = enc.clone();
    two.extend_from_slice(&enc);
    assert_eq!(
        decode_single_wire_frame(Channel::Tx, &two)
            .unwrap_err()
            .code(),
        "E-0201"
    );
}

#[test]
fn stempool_isolation_and_dandelion_adversarial() {
    let peers = peers(8);
    let cfg = DandelionConfig::default();
    let mut st = DandelionState::new(cfg.clone());
    assert!(st.rotate_epoch(1_000_000, &peers));
    assert_eq!(st.stem_peers().len(), 2);
    // Same epoch rotation is a no-op.
    assert!(!st.rotate_epoch(1_000_001, &peers));

    let k1 = Wtxid64::from_txid_wtxid([1; 32], [2; 32]);
    let k2 = Wtxid64::from_txid_wtxid([3; 32], [4; 32]);
    let k3 = Wtxid64::from_txid_wtxid([5; 32], [6; 32]);
    let k4 = Wtxid64::from_txid_wtxid([7; 32], [8; 32]);

    // Fluff roll (roll = 0) → OriginRoute::Fluff, nothing enters the stempool.
    match st.classify_origin(k1, b"tx1".to_vec(), 1_000_000, 0) {
        OriginRoute::Fluff => {}
        other => panic!("expected Fluff, got {other:?}"),
    }
    assert!(!st.stempool_contains(&k1));
    assert_eq!(st.stempool_len(), 0);

    // Stem roll (roll = u64::MAX) → exactly one stem peer, stored in the private stempool.
    let (peer, deadline) = match st.classify_origin(k1, b"tx1".to_vec(), 1_000_000, u64::MAX) {
        OriginRoute::Stem {
            peer,
            embargo_deadline,
        } => {
            assert!(st.stem_peers().contains(&peer));
            (peer, embargo_deadline)
        }
        other => panic!("expected Stem, got {other:?}"),
    };
    let _ = peer;
    assert!(st.stempool_contains(&k1));
    assert_eq!(st.stempool_len(), 1);
    assert!((1_000_000 + 30..1_000_000 + 45).contains(&deadline));

    // Before the embargo deadline: tick returns nothing and the entry stays private.
    assert!(st.tick(deadline - 1).is_empty());
    assert!(st.stempool_contains(&k1));
    // Duplicate inbound stem is dropped and does not duplicate the stempool entry.
    let d = st.on_receive_stem(
        k1,
        b"tx1".to_vec(),
        st.epoch(),
        0,
        peers[7],
        1_000_000,
        u64::MAX,
    );
    assert_eq!(d, RelayDecision::Duplicate);
    assert_eq!(st.stempool_len(), 1);
    // At the deadline the entry is fluffed exactly once and removed.
    let due = st.tick(deadline);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].key, k1);
    assert_eq!(due[0].tx_bytes, b"tx1");
    assert!(!st.stempool_contains(&k1));
    assert!(st.tick(deadline + 100).is_empty());

    // Inbound stem relays to a peer different from the sender and increments hop_count.
    let from = st.stem_peers()[0];
    let d = st.on_receive_stem(
        k2,
        b"tx2".to_vec(),
        st.epoch(),
        0,
        from,
        2_000_000,
        u64::MAX,
    );
    match d {
        RelayDecision::Relay { peer, entry } => {
            assert_ne!(peer, from);
            assert_eq!(entry.hop_count, 1);
            assert_eq!(entry.key, k2);
        }
        other => panic!("expected Relay, got {other:?}"),
    }
    assert!(st.stempool_contains(&k2));

    // Hop limit reached → Fluff immediately; nothing inserted into the stempool.
    let d = st.on_receive_stem(
        k3,
        b"tx3".to_vec(),
        st.epoch(),
        st.config().max_hops,
        from,
        2_000_000,
        u64::MAX,
    );
    assert!(matches!(d, RelayDecision::Fluff { .. }));
    assert!(!st.stempool_contains(&k3));

    // Fluff roll at a hop → Fluff immediately; nothing inserted.
    let d = st.on_receive_stem(k4, b"tx4".to_vec(), st.epoch(), 0, from, 2_000_000, 0);
    assert!(matches!(d, RelayDecision::Fluff { .. }));
    assert!(!st.stempool_contains(&k4));

    // Misbehavior: 19 points stays active; +1 crosses the threshold and excludes the peer.
    let bad = st.stem_peers()[0];
    assert!(!st.record_misbehavior(bad, 19));
    assert!(!st.is_stem_excluded(&bad));
    assert_eq!(st.misbehavior_score(&bad), 19);
    assert!(st.record_misbehavior(bad, 1));
    assert!(st.is_stem_excluded(&bad));
    assert!(!st.stem_peers().contains(&bad));
    // Epoch rotation never re-selects an excluded peer.
    assert!(st.rotate_epoch(1_000_000 + 600, &peers));
    assert!(!st.stem_peers().contains(&bad));
    assert_eq!(st.stem_peers().len(), 2);
    assert!(!st.rotate_epoch(1_000_000 + 601, &peers));

    // If every candidate is excluded, origin transactions fluff rather than stall.
    for p in &peers {
        st.record_misbehavior(*p, 100);
    }
    let k5 = Wtxid64::from_txid_wtxid([9; 32], [10; 32]);
    assert!(matches!(
        st.classify_origin(k5, vec![1, 2, 3], 1_000_600, u64::MAX),
        OriginRoute::Fluff
    ));
    assert!(!st.stempool_contains(&k5));

    // Stempool capacity eviction: tiny max keeps only the newest entries by received_at.
    let mut small = DandelionState::new(DandelionConfig {
        stempool_max: 2,
        ..DandelionConfig::default()
    });
    small.rotate_epoch(1_000_000, &peers);
    let keys: Vec<Wtxid64> = (0..5u8)
        .map(|i| Wtxid64::from_txid_wtxid([i; 32], [9; 32]))
        .collect();
    for (i, k) in keys.iter().enumerate() {
        let r = small.classify_origin(*k, vec![i as u8], 1_000_000 + i as u64, u64::MAX);
        assert!(matches!(r, OriginRoute::Stem { .. }));
    }
    assert_eq!(small.stempool_len(), 2);
    assert!(small.stempool_contains(&keys[4]));
    assert!(small.stempool_contains(&keys[3]));
    assert!(!small.stempool_contains(&keys[0]));
    // Explicit confirmed removal only happens once.
    assert!(small.remove_confirmed(&keys[4]).is_some());
    assert!(small.remove_confirmed(&keys[4]).is_none());

    // Embargo jitter deterministic and bounded to [30, 45) seconds for random keys.
    for i in 0..64u8 {
        let k = Wtxid64::from_txid_wtxid([i; 32], [i.wrapping_mul(3); 32]);
        let dl = embargo_deadline_for(&cfg, &k, 1_000);
        assert!((1_030..1_045).contains(&dl), "deadline {dl}");
        assert_eq!(dl, embargo_deadline_for(&cfg, &k, 1_000));
    }

    // Fluff-roll boundary: 10% band; roll 0 fluffs, roll u64::MAX stems.
    assert!(is_fluff_roll(&cfg, 0));
    assert!(!is_fluff_roll(&cfg, u64::MAX));
    let boundary = u64::MAX / 10;
    assert!(is_fluff_roll(&cfg, boundary));
    assert!(!is_fluff_roll(&cfg, boundary + 10));
}
