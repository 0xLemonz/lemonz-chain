use lec_net::addrman::{AddrMan, Direction, NetGroup};
use lec_net::dandelion::{
    embargo_deadline_for, is_fluff_roll, DandelionConfig, DandelionState, OriginRoute,
    RelayDecision,
};
use lec_net::frame::{
    bucket_for_actions, decode_single_wire_frame, is_bucket_size, BucketFrame, PlainFrame,
    WireFrame, BUCKET_HEADER_BYTES,
};
use lec_net::ohttp::{
    derive_key_bundle, generate_key_bundle, open_http_response, seal_http_request, OhttpGateway,
    OhttpHttpResponse,
};
use lec_net::p2p::{P2PConfig, P2PNode, RequestHandler};
use lec_net::transport::{FailClosedTransport, TransportConfig, TransportMode, TransportRequest};
use lec_net::wire::{
    decode_ack, decode_inv, decode_tx_push, encode_ack, encode_inv, encode_tx_push, kinds, Channel,
    TxDedup, WireMessage, Wtxid64,
};
use lec_net::NetError;
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn peer(seed: u8) -> PeerId {
    // A fixed set of real generated identities selected by seed: stable within a test
    // thread and distinct across seeds.
    PEERS.with(|p| p[seed as usize % p.len()].1)
}

thread_local! {
    static PEERS: Vec<(u8, PeerId)> = (0u8..64).map(|i| {
        let mut rng = Vec::new();
        for j in 0..4 { rng.push(i.wrapping_mul(37).wrapping_add(j)); }
        // Keypair::generate_ed25519 uses OS randomness; still yields 64 distinct peers.
        (i, Keypair::generate_ed25519().public().to_peer_id())
    }).collect();
}

#[test]
fn strict_single_frame_bucket_sizes() {
    assert!(is_bucket_size(16_384));
    assert!(is_bucket_size(32_768));
    for bad in [0usize, 1, 8192, 16_383, 16_385, 32_769, 65_536] {
        assert!(!is_bucket_size(bad));
        let e = BucketFrame::decode(&vec![0u8; bad]).unwrap_err();
        assert_eq!(e.code(), "E-0201", "size {bad}");
        assert!(matches!(e, NetError::InvalidFrameSize { got } if got == bad));
    }

    let frame = BucketFrame::new(Channel::Tx, kinds::TX_PUSH, b"hello".to_vec(), 16_384).unwrap();
    let enc = frame.encode().unwrap();
    assert_eq!(enc.len(), 16_384);
    let dec = BucketFrame::decode(&enc).unwrap();
    assert_eq!(dec, frame);

    let big = BucketFrame::new(Channel::Tx, kinds::TX_PUSH, vec![7u8; 20_000], 32_768).unwrap();
    assert_eq!(big.encode().unwrap().len(), 32_768);
    assert_eq!(bucket_for_actions(2).unwrap(), 16_384);
    assert_eq!(bucket_for_actions(8).unwrap(), 32_768);

    // Non-zero padding rejected.
    let mut bad_pad = enc.clone();
    *bad_pad.last_mut().unwrap() = 1;
    let e = BucketFrame::decode(&bad_pad).unwrap_err();
    assert_eq!(e.code(), "E-0201");

    // Payload that needs splitting (>32,768) is rejected: no multi-frame.
    let e = BucketFrame::new(
        Channel::Tx,
        kinds::TX_PUSH,
        vec![0u8; 32_768 - BUCKET_HEADER_BYTES + 1],
        32_768,
    )
    .unwrap_err();
    assert_eq!(e.code(), "E-0201");
    assert!(matches!(e, NetError::PayloadTooLarge { .. }));

    // Two concatenated frames are rejected by the single-frame decoder.
    let mut two = enc.clone();
    two.extend_from_slice(&enc);
    assert_eq!(
        decode_single_wire_frame(Channel::Tx, &two)
            .unwrap_err()
            .code(),
        "E-0201"
    );

    // 8,192 legacy bucket is no longer legal (Round 3 lock: 16,384 / 32,768 only).
    assert_eq!(
        BucketFrame::new(Channel::Tx, kinds::TX_PUSH, b"x".to_vec(), 8_192)
            .unwrap_err()
            .code(),
        "E-0201"
    );

    // Plain frames are forbidden on tx-sensitive channels.
    assert_eq!(
        PlainFrame::new(Channel::Tx, kinds::TX_PUSH, b"x".to_vec())
            .unwrap_err()
            .code(),
        "E-0702"
    );
    // Wrong kind on a channel is a protocol violation.
    let bad_kind = WireFrame::new(Channel::Block, kinds::TX_PUSH, vec![], None).unwrap_err();
    assert_eq!(bad_kind.code(), "E-0702");

    // General channel roundtrip.
    let pf = PlainFrame::new(Channel::Block, kinds::BLOCK_DATA, vec![9u8; 1024]).unwrap();
    let enc_plain = pf.encode().unwrap();
    assert_eq!(
        PlainFrame::decode_on(Channel::Block, &enc_plain).unwrap(),
        pf
    );
    assert_eq!(
        PlainFrame::decode_on(Channel::Finality, &enc_plain)
            .unwrap_err()
            .code(),
        "E-0702"
    );
}

#[test]
fn wtxid_64_dedup_and_inv_getdata() {
    let txid = [0x11u8; 32];
    let key = Wtxid64::from_tx_bytes(txid, b"tx-bytes");
    assert_eq!(key.0.len(), 64);
    assert_eq!(key.txid(), txid);
    let hex = key.to_hex();
    assert_eq!(hex.len(), 128);
    assert_eq!(Wtxid64::from_hex(&hex).unwrap(), key);

    let mut dedup = TxDedup::new(100);
    let key2 = Wtxid64::from_txid_wtxid([0x22; 32], [0x33; 32]);
    let inv = encode_inv(&[key, key2]).unwrap();
    let decoded = decode_inv(&inv).unwrap();
    assert_eq!(decoded, vec![key, key2]);
    assert!(dedup.insert(key));
    assert!(!dedup.insert(key));
    assert_eq!(dedup.missing(&[key, key2]), vec![key2]);
    assert!(dedup.insert(key2));
    assert!(dedup.missing(&[key, key2]).is_empty());

    let push = encode_tx_push(key, &[1u8; 100]).unwrap();
    let (k, body) = decode_tx_push(&push).unwrap();
    assert_eq!(k, key);
    assert_eq!(body, vec![1u8; 100]);
    assert!(decode_tx_push(&push[..push.len() - 1]).is_err());
    assert_eq!(decode_ack(&encode_ack(7)).unwrap(), 7);
}

#[test]
fn dandelion_state_machine_epoch_fluff_embargo_and_desync() {
    let cfg = DandelionConfig::default();
    assert_eq!(cfg.epoch_seconds, 600);
    assert_eq!(cfg.stem_peer_k, 2);
    let p1 = peer(1);
    let p2 = peer(2);
    let p3 = peer(3);
    let p4 = peer(4);
    let candidates = vec![p1, p2, p3, p4];

    let mut d = DandelionState::new(cfg.clone());
    assert!(d.rotate_epoch(0, &candidates));
    assert_eq!(d.stem_peers().len(), 2);
    assert!(!d.rotate_epoch(599, &candidates));
    assert!(d.rotate_epoch(600, &candidates));
    assert_eq!(d.epoch(), 1);
    let epoch1_peers = d.stem_peers().to_vec();
    assert_eq!(epoch1_peers.len(), 2);
    assert_ne!(epoch1_peers[0], epoch1_peers[1]);

    // Probability boundaries: 10% fluff, 90% stem.
    assert!(is_fluff_roll(&cfg, 0));
    assert!(is_fluff_roll(&cfg, u64::MAX / 10 - 1));
    assert!(!is_fluff_roll(&cfg, u64::MAX / 10 + 1));
    assert!(!is_fluff_roll(&cfg, u64::MAX));

    let key = Wtxid64::from_txid_wtxid([0xAA; 32], [0xBB; 32]);
    let now = 1_000_000u64;
    // Origin fluff (roll=0).
    assert_eq!(
        d.classify_origin(key, b"tx".to_vec(), now, 0),
        OriginRoute::Fluff
    );
    assert_eq!(d.stempool_len(), 0);
    // Origin stem (roll=u64::MAX): exactly one of the k=2 peers, non-parallel.
    let route = d.classify_origin(key, b"tx".to_vec(), now, u64::MAX);
    let OriginRoute::Stem {
        peer: chosen,
        embargo_deadline,
    } = route
    else {
        panic!("expected stem route");
    };
    assert!(epoch1_peers.contains(&chosen));
    assert!(embargo_deadline >= now + 30 && embargo_deadline < now + 45);
    assert_eq!(embargo_deadline, embargo_deadline_for(&cfg, &key, now));
    assert_eq!(d.stempool_len(), 1);
    assert!(d.stempool_contains(&key));

    // Embargo: nothing before deadline, fluff exactly at deadline.
    assert!(d.tick(embargo_deadline - 1).is_empty());
    assert_eq!(d.stempool_len(), 1);
    let flushed = d.tick(embargo_deadline);
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].key, key);
    assert!(flushed[0].embargo_deadline - flushed[0].received_at >= 30);
    assert!(flushed[0].embargo_deadline - flushed[0].received_at < 45);
    assert_eq!(d.stempool_len(), 0);

    // Relay: 10% fluff at each hop; otherwise one next peer != inbound.
    let key2 = Wtxid64::from_txid_wtxid([0xCC; 32], [0xDD; 32]);
    let dec = d.on_receive_stem(key2, b"tx2".to_vec(), 1, 1, p1, now, 0);
    assert!(matches!(dec, RelayDecision::Fluff { .. }));
    assert_eq!(d.stempool_len(), 0);
    let dec = d.on_receive_stem(key2, b"tx2".to_vec(), 1, 1, p1, now, u64::MAX);
    match dec {
        RelayDecision::Relay { peer: next, entry } => {
            assert_ne!(next, p1);
            assert!(epoch1_peers.contains(&next));
            assert_eq!(entry.hop_count, 2);
            assert!(entry.embargo_deadline >= now + 30 && entry.embargo_deadline < now + 45);
        }
        other => panic!("expected relay, got {other:?}"),
    }
    // Duplicate stem is dropped.
    let dup = d.on_receive_stem(key2, b"tx2".to_vec(), 1, 1, p1, now + 1, u64::MAX);
    assert_eq!(dup, RelayDecision::Duplicate);

    // Misbehavior >= 20 excludes stem peer (desync).
    let target = epoch1_peers[0];
    assert!(!d.record_misbehavior(target, 19));
    assert!(!d.is_stem_excluded(&target));
    assert!(d.record_misbehavior(target, 1));
    assert!(d.is_stem_excluded(&target));
    assert!(!d.stem_peers().contains(&target));
}

#[test]
fn addrman_buckets_slots_ip_asn_and_private_bans() {
    let mut a = AddrMan::new(20_000);
    // 8 clearnet outbound across distinct /16 groups.
    for i in 0u8..8 {
        let p = peer(i);
        let addr: Multiaddr = format!("/ip4/{}.{}.0.1/tcp/17100", 10 + i, i)
            .parse()
            .unwrap();
        a.add_peer(p, addr, 0, Direction::Outbound, 100).unwrap();
    }
    assert_eq!(a.outbound_clearnet_count(), 8);
    // 9th clearnet outbound rejected (8 out slots).
    let p9 = peer(20);
    let addr9: Multiaddr = "/ip4/99.9.0.1/tcp/17100".parse().unwrap();
    assert!(a.add_peer(p9, addr9, 0, Direction::Outbound, 100).is_err());

    // 24 clearnet inbound slots.
    for i in 0u8..24 {
        let p = peer(30 + i);
        let addr: Multiaddr = format!("/ip4/{}.{}.0.2/tcp/17100", 100 + i, i)
            .parse()
            .unwrap();
        a.add_peer(p, addr, 0, Direction::Inbound, 100).unwrap();
    }
    assert_eq!(a.inbound_clearnet_count(), 24);
    let p25 = peer(60);
    let addr25: Multiaddr = "/ip4/200.1.0.2/tcp/17100".parse().unwrap();
    assert!(a.add_peer(p25, addr25, 0, Direction::Inbound, 100).is_err());

    // Onion/I2P has its own 4 outbound slots and no inbound.
    for i in 0u8..4 {
        let p = peer(40 + i);
        // Onion3 multiaddr requires a 35-byte base32 hash; use /onion/ legacy? Use TCP
        // /ip4 doesn't test onion; construct onion multiaddr from 35 bytes via parser
        // string of 56 chars.
        let host = "a".repeat(56);
        let addr: Multiaddr = format!("/onion3/{host}:17100").parse().unwrap();
        a.add_peer(p, addr, 0, Direction::Outbound, 100).unwrap();
    }
    assert_eq!(a.outbound_onion_count(), 4);
    let p_onion5 = peer(55);
    let host5 = "b".repeat(56);
    let addr_onion5: Multiaddr = format!("/onion3/{host5}:17100").parse().unwrap();
    assert!(a
        .add_peer(p_onion5, addr_onion5, 0, Direction::Outbound, 100)
        .is_err());

    // Duplicate IP rejected (max 1 peer per IP) even in a free group.
    let mut b = AddrMan::new(20_000);
    let bp1 = peer(5);
    let bp2 = peer(6);
    b.add_peer(
        bp1,
        "/ip4/55.1.2.3/tcp/17100".parse().unwrap(),
        0,
        Direction::Outbound,
        100,
    )
    .unwrap();
    assert!(b
        .add_peer(
            bp2,
            "/ip4/55.1.2.3/tcp/17101".parse().unwrap(),
            0,
            Direction::Outbound,
            100
        )
        .is_err());

    // ASN cap 4.
    let mut c = AddrMan::new(20_000);
    for i in 0u8..4 {
        let p = peer(10 + i);
        let addr: Multiaddr = format!("/ip4/{}.{}.0.1/tcp/17100", 60 + i, i)
            .parse()
            .unwrap();
        c.add_peer(p, addr, 42, Direction::Outbound, 100).unwrap();
    }
    let cp5 = peer(14);
    assert!(c
        .add_peer(
            cp5,
            "/ip4/70.1.0.1/tcp/17100".parse().unwrap(),
            42,
            Direction::Outbound,
            100
        )
        .is_err());

    // /16 vs /32 subnet grouping.
    let (g1, _) = lec_net::addrman::parse_group(&"/ip4/55.1.2.3/tcp/1".parse().unwrap());
    let (g2, _) = lec_net::addrman::parse_group(&"/ip4/55.1.9.9/tcp/2".parse().unwrap());
    let (g3, _) = lec_net::addrman::parse_group(&"/ip4/55.2.0.1/tcp/3".parse().unwrap());
    assert_eq!(g1, g2);
    assert_eq!(g1, NetGroup::Ipv4([55, 1]));
    assert_ne!(g1, g3);
    let (v1, _) = lec_net::addrman::parse_group(&"/ip6/2001:db8:1::1/tcp/1".parse().unwrap());
    let (v2, _) = lec_net::addrman::parse_group(&"/ip6/2001:db8:1::2/tcp/2".parse().unwrap());
    let (v3, _) = lec_net::addrman::parse_group(&"/ip6/2001:db9:1::1/tcp/3".parse().unwrap());
    assert_eq!(v1, v2);
    assert_ne!(v1, v3);

    // Temporary ban: private (Debug redacts identity), expires.
    let banned = bp1;
    b.ban(banned, 500);
    assert!(!b.is_allowed(&banned, 499));
    assert!(b.is_allowed(&banned, 500));
    b.ban(banned, 500);
    let dbg = format!("{b:?}");
    assert!(dbg.contains("banned: 1"));
    assert!(!dbg.contains(&banned.to_string()));

    // nKey changes per UTC day and is deterministic.
    let k1 = lec_net::addrman::nkey_for_day(1, &peer(1));
    let k2 = lec_net::addrman::nkey_for_day(2, &peer(1));
    assert_ne!(k1, k2);
    assert_eq!(k1, lec_net::addrman::nkey_for_day(1, &peer(1)));
}

fn spawn_gateway_server(
    bundle: lec_net::OhttpKeyBundle,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let gateway = OhttpGateway::new(bundle).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(8) {
            let Ok(mut s) = stream else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p;
                }
                match s.read(&mut tmp) {
                    Ok(0) | Err(_) => break usize::MAX,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            };
            if header_end == usize::MAX {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let clen = head
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let body_start = header_end + 4;
            while buf.len() < body_start + clen {
                match s.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let req_body = buf[body_start..buf.len().min(body_start + clen)].to_vec();
            seen2.lock().unwrap().push(req_body.clone());
            let resp = match gateway.handle(&req_body, |req| {
                let body = format!(
                    "{{\"ok\":true,\"path\":\"{}\",\"method\":\"{}\"}}",
                    req.path, req.method
                );
                OhttpHttpResponse::json(200, body.into_bytes())
            }) {
                Ok(r) => r,
                Err(e) => {
                    let _ = write_http(&mut s, 400, e.to_string().as_bytes(), false);
                    continue;
                }
            };
            let _ = write_http(&mut s, 200, &resp, true);
        }
    });
    (addr, seen)
}

fn write_http(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
    ohttp: bool,
) -> std::io::Result<()> {
    let ct = if ohttp {
        "message/ohttp-res"
    } else {
        "application/json"
    };
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[test]
fn ohttp_gateway_roundtrip_bucket_exact_and_stateless() {
    let bundle = generate_key_bundle(7).unwrap();
    let pinned = bundle.encoded_list.clone();
    let (addr, seen) = spawn_gateway_server(bundle);

    let body = b"{\"method\":\"gettip\"}".to_vec();
    let exchange = seal_http_request(&pinned, 16_384, "POST", "/ohttp", &[], &body).unwrap();
    assert_eq!(exchange.enc_request.len(), 16_384);
    assert!(is_bucket_size(exchange.enc_request.len()));

    // Send via real HttpRelay to the loopback OHTTP gateway endpoint.
    let transport = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some(format!("http://{addr}/ohttp")),
        pinned_ohttp_config: Some(pinned.clone()),
        ..Default::default()
    });
    let req = TransportRequest::post_json("/v1/tip", body.clone(), 16_384);
    let resp = transport.request(&req).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.mode, TransportMode::Ohttp);
    assert_eq!(transport.clearnet_attempts(), 0);
    assert_eq!(transport.relay_attempts(), 1);
    let text = String::from_utf8(resp.body).unwrap();
    assert!(text.contains("\"ok\":true"));
    assert!(text.contains("\"path\":\"/v1/tip\""));
    assert!(!text.to_ascii_lowercase().contains("set-cookie"));
    // Gateway received a bucket-exact encapsulated request.
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].len(), 16_384);

    // 32,768 bucket also works for request/response.
    let exchange32 = seal_http_request(&pinned, 32_768, "POST", "/ohttp", &[], &body).unwrap();
    assert_eq!(exchange32.enc_request.len(), 32_768);

    // Direct gateway unit: non-bucket request rejected E-0201; Set-Cookie stripped.
    let bundle2 = generate_key_bundle(8).unwrap();
    let gw = OhttpGateway::new(bundle2.clone()).unwrap();
    let bad = vec![0u8; 16_385];
    assert_eq!(
        gw.handle(&bad, |_| OhttpHttpResponse::json(200, vec![]))
            .unwrap_err()
            .code(),
        "E-0201"
    );
    let ex = seal_http_request(&bundle2.encoded_list, 16_384, "GET", "/v1/tip", &[], b"").unwrap();
    let sealed = gw
        .handle(&ex.enc_request, |_| {
            let mut r = OhttpHttpResponse::json(200, b"{}".to_vec());
            r.headers.push(("Set-Cookie".into(), "session=1".into()));
            r
        })
        .unwrap();
    assert_eq!(sealed.len(), 16_384);
    let opened = open_http_response(ex, &sealed).unwrap();
    assert_eq!(opened.status, 200);
    assert!(!opened
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")));
    assert!(opened
        .headers
        .iter()
        .any(|(k, v)| k == "cache-control" && v == "no-store"));

    // Wrong bucket rejected on client seal too.
    assert_eq!(
        seal_http_request(&pinned, 8_192, "GET", "/v1/tip", &[], b"")
            .unwrap_err()
            .code(),
        "E-0201"
    );
    // Payload too large for a single bucket rejected (never split).
    assert_eq!(
        seal_http_request(&pinned, 16_384, "POST", "/ohttp", &[], &vec![1u8; 16_300])
            .unwrap_err()
            .code(),
        "E-0201"
    );

    // Pinned config mismatch fails closed.
    let other = derive_key_bundle(7, b"unrelated-key-material").unwrap();
    let transport_bad = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some(format!("http://{addr}/ohttp")),
        pinned_ohttp_config: Some(other.encoded_list),
        ..Default::default()
    });
    let err = transport_bad.request(&req).unwrap_err();
    assert_eq!(err.code(), "E-0202");
    assert_eq!(transport_bad.clearnet_attempts(), 0);
}

#[test]
fn fail_closed_never_falls_back_to_clearnet() {
    let pinned = generate_key_bundle(1).unwrap().encoded_list;
    let req = TransportRequest::get("/v1/tip", 16_384);

    // Blocked mode rejects everything.
    let t_blocked = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::BlockedFailClosed,
        relay_url: Some("http://127.0.0.1:1/ohttp".into()),
        pinned_ohttp_config: Some(pinned.clone()),
        ..Default::default()
    });
    let e = t_blocked.request(&req).unwrap_err();
    assert_eq!(e.code(), "E-0202");
    assert_eq!(t_blocked.clearnet_attempts(), 0);
    assert_eq!(t_blocked.relay_attempts(), 0);
    assert!(!t_blocked.broadcast_allowed());

    // Missing config -> E-0202, no relay attempt.
    let t_nocfg = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some("http://127.0.0.1:1/ohttp".into()),
        pinned_ohttp_config: None,
        ..Default::default()
    });
    assert_eq!(t_nocfg.request(&req).unwrap_err().code(), "E-0202");
    assert_eq!(t_nocfg.relay_attempts(), 0);
    assert_eq!(t_nocfg.clearnet_attempts(), 0);

    // Missing relay URL -> E-0202.
    let t_nourl = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: None,
        pinned_ohttp_config: Some(pinned.clone()),
        ..Default::default()
    });
    assert_eq!(t_nourl.request(&req).unwrap_err().code(), "E-0202");
    assert_eq!(t_nourl.clearnet_attempts(), 0);

    // Unreachable relay -> E-0202, exactly one relay attempt, zero clearnet.
    let t_unreachable = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::Ohttp,
        relay_url: Some("http://127.0.0.1:1/ohttp".into()),
        pinned_ohttp_config: Some(pinned.clone()),
        ..Default::default()
    });
    let e = t_unreachable.request(&req).unwrap_err();
    assert_eq!(e.code(), "E-0202");
    assert_eq!(t_unreachable.relay_attempts(), 1);
    assert_eq!(t_unreachable.clearnet_attempts(), 0);

    // Tor missing config / unreachable SOCKS -> E-0202, zero clearnet.
    let t_tor_missing = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::TorArti,
        tor_onion_url: None,
        tor_socks: None,
        ..Default::default()
    });
    assert_eq!(t_tor_missing.request(&req).unwrap_err().code(), "E-0202");
    assert_eq!(t_tor_missing.clearnet_attempts(), 0);
    let t_tor_unreachable = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::TorArti,
        tor_onion_url: Some(
            "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/ohttp".into(),
        ),
        tor_socks: Some("127.0.0.1:1".parse().unwrap()),
        ..Default::default()
    });
    let e = t_tor_unreachable.request(&req).unwrap_err();
    assert_eq!(e.code(), "E-0202");
    assert_eq!(t_tor_unreachable.clearnet_attempts(), 0);

    // Non-.onion host in Tor mode is refused (cannot silently go clearnet).
    let t_tor_clearnet_host = FailClosedTransport::new(TransportConfig {
        mode: TransportMode::TorArti,
        tor_onion_url: Some("http://example.com/ohttp".into()),
        tor_socks: Some("127.0.0.1:1".parse().unwrap()),
        ..Default::default()
    });
    assert_eq!(
        t_tor_clearnet_host.request(&req).unwrap_err().code(),
        "E-0202"
    );
    assert_eq!(t_tor_clearnet_host.clearnet_attempts(), 0);
}

#[test]
fn real_libp2p_two_node_noise_yamux_channel_isolated_exchange() {
    type Received = Arc<Mutex<Vec<(Wtxid64, Vec<u8>)>>>;
    let received: Received = Arc::new(Mutex::new(Vec::new()));
    let recv2 = received.clone();
    let handler_b: RequestHandler =
        Arc::new(move |_peer, channel, msg| match (channel, msg.kind) {
            (Channel::Tx, kinds::TX_PUSH) => {
                let (key, tx) = decode_tx_push(&msg.payload).unwrap();
                recv2.lock().unwrap().push((key, tx));
                WireMessage::new(kinds::ACK, encode_ack(1)).with_bucket(16_384)
            }
            (Channel::Block, kinds::BLOCK_ANNOUNCE) => WireMessage::new(kinds::ACK, encode_ack(2)),
            (Channel::Finality, kinds::FINALITY_CERT) => {
                WireMessage::new(kinds::ACK, encode_ack(3))
            }
            _ => WireMessage::new(
                kinds::ERROR,
                lec_net::wire::encode_error("E-0702", "not allowed"),
            ),
        });
    let handler_a: RequestHandler =
        Arc::new(|_p, _c, _m| WireMessage::new(kinds::PONG, Vec::new()));

    let node_b = P2PNode::start(P2PConfig::default(), handler_b).unwrap();
    let node_a = P2PNode::start(P2PConfig::default(), handler_a).unwrap();
    let b_peer = node_b.local_peer_id;
    let b_addr = node_b.listen_addr().clone();
    assert!(node_a.listen_addr().to_string().contains("/tcp/"));
    assert_ne!(node_a.local_peer_id, b_peer);

    node_a.dial(b_peer, b_addr).unwrap();
    // Connection established; peers visible.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let peers = node_a.connected_peers().unwrap();
        if peers.contains(&b_peer) {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("peer never connected");
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let key = Wtxid64::from_txid_wtxid([1; 32], [2; 32]);
    let payload = encode_tx_push(key, &vec![9u8; 500]).unwrap();
    let resp = node_a
        .request(
            b_peer,
            Channel::Tx,
            WireMessage::new(kinds::TX_PUSH, payload).with_bucket(16_384),
        )
        .unwrap();
    assert_eq!(resp.kind, kinds::ACK);
    assert_eq!(resp.payload, vec![1]);
    assert_eq!(received.lock().unwrap().len(), 1);
    assert_eq!(received.lock().unwrap()[0].0, key);

    // Block/finality channels work with canonical plain frames.
    let block_resp = node_a
        .request(
            b_peer,
            Channel::Block,
            WireMessage::new(
                kinds::BLOCK_ANNOUNCE,
                lec_net::wire::encode_block_announce(5, [3; 32], [4; 32]),
            ),
        )
        .unwrap();
    assert_eq!(block_resp.payload, vec![2]);
    let fin_resp = node_a
        .request(
            b_peer,
            Channel::Finality,
            WireMessage::new(kinds::GET_FINALITY, lec_net::wire::encode_get_finality(1)),
        )
        .unwrap();
    // Handler only acknowledges FINALITY_CERT; GET_FINALITY hits the error arm with E-0702
    // payload but remains isolated to the finality channel.
    assert_eq!(fin_resp.kind, kinds::ERROR);

    // Strict channel isolation: a tx-kind message cannot be framed for /lec/block/v1.
    let isolated = WireMessage::new(kinds::TX_PUSH, vec![])
        .to_frame(Channel::Block, None)
        .unwrap_err();
    assert_eq!(isolated.code(), "E-0702");

    // Wrong-size bucket cannot be sent over the tx channel.
    let bad = WireMessage::new(kinds::TX_PUSH, vec![0u8; 100]).with_bucket(8_192);
    let e = bad.to_frame(Channel::Tx, None).unwrap_err();
    assert_eq!(e.code(), "E-0201");

    let mut node_a = node_a;
    let mut node_b = node_b;
    node_a.shutdown();
    node_b.shutdown();
    let _ = (peer(0), AtomicUsize::new(0));
}
