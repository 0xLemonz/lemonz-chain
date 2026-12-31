//! Phase F full-stack live E2E:
//!   `lemonzd` (real loopback JSON-RPC) → `lec-pool` (share verify + lease accrual +
//!   solicited zu payout) → Equihash-mined blocks → `lec-indexer` (RPC FetchBackend sync +
//!   HTTP `/v1/compact` and `/v1/subtrees`) → `lec-wallet-core` (`WalletScanner` sync +
//!   spendable inputs) → real 2-Action (k = 13) shielded transfer whose Halo2 proof
//!   contains the in-circuit `Pedersen cv = [v]·V + [rcv]·R` constraint.
//!
//! Notes on test scaffolding (not shortcuts in the product path):
//! * The live devnet has no BFT quorum certificate (QC requires a 60-block epoch); once
//!   the real blocks are mined and indexed, the indexer store receives the equivalent
//!   `FinalizedRecord` checkpoint (same code path `Indexer::sync_from` uses when a QC
//!   arrives) so the wallet's `FINALIZED_QC` spendability rules are exercised.
//! * Compact blocks carry only the 64-byte ciphertext prefix on chain by design; full
//!   note ciphertexts are delivered out-of-band by the pool artifact (`FlushedPayout::built`
//!   envelope). The test hydrates the HTTP compact page with those real full ciphertexts
//!   before `WalletScanner` scan, exactly as a wallet does with a full-note artifact.

use ed25519_dalek::{Signer, SigningKey};
use lec_crypto::field::fq_from_uniform_bytes;
use lec_crypto::pedersen::value_commit_bytes;
use lec_indexer::{FetchBackend, Indexer, IndexerServer};
use lec_json::{parse, JsonValue};
use lec_net::ohttp::generate_key_bundle;
use lec_node::{Node, NodeConfig, RpcServer};
use lec_pool::device::{derive_device_id, registration_digest, request_digest, DeviceScheme};
use lec_pool::lease::WorkerPoolConfig;
use lec_pool::share::{MiningJob, ShareSubmission};
use lec_pool::{handle_api_request, now_unix, PoolConfig, PoolCoordinator, PoolPayoutKeys};
use lec_pow::header::BlockHeader;
use lec_primitives::constants::Network;
use lec_primitives::fee::FeeSchedule;
use lec_primitives::frame::MAX_PROOF_2_ACTION_BYTES;
use lec_storage::FinalizedRecord;
use lec_wallet_core::anchor::spend_anchor_before_sync;
use lec_wallet_core::sync::{parse_compact_response, parse_subtrees_response, WalletScanner};
use lec_wallet_core::tx::{verify_transfer_local, SenderMaterial, TransferParams};
use lec_wallet_core::{Observed, WalletAccount};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BOB_SEED: [u8; 32] = [0x22; 32];
const ALICE_SEED: [u8; 32] = [0x77; 32];

struct Dev {
    sk: SigningKey,
    pubkey: Vec<u8>,
    device_id: String,
}

impl Dev {
    fn new(seed: u8) -> Self {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let device_id = derive_device_id(DeviceScheme::Ed25519, &pk);
        Dev {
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

fn tmp_dir(name: &str) -> PathBuf {
    let p = std::env::current_dir().unwrap().join(format!(
        ".test-fullstack-{}-{}",
        name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (
        status,
        String::from_utf8_lossy(&raw[split + 4..]).to_string(),
    )
}

fn api_json(resp: &lec_pool::ApiResponse) -> JsonValue {
    parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
}

/// Upper bound on Equihash nonce probes used by the test mining helpers below.
///
/// One probe yields at least one Equihash(144,5) solution with probability ≈ 87% (mean
/// ≈ 2 solutions per nonce), and each solution clears a block target of difficulty `D`
/// with probability `1/D`. These tests mine blocks back-to-back on wall-clock timestamps
/// (clamped to a 10 s LWMA-1 minimum step), so `D` can rise above 1 mid-test; a fixed
/// 8-nonce budget therefore had a non-zero chance of running out on CI. 1024 probes keep
/// the exhaustion probability below ~1e-25 even at D = 16, while the expected cost stays
/// ~1–2 probes at D = 1. Every candidate is still checked by the real consensus/pool
/// verification (`verify_share` / `validate_pow` / `submit_block`); no PoW rule is relaxed.
const MAX_NONCE_PROBES: u64 = 1_024;

/// Solve one pool job (Equihash 144,5) until a share that also clears the job's block
/// target (i.e. a block candidate) is found.
fn solve_job(job: &MiningJob) -> ([u8; 32], Vec<u8>) {
    for nonce_val in 0u64..MAX_NONCE_PROBES {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&nonce_val.to_le_bytes());
        let input = lec_pool::job_input(job, &nonce).unwrap();
        let Some(sol) = lec_pow::solve_with_threads(&input, 4).unwrap() else {
            continue;
        };
        // share_ratio = 1 in this test, so the share target equals the block target:
        // only a solution that meets the block target is accepted as a block candidate.
        match lec_pool::verify_share(job, &nonce, &sol) {
            Ok(verified) if verified.block_candidate => return (nonce, sol),
            _ => continue,
        }
    }
    panic!("no block-candidate Equihash solution found in {MAX_NONCE_PROBES} nonces");
}

/// Mine the next block (empty mempool or template txs) directly against `lemonzd`.
fn mine_template_block(node: &Arc<Mutex<Node>>) -> (BlockHeader, Vec<[u8; 32]>) {
    let tpl = {
        let mut n = node.lock().unwrap();
        n.get_block_template(None).unwrap()
    };
    for nonce in 0u64..MAX_NONCE_PROBES {
        let mut prefix = tpl.header_prefix.clone();
        prefix[tpl.nonce_offset..tpl.nonce_offset + 8].copy_from_slice(&nonce.to_le_bytes());
        let Some(sol) = lec_pow::solve_with_threads(&prefix, 4).unwrap() else {
            continue;
        };
        let mut hb = prefix.clone();
        hb.extend_from_slice(&sol);
        let header = BlockHeader::from_bytes(&hb).unwrap();
        if header.validate_pow(&header.target).is_err() {
            continue;
        }
        let mut n = node.lock().unwrap();
        let res = n.submit_block(&header, tpl.txs.clone()).unwrap();
        assert!(res.accepted, "mined block must be accepted");
        let txids = tpl.txs.iter().map(|t| t.txid).collect();
        return (header, txids);
    }
    panic!("no block solution in {MAX_NONCE_PROBES} nonces");
}

fn patch_compact_json(v: &JsonValue, full_ct: &HashMap<String, Vec<u8>>) -> JsonValue {
    match v {
        JsonValue::Object(fields) => {
            let mut out = Vec::new();
            for (k, val) in fields {
                if k == "blocks" {
                    if let Some(arr) = val.as_array() {
                        let blocks = arr.iter().map(|b| patch_block(b, full_ct)).collect();
                        out.push((k.clone(), JsonValue::Array(blocks)));
                        continue;
                    }
                }
                out.push((k.clone(), patch_compact_json(val, full_ct)));
            }
            JsonValue::Object(out)
        }
        other => other.clone(),
    }
}

fn patch_block(b: &JsonValue, full_ct: &HashMap<String, Vec<u8>>) -> JsonValue {
    let mut out = Vec::new();
    for (k, val) in b.as_object().unwrap() {
        if k == "txs" {
            let txs = val
                .as_array()
                .unwrap()
                .iter()
                .map(|t| patch_tx(t, full_ct))
                .collect();
            out.push((k.clone(), JsonValue::Array(txs)));
        } else {
            out.push((k.clone(), val.clone()));
        }
    }
    JsonValue::Object(out)
}

fn patch_tx(t: &JsonValue, full_ct: &HashMap<String, Vec<u8>>) -> JsonValue {
    let txid = t
        .get("txid")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let full = full_ct.get(&txid).cloned();
    let mut out = Vec::new();
    for (k, val) in t.as_object().unwrap() {
        if k == "actions" {
            let acts = val
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    let mut af = a.as_object().unwrap().to_vec();
                    if i == 0 {
                        if let Some(ct) = &full {
                            af.push((
                                "enc_ciphertext".to_string(),
                                JsonValue::Str(hex::encode(ct)),
                            ));
                        }
                    }
                    JsonValue::Object(af)
                })
                .collect();
            out.push((k.clone(), JsonValue::Array(acts)));
        } else {
            out.push((k.clone(), val.clone()));
        }
    }
    JsonValue::Object(out)
}

#[test]
fn full_stack_pool_mining_indexer_wallet_k13_transfer_e2e() {
    let dir = tmp_dir("e2e");
    let now = now_unix();

    // ---- 1) lemonzd node + loopback JSON-RPC server ----
    let cfg = NodeConfig::new(Network::Devnet, &dir).with_genesis_time(now - 120);
    let cookie_path = cfg.cookie_path();
    let node = Arc::new(Mutex::new(Node::init(cfg).unwrap()));
    let rpc = RpcServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        cookie_path,
        node.clone(),
    )
    .unwrap();
    let client =
        lec_pool::NodeClient::new(&rpc.bind.to_string(), Some(rpc.token().to_string())).unwrap();

    // ---- 2) lec-pool coordinator on real node RPC; register Bob's zu address ----
    let bob = WalletAccount::from_seed(&BOB_SEED, 0).unwrap();
    let bob_zu = bob.zu_address(Network::Devnet, 0).unwrap();
    let pools = vec![WorkerPoolConfig {
        worker_pool_id: "pool-eu-1".into(),
        worker_count: 8,
        worker_hps: 100_000_000_000,
    }];
    let pcfg = PoolConfig::new(Network::Devnet, pools);
    let keys = PoolPayoutKeys::from_seed(&[42u8; 32]);
    let mut coord = PoolCoordinator::new(pcfg, keys)
        .unwrap()
        .with_node(client.clone());

    let dev = Dev::new(31);
    let resp = handle_api_request(
        &mut coord,
        "POST",
        "/v1/pool/register",
        &dev.register_body("dev-e2e", &bob_zu, 1, now),
        now,
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));

    // Lease 100 GH/s (1 worker).
    let lease_payload = JsonValue::Object(vec![
        ("op".into(), JsonValue::Str("request".into())),
        ("worker_pool_id".into(), JsonValue::Str("pool-eu-1".into())),
        ("requested_hps".into(), JsonValue::Int(100_000_000_000)),
        ("duration_epochs".into(), JsonValue::Int(2)),
        ("payout_address".into(), JsonValue::Str(bob_zu.clone())),
        ("ack_pool_fee_bps".into(), JsonValue::Int(200)),
    ]);
    let body = dev.signed_body("/v1/pool/lease", lease_payload, 2, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/lease", &body, now);
    assert_eq!(resp.status, 201, "{}", String::from_utf8_lossy(&resp.body));
    let lease_id = api_json(&resp)
        .get("lease_id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // ---- 3) Block 1: real Equihash share submitted through the pool ----
    let job1 = coord.refresh_job(now).unwrap();
    assert_eq!(job1.height, 1);
    let (nonce, solution) = solve_job(&job1);
    let out = coord
        .submit_share(
            &dev.device_id,
            Some(&lease_id),
            &ShareSubmission {
                job_id: job1.job_id,
                nonce,
                solution,
            },
            now + 1,
        )
        .unwrap();
    assert!(out.accepted && out.block_candidate && out.block_accepted);
    assert_eq!(coord.blocks_found, 1);
    assert_eq!(coord.leases.device_accrued_lem(&dev.device_id), 343_000_000);
    assert_eq!(node.lock().unwrap().storage.tip_height(), Some(1));

    // Payout ticket #1 via signed API request, then settle/broadcast with real coordinator flush.
    let pay_req = JsonValue::Object(vec![("op".into(), JsonValue::Str("request".into()))]);
    let body = dev.signed_body("/v1/pool/payout", pay_req, 3, now);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body, now);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let flushed1 = coord
        .flush_payouts(now + 2)
        .unwrap()
        .expect("first payout batch must flush");
    assert_eq!(flushed1.total_lem, 343_000_000);
    assert_eq!(flushed1.action_count, 2);
    assert_eq!(node.lock().unwrap().mempool.len(), 1);
    let full_ct1: Vec<u8> = flushed1.built.envelope.bundle.as_ref().unwrap().actions[0]
        .enc_ciphertext
        .to_vec();
    assert_eq!(full_ct1.len(), 2104);
    let txid1_hex = hex::encode(flushed1.txid);
    // Receipt verifies under the pool receipt key.
    assert!(flushed1.receipts[0].verify(&coord.keys.receipt_public_key()));

    // ---- 4) Block 2: refresh job (template includes payout #1) + real share solution ----
    let job2 = coord.refresh_job(now + 3).unwrap();
    assert_eq!(job2.height, 2);
    assert_eq!(
        job2.txs_hex.len(),
        1,
        "template must include pending payout tx #1"
    );
    assert_eq!(
        lec_node::tx_codec::decode_tx_hex(&job2.txs_hex[0])
            .unwrap()
            .txid,
        flushed1.txid
    );
    let (nonce2, solution2) = solve_job(&job2);
    let out2 = coord
        .submit_share(
            &dev.device_id,
            Some(&lease_id),
            &ShareSubmission {
                job_id: job2.job_id,
                nonce: nonce2,
                solution: solution2,
            },
            now + 4,
        )
        .unwrap();
    assert!(out2.accepted && out2.block_candidate && out2.block_accepted);
    {
        let n = node.lock().unwrap();
        assert_eq!(n.storage.tip_height(), Some(2));
        assert_eq!(
            n.state.note_tree.size(),
            1,
            "payout #1 note appended at leaf 0"
        );
    }

    // Second payout round: request + flush (note at leaf 1) and include it in the block 3 share.
    assert_eq!(coord.leases.device_accrued_lem(&dev.device_id), 343_000_000);
    let pay_req = JsonValue::Object(vec![("op".into(), JsonValue::Str("request".into()))]);
    let body = dev.signed_body("/v1/pool/payout", pay_req, 4, now + 5);
    let resp = handle_api_request(&mut coord, "POST", "/v1/pool/payout", &body, now + 5);
    assert_eq!(resp.status, 202, "{}", String::from_utf8_lossy(&resp.body));
    let flushed2 = coord
        .flush_payouts(now + 6)
        .unwrap()
        .expect("second payout batch must flush");
    assert_eq!(flushed2.txid, {
        let m = &node.lock().unwrap().mempool;
        assert_eq!(m.len(), 1);
        m[0].txid
    });
    let full_ct2: Vec<u8> = flushed2.built.envelope.bundle.as_ref().unwrap().actions[0]
        .enc_ciphertext
        .to_vec();
    assert_eq!(full_ct2.len(), 2104);
    let txid2_hex = hex::encode(flushed2.txid);

    let job3 = coord.refresh_job(now + 7).unwrap();
    assert_eq!(job3.height, 3);
    assert_eq!(
        job3.txs_hex.len(),
        1,
        "template must include pending payout tx #2"
    );
    assert_eq!(
        lec_node::tx_codec::decode_tx_hex(&job3.txs_hex[0])
            .unwrap()
            .txid,
        flushed2.txid
    );
    let (nonce3, solution3) = solve_job(&job3);
    let out3 = coord
        .submit_share(
            &dev.device_id,
            Some(&lease_id),
            &ShareSubmission {
                job_id: job3.job_id,
                nonce: nonce3,
                solution: solution3,
            },
            now + 8,
        )
        .unwrap();
    assert!(out3.accepted && out3.block_candidate && out3.block_accepted);
    {
        let n = node.lock().unwrap();
        assert_eq!(n.storage.tip_height(), Some(3));
        assert_eq!(
            n.state.note_tree.size(),
            2,
            "payout #2 note appended at leaf 1"
        );
    }

    // ---- 5) Blocks 4 and 5 (empty) so both notes pass the 2-block finality lag ----
    let (b4, _) = mine_template_block(&node);
    assert_eq!(b4.height, 4);
    let (b5, _) = mine_template_block(&node);
    assert_eq!(b5.height, 5);
    let b5_hash = b5.hash();
    let (tip_height, tip_time, tip_note_root) = {
        let n = node.lock().unwrap();
        assert_eq!(n.storage.tip_height(), Some(5));
        assert_eq!(n.state.note_tree.size(), 2);
        (
            n.state.tip_height,
            n.state.tip_time,
            n.state.note_tree.root(),
        )
    };

    // ---- 6) lec-indexer: FetchBackend over real node RPC + HTTP server ----
    let fetch = FetchBackend::new(format!("http://{}", rpc.bind), rpc.token().to_string());
    let mut idx = Indexer::new();
    let rep = idx.sync_from(&fetch).unwrap();
    assert_eq!(rep.tip_height, 5);
    assert_eq!(rep.blocks_ingested, 6);
    // QC-finalization model: inject the equivalent finalized checkpoint record covering
    // block 5 (live devnet QC requires a 60-block epoch with BFT votes).
    let mut store = idx.store.clone();
    store.apply_finalized(Some(&FinalizedRecord {
        epoch: 0,
        height: 5,
        hash: b5_hash,
        certificate_digest: [0xAB; 32],
    }));
    assert_eq!(store.tip().unwrap().finality_state.as_str(), "FINALIZED_QC");
    assert_eq!(
        store.block(2).unwrap().finality_state.as_str(),
        "FINALIZED_QC"
    );

    let bundle = generate_key_bundle(7).unwrap();
    let mut indexer_server = IndexerServer::start(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::new(Mutex::new(store)),
        bundle,
    )
    .unwrap();

    // ---- 7) Wallet sync over real indexer HTTP: /v1/compact + /v1/subtrees ----
    let (st, compact_body) = http_get(indexer_server.bind, "/v1/compact?start=0&count=16");
    assert_eq!(st, 200, "{compact_body}");
    let (st, subtrees_body) = http_get(indexer_server.bind, "/v1/subtrees?pool=1&start=0&count=16");
    assert_eq!(st, 200, "{subtrees_body}");

    // Full note ciphertext artifact hydration (pool delivers full ciphertext out-of-band;
    // on-chain compact blocks carry only the 64-byte prefix).
    let mut patches = HashMap::new();
    patches.insert(txid1_hex.clone(), full_ct1.clone());
    patches.insert(txid2_hex.clone(), full_ct2.clone());
    let compact_val = parse(&compact_body).unwrap();
    let hydrated = patch_compact_json(&compact_val, &patches).encode();
    let page = parse_compact_response(&hydrated).unwrap();
    assert_eq!(page.blocks.len(), 6);
    assert_eq!(page.blocks[2].txs.len(), 1);
    assert_eq!(hex::encode(page.blocks[2].txs[0].txid), txid1_hex);
    let subtree_entries = parse_subtrees_response(&subtrees_body).unwrap();
    assert!(
        subtree_entries.is_empty(),
        "subtree depth-16 boundary not reached at 2 leaves"
    );

    // ---- 8) WalletScanner: view-tag scan, frontier match, spendable inputs ----
    let bob_vh = bob.viewing_handle();
    let mut scanner = WalletScanner::new(
        bob_vh.material.clone(),
        bob_vh.material.nk,
        Network::Devnet,
        1,
    );
    scanner.target_height = tip_height;
    // Apply the /v1/subtrees page first (empty page is a valid graft response).
    let graft = scanner
        .apply_subtrees(&subtree_entries, &BTreeSet::new(), &BTreeMap::new())
        .unwrap();
    assert_eq!(graft.total_complete, 0);
    let scan_rep = scanner.scan_page(&page).unwrap();
    assert_eq!(scan_rep.blocks_scanned, 6);
    assert_eq!(scan_rep.notes_found, 2, "both pool payouts decrypt for Bob");
    assert_eq!(scan_rep.decrypt_failures, 0);
    assert_eq!(scanner.counters.incomplete_matches, 0);
    assert_eq!(scanner.frontier.size(), 2);
    assert_eq!(scanner.frontier.root(), tip_note_root);
    assert!(scanner.scan_complete);
    assert_eq!(scanner.notes.len(), 2);
    assert_eq!(scanner.notes[0].leaf_index, 0);
    assert_eq!(scanner.notes[0].value_lem, 343_000_000);
    assert_eq!(scanner.notes[0].height, 2);
    assert_eq!(scanner.notes[1].leaf_index, 1);
    assert_eq!(scanner.notes[1].value_lem, 343_000_000);
    assert_eq!(scanner.notes[1].height, 3);
    let total_lem: u64 = scanner.notes.iter().map(|n| n.value_lem).sum();
    assert_eq!(total_lem, 686_000_000);

    // Anchor from the synced frontier (tip height 5, root after both notes).
    let anchor = spend_anchor_before_sync(
        &scanner.frontier,
        tip_height,
        tip_time,
        tip_height,
        tip_time,
    )
    .unwrap();
    assert_eq!(anchor.root, tip_note_root);
    assert_eq!(anchor.height, 5);
    scanner.refresh_anchor_flags(Some(&anchor), tip_height, tip_time);
    let bal = scanner.balance(tip_height, tip_time, Some(b5_hash));
    assert_eq!(bal.spendable, Observed::Known(686_000_000));
    assert_eq!(bal.pending, Observed::Known(0));
    let inputs = scanner.spendable_inputs(tip_height, tip_time).unwrap();
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].leaf_index, 0);
    assert_eq!(inputs[1].leaf_index, 1);

    // ---- 9) Build & verify a real k=13 2-Action shielded transfer with in-circuit cv ----
    let alice = WalletAccount::from_seed(&ALICE_SEED, 0).unwrap();
    let alice_ua = alice.zu_unified(Network::Devnet, 0).unwrap();
    let alice_zu = alice.zu_address(Network::Devnet, 0).unwrap();
    let amount = 1_250_000u64;
    let fee_schedule = FeeSchedule::initial();
    let params = TransferParams {
        network: Network::Devnet,
        consensus_branch: 1,
        anchor,
        fee_schedule,
        expiry_height: 1_000,
        recipient: alice_ua,
        recipient_address: alice_zu,
        amount_lem: amount,
        inputs,
        dummy_input: None,
        change: bob.zu_unified(Network::Devnet, 2).unwrap(),
        sender: SenderMaterial::from_account(&bob),
        memo: Some(b"phase F e2e".to_vec()),
        rng_seed: Some([0xEE; 32]),
    };
    let built = lec_wallet_core::build_transfer_2(&params).unwrap();
    assert_eq!(built.padded_count, 2);
    assert!(built.locally_verified);
    assert_eq!(built.amount_lem, amount);
    let expected_fee = fee_schedule.required_fee(2).unwrap();
    assert_eq!(expected_fee, 320_000);
    assert_eq!(built.fee_lem, expected_fee);
    assert_eq!(built.change_lem, total_lem - amount - expected_fee);
    assert_eq!(built.bundle.actions.len(), 2);
    assert!(
        built.proof_bytes > 4_000 && built.proof_bytes <= MAX_PROOF_2_ACTION_BYTES,
        "k=14 Halo2 proof (CKT-1 key chain + Pedersen cv): {} bytes",
        built.proof_bytes
    );
    built.bundle.check_frame_budget().unwrap();
    built.envelope.check_frame_budget().unwrap();
    verify_transfer_local(&built, Some((tip_height, tip_time))).unwrap();

    // Tampered cv → local Halo2 + binding verification must reject (E-0204).
    let attacker_cv = value_commit_bytes(999_999_999, fq_from_uniform_bytes(&[0x5A; 64]));
    let mut bad_cv = built.clone();
    bad_cv.bundle.actions[0].cv = attacker_cv;
    assert_eq!(
        verify_transfer_local(&bad_cv, None).unwrap_err().code(),
        "E-0204"
    );
    // Tampered Halo2 proof bytes → rejected.
    let mut bad_proof = built.clone();
    let mid = bad_proof.bundle.proof.len() / 2;
    bad_proof.bundle.proof[mid] ^= 0xFF;
    assert_eq!(
        verify_transfer_local(&bad_proof, None).unwrap_err().code(),
        "E-0204"
    );

    // Cleanup.
    indexer_server.shutdown();
    drop(indexer_server);
    drop(rpc);
    let _ = std::fs::remove_dir_all(&dir);
}
