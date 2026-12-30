use lec_primitives::address::*;
use lec_primitives::constants::*;
use lec_primitives::fee::*;
use lec_primitives::frame::*;
use lec_primitives::memo::*;
use lec_primitives::tokenomics::*;
use lec_primitives::turnstile::*;
use lec_primitives::tx::*;
use lec_primitives::uri::*;

fn sample_unified(network: Network) -> UnifiedAddress {
    UnifiedAddress {
        network_id: network.network_id(),
        orchard: OrchardReceiver {
            d: [7u8; DIVERSIFIER_BYTES],
            pk_d: [0x11u8; FIELD_BYTES],
        },
        pq: PqHybridReceiver {
            x25519_pk: [0x22u8; X25519_PK_BYTES],
            mlkem_ek: vec![0x33u8; MLKEM_EK_BYTES],
            kem_suite_id: 0x0001,
        },
        qk: [0x44u8; 32],
        transparent: None,
    }
}

fn sample_transparent(network: Network) -> TransparentAddress {
    TransparentAddress {
        network_id: network.network_id(),
        account_id: [0x55u8; ACCOUNT_ID_BYTES],
    }
}

// ---------------------------------------------------------------------------------------------
// Locked constants
// ---------------------------------------------------------------------------------------------

#[test]
fn locked_consensus_constants() {
    assert_eq!(BLOCK_TIME_SECONDS, 60);
    assert_eq!(LEM_PER_LEC, 100_000_000);
    assert_eq!(INITIAL_BLOCK_REWARD_LEM, 5 * LEM_PER_LEC);
    assert_eq!(HALVING_INTERVAL_BLOCKS, 2_100_000);
    assert_eq!(FIFTH_HALVING_HEIGHT, 10_500_000);
    assert_eq!(TAIL_EMISSION_LEM, 25_000_000); // 0.25 LEC
    assert_eq!(REWARD_SPLIT_BPS, [7000, 2000, 1000]);
    assert_eq!(REWARD_SPLIT_BPS.iter().sum::<u32>(), 10_000);
    assert_eq!(SLASH_REPORTER_BPS, 5000);
    assert_eq!(SLASH_LOCKBOX_BPS, 5000);
    assert_eq!(VALIDATOR_COUNT_M, 64);
    assert_eq!(B_VAL_LEM, 2_500 * LEM_PER_LEC);
    assert_eq!(COMMITTEE_LOCK_LEM, 64 * B_VAL_LEM);
    assert_eq!(QUORUM_VOTES, 43);
    assert_eq!(ANCHOR_WINDOW_BLOCKS, 1_440);
    assert_eq!(ANCHOR_MAX_AGE_SECONDS, 86_400);
    assert_eq!(ANCHOR_FUTURE_SKEW_SECONDS, 120);
    assert_eq!(BLOCKS_PER_YEAR, 525_600);
    assert_eq!(EPOCH_BLOCKS, 60);
}

#[test]
fn round3_locked_updates_in_effect() {
    // 1. Tail starts naturally at 20,343,750 LEC with NO lockbox jump.
    assert_eq!(TAIL_TRANSITION_LOCKBOX_CREDIT_LEM, 0);
    assert_eq!(tail_transition_lockbox_credit_lem(), 0);
    assert_eq!(
        cumulative_issuance_lem(FIFTH_HALVING_HEIGHT),
        PRE_TAIL_CUMULATIVE_ISSUANCE_LEM
    );
    assert_eq!(
        PRE_TAIL_CUMULATIVE_ISSUANCE_LEM / LEM_PER_LEC as u128,
        20_343_750
    );
    // Not 21,000,000: the old jump was removed.
    assert!(cumulative_issuance_lem(FIFTH_HALVING_HEIGHT) < INITIAL_HALVING_SUPPLY_LEM);

    // 2. Wire buckets 16,384 B (2-Action) / 32,768 B (8-Action).
    assert_eq!(FRAME_BUCKET_2_BYTES, 16_384);
    assert_eq!(FRAME_BUCKET_8_BYTES, 32_768);
    assert_eq!(ENC_TX_MAX_BUCKETS, [16_384, 32_768]);
    assert_eq!(MAX_TX_BYTES, 32_768);

    // Derived proof limits:
    // 2-action: 16384 - 300 - 78 - 4786 - 1042 = 10178
    assert_eq!(MAX_PROOF_2_ACTION_BYTES, 10_178);
    // 8-action: 32768 - 300 - 78 - 19144 - 4114 = 9132
    assert_eq!(MAX_PROOF_8_ACTION_BYTES, 9_132);
}

#[test]
fn tokenomics_schedule_table_matches_blueprint() {
    // Era rewards.
    assert_eq!(block_subsidy_lem(0), 500_000_000);
    assert_eq!(block_subsidy_lem(2_099_999), 500_000_000);
    assert_eq!(block_subsidy_lem(2_100_000), 250_000_000);
    assert_eq!(block_subsidy_lem(4_200_000), 125_000_000);
    assert_eq!(block_subsidy_lem(6_300_000), 62_500_000);
    assert_eq!(block_subsidy_lem(8_400_000), 31_250_000);
    assert_eq!(block_subsidy_lem(10_499_999), 31_250_000);
    // Tail emission begins naturally at Halving 5 with 0.25 LEC, no jump, no more halving.
    assert_eq!(block_subsidy_lem(10_500_000), 25_000_000);
    assert_eq!(block_subsidy_lem(10_500_001), 25_000_000);
    assert_eq!(block_subsidy_lem(100_000_000), 25_000_000);

    // Cumulative issuance checkpoints (LEC).
    let lec = |h| cumulative_issuance_lem(h) / LEM_PER_LEC as u128;
    assert_eq!(lec(2_100_000), 10_500_000);
    assert_eq!(lec(4_200_000), 15_750_000);
    assert_eq!(lec(6_300_000), 18_375_000);
    assert_eq!(lec(8_400_000), 19_687_500);
    assert_eq!(lec(10_500_000), 20_343_750);
    assert_eq!(lec(10_500_001), 20_343_750); // +0.25 LEC truncates in whole-LEC display
    assert_eq!(
        cumulative_issuance_lem(10_500_001) - cumulative_issuance_lem(10_500_000),
        25_000_000
    );

    // Cumulative function equals the block-by-block sum near every boundary.
    let mut sum: u128 = 0;
    for h in 0..200u64 {
        sum += block_subsidy_lem(h) as u128;
        assert_eq!(sum, cumulative_issuance_lem(h + 1));
    }
    let mut sum = cumulative_issuance_lem(2_099_990);
    for h in 2_099_990..2_100_010u64 {
        sum += block_subsidy_lem(h) as u128;
        assert_eq!(sum, cumulative_issuance_lem(h + 1));
    }
    let mut sum = cumulative_issuance_lem(10_499_990);
    for h in 10_499_990..10_500_010u64 {
        sum += block_subsidy_lem(h) as u128;
        assert_eq!(sum, cumulative_issuance_lem(h + 1));
    }

    // Reward split sums exactly and respects 70/20/10.
    for amt in [25_000_000u64, 500_000_000, 160_000, 1, 7, 999_999_999] {
        let s = split_reward(amt);
        assert_eq!(s.total(), amt as u128);
        assert!(s.miner_lem as u128 * 10_000 <= amt as u128 * 7_000);
        assert!(s.validators_lem as u128 * 10_000 <= amt as u128 * 2_000);
        assert!((s.miner_lem as u128 * 100) / (amt as u128) <= 70);
    }
    let s = split_reward(500_000_000);
    assert_eq!(s.miner_lem, 350_000_000);
    assert_eq!(s.validators_lem, 100_000_000);
    assert_eq!(s.lockbox_lem, 50_000_000);
    let tail = split_reward(TAIL_EMISSION_LEM);
    assert_eq!(tail.miner_lem, 17_500_000);
    assert_eq!(tail.validators_lem, 5_000_000);
    assert_eq!(tail.lockbox_lem, 2_500_000);

    // SlashTx: 50/50 reporter + Lockbox.
    let (reporter, lockbox) = slash_split(B_VAL_LEM);
    assert_eq!(reporter + lockbox, B_VAL_LEM);
    assert_eq!(reporter, 1_250 * LEM_PER_LEC);
    assert_eq!(lockbox, 1_250 * LEM_PER_LEC);
    let (r, l) = slash_split(101);
    assert_eq!(r + l, 101);
    assert_eq!(r, 50);
}

// ---------------------------------------------------------------------------------------------
// ZIP-317 fee
// ---------------------------------------------------------------------------------------------

#[test]
fn zip317_fee_math() {
    assert_eq!(logical_actions(2, 0, 0), 2);
    assert_eq!(logical_actions(2, 1, 2), 2 + 1 + 1);
    assert_eq!(logical_actions(8, 16, 16), 8 + 8 + 8);
    assert_eq!(logical_actions(0, 0, 0), 0);

    let m = MARGINAL_FEE_INITIAL_LEM;
    assert_eq!(m, 160_000);
    assert_eq!(marginal_fee_for_step(4), Ok(160_000));
    assert_eq!(marginal_fee_for_step(0), Ok(10_000));
    assert_eq!(marginal_fee_for_step(16), Ok(655_360_000));
    assert_eq!(marginal_fee_for_step(17), Err(FeeError::StepOutOfRange(17)));

    // grace=2; 2 logical actions => 2*marginal; 3 => 3+2=5; 8 => 8 + 12 = 20.
    assert_eq!(required_fee_lem(m, 0).unwrap(), 2 * m);
    assert_eq!(required_fee_lem(m, 1).unwrap(), 2 * m);
    assert_eq!(required_fee_lem(m, 2).unwrap(), 2 * m);
    assert_eq!(required_fee_lem(m, 3).unwrap(), 5 * m);
    assert_eq!(required_fee_lem(m, 8).unwrap(), 20 * m);
    assert_eq!(required_fee_lem(m, 8).unwrap(), 3_200_000);

    let sched = FeeSchedule::initial();
    assert_eq!(sched.marginal_fee_lem(), 160_000);
    assert_eq!(sched.required_fee(2).unwrap(), 320_000);
    assert!(sched.check_exact_fee(320_000, 2).is_ok());
    assert_eq!(
        sched.check_exact_fee(320_001, 2),
        Err(FeeError::FeeMismatch {
            expected: 320_000,
            got: 320_001
        })
    );
    // No custom/priority fee.
    assert_eq!(
        sched.check_exact_fee(320_001, 2).unwrap_err().code(),
        "E-0603"
    );

    // Interval adjustment: high utilization steps up after 10,080 blocks.
    let mut sched = FeeSchedule::initial();
    for _ in 0..FEE_ADJUST_INTERVAL_BLOCKS - 1 {
        assert!(sched.record_block(9_000).is_none());
    }
    let next = sched.record_block(9_000).expect("interval boundary");
    assert_eq!(next.step(), 5);
    assert_eq!(next.marginal_fee_lem(), 320_000);

    let mut sched = FeeSchedule::initial();
    for _ in 0..FEE_ADJUST_INTERVAL_BLOCKS {
        sched.record_block(1_000);
    }
    assert_eq!(sched.step(), 3);
    assert_eq!(sched.marginal_fee_lem(), 80_000);

    // Mid utilization: no change.
    let mut sched = FeeSchedule::initial();
    for _ in 0..FEE_ADJUST_INTERVAL_BLOCKS {
        sched.record_block(5_000);
    }
    assert_eq!(sched.step(), 4);
}

// ---------------------------------------------------------------------------------------------
// Turnstile
// ---------------------------------------------------------------------------------------------

#[test]
fn turnstile_genesis_and_invariants() {
    let mut t = TurnstileState::genesis([0u8; 32]);
    assert_eq!(t.total_supply, 0);
    assert_eq!(t.cumulative_issuance, 0);
    t.invariant().unwrap();
    let genesis_root = t.turnstile_root;
    assert_ne!(genesis_root, [0u8; 32]);

    // Issue block 0 subsidy: 5 LEC split 70/20/10.
    let sub = t.settle_block(0).unwrap();
    assert_eq!(sub, 500_000_000);
    assert_eq!(t.transparent_supply, 450_000_000);
    assert_eq!(t.lockbox_supply, 50_000_000);
    assert_eq!(t.shielded_pool_supply, 0);
    assert_eq!(t.total_supply, 500_000_000);
    assert_eq!(t.cumulative_issuance, 500_000_000);
    t.invariant().unwrap();

    // Shield 1 LEC from transparent: transparent -1, shielded +1, fee 320,000 (2 action tx).
    let fee = 320_000u64;
    let d = TxValueDelta {
        transparent_in: 100_000_000,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 99_680_000,
        fee_lem: fee,
    };
    t.apply_tx(&d).unwrap();
    assert_eq!(t.shielded_pool_supply, 99_680_000);
    assert_eq!(t.cumulative_fees, fee as u128);
    // Fee split: 70% miner + 20% validators transparent, 10% lockbox.
    assert_eq!(t.lockbox_supply, 50_000_000 + 32_000);
    t.invariant().unwrap();

    // Unshield 0.5 LEC back to transparent.
    let d2 = TxValueDelta {
        transparent_in: 0,
        transparent_out: 49_680_000,
        shielded_in: 50_000_000,
        shielded_out: 0,
        fee_lem: 320_000,
    };
    t.apply_tx(&d2).unwrap();
    assert_eq!(t.shielded_pool_supply, 49_680_000);
    t.invariant().unwrap();

    // Over-shield must be rejected (conservation).
    let bad = TxValueDelta {
        transparent_in: 1,
        transparent_out: 0,
        shielded_in: 0,
        shielded_out: 10,
        fee_lem: 0,
    };
    let err = t.apply_tx(&bad).unwrap_err();
    assert!(matches!(err, TurnstileError::Conservation { .. }));
    assert_eq!(err.code(), "E-0610");
}

#[test]
fn turnstile_slash_preserves_total() {
    let mut t = TurnstileState::genesis([1u8; 32]);
    // Seed transparent supply via issuance to block 100 (lots of blocks).
    for h in 0..600u64 {
        t.settle_block(h).unwrap();
    }
    let before_total = t.total_supply;
    let before_transparent = t.transparent_supply;
    let before_lockbox = t.lockbox_supply;
    t.apply_slash(B_VAL_LEM).unwrap();
    assert_eq!(t.total_supply, before_total);
    assert_eq!(t.cumulative_issuance, before_total);
    assert_eq!(t.lockbox_supply, before_lockbox + B_VAL_LEM as u128 / 2);
    assert_eq!(
        t.transparent_supply,
        before_transparent - (B_VAL_LEM as u128 / 2)
    );
    t.invariant().unwrap();
    assert_eq!(
        t.apply_slash(B_VAL_LEM + 1),
        Err(TurnstileError::SlashInvariant)
    );
}

#[test]
fn turnstile_tail_transition_has_no_jump() {
    let mut t = TurnstileState::genesis([0u8; 32]);
    // Fast-forward using cumulative issuance math: settle block at 10,499,999 then 10,500,000.
    // We emulate an archive that has issued all prior blocks by direct settlement loop is too
    // slow; instead settle the tail boundary via a preloaded state whose totals equal
    // cumulative_issuance_lem(FIFTH_HALVING_HEIGHT).
    let pre = cumulative_issuance_lem(FIFTH_HALVING_HEIGHT);
    t.cumulative_issuance = pre;
    t.total_supply = pre;
    // Split prior issuance 70/20/10 approximately: transparent = 90% (70% miner + 20% val), lockbox = 10%.
    t.transparent_supply = pre * 9 / 10;
    t.lockbox_supply = pre - t.transparent_supply;
    t.height = FIFTH_HALVING_HEIGHT;
    t.seal();
    t.invariant().unwrap();

    let before_total = t.total_supply;
    let before_lockbox = t.lockbox_supply;
    let sub = t.settle_block(FIFTH_HALVING_HEIGHT).unwrap();
    assert_eq!(sub, 25_000_000); // 0.25 LEC tail, natural transition
    assert_eq!(t.total_supply - before_total, 25_000_000);
    assert_eq!(t.lockbox_supply - before_lockbox, 2_500_000); // 10% of tail
    assert_eq!(t.cumulative_issuance, before_total + 25_000_000);
    t.invariant().unwrap();
}

#[test]
fn turnstile_lockbox_spend_and_conservation() {
    let mut t = TurnstileState::genesis([0u8; 32]);
    t.settle_block(0).unwrap();
    let lock = t.lockbox_supply;
    t.apply_lockbox_spend(10_000_000).unwrap();
    assert_eq!(t.lockbox_supply, lock - 10_000_000);
    t.invariant().unwrap();
    assert!(matches!(
        t.apply_lockbox_spend(u64::MAX),
        Err(TurnstileError::PoolUnderflow("lockbox"))
    ));
}

// ---------------------------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------------------------

#[test]
fn unified_and_transparent_address_roundtrip_all_networks() {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Devnet,
        Network::Regtest,
    ] {
        let u = sample_unified(network);
        let s = u.encode(network).unwrap();
        assert!(s.starts_with(network.zu_hrp()));
        assert!(s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
        let parsed = UnifiedAddress::parse(&s, network).unwrap();
        assert_eq!(parsed, u);
        assert_eq!(parsed.encode(network).unwrap(), s);

        let t = sample_transparent(network);
        let ts = t.encode(network).unwrap();
        assert!(ts.starts_with(network.tu_hrp()));
        let tp = TransparentAddress::parse(&ts, network).unwrap();
        assert_eq!(tp, t);
        assert_eq!(
            Address::parse(&ts, network).unwrap(),
            Address::Transparent(t)
        );
        assert_eq!(Address::parse(&s, network).unwrap(), Address::Unified(u));
    }
}

#[test]
fn unified_address_with_transparent_receiver_and_size() {
    let mut u = sample_unified(Network::Mainnet);
    u.transparent = Some([9u8; 20]);
    let s = u.encode(Network::Mainnet).unwrap();
    // Full ~2.3 KB address (bech32m expansion is 8/5): payload 1711 B -> ~2,742 chars.
    assert!(s.len() > 2_300 && s.len() < 2_800, "len={}", s.len());
    let parsed = UnifiedAddress::parse(&s, Network::Mainnet).unwrap();
    assert_eq!(parsed.transparent, Some([9u8; 20]));
}

#[test]
fn address_rejects_tampering_and_wrong_network() {
    let u = sample_unified(Network::Mainnet);
    let s = u.encode(Network::Mainnet).unwrap();
    // Flip last char -> checksum failure.
    let mut tampered = s.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'q' { 'p' } else { 'q' });
    assert_eq!(
        UnifiedAddress::parse(&tampered, Network::Mainnet).unwrap_err(),
        AddressError::InvalidChecksum
    );
    // Wrong network.
    assert_eq!(
        UnifiedAddress::parse(&s, Network::Testnet).unwrap_err(),
        AddressError::WrongNetwork
    );
    // Uppercase is non-canonical.
    assert!(UnifiedAddress::parse(&s.to_uppercase(), Network::Mainnet).is_err());

    // Receiver order violation: swap orchard & pq TLV entries.
    let payload = u.payload().unwrap();
    // TLV1 starts at 2 (3+43=46), TLV2 follows (3+1602=1605)
    let t1_end = 2 + 3 + 43;
    let t2_end = t1_end + 3 + 1602;
    let mut reordered = Vec::new();
    reordered.extend_from_slice(&payload[..2]);
    reordered.extend_from_slice(&payload[t1_end..t2_end]);
    reordered.extend_from_slice(&payload[2..t1_end]);
    reordered.extend_from_slice(&payload[t2_end..]);
    let enc = bech32m_encode("zu", &reordered).unwrap();
    assert_eq!(
        UnifiedAddress::parse(&enc, Network::Mainnet).unwrap_err(),
        AddressError::InvalidReceivers("receiver order/duplicate")
    );
    // Missing receiver: drop qk entry (last 35 bytes before optional transparent).
    let mut missing = payload[..payload.len() - 35].to_vec();
    missing.truncate(payload.len() - 35);
    let enc = bech32m_encode("zu", &missing).unwrap();
    assert!(matches!(
        UnifiedAddress::parse(&enc, Network::Mainnet),
        Err(AddressError::InvalidReceivers(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// Memo bundles
// ---------------------------------------------------------------------------------------------

#[test]
fn memo_bundle_roundtrip_and_strictness() {
    let body = b"Lemonz memo: hello shielded world";
    let m = MemoBundle::from_body(2, body, [0xABu8; 16]).unwrap();
    assert_eq!(m.wire_size(), MEMO_BUNDLE_2_BYTES);
    assert_eq!(MEMO_BUNDLE_2_BYTES, 1_042);
    assert_eq!(MEMO_BUNDLE_8_BYTES, 4_114);
    let bytes = m.to_bytes().unwrap();
    assert_eq!(bytes.len(), 1_042);
    let back = MemoBundle::from_bytes(&bytes).unwrap();
    assert_eq!(back, m);
    assert_eq!(&back.body_bytes()[..body.len()], body);
    assert!(back.body_bytes()[body.len()..].iter().all(|b| *b == 0));
    assert_eq!(
        back.memo_commitment().unwrap(),
        m.memo_commitment().unwrap()
    );
    assert_eq!(
        back.memo_body_digest().unwrap(),
        m.memo_body_digest().unwrap()
    );

    let m8 = MemoBundle::from_body(8, &[1, 2, 3], [0u8; 16]).unwrap();
    assert_eq!(m8.to_bytes().unwrap().len(), 4_114);
    assert_eq!(MemoBundle::from_bytes(&m8.to_bytes().unwrap()).unwrap(), m8);
    assert!(m8.memo_commitment().unwrap() != m.memo_commitment().unwrap());

    // Invalid chunk counts.
    assert_eq!(
        MemoBundle::from_body(3, b"x", [0u8; 16]).unwrap_err(),
        MemoError::InvalidChunkCount(3)
    );
    assert_eq!(
        MemoBundle::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
        MemoError::InvalidLength
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        MemoBundle::from_bytes(&trailing).unwrap_err(),
        MemoError::InvalidLength
    );
    // Body too large for 2 chunks.
    assert!(matches!(
        MemoBundle::from_body(2, &vec![0u8; 1025], [0u8; 16]),
        Err(MemoError::BodyTooLarge {
            max: 1024,
            got: 1025
        })
    ));
    // 8-chunk body can hold > 1,024 bytes.
    assert!(MemoBundle::from_body(8, &vec![0u8; 4_096], [0u8; 16]).is_ok());
}

// ---------------------------------------------------------------------------------------------
// Strict URI
// ---------------------------------------------------------------------------------------------

#[test]
fn uri_valid_parse_and_idempotent() {
    let u = sample_unified(Network::Mainnet);
    let zu = u.encode(Network::Mainnet).unwrap();
    let uri = format!("lemonz:{zu}?amount=1.5&memo=aGVsbG8&message=hi%20there&req-expiry=12345");
    let parsed = LecUri::parse(&uri, Network::Mainnet).unwrap();
    assert_eq!(parsed.amount_lem, Some(150_000_000));
    assert_eq!(parsed.memo.as_deref(), Some(&b"hello"[..]));
    assert_eq!(parsed.message.as_deref(), Some("hi there"));
    assert_eq!(
        parsed.required,
        vec![("req-expiry".to_string(), "12345".to_string())]
    );
    let encoded = parsed.to_uri().unwrap();
    assert_eq!(encoded, uri);
    let reparsed = LecUri::parse(&encoded, Network::Mainnet).unwrap();
    assert_eq!(reparsed, parsed);

    // Amounts: canonical decimals.
    assert_eq!(
        LecUri::parse(&format!("lemonz:{zu}?amount=0.00000001"), Network::Mainnet)
            .unwrap()
            .amount_lem,
        Some(1)
    );
    assert_eq!(
        LecUri::parse(&format!("lemonz:{zu}?amount=1.23456789"), Network::Mainnet)
            .unwrap()
            .amount_lem,
        Some(123_456_789)
    );
    assert_eq!(format_amount_lem(150_000_000), "1.5");
    assert_eq!(format_amount_lem(1), "0.00000001");
    assert_eq!(format_amount_lem(100_000_000), "1");

    // URI without query.
    let plain = format!("lemonz:{zu}");
    let p = LecUri::parse(&plain, Network::Mainnet).unwrap();
    assert_eq!(p.amount_lem, None);
    assert_eq!(p.to_uri().unwrap(), plain);

    // Max amount u64::MAX lem = 184467440737.09551615 LEC.
    let max_uri = format!("lemonz:{zu}?amount=184467440737.09551615");
    assert_eq!(
        LecUri::parse(&max_uri, Network::Mainnet)
            .unwrap()
            .amount_lem,
        Some(u64::MAX)
    );
}

#[test]
fn uri_rejects_noncanonical_and_bad_params() {
    let zu = sample_unified(Network::Mainnet)
        .encode(Network::Mainnet)
        .unwrap();
    let tu = sample_transparent(Network::Mainnet)
        .encode(Network::Mainnet)
        .unwrap();
    let parse = |q: &str| LecUri::parse(q, Network::Mainnet);

    // Amount rejections.
    for bad in [
        "amount=1,5",
        "amount=1.",
        "amount=.5",
        "amount=+1",
        "amount=-1",
        "amount=1e3",
        "amount=0",
        "amount=0.00000000",
        "amount=1.000000001",
        "amount=01",
        "amount=184467440737.09551616", // > u64::MAX lem
        "amount= 1",
    ] {
        let uri = format!("lemonz:{zu}?{bad}");
        let err = parse(&uri).unwrap_err();
        assert_eq!(err.code(), "E-0106", "case {bad}");
    }

    // Memo on transparent (tu) -> E-0103.
    let e = parse(&format!("lemonz:{tu}?memo=aGVsbG8")).unwrap_err();
    assert_eq!(e, UriError::MemoOnTransparent);
    assert_eq!(e.code(), "E-0103");

    // Memo invalid base64url / padding / > 1024 B.
    assert_eq!(
        parse(&format!("lemonz:{zu}?memo=aGVsbG8="))
            .unwrap_err()
            .code(),
        "E-0104"
    );
    assert_eq!(
        parse(&format!("lemonz:{zu}?memo=a*b")).unwrap_err().code(),
        "E-0104"
    );
    // Non-canonical trailing bits: "aGVsbG9" (last char must be '8' not '9' for 7 bytes?).
    // For "hello" (5 bytes -> 4 chars? 5 bytes -> 7 chars 'aGVsbG8'); 7 chars last bits.
    let big_memo = base64url_padded(1_025);
    assert_eq!(
        parse(&format!("lemonz:{zu}?memo={big_memo}"))
            .unwrap_err()
            .code(),
        "E-0104"
    );

    // Unknown / forbidden / unknown req-* -> E-0105.
    for bad in [
        "foo=bar",
        "req-unknown=1",
        "view_key=abc",
        "spend_key=abc",
        "seed=abc",
        "tx_key=abc",
        "req-memo-hash=ZZ",
        "amount=1&amount=2",
    ] {
        let err = parse(&format!("lemonz:{zu}?{bad}")).unwrap_err();
        assert_eq!(err.code(), "E-0105", "case {bad}");
    }

    // message > 256 bytes or invalid UTF-8 or raw space.
    let long_msg = "a".repeat(257);
    assert_eq!(
        parse(&format!("lemonz:{zu}?message={long_msg}"))
            .unwrap_err()
            .code(),
        "E-0106"
    );
    assert_eq!(
        parse(&format!("lemonz:{zu}?message=hi there"))
            .unwrap_err()
            .code(),
        "E-0107"
    );
    assert_eq!(
        parse(&format!("lemonz:{zu}?message=%FF"))
            .unwrap_err()
            .code(),
        "E-0106"
    );

    // Malformed scheme / fragment / trailing / case.
    assert_eq!(parse(&format!("LEMONZ:{zu}")).unwrap_err().code(), "E-0107");
    assert_eq!(
        parse(&format!("lemonz:{zu}#frag")).unwrap_err().code(),
        "E-0107"
    );
    assert_eq!(
        parse(&format!("lemonz:{zu}?")).unwrap_err().code(),
        "E-0107"
    );
    assert_eq!(parse("lemonz:").unwrap_err().code(), "E-0107");
    // URI > 4 KiB.
    let huge = format!("lemonz:{zu}?message={}", "a".repeat(4096));
    assert_eq!(parse(&huge).unwrap_err().code(), "E-0107");
}

fn base64url_padded(raw_len: usize) -> String {
    // Encode raw_len zero bytes? Need a valid encoding of raw_len bytes -> use repeating 'A'
    // adjusted: produce using a tiny base64url encoder.
    let data = vec![0u8; raw_len];
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        if chunk.len() >= 2 {
            out.push(A[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() == 3 {
            out.push(A[(n & 63) as usize] as char);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Action / bundle / txid / wtxid / frame accounting
// ---------------------------------------------------------------------------------------------

fn sample_action(seed: u8) -> Action {
    Action {
        cv: [seed; 32],
        nullifier: [seed.wrapping_add(1); 32],
        rk: [seed.wrapping_add(2); 32],
        cmx: [seed.wrapping_add(3); 32],
        epk_x25519: [seed.wrapping_add(4); 32],
        view_tag: seed,
        spend_auth_sig: [seed.wrapping_add(5); 64],
        enc_ciphertext: [seed.wrapping_add(6); ENC_CIPHERTEXT_BYTES],
        out_ciphertext: [seed.wrapping_add(7); OUT_CIPHERTEXT_BYTES],
    }
}

#[test]
fn action_wire_size_is_2393_and_codec_is_strict() {
    let a = sample_action(3);
    let b = a.to_bytes();
    assert_eq!(b.len(), ACTION_WIRE_BYTES);
    assert_eq!(b.len(), 2_393);
    let decoded = Action::from_bytes(&b).unwrap();
    assert_eq!(decoded, a);
    assert_eq!(
        Action::from_bytes(&b[..b.len() - 1]),
        Err(TxError::InvalidLength)
    );
    let mut extra = b.clone();
    extra.push(0);
    assert_eq!(Action::from_bytes(&extra), Err(TxError::InvalidLength));
}

#[test]
fn bundle_roundtrip_and_frame_budget() {
    // 2-action bundle with a worst-case proof (10,178 B) exactly fills 16,384 B.
    let proof = vec![0xAAu8; MAX_PROOF_2_ACTION_BYTES];
    let bundle = ActionBundle::new(
        2,
        -123_456,
        vec![sample_action(1), sample_action(2)],
        1,
        proof.clone(),
        [9u8; 64],
    )
    .unwrap();
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), 78 + 2 * 2_393 + 10_178);
    assert_eq!(bytes.len(), 15_042);
    let back = ActionBundle::from_bytes(&bytes).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(back.effecting_digest(), bundle.effecting_digest());

    let acc = frame_accounting(2, MAX_PROOF_2_ACTION_BYTES).unwrap();
    assert_eq!(acc.bucket_bytes, 16_384);
    assert_eq!(acc.used_bytes, 16_384);
    assert_eq!(acc.remaining_bytes, 0);

    // One byte over budget is rejected.
    let too_big = vec![0u8; MAX_PROOF_2_ACTION_BYTES + 1];
    assert!(matches!(
        ActionBundle::new(
            2,
            0,
            vec![sample_action(1), sample_action(2)],
            1,
            too_big,
            [0u8; 64]
        ),
        Err(TxError::InvalidProofLen)
    ));

    // 8-action: max proof 9,132 B exactly fills 32,768 B.
    let proof8 = vec![0xBBu8; MAX_PROOF_8_ACTION_BYTES];
    let actions8: Vec<Action> = (0..8).map(|i| sample_action(i * 10)).collect();
    let bundle8 = ActionBundle::new(8, 0, actions8, 1, proof8, [0u8; 64]).unwrap();
    assert_eq!(bundle8.to_bytes().len(), 78 + 8 * 2_393 + 9_132);
    assert_eq!(bundle8.to_bytes().len(), 28_354);
    let acc8 = frame_accounting(8, MAX_PROOF_8_ACTION_BYTES).unwrap();
    assert_eq!(acc8.used_bytes, 32_768);
    assert_eq!(acc8.remaining_bytes, 0);

    // Illegal padded counts and action counts.
    assert_eq!(
        ActionBundle::new(4, 0, vec![sample_action(1); 4], 1, vec![], [0u8; 64]),
        Err(TxError::InvalidPaddedCount(4))
    );
    assert!(matches!(
        ActionBundle::new(2, 0, vec![sample_action(1)], 1, vec![], [0u8; 64]),
        Err(TxError::LimitExceeded(_))
    ));

    // Trailing byte rejected.
    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(ActionBundle::from_bytes(&bad), Err(TxError::InvalidLength));
}

fn sample_tx(padded: u8, proof_len: usize) -> TxEnvelope {
    let actions: Vec<Action> = (0..padded).map(|i| sample_action(i + 1)).collect();
    let bundle =
        ActionBundle::new(padded, 42, actions, 1, vec![7u8; proof_len], [5u8; 64]).unwrap();
    let transparent = TransparentBundle {
        inputs: vec![TransparentInput {
            prev_txid: [1u8; 32],
            prev_vout: 0,
            sequence: 0,
        }],
        outputs: vec![TransparentOutput {
            value_lem: 1_000,
            account_id: [2u8; 20],
        }],
    };
    let tdigest = transparent.digest().unwrap();
    let sdigest = bundle.effecting_digest();
    TxEnvelope {
        version: 1,
        network_id: Network::Mainnet.network_id(),
        consensus_branch: 1,
        header: TxHeader {
            expiry_height: 500,
            fee_lem: 320_000,
            anchor: AnchorRefWire {
                root: [3u8; 32],
                height: 100,
                block_time: 1_700_000_000,
            },
            transparent_digest: tdigest,
            shielded_digest: sdigest,
        },
        bundle: Some(bundle),
        transparent,
        memo_bundle: None,
    }
}

#[test]
fn txid_excludes_proof_and_signatures_wtxid_includes_them() {
    let tx = sample_tx(2, 1_000);
    let base = tx.txids();
    assert_eq!(base.encode().len(), 64);
    assert_eq!(Txids::decode(&base.encode()).unwrap(), base);
    assert_ne!(base.txid, base.wtxid);

    // Changing proof bytes changes only wtxid (via auth_digest), not txid.
    let mut tx2 = tx.clone();
    tx2.bundle.as_mut().unwrap().proof[0] ^= 0xFF;
    assert_eq!(tx2.txid(), tx.txid());
    assert_ne!(tx2.wtxid(), tx.wtxid());
    assert_ne!(tx2.auth_digest(), tx.auth_digest());

    // Changing binding_sig changes only wtxid.
    let mut tx3 = tx.clone();
    tx3.bundle.as_mut().unwrap().binding_sig[0] ^= 0x01;
    assert_eq!(tx3.txid(), tx.txid());
    assert_ne!(tx3.wtxid(), tx.wtxid());

    // Changing rk / spend_auth_sig changes only wtxid.
    let mut tx4 = tx.clone();
    tx4.bundle.as_mut().unwrap().actions[0].rk[0] ^= 0x01;
    assert_eq!(tx4.txid(), tx.txid());
    assert_ne!(tx4.wtxid(), tx.wtxid());
    let mut tx5 = tx.clone();
    tx5.bundle.as_mut().unwrap().actions[0].spend_auth_sig[0] ^= 0x01;
    assert_eq!(tx5.txid(), tx.txid());
    assert_ne!(tx5.wtxid(), tx.wtxid());

    // Changing effects (cmx, ciphertext, fee, anchor) changes txid.
    let mut tx6 = tx.clone();
    tx6.bundle.as_mut().unwrap().actions[0].cmx[0] ^= 0x01;
    assert_ne!(tx6.txid(), tx.txid());
    let mut tx7 = tx.clone();
    tx7.bundle.as_mut().unwrap().actions[0].enc_ciphertext[0] ^= 0x01;
    assert_ne!(tx7.txid(), tx.txid());
    let mut tx8 = tx.clone();
    tx8.header.fee_lem += 1;
    assert_ne!(tx8.txid(), tx.txid());
    let mut tx9 = tx.clone();
    tx9.header.anchor.block_time += 1;
    assert_ne!(tx9.txid(), tx.txid());
    let mut tx10 = tx.clone();
    tx10.header.anchor.root[0] ^= 1;
    assert_ne!(tx10.txid(), tx.txid());

    // Treasury-visible rk must not alter txid (already checked); value_balance does.
    let mut tx11 = tx.clone();
    tx11.bundle.as_mut().unwrap().value_balance += 1;
    assert_ne!(tx11.txid(), tx.txid());

    // sighash binds input index, branch, expiry and both digests.
    let s0 = tx.sighash(0);
    let s1 = tx.sighash(1);
    assert_ne!(s0, s1);
    assert_ne!(tx.sighash(0), tx2.sighash(0)); // auth digest changed -> sighash changed
    let mut tx12 = tx.clone();
    tx12.consensus_branch += 1;
    assert_ne!(tx12.sighash(0), s0);
    let mut tx13 = tx.clone();
    tx13.header.expiry_height += 1;
    assert_ne!(tx13.sighash(0), s0);
}

#[test]
fn tx_envelope_frame_budget_with_memo() {
    let tx = sample_tx(2, 8_000);
    tx.check_frame_budget().unwrap();
    // Memo chunk_count must match padded_count.
    let mut tx_bad_memo = tx.clone();
    tx_bad_memo.memo_bundle = Some(MemoBundle::from_body(8, b"x", [0u8; 16]).unwrap());
    assert!(matches!(
        tx_bad_memo.check_frame_budget(),
        Err(TxError::LimitExceeded(_))
    ));
    // Matching memo: 2 actions, proof 8,000 + memo 1,042 + actions 4,786 + fixed 78 + overhead 300
    // + transparent bundle (2 + 40 + 28 = 70) = 14,276 <= 16,384.
    let mut tx_ok = tx.clone();
    tx_ok.memo_bundle = Some(MemoBundle::from_body(2, b"hello", [1u8; 16]).unwrap());
    tx_ok.check_frame_budget().unwrap();
    // Too large proof pushes over the bucket.
    let tx_over = sample_tx(2, 8_000);
    let mut over = tx_over.clone();
    over.bundle.as_mut().unwrap().proof = vec![0u8; 12_000];
    assert!(matches!(
        over.check_frame_budget(),
        Err(TxError::FrameExceeded { .. })
    ));
    // Transparent-only tx (no bundle): allowed, memo not allowed.
    let mut transparent_only = tx.clone();
    transparent_only.bundle = None;
    transparent_only.header.shielded_digest = [0u8; 32];
    transparent_only.check_frame_budget().unwrap();
    transparent_only.memo_bundle = Some(MemoBundle::from_body(2, b"x", [0u8; 16]).unwrap());
    assert!(transparent_only.check_frame_budget().is_err());
}

#[test]
fn test_action_v1_wire_len_exact() {
    // Cloud-LEC v2.0 lock (#523): ACTION_V1_WIRE = 1,529 B = 160 + 1 + 1,304 + 64.
    let a = ActionV1 {
        cmx: [0x11; 32],
        nullifier: [0x22; 32],
        cv: [0x33; 32],
        rk: [0x44; 32],
        epk: [0x55; 32],
        view_tag: 0x66,
        enc_ct: [0x77; ACTION_V1_ENC_CT_BYTES],
        out_ct: [0x88; OUT_CIPHERTEXT_BYTES],
    };
    assert_eq!(ACTION_V1_WIRE_BYTES, 1_529);
    assert_eq!(ACTION_V1_PREFIX_BYTES + 1 + ACTION_V1_ENC_CT_BYTES + OUT_CIPHERTEXT_BYTES, 1_529);
    assert_eq!(160 + 1 + 1_304 + 64, 1_529);
    assert_eq!(XWING_CT_BYTES + 184, ACTION_V1_ENC_CT_BYTES);
    let bytes = a.to_bytes();
    assert_eq!(bytes.len(), 1_529);
    // Exact field offsets (§5.5 table).
    assert_eq!(&bytes[0..32], &[0x11; 32]); // cmx
    assert_eq!(&bytes[32..64], &[0x22; 32]); // nf
    assert_eq!(&bytes[64..96], &[0x33; 32]); // cv
    assert_eq!(&bytes[96..128], &[0x44; 32]); // rk
    assert_eq!(&bytes[128..160], &[0x55; 32]); // epk
    assert_eq!(bytes[160], 0x66); // view_tag (1 B)
    assert_eq!(&bytes[161..1465], &[0x77; 1304]); // enc_ct (X-Wing 1,120 + AEAD 184)
    assert_eq!(&bytes[1465..1529], &[0x88; 64]); // out_ct
    // Round-trip.
    assert_eq!(ActionV1::from_bytes(&bytes).unwrap(), a);
    // Reject non-exact lengths: 1,528 and 1,530 (and truncated/empty).
    let mut short = bytes.clone();
    short.pop();
    assert_eq!(short.len(), 1_528);
    assert_eq!(ActionV1::from_bytes(&short), Err(TxError::InvalidLength));
    let mut long = bytes.clone();
    long.push(0);
    assert_eq!(long.len(), 1_530);
    assert_eq!(ActionV1::from_bytes(&long), Err(TxError::InvalidLength));
    assert!(ActionV1::from_bytes(&[]).is_err());
    assert!(ActionV1::from_bytes(&bytes[..161]).is_err());

    // Bundle size arithmetic locked in the same spec table.
    assert_eq!(BUNDLE_HEADER_BYTES, 74);
    assert_eq!(BUNDLE_FIXED_OVERHEAD_BYTES, 206);
    assert_eq!(BUNDLE_FIXED_OVERHEAD_BYTES + 2 * ACTION_V1_WIRE_BYTES + 1_024, BUNDLE_2_MAXMEMO_BYTES);
    assert_eq!(BUNDLE_2_MAXMEMO_BYTES, 4_288);
    assert_eq!(BUNDLE_FIXED_OVERHEAD_BYTES + 8 * ACTION_V1_WIRE_BYTES + 4_096, BUNDLE_8_MAXMEMO_BYTES);
    assert_eq!(BUNDLE_8_MAXMEMO_BYTES, 16_534);
    assert_eq!(MAX_ACTION_WEIGHT, 8);
    assert_eq!(MAX_BUNDLES_PER_BLOCK, 2);
}

/// `#545`/Bob final check 1: the real field sizes must sum exactly to
/// `ACTION_V1_WIRE_LEN = 1,529` with zero silent padding at the frame tail, and the
/// one-byte view tag / 1,120 B X-Wing ct / 184 B AEAD split must be exact.
#[test]
fn action_v1_wire_field_math_has_zero_padding() {
    // Note plaintext = version(1)+pool(1)+value(8)+rseed(32)+rho(32)+div(11)+pk_d(32)+reserved(51).
    assert_eq!(1 + 1 + 8 + 32 + 32 + 11 + 32 + 51, NOTE_PLAINTEXT_BYTES);
    assert_eq!(NOTE_PLAINTEXT_BYTES, 168);
    // AEAD = 168 B plaintext + 16 B Poly1305 tag = 184 B (Bob #545 confirms 184 B).
    assert_eq!(NOTE_PLAINTEXT_BYTES + 16, 184);
    assert_eq!(ACTION_V1_ENC_CT_BYTES, XWING_CT_BYTES + 184);
    assert_eq!(ACTION_V1_ENC_CT_BYTES, 1_304);
    // Sum of actual serialized fields:
    let cmx = 32;
    let nf = 32;
    let cv = 32;
    let rk = 32;
    let epk = 32;
    let view_tag = ACTION_V1_VIEW_TAG_BYTES;
    let enc_ct = ACTION_V1_ENC_CT_BYTES;
    let out_ct = OUT_CIPHERTEXT_BYTES;
    assert_eq!(cmx + nf + cv + rk + epk, ACTION_V1_PREFIX_BYTES);
    assert_eq!(
        cmx + nf + cv + rk + epk + view_tag + enc_ct + out_ct,
        ACTION_V1_WIRE_BYTES
    );
    assert_eq!(ACTION_V1_WIRE_BYTES, 1_529);

    let a = ActionV1 {
        cmx: [0x01; 32],
        nullifier: [0x02; 32],
        cv: [0x03; 32],
        rk: [0x04; 32],
        epk: [0x05; 32],
        view_tag: 0x6A,
        enc_ct: [0x6B; ACTION_V1_ENC_CT_BYTES],
        out_ct: [0x6C; OUT_CIPHERTEXT_BYTES],
    };
    let bytes = a.to_bytes();
    assert_eq!(bytes.len(), 1_529);
    // No silent padding: every tail byte is out_ct; re-encoding the strict decode is
    // byte-identical to the input (canonical serialization is an involution here).
    assert_eq!(&bytes[1_529 - 64..], &[0x6C; 64]);
    let decoded = ActionV1::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.out_ct, [0x6C; 64]);
    assert_eq!(decoded.to_bytes(), bytes);
    // The AEAD part sits at enc_ct[1120..1304] (184 B) right after the X-Wing ct.
    assert_eq!(&bytes[161 + XWING_CT_BYTES..161 + ACTION_V1_ENC_CT_BYTES], &[0x6B; 184]);
    assert_eq!(&bytes[161..161 + XWING_CT_BYTES], &[0x6B; 1_120]);
}

/// Wave 2 fuzz: random mutations of the 1,529-byte ActionV1 wire frame never panic;
/// exact-length inputs always decode canonically, any other length is InvalidLength.
#[test]
fn action_v1_wire_decode_random_mutations_never_panic() {
    let a = ActionV1 {
        cmx: [0x11; 32],
        nullifier: [0x22; 32],
        cv: [0x33; 32],
        rk: [0x44; 32],
        epk: [0x55; 32],
        view_tag: 0x66,
        enc_ct: [0x77; ACTION_V1_ENC_CT_BYTES],
        out_ct: [0x88; OUT_CIPHERTEXT_BYTES],
    };
    let base = a.to_bytes();
    let mut x: u64 = 0xDEAD_BEEF_CAFE_1234;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..2_000 {
        let mut m = base.clone();
        let flips = 1 + (next() % 4) as usize;
        for _ in 0..flips {
            let pos = (next() as usize) % m.len();
            m[pos] ^= (1 + next() % 255) as u8;
        }
        let dec = ActionV1::from_bytes(&m).expect("exact 1,529 B always decodes");
        // The decoder must not ignore or pad any byte: re-encode is byte-identical.
        assert_eq!(dec.to_bytes(), m);
    }
    // Lengths other than 1,529 are rejected purely by length check; exact length with
    // arbitrary bytes decodes unmodified.
    for len in [0usize, 1, 160, 161, 1284, 1464, 1_528, 1_530, 2_048] {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next() & 0xff) as u8;
        }
        assert!(matches!(
            ActionV1::from_bytes(&buf),
            Err(TxError::InvalidLength)
        ));
    }
    let mut random_exact = vec![0u8; ACTION_V1_WIRE_BYTES];
    for b in &mut random_exact {
        *b = (next() & 0xff) as u8;
    }
    let dec = ActionV1::from_bytes(&random_exact).unwrap();
    assert_eq!(dec.to_bytes(), random_exact);
}
