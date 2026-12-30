use lec_pow::equihash::{
    big_endian_le, pow_hash, verify_pow, verify_solution, verify_solution_with_personalization,
    EquihashError, PERSONALIZATION, SOLUTION_BYTES,
};
use lec_pow::header::{BlockHeader, HEADER_PREFIX_LEN, NONCE_OFFSET};
use std::time::Instant;

fn vector_input() -> Vec<u8> {
    let mut input = b"LemonzPoW_144_5 devnet benchmark input ".to_vec();
    input.extend_from_slice(&0u32.to_le_bytes());
    input
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[test]
fn equihash_known_vectors_verify_and_reject_tampering() {
    let input = vector_input();
    // Valid Equihash(144,5) solution (reference solver vector #1).
    let sol1 = hex_bytes(
        "d1eae959b0b3d909327ceba5ae1b824d75e6f15410a4cba5c638a98c65ea7dc6\
         b4b26713466a0760d691345d32b8a4efcbb73b6fcdb4bb539d7f7937aa2e24682\
         8e942f197c50e744dd8adfb84f5dfc60e54fdca9cb012cac4a9e2971989b3b80\
         b99343f",
    );
    // Valid solution produced deterministically by the reference solver (vector #2).
    let sol2 = hex_bytes(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e1504e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b7b3661a4",
    );
    assert_eq!(sol1.len(), SOLUTION_BYTES);
    assert_eq!(sol2.len(), SOLUTION_BYTES);
    verify_solution(&input, &sol1).expect("vector 1 valid");
    verify_solution(&input, &sol2).expect("vector 2 valid");

    // Wrong personalization must reject a solution made for LemonzPoW_144_5.
    assert_eq!(
        verify_solution_with_personalization(&input, &sol1, b"ZcashPoW_144_5_"),
        Err(EquihashError::InvalidSolution)
    );
    assert_eq!(
        verify_solution_with_personalization(&input, &sol1, b"OtherPoW_144_5\x00"),
        Err(EquihashError::InvalidSolution)
    );
    assert_eq!(PERSONALIZATION, b"LemonzPoW_144_5");

    // Tampered last index (bit flip) must not verify.
    let mut tampered = sol1.clone();
    tampered[99] ^= 0x01;
    assert!(verify_solution(&input, &tampered).is_err());

    // Wrong input (nonce changed) must not verify.
    let mut input2 = input.clone();
    input2[0] ^= 0x01;
    assert_eq!(
        verify_solution(&input2, &sol1),
        Err(EquihashError::InvalidSolution)
    );

    // Wrong length.
    assert_eq!(
        verify_solution(&input, &sol1[..99]),
        Err(EquihashError::WrongSolutionLength(99))
    );
}

#[test]
fn pow_hash_target_boundaries() {
    let input = vector_input();
    let sol = hex_bytes(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e1504e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b7b3661a4",
    );
    let hash = pow_hash(&input, &sol);
    assert_eq!(hash.len(), 32);

    // Max target accepts everything (and equals target boundary).
    let max_target = [0xffu8; 32];
    assert!(big_endian_le(&hash, &max_target));
    assert_eq!(verify_pow(&input, &sol, &max_target).unwrap(), hash);

    // Exact target passes (<=).
    assert_eq!(verify_pow(&input, &sol, &hash).unwrap(), hash);

    // One below the hash must fail (unless hash is zero).
    let mut tighter = hash;
    let mut i = 31usize;
    loop {
        if tighter[i] > 0 {
            tighter[i] -= 1;
            break;
        }
        tighter[i] = 0xff;
        if i == 0 {
            break;
        }
        i -= 1;
    }
    assert!(verify_pow(&input, &sol, &tighter).is_err());
    assert_eq!(
        verify_pow(&input, &sol, &[0u8; 32]),
        Err(EquihashError::TargetNotMet)
    );
}

#[test]
fn verifier_batch_under_250ms() {
    let input = vector_input();
    let sol = hex_bytes(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e1504e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b7b3661a4",
    );
    let t0 = Instant::now();
    for _ in 0..1000 {
        verify_solution(&input, &sol).unwrap();
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() < 250,
        "1000 verifications took {} ms",
        elapsed.as_millis()
    );
}

#[test]
fn solver_produces_deterministic_real_solution() {
    let input = vector_input();
    let sol = lec_pow::solve_with_threads(&input, 4)
        .expect("solver error")
        .expect("known input has a solution");
    assert_eq!(sol.len(), SOLUTION_BYTES);
    let expected = hex_bytes(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e1504e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b7b3661a4",
    );
    assert_eq!(
        sol, expected,
        "solver must return the deterministic solution"
    );
    verify_solution(&input, &sol).unwrap();
    // Low-difficulty target acceptance through the full Pow verifier.
    let pow = verify_pow(&input, &sol, &[0xffu8; 32]).unwrap();
    assert_eq!(pow, pow_hash(&input, &sol));
}

#[test]
fn header_wire_roundtrip_offsets_and_time_rules() {
    let header = BlockHeader {
        version: 1,
        network_id: 0x44,
        consensus_branch: 1,
        height: 42,
        epoch: 0,
        prev_hash: [0x11; 32],
        tx_commitment: [0x22; 32],
        block_auth_commitment: [0x33; 32],
        note_root: [0x44; 32],
        nullifier_root: [0x55; 32],
        subtree_roots_digest: [0x66; 32],
        value_pools_root: [0x77; 32],
        turnstile_root: [0x88; 32],
        validator_set_root: [0x99; 32],
        finalized_epoch: 0,
        finalized_hash: [0u8; 32],
        timestamp: 1_800_000_000,
        target: [0xffu8; 32],
        nonce: [0xab; 32],
        equihash_solution: vec![0u8; SOLUTION_BYTES],
    };
    let prefix = header.header_without_solution_bytes();
    assert_eq!(prefix.len(), HEADER_PREFIX_LEN);
    assert_eq!(&prefix[NONCE_OFFSET..NONCE_OFFSET + 32], &[0xab; 32]);
    let full = header.to_bytes();
    let decoded = BlockHeader::from_bytes(&full).unwrap();
    assert_eq!(decoded, header);
    // Trailing bytes rejected.
    let mut extra = full.clone();
    extra.push(0);
    assert!(BlockHeader::from_bytes(&extra).is_err());

    // MTP(11): timestamp must be greater than median and parent, <= now + 90.
    let times = [100u64, 200, 300, 400, 500, 600, 700, 800, 900, 1000, 1100];
    assert!(lec_pow::validate_header_timestamp(1200, &times, 1200).is_ok());
    assert!(lec_pow::validate_header_timestamp(1100, &times, 1200).is_err());
    // timestamp 1200 is valid only when now+90 >= 1200, i.e. now >= 1110.
    assert!(lec_pow::validate_header_timestamp(1200, &times, 1109).is_err());
    assert!(lec_pow::validate_header_timestamp(1200, &times, 1110).is_ok());
}
