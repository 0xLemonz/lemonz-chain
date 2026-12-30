//! Phase F adversarial / property / fuzz tests for `lec-pow`:
//! malformed Equihash(144,5) solutions, bit-flip mutation fuzz, random fuzz,
//! personalization/input binding, PoW target boundaries and malformed header wire.

use lec_pow::equihash::{
    decode_solution, encode_solution, inspect_solution, pow_hash, verify_pow, verify_solution,
    verify_solution_with_personalization, EquihashError, SOLUTION_BYTES, SOLUTION_INDICES,
};
use lec_pow::header::{BlockHeader, NONCE_OFFSET};
use std::collections::HashSet;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }
    fn bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn vector_input() -> Vec<u8> {
    let mut input = b"LemonzPoW_144_5 devnet benchmark input ".to_vec();
    input.extend_from_slice(&0u32.to_le_bytes());
    input
}

fn valid_solution() -> Vec<u8> {
    hex::decode(
        "163bd03561b70a1a4aba50fc75fee5dda8ba907677aa9db7666f6307f609eb4f\
         5809adfa95e92cee4226cdcf2f3312264e15d1eae959b0b3d909327ceba53e15\
         04e972a9b16e0836d599c7df976f93c1253992a6b303302b53ef132795714c2b\
         7b3661a4",
    )
    .unwrap()
}

#[test]
fn equihash_malformed_and_mutation_fuzz() {
    let input = vector_input();
    let sol = valid_solution();
    verify_solution(&input, &sol).unwrap();

    // Wrong lengths (truncated and extended) → WrongSolutionLength + E-0602.
    for bad_len in [0usize, 1, 50, 99, 101, 512] {
        let mut s = sol.clone();
        s.resize(bad_len, 0);
        match verify_solution(&input, &s) {
            Err(EquihashError::WrongSolutionLength(n)) => assert_eq!(n, bad_len),
            other => panic!("len {bad_len} not rejected as wrong length: {other:?}"),
        }
        assert_eq!(verify_solution(&input, &s).unwrap_err().code(), "E-0602");
    }

    // Empty input rejected even with a valid solution.
    assert_eq!(verify_solution(&[], &sol), Err(EquihashError::EmptyInput));

    // Duplicate indices (all 32 indices equal) → DuplicateIndex, never accepted.
    let dup = encode_solution(&[7u32; SOLUTION_INDICES]);
    assert_eq!(inspect_solution(&dup), Err(EquihashError::DuplicateIndex));
    assert_eq!(
        verify_solution(&input, &dup),
        Err(EquihashError::DuplicateIndex)
    );
    let zeros = vec![0u8; SOLUTION_BYTES];
    assert_eq!(
        verify_solution(&input, &zeros),
        Err(EquihashError::DuplicateIndex)
    );

    // Decoded indices match the original solution and are distinct/in range.
    let idx = decode_solution(&sol).unwrap();
    assert_eq!(encode_solution(&idx), sol);
    let uniq: HashSet<u32> = idx.iter().copied().collect();
    assert_eq!(uniq.len(), idx.len());

    // Single-bit flip fuzz over ALL 800 bits of the valid solution: every mutation must fail.
    for bit in 0..(SOLUTION_BYTES * 8) {
        let mut m = sol.clone();
        m[bit / 8] ^= 1 << (bit % 8);
        assert!(
            verify_solution(&input, &m).is_err(),
            "bit flip {bit} still verified"
        );
    }

    // Random 100-byte solutions: never accepted, never panic.
    let mut rng = Rng::new(0xE0E1_E2E3_E4E5_E6E7);
    for _ in 0..200 {
        let mut s = vec![0u8; SOLUTION_BYTES];
        rng.bytes(&mut s);
        let r = verify_solution(&input, &s);
        assert!(r.is_err(), "random solution verified");
        assert_eq!(r.unwrap_err().code(), "E-0602");
    }

    // Random inputs with a fixed valid solution: never accepted.
    for _ in 0..100 {
        let mut inp = vec![0u8; 1 + (rng.next_u64() % 200) as usize];
        rng.bytes(&mut inp);
        assert!(
            verify_solution(&inp, &sol).is_err(),
            "valid solution accepted for a different input"
        );
    }

    // Random personalizations must reject a solution bound to LemonzPoW_144_5.
    for _ in 0..16 {
        let mut p = [0u8; 16];
        rng.bytes(&mut p);
        assert_eq!(
            verify_solution_with_personalization(&input, &sol, &p),
            Err(EquihashError::InvalidSolution)
        );
    }
    assert_eq!(
        verify_solution_with_personalization(&input, &sol, b""),
        Err(EquihashError::InvalidSolution)
    );

    // PoW hash binds both the input and the solution bytes.
    let h1 = pow_hash(&input, &sol);
    let mut m = sol.clone();
    m[0] ^= 1;
    assert_ne!(pow_hash(&input, &m), h1);
    let mut inp2 = input.clone();
    inp2[3] ^= 1;
    assert_ne!(pow_hash(&inp2, &sol), h1);

    // verify_pow: zero target rejected even with a valid solution; invalid solution is
    // rejected with E-0602 regardless of the target; max target accepts.
    assert_eq!(
        verify_pow(&input, &sol, &[0u8; 32]),
        Err(EquihashError::TargetNotMet)
    );
    assert_eq!(
        verify_pow(&input, &m, &[0xffu8; 32]),
        Err(EquihashError::InvalidSolution)
    );
    assert_eq!(verify_pow(&input, &sol, &[0xffu8; 32]).unwrap(), h1);
}

#[test]
fn header_malformed_wire_and_pow_tamper_fuzz() {
    let header = BlockHeader {
        version: 1,
        network_id: 0x44,
        consensus_branch: 1,
        height: 7,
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
    // Wire length and truncation/trailing-byte rejections.
    let full = header.to_bytes();
    assert_eq!(
        full.len(),
        lec_pow::header::HEADER_PREFIX_LEN + SOLUTION_BYTES
    );
    for cut in [0usize, 1, 100, 384, full.len() - 1] {
        assert!(
            BlockHeader::from_bytes(&full[..cut]).is_err(),
            "truncated header of {cut} bytes decoded"
        );
    }
    let mut extended = full.clone();
    extended.extend_from_slice(&[0u8, 1, 2]);
    assert!(BlockHeader::from_bytes(&extended).is_err());

    // solution_len field != 100 rejected.
    let mut bad_len = full.clone();
    let len_off = lec_pow::header::HEADER_PREFIX_LEN - 2;
    bad_len[len_off..len_off + 2].copy_from_slice(&99u16.to_le_bytes());
    assert!(BlockHeader::from_bytes(&bad_len).is_err());
    let mut bad_len = full.clone();
    bad_len[len_off..len_off + 2].copy_from_slice(&101u16.to_le_bytes());
    assert!(BlockHeader::from_bytes(&bad_len).is_err());

    // Wire roundtrip preserves fields and PoW hash.
    let decoded = BlockHeader::from_bytes(&full).unwrap();
    assert_eq!(decoded, header);
    assert_eq!(decoded.pow_hash(), header.pow_hash());
    // Nonce sits at the documented wire offset.
    assert_eq!(&full[NONCE_OFFSET..NONCE_OFFSET + 32], &header.nonce);

    // validate_pow rejections on a malformed (all-zero) solution.
    assert!(matches!(
        header.validate_pow(&[0xffu8; 32]),
        Err(lec_pow::header::HeaderError::Pow(
            EquihashError::DuplicateIndex
        ))
    ));
    // Wrong expected target (non-zero target field).
    assert!(matches!(
        header.validate_pow(&[0xfeu8; 32]),
        Err(lec_pow::header::HeaderError::WrongTarget)
    ));
    // Zero target field → ZeroTarget.
    let mut zero_target = header.clone();
    zero_target.target = [0u8; 32];
    assert!(matches!(
        zero_target.validate_pow(&[0u8; 32]),
        Err(lec_pow::header::HeaderError::ZeroTarget)
    ));
    // Tampered solution length inside the header object → InvalidEncoding.
    let mut bad_sol = header.clone();
    bad_sol.equihash_solution = vec![0u8; 99];
    assert!(matches!(
        bad_sol.validate_pow(&[0xffu8; 32]),
        Err(lec_pow::header::HeaderError::InvalidEncoding(_))
    ));
    // Every full-solution mutation is rejected.
    for pos in [0usize, 25, 50, 75, 99] {
        let mut m = header.clone();
        m.equihash_solution[pos] ^= 0x01;
        assert!(m.validate_pow(&[0xffu8; 32]).is_err());
    }
    // Tampered nonce changes the PoW hash and cannot keep the zero solution valid.
    let mut m = header.clone();
    m.nonce[0] ^= 0x01;
    assert_ne!(m.pow_hash(), header.pow_hash());
    assert!(m.validate_pow(&[0xffu8; 32]).is_err());

    // Timestamp rule boundaries: exactly now+90 ok, now+91 rejected.
    let parent_times = [1_799_999_900u64, 1_800_000_000];
    assert!(
        lec_pow::validate_header_timestamp(1_800_000_001, &parent_times, 1_800_000_000).is_ok()
    );
    assert!(
        lec_pow::validate_header_timestamp(1_800_000_091, &parent_times, 1_800_000_000).is_err()
    );
    assert!(
        lec_pow::validate_header_timestamp(1_800_000_090, &parent_times, 1_800_000_000).is_ok()
    );
    assert!(
        lec_pow::validate_header_timestamp(1_800_000_000, &parent_times, 1_800_000_000).is_err()
    );
}

#[test]
fn test_equihash_reject_permuted_solution() {
    let input = vector_input();
    let sol = valid_solution();
    verify_solution(&input, &sol).expect("canonical solver vector");
    let base = decode_solution(&sol).unwrap();

    // W-1 attack: a free permutation of the 32 indices used to be accepted with a fresh
    // pow_hash (32! bypass). Every non-canonical permutation must now be rejected.
    // 1) swap two leaf siblings (tree structure intact, order reversed → NonCanonicalOrder).
    let mut swapped = base;
    swapped.swap(0, 1);
    let swapped_bytes = encode_solution(&swapped);
    assert_eq!(
        verify_solution(&input, &swapped_bytes),
        Err(EquihashError::NonCanonicalOrder)
    );
    // 2) reverse the whole index list.
    let mut reversed = base;
    reversed.reverse();
    assert_eq!(
        verify_solution(&input, &encode_solution(&reversed)),
        Err(EquihashError::NonCanonicalOrder)
    );
    // 3) swap two subtrees at level 2 (sibling subtree swap).
    let mut subtree_swap = base;
    for i in 0..8 {
        subtree_swap.swap(i, i + 8);
    }
    assert_eq!(
        verify_solution(&input, &encode_solution(&subtree_swap)),
        Err(EquihashError::NonCanonicalOrder)
    );
    // 4) many random permutations: XOR stays zero, every one must be rejected, and the
    // pow_hash of a permutation must never be accepted as a valid solution.
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF1);
    for _ in 0..64 {
        let mut p = base;
        for i in (1..SOLUTION_INDICES).rev() {
            let j = (rng.next_u64() % (i as u64 + 1)) as usize;
            p.swap(i, j);
        }
        let bytes = encode_solution(&p);
        // Same set of indices → global XOR is still zero, but only the canonical order is
        // accepted.
        let r = verify_solution(&input, &bytes);
        if bytes == sol {
            assert!(r.is_ok());
        } else {
            assert!(r.is_err(), "permuted XOR-valid solution was accepted");
        }
    }
    // 5) a permutation is NOT a valid PoW solution even with a max target.
    assert!(verify_pow(&input, &swapped_bytes, &[0xffu8; 32]).is_err());
}

#[test]
fn test_equihash_reject_bad_wagner_collision() {
    let input = vector_input();
    let sol = valid_solution();
    let base = decode_solution(&sol).unwrap();
    // Permute the same XOR-zero set across pair boundaries: global XOR is still zero and
    // all indices are distinct, but the depth-5 Wagner collision tree no longer holds.
    for (i, j) in [(0usize, 2usize), (1, 6), (5, 19), (10, 31)] {
        let mut p = base;
        p.swap(i, j);
        let bytes = encode_solution(&p);
        assert_eq!(
            verify_solution(&input, &bytes),
            Err(EquihashError::InvalidSolution),
            "non-tree permutation swap({i},{j}) must fail the Wagner collision check"
        );
        // And specifically NOT be misclassified as a valid order.
        assert_ne!(
            verify_solution(&input, &bytes),
            Err(EquihashError::NonCanonicalOrder)
        );
    }
}

#[test]
fn test_equihash_first_leaf_order_enforced() {
    // Construct a canonical solution, then flip the order of the last-level halves only:
    // the two 16-leaf subtrees have identical residual hashes (root XOR is zero), so the
    // leaf-index tie-break is the ONLY thing fixing their order. Swapping the two halves
    // must still be rejected (otherwise a 2× factor would remain).
    let input = vector_input();
    let sol = valid_solution();
    let base = decode_solution(&sol).unwrap();
    let mut halves = base;
    for i in 0..16 {
        halves.swap(i, i + 16);
    }
    let r = verify_solution(&input, &encode_solution(&halves));
    assert!(
        matches!(r, Err(EquihashError::NonCanonicalOrder) | Err(EquihashError::InvalidSolution)),
        "top-level half swap must be rejected: {r:?}"
    );
}
