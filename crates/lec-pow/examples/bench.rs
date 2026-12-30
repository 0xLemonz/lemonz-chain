use std::time::Instant;

fn main() {
    for n in 0u32..8 {
        let mut input = b"LemonzPoW_144_5 devnet benchmark input ".to_vec();
        input.extend_from_slice(&n.to_le_bytes());
        let t0 = Instant::now();
        let sol = lec_pow::solve_with_threads(&input, 4).expect("solver");
        println!(
            "nonce={} elapsed_ms={} found={}",
            n,
            t0.elapsed().as_millis(),
            sol.is_some()
        );
        if let Some(s) = sol {
            println!("solution_len={} hex={}", s.len(), hex::encode(&s));
            let t1 = Instant::now();
            for _ in 0..1000 {
                lec_pow::verify_solution(&input, &s).expect("verify");
            }
            println!("verify_1000_ms={}", t1.elapsed().as_millis());
            break;
        }
    }
}
