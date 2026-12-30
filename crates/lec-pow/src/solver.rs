//! Reference CPU Equihash(144,5) solver (Blueprint §5.2).
//!
//! Pure Rust, deterministic for a given input: BLAKE2b-144 leaves are generated in
//! parallel (rayon), sorted by the 24-bit Wagner collision prefix, and paired across
//! `k = 5` rounds (bucket occupancy ≈ 2, so the working set stays ≈ `2^25` entries per
//! round, matching standard Equihash 144,5 difficulty).
//!
//! Memory strategy: only the current and next round entry arrays are held in RAM
//! (≈ 0.8 GB + ≈ 0.7 GB peak). Parent links are written to bounded temporary files
//! (≈ 268 MB per round) and read back only for the handful of final residual-zero
//! candidates, keeping peak RSS comfortably below 2 GiB even under a 2 GiB data limit.
//! All temporary files are removed on drop (success or error).
//!
//! This solver is intended for desktop/server miners and benchmarks. It is **not**
//! compiled into Android cloud-miner code (`lec-pow` stays out of `lec-mobile-ffi`).

use crate::equihash::{
    encode_solution, inspect_solution, leaf_params, prefix24, verify_solution, xor_and_shift_16,
    xor_and_shift_18_to_16, EquihashError, HASH_BYTES, INITIAL_INDICES, SOLUTION_INDICES,
};
use core::fmt;
use rayon::prelude::*;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

/// Round-0 entry: full 144-bit leaf hash + initial index.
#[derive(Clone, Copy)]
struct Entry0 {
    hash: [u8; HASH_BYTES],
    id: u32,
}

/// Round >= 1 entry: residual hash (up to 120 bits, zero-padded to 16 B) + round id.
#[derive(Clone, Copy)]
struct Entry16 {
    hash: [u8; 16],
    id: u32,
}

/// Mining input (header prefix without solution bytes). At least one byte required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MiningInput {
    pub bytes: Vec<u8>,
}

impl MiningInput {
    pub fn new(bytes: Vec<u8>) -> Result<Self, EquihashError> {
        if bytes.is_empty() {
            return Err(EquihashError::EmptyInput);
        }
        Ok(MiningInput { bytes })
    }
}

/// Solver configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolverConfig {
    /// Number of worker threads (0/1 = current thread).
    pub threads: usize,
    /// Optional soft memory budget in MiB. The reference 144,5 solver holds ≈1.6 GiB of
    /// round arrays in RAM plus disk-backed parent links; requests below 512 MiB are
    /// rejected explicitly instead of silently truncating the search.
    pub memory_budget_mb: usize,
}

impl Default for SolverConfig {
    fn default() -> Self {
        SolverConfig {
            threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            memory_budget_mb: 2_048,
        }
    }
}

impl SolverConfig {
    fn validate(&self) -> Result<(), EquihashError> {
        if self.memory_budget_mb < 512 {
            return Err(EquihashError::MemoryBudgetTooSmall(self.memory_budget_mb));
        }
        Ok(())
    }

    fn build_pool(&self) -> Result<rayon::ThreadPool, EquihashError> {
        rayon::ThreadPoolBuilder::new()
            .num_threads(self.threads.max(1))
            .build()
            .map_err(|_| EquihashError::EmptyInput)
    }
}

/// Solve Equihash(144,5) for `input` using all available CPUs.
/// Returns `Ok(None)` when this input has no valid solution (random inputs average ≈ 2
/// solutions, so roughly 15% of inputs have none); miners should advance the nonce.
pub fn solve(input: &[u8]) -> Result<Option<Vec<u8>>, EquihashError> {
    let config = SolverConfig::default();
    solve_with_config(input, &config)
}

/// Solve with an explicit thread count.
pub fn solve_with_threads(input: &[u8], threads: usize) -> Result<Option<Vec<u8>>, EquihashError> {
    let config = SolverConfig {
        threads: threads.max(1),
        memory_budget_mb: 2_048,
    };
    solve_with_config(input, &config)
}

/// Solve with an explicit configuration (threads + memory budget).
pub fn solve_with_config(
    input: &[u8],
    config: &SolverConfig,
) -> Result<Option<Vec<u8>>, EquihashError> {
    if input.is_empty() {
        return Err(EquihashError::EmptyInput);
    }
    config.validate()?;
    let pool = config.build_pool()?;
    pool.install(|| solve_inner(input))
}

/// Disk-backed parent-link store. Each round's `(u32, u32)` pairs are written sequentially
/// and read at index `id` only during final solution reconstruction.
struct ParentStore {
    dir: PathBuf,
    prefix: String,
    paths: Vec<PathBuf>,
    read_files: Vec<Option<File>>,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl ParentStore {
    fn new() -> Result<Self, EquihashError> {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        // 144,5 needs ~1.1 GiB of parent-link scratch space. `/tmp` is often a small
        // tmpfs, so prefer an explicit env dir, then the working directory (cleaned up
        // on drop), and only then the OS temp dir.
        let dir = std::env::var_os("LEC_SOLVER_SCRATCH_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(std::env::temp_dir);
        if !dir.exists() {
            std::fs::create_dir_all(&dir).map_err(|e| EquihashError::Io(e.to_string()))?;
        }
        let prefix = format!("lec-equihash-{}-{n}", std::process::id());
        Ok(ParentStore {
            dir,
            prefix,
            paths: Vec::with_capacity(4),
            read_files: Vec::with_capacity(4),
        })
    }

    fn create_writer(&mut self, round: usize) -> Result<ParentWriter, EquihashError> {
        let path = self.dir.join(format!("{}-r{round}.bin", self.prefix));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| EquihashError::Io(e.to_string()))?;
        self.paths.push(path.clone());
        self.read_files.push(None);
        Ok(ParentWriter {
            path,
            writer: BufWriter::with_capacity(1 << 20, file),
        })
    }

    fn finish_writer(&mut self, writer: ParentWriter) -> Result<(), EquihashError> {
        writer
            .writer
            .into_inner()
            .map_err(|e| EquihashError::Io(e.to_string()))?
            .flush()
            .map_err(|e| EquihashError::Io(e.to_string()))?;
        Ok(())
    }

    fn get(&mut self, round: usize, id: u32) -> Option<(u32, u32)> {
        if self.read_files[round].is_none() {
            let path = self.paths[round].clone();
            let file = File::open(path).ok()?;
            self.read_files[round] = Some(file);
        }
        let file = self.read_files[round].as_mut()?;
        let offset = (id as u64).checked_mul(8)?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = [0u8; 8];
        file.read_exact(&mut buf).ok()?;
        let a = u32::from_le_bytes(buf[0..4].try_into().ok()?);
        let b = u32::from_le_bytes(buf[4..8].try_into().ok()?);
        Some((a, b))
    }
}

impl Drop for ParentStore {
    fn drop(&mut self) {
        self.read_files.clear();
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct ParentWriter {
    #[allow(dead_code)]
    path: PathBuf,
    writer: BufWriter<File>,
}

impl ParentWriter {
    #[inline]
    fn push(&mut self, a: u32, b: u32) -> Result<(), EquihashError> {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&a.to_le_bytes());
        buf[4..8].copy_from_slice(&b.to_le_bytes());
        self.writer
            .write_all(&buf)
            .map_err(|e| EquihashError::Io(e.to_string()))
    }
}

fn solve_inner(input: &[u8]) -> Result<Option<Vec<u8>>, EquihashError> {
    let n0 = INITIAL_INDICES as usize;
    let params = leaf_params();

    // Round 0: 2^25 leaf hashes, id == initial index.
    let mut r0: Vec<Entry0> = vec![
        Entry0 {
            hash: [0u8; HASH_BYTES],
            id: 0
        };
        n0
    ];
    r0.par_iter_mut().enumerate().for_each(|(idx, e)| {
        let mut state = params.to_state();
        state.update(input);
        state.update(&(idx as u32).to_le_bytes());
        let h = state.finalize();
        e.hash.copy_from_slice(h.as_bytes());
        e.id = idx as u32;
    });
    r0.par_sort_unstable_by(|a, b| {
        prefix24(&a.hash)
            .cmp(&prefix24(&b.hash))
            .then_with(|| a.hash.cmp(&b.hash))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut store = ParentStore::new()?;
    let mut writer = store.create_writer(0)?;

    // Round 1 transition: Entry0 -> Entry16 residual (120 bits).
    let cap = n0 + n0 / 8;
    let mut entries: Vec<Entry16> = Vec::with_capacity(cap);
    {
        let mut i = 0usize;
        while i < r0.len() {
            let p = prefix24(&r0[i].hash);
            let mut j = i + 1;
            while j < r0.len() && prefix24(&r0[j].hash) == p {
                j += 1;
            }
            for a in i..j {
                for b in (a + 1)..j {
                    let hash = xor_and_shift_18_to_16(&r0[a].hash, &r0[b].hash);
                    let id = entries.len() as u32;
                    entries.push(Entry16 { hash, id });
                    writer.push(r0[a].id, r0[b].id)?;
                }
            }
            i = j;
        }
    }
    store.finish_writer(writer)?;
    drop(r0);

    // Rounds 2..4: Entry16 -> Entry16.
    for round in 1..=3usize {
        entries.par_sort_unstable_by(|a, b| {
            prefix24(&a.hash)
                .cmp(&prefix24(&b.hash))
                .then_with(|| a.hash.cmp(&b.hash))
                .then_with(|| a.id.cmp(&b.id))
        });
        let cap = entries.len() + entries.len() / 8;
        let mut next: Vec<Entry16> = Vec::with_capacity(cap);
        let mut w = store.create_writer(round)?;
        {
            let mut i = 0usize;
            while i < entries.len() {
                let p = prefix24(&entries[i].hash);
                let mut j = i + 1;
                while j < entries.len() && prefix24(&entries[j].hash) == p {
                    j += 1;
                }
                for a in i..j {
                    for b in (a + 1)..j {
                        let hash = xor_and_shift_16(&entries[a].hash, &entries[b].hash);
                        let id = next.len() as u32;
                        next.push(Entry16 { hash, id });
                        w.push(entries[a].id, entries[b].id)?;
                    }
                }
                i = j;
            }
        }
        store.finish_writer(w)?;
        drop(entries);
        entries = next;
    }

    // Final round (round 5): pair residual-48-bit entries, drop 24 matched bits and keep
    // candidates whose remaining 24 bits are zero.
    entries.par_sort_unstable_by(|a, b| {
        prefix24(&a.hash)
            .cmp(&prefix24(&b.hash))
            .then_with(|| a.hash.cmp(&b.hash))
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut candidates: Vec<(u32, u32)> = Vec::new();
    let mut i = 0usize;
    while i < entries.len() {
        let p = prefix24(&entries[i].hash);
        let mut j = i + 1;
        while j < entries.len() && prefix24(&entries[j].hash) == p {
            j += 1;
        }
        for a in i..j {
            for b in (a + 1)..j {
                let residual = xor_and_shift_16(&entries[a].hash, &entries[b].hash);
                if residual.iter().all(|&x| x == 0) {
                    candidates.push((entries[a].id, entries[b].id));
                }
            }
        }
        i = j;
    }
    // Free the last entry array before reconstruction (keeps peak lower).
    drop(entries);

    for (a, b) in candidates {
        let mut indices = Vec::with_capacity(SOLUTION_INDICES);
        expand_round(4, a, &mut store, &mut indices);
        expand_round(4, b, &mut store, &mut indices);
        if indices.len() != SOLUTION_INDICES {
            continue;
        }
        // Canonicalize the Wagner-tree child order (W-1): every internal node must have
        // left < right by (node hash, leaf-index slice) so each solution set has exactly
        // one accepted byte encoding.
        let mut leaf_hashes: Vec<(u32, [u8; HASH_BYTES])> = indices
            .iter()
            .map(|&idx| {
                let mut state = params.to_state();
                state.update(input);
                state.update(&idx.to_le_bytes());
                let h = state.finalize();
                let mut out = [0u8; HASH_BYTES];
                out.copy_from_slice(h.as_bytes());
                (idx, out)
            })
            .collect();
        canonicalize_tree(&mut leaf_hashes);
        let mut arr = [0u32; SOLUTION_INDICES];
        for (slot, (idx, _)) in arr.iter_mut().zip(leaf_hashes.iter()) {
            *slot = *idx;
        }
        let solution = encode_solution(&arr);
        if inspect_solution(&solution).is_ok() && verify_solution(input, &solution).is_ok() {
            return Ok(Some(solution));
        }
    }
    Ok(None)
}

/// Recursively order the binary tree of leaves in canonical form: at each internal node
/// the left subtree precedes the right subtree by `(node hash bytes, leaf-index slice)`.
/// Returns the node hash (18 bytes for a leaf, 16-byte residual for internal nodes).
fn canonicalize_tree(node: &mut [(u32, [u8; HASH_BYTES])]) -> Vec<u8> {
    if node.len() == 1 {
        return node[0].1.to_vec();
    }
    let mid = node.len() / 2;
    let (left, right) = node.split_at_mut(mid);
    let hl = canonicalize_tree(left);
    let hr = canonicalize_tree(right);
    let ord = hl.cmp(&hr).then_with(|| {
        left.iter()
            .map(|e| e.0)
            .cmp(right.iter().map(|e| e.0))
    });
    let parent = if hl.len() == HASH_BYTES {
        let mut a = [0u8; HASH_BYTES];
        let mut b = [0u8; HASH_BYTES];
        a.copy_from_slice(&hl);
        b.copy_from_slice(&hr);
        xor_and_shift_18_to_16(&a, &b).to_vec()
    } else {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        a.copy_from_slice(&hl);
        b.copy_from_slice(&hr);
        xor_and_shift_16(&a, &b).to_vec()
    };
    if ord == core::cmp::Ordering::Greater {
        node.rotate_left(mid);
    }
    parent
}

/// Recursively expand a round-`round` entry ID into its leaf indices using the temp store.
fn expand_round(round: usize, id: u32, store: &mut ParentStore, out: &mut Vec<u32>) {
    if round == 0 {
        out.push(id);
        return;
    }
    let Some(pair) = store.get(round - 1, id) else {
        return;
    };
    expand_round(round - 1, pair.0, store, out);
    expand_round(round - 1, pair.1, store, out);
}

impl fmt::Display for SolverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "threads={} memory_budget_mb={}",
            self.threads, self.memory_budget_mb
        )
    }
}
