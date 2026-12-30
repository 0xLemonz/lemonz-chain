# Phase B — Consensus, Node, Storage, Miner & Security Notes

## 1. `lec-pow` (Equihash 144,5 + LWMA-1 + header/time)

* **Equihash(144,5)** pure Rust, BLAKE2b personalization **`LemonzPoW_144_5`** (15 bytes,
  BLAKE2b zero-pads to 16):
  * per-leaf hash: `BLAKE2b-144(input || index_le32)` for `index ∈ [0, 2^25)`;
  * Wagner collision prefix: **24 bits** per round (`n/(k+1)`), 5 rounds; index encoding
    width **25 bits**; solution = **100 bytes** (32 × 25-bit little-endian bit packing);
  * residual after dropping 5×24 = 120 bits is 24 bits and must be zero (32 distinct
    indices XOR to zero over all 144 bits);
  * `pow_hash = BLAKE2b-256(personal="LemonzPoW_144_5", header_without_solution || solution)`;
    `pow_hash <= target` big-endian; verifier does 32 leaf hashes + one XOR (measured
    ~6 µs/verify, 1,000 verifications ≈ 6 ms).
* Solver is a deterministic reference CPU solver (rayon parallel leaf generation +
  deterministic total-order sort on `(prefix, hash, id)`). Parent links are kept in
  bounded temporary files (scratch dir: `LEC_SOLVER_SCRATCH_DIR`, else CWD) so peak RSS
  stays below the 2 GiB container data limit; ~18 s/solution on 4 vCPU. The solver
  returns `None` for inputs with no solution (~15% of random inputs); miners increment
  the nonce.
* **Header**: 9 × 32-byte fields (prev, tx, block-auth, note, nullifier, subtree digest,
  value-pools, turnstile, validator-set), `nonce` at byte offset **385**,
  `header_without_solution_bytes()` length **419** (includes fixed solution length 100,
  excludes solution bytes). Canonical block id is BLAKE3 domain
  `LEC-v1-block-header`; PoW hash is BLAKE2b above.
* **LWMA-1**: `N=60`, `T=60 s`, each interval clamped `[10, 360] s`, newest weight `L`,
  oldest `1`, `D_next = floor(D_prev*60/A)`, clamp `[D_prev/2, 2*D_prev]`,
  `target=floor(2^256/D)` (256-bit big-endian), chainwork `floor(2^256/target)` in
  `u128` saturating.
* **MTP(11)** + future skew: timestamp must be `> parent.time`, `> median(last 11)`, and
  `<= local_clock + 90 s` (brief override of blueprint's 120 s).

## 2. `lec-finality` (LEC-Crosslink Trailing BFT)

* `Epoch=60`, `M=64` equal-weight validators, `B_val=2,500 LEC`, quorum `floor(2n/3)+1`
  (43/64), `signer_bitmap: u64`, trailing depth `>= 2`.
* Consensus signatures: RedPallas (Pallas, 64-byte signatures) per validator. A QC stores
  the exact per-signer signatures plus a binding BLAKE3 aggregate transcript
  `aggregate_sig`; verification rechecks every signature against its bitmap slot and the
  recomputed content digest. (`vote_digest` = vote content excluding signer index/sig;
  per-signer message = `BLAKE3("LEC-v1-finality-vote-sign" || vote_digest || index)`.)
* **Sticky fork choice** (`fork.rs`, Steering #298): a heavier PoW chain that does not
  extend the latest finalized checkpoint is deterministically rejected
  (`ConflictingWithFinality`), independent of chainwork. Valid descendants compare
  chainwork; ties use lexicographically smaller hash. Reorg targets below finalized
  height are rejected; target at finalized height must match finalized hash.
* **Genesis bootstrap auto-sunset** (Steering #298):
  * `epoch < 720`: 7 genesis bootstrap keys, quorum `>= 5/7`; the 20% BFT subsidy share
    is routed to the Lockbox (miner 70%, Lockbox 30% incl. own 10%; zero personal
    validator reward); `BootstrapPolicy::bootstrap_vote_authorized` enforces keys.
  * at epoch 720 (or extended boundary): handoff only if `>= 4` bonded validators
    (`bond >= B_val`, non-tombstoned, active). Otherwise bootstrap automatically extends
    `+120` epochs. Once handed off, bootstrap keys are permanently rejected
    (`BootstrapKeyRejected`) and are also excluded from normal post-handoff committee
    snapshots even if they attempt to register with a bond, covered by negative tests.
* **Slashing**: `DoubleVote` (same validator, same epoch+round, different checkpoint
  hash) and `SurroundVote` (same epoch, different rounds, different hashes) with two
  valid Precommits produce `SlashTx` for the full `B_val`: 50% reporter `tu` + 50%
  Lockbox, no burn. `TurnstileState::apply_slash` preserves total supply.
* Finality book snapshots (policy/finalized/certs/observed votes) are canonical binary
  (`LECFIN1\0`) and persisted with node state snapshots.

## 3. `lec-storage` (pure-Rust crash-safe WAL + snapshots)

* No RocksDB/C++ FFI. `blocks.wal`: `magic "LECWAL1\0"`; records are
  `u32 len || u8 kind || payload || u32 crc32`; torn/corrupt tail is ignored on recovery
  (`repaired_tail()`), valid prefix preserved.
* Atomic snapshot files `snapshots/snap-<height>-<hash>.lecstate` (magic `LECSNP1\0`,
  BLAKE3 checksum recorded in the WAL): temp write → fsync → rename; WAL block record
  carries snapshot filename + checksum so block+snapshot commit is atomic.
* Snapshot payload contains:
  * `ChainStateSnapshot`: NCT (depth-32, leaves + depth-16 SubtreeRoots metadata), IMT
    (exact insertion-order leaves), AnchorRing, TurnstileState, FeeSchedule,
    ValidatorRegistry, header history, last-block txids;
  * finality book blob.
* Indexes: blocks by height/hash, confirmation/tx index **by txid only** (never wtxid),
  depth-16 SubtreeRoots index, finalized height/epoch/hash/cert digest.
* `rollback_to(target)` rejects targets below finalized (and hash mismatch at finalized
  height), appends `Rollback` WAL record + fsync first, then truncates blocks,
  tx_index, subtree_index, snapshot_index and removes obsolete snapshot files. On reopen
  the rollback is replayed deterministically. Node restores `ChainState` (NCT, IMT,
  AnchorRing, Turnstile, anchor history) from latest snapshot ≤ target and replays any
  remaining blocks.

## 4. `lec-node`, `lemonzd`, `lemonz-miner`

* `lec-node` ties `lec-state` + `lec-pow` + `lec-finality` + `lec-storage` +
  `lec-circuits` (Halo2 IPA `CircuitVerifier2`/`CircuitVerifier8` real VK setup and
  verification wrapper).
* Block validation: header link/epoch/network/branch, MTP(11)+future skew, LWMA-1 target,
  Equihash solution + PoW hash, finalized checkpoint linkage, validator-set root
  (bootstrap or bonded snapshot), tx commitment + block-auth commitment, STF roots
  (note/nullifier/turnstile/subtree digest/value-pools), Turnstile invariant.
* Block templates: deterministic epoch-boundary bootstrap handoff, mempool selection
  against a probe state, `header_prefix` (419 B) + `nonce_offset` (385), target,
  timestamp, tx hexes, subsidy, payout address metadata. Miner only receives an address.
* JSON-RPC loopback (`POST /`): `getinfo`, `getblocktemplate`, `submitblock`, `getblock`,
  `sendrawtransaction`, `getfinality`, `getturnstile` (+ `lec_*` aliases). Unknown methods
  return JSON-RPC error with `E-0903`; no request bodies/txids/cookie are logged.
* **Operational security** (Steering #300):
  * RPC bind must be loopback (default `127.0.0.1:<network rpc port>`), non-loopback is
    rejected `E-0904`.
  * Auth cookie `<data_dir>/rpc.cookie`, 32 random bytes hex (64 chars), mode `0600` on
    Unix; every RPC needs `Authorization: Bearer <cookie>`; removed on clean shutdown
    (Drop / `RpcServer::shutdown()`), covered by tests.
  * `lemonz-miner` accepts only a payout address (`--coinbase-address`,
    `--coinbase_address`, `--reward-address` alias) and auth cookie file; secret key
    flags (`--spend-key`, `--view-key`, `--seed`, `--ask`, `--ivk`, `--ovk`, `--qsk`, …)
    are rejected with exit 2. Never logs cookie or txids.
* `lemonzd` CLI: `init`, `run`, `status`, `gen-genesis`, `--version`; `run` supports
  `--rpc-bind`, `--shutdown-file`, `--run-for-seconds` (graceful SIGINT/SIGTERM on Unix).
* `lemonz-miner`: `--rpc-url`, `--threads`, `--coinbase-address`/`--reward-address`,
  `--cookie-file`, `--once`, `--nonce-start`, `--benchmark`.

## 5. Phase B circuit hardening decision (`lec-circuits`)

> **Phase F update (superseded):** the in-circuit Pedersen `cv = [v]·V + [rcv]·R` ECC constraint
> is now implemented in `ActionBundleCircuit` (`CIRCUIT_VERSION = 2`, 2-Action k=13 proof 4,512 B
> / frame 10,718 B, 8-Action k=15 proof 4,640 B / frame 28,276 B). See `spec/phase-f-audit.md`.

In-circuit Pedersen `cv` binding was evaluated and **not added** in this phase:
* Existing `ActionBundleCircuit` already binds `cv_x/cv_y` as public instance fields for
  both `k=13` (2-Action) and `k=15` (8-Action), with real Halo2 IPA proof sizes unchanged
  (2,528 B / 2,656 B; worst-case frames 8,734 B ≤ 16,384 B and 26,292 B ≤ 32,768 B).
* Binding `cv = v·V + rcv·R` in-circuit requires a new Pallas point-add/double gadget
  (complete or exceptional-case-safe) plus 64-bit value scalar multiplication and
  255-bit blinding scalar multiplication per action (≈ 2 × 320 EC operations/action),
  new advice columns/gates and witness fields (`rcv`, point coordinates). The current
  circuit has no ECC gadget; fitting this into `k=13` (8,192 rows) without a dedicated
  audited gadget/row-budget redesign is not clean and would change the frozen VK
  (`action_bundle_2_v1` / `action_bundle_8_v1`), requiring a circuit version bump/hard
  fork. It is therefore left as an explicit Phase C/audit follow-up rather than added
  partially. No stubs were introduced.

## 6. Cross-compilation (Linux & Windows)

* Linux: `cargo test --workspace`, `cargo clippy --workspace --all-targets`.
* Windows GNU target:
  `cargo build --target x86_64-pc-windows-gnu --bin lemonzd --bin lemonz-miner`
  (`.cargo/config.toml` sets linker `x86_64-w64-mingw32-gcc`).
* Verified produces `target/x86_64-pc-windows-gnu/debug/lemonzd.exe` (PE32+ x86-64
  console) and `lemonz-miner.exe` (PE32+ x86-64 console). Pure-Rust Equihash and storage
  mean no C++ RocksDB / OpenSSL FFI.
