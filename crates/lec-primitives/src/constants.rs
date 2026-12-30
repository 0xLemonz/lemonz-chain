//! Normative consensus, tokenomics, time, size and wire constants (Blueprint §1.2, §1.1).

/// 1 LEC = 100,000,000 lemoni (`lem`). All money math is `u64` in `lem`, sums in `u128`.
pub const LEM_PER_LEC: u64 = 100_000_000;

/// Target block interval used by LWMA-1 difficulty.
pub const BLOCK_TIME_SECONDS: u64 = 60;
/// 60s blocks → blocks per nominal year (display + halving basis).
pub const BLOCKS_PER_YEAR: u64 = 525_600;
/// LEC-Crosslink epoch length (60 blocks = 1 hour nominal).
pub const EPOCH_BLOCKS: u64 = 60;
/// Trailing BFT finality lag: a checkpoint may only be voted on after `checkpoint + 2`.
pub const FINALITY_LAG_BLOCKS: u64 = 2;
/// Prevote/precommit window per checkpoint (in blocks).
pub const FINALITY_VOTE_WINDOW_BLOCKS: u64 = 2;
/// LWMA-1 difficulty window.
pub const LWMA1_N: u64 = 60;
/// Halving interval (~3.995 years at 60s blocks).
pub const HALVING_INTERVAL_BLOCKS: u64 = 2_100_000;
/// Initial block reward: 5.0 LEC = 500,000,000 lem.
pub const INITIAL_BLOCK_REWARD_LEM: u64 = 500_000_000;
/// Nominal pre-tail halving supply (without premine): 21,000,000 LEC.
pub const INITIAL_HALVING_SUPPLY_LEC: u64 = 21_000_000;
/// Fifth halving height: tail emission starts here (epoch 5).
pub const FIFTH_HALVING_HEIGHT: u64 = 5 * HALVING_INTERVAL_BLOCKS;
/// Tail emission from `FIFTH_HALVING_HEIGHT`: 0.25 LEC = 25,000,000 lem per block.
pub const TAIL_EMISSION_LEM: u64 = 25_000_000;
/// Cumulative issuance at `FIFTH_HALVING_HEIGHT` = 20,343,750 LEC (Round 3 lock:
/// tail emission starts naturally from this figure, with **no** artificial jump).
pub const PRE_TAIL_CUMULATIVE_ISSUANCE_LEM: u128 = 2_034_375_000_000_000; // 20,343,750 * 1e8
/// Round 3 LOCKED UPDATE: there is **no** tail-transition lockbox credit jump.
pub const TAIL_TRANSITION_LOCKBOX_CREDIT_LEM: u64 = 0;
/// Reward split basis points: 70% PoW Miner / 20% BFT Finality Validators / 10% Lockbox.
pub const REWARD_SPLIT_BPS: [u32; 3] = [7000, 2000, 1000];
pub const REWARD_SPLIT_TOTAL_BPS: u32 = 10_000;

/// Validator committee size target and max; `signer_bitmap: u64`.
pub const VALIDATOR_COUNT_M: u32 = 64;
/// Validator bond: 2,500 LEC = 250,000,000,000 lem.
pub const B_VAL_LEM: u64 = 250_000_000_000;
/// Committee lock minimum = 64 × 2,500 LEC = 160,000 LEC.
pub const COMMITTEE_LOCK_LEM: u64 = 16_000_000_000_000;
/// Quorum for a full 64-validator committee: floor(2*64/3)+1 = 43.
pub const QUORUM_VOTES: u32 = 43;
/// Double-vote / surround slash = 100% of bond (B_val).
pub const DOUBLE_VOTE_SLASH_LEM: u64 = B_VAL_LEM;
/// SlashTx distribution in bps: 50% reporter `tu` / 50% Lockbox, no silent burn.
pub const SLASH_REPORTER_BPS: u32 = 5000;
pub const SLASH_LOCKBOX_BPS: u32 = 5000;
/// Unbonding period: 720 epochs = 30 days nominal.
pub const UNBONDING_EPOCHS: u32 = 720;
/// Bootstrap period: first 720 epochs = 30 days nominal.
pub const BOOTSTRAP_EPOCHS: u32 = 720;
pub const BOOTSTRAP_VALIDATORS: u32 = 7;
pub const BOOTSTRAP_WEIGHT: u32 = 1;
/// Lockbox spend timelock: 720 epochs.
pub const LOCKBOX_TIMELOCK_EPOCHS: u32 = 720;
/// Coinbase maturity: 120 blocks = 2 epochs.
pub const COINBASE_MATURITY_BLOCKS: u64 = 120;
/// Memo retention on rolling nodes: 1,440 blocks = 24h nominal.
pub const MEMO_RETENTION_BLOCKS: u64 = 1_440;
/// Anchor window: 1,440 blocks = 24h nominal.
pub const ANCHOR_WINDOW_BLOCKS: u64 = 1_440;
/// `AW-M-02`: max `tip.time - anchor.block_time` (24h).
pub const ANCHOR_MAX_AGE_SECONDS: u64 = 86_400;
/// `AW-M-02`: anchor time may not be more than 120s ahead of node clock.
pub const ANCHOR_FUTURE_SKEW_SECONDS: u64 = 120;
/// Fee adjust interval: 10,080 blocks ≈ 7 days.
pub const FEE_ADJUST_INTERVAL_BLOCKS: u64 = 10_080;
/// Maximum actions per transaction.
pub const MAX_ACTION_SLOTS: usize = 8;
/// Only permitted padded action counts.
pub const PADDED_ACTION_COUNTS: [u8; 2] = [2, 8];
/// Transparent input / output caps.
pub const MAX_TRANSPARENT_INPUTS: usize = 16;
pub const MAX_TRANSPARENT_OUTPUTS: usize = 16;
/// Note Commitment Tree depth 32.
pub const NOTE_TREE_DEPTH: usize = 32;
/// Nullifier Indexed Merkle Tree depth 32.
pub const NULLIFIER_TREE_DEPTH: usize = 32;
/// Subtree depth: 2^16 = 65,536 leaves per subtree root.
pub const SUBTREE_DEPTH: usize = 16;
/// Grafting: only 15/16 subtrees; every 16th fully verified.
pub const VERIFY_EVERY: u64 = 16;
/// Memo chunk bytes.
pub const MEMO_CHUNK_BYTES: usize = 512;
/// Memo chunks for the 2-Action bucket: 1,024 raw bytes.
pub const MEMO_CHUNKS_2_BUCKET: usize = 2;
/// Memo chunks for the 8-Action bucket: 4,096 raw bytes.
pub const MEMO_CHUNKS_8_BUCKET: usize = 8;

/// Round 3 LOCKED UPDATE: single-frame wire bucket for 2-Action txs (+ up to 2 memo chunks)
/// is **16,384 B (16 KB)** (previously 8,192 B; real Halo2 IPA proofs do not fit in 8 KB).
pub const FRAME_BUCKET_2_BYTES: usize = 16_384;
/// Single-frame wire bucket for 8-Action batch txs (+ up to 8 memo chunks): **32,768 B (32 KB)**.
pub const FRAME_BUCKET_8_BYTES: usize = 32_768;
/// No transaction larger than the 8-Action frame is accepted.
pub const MAX_TX_BYTES: usize = FRAME_BUCKET_8_BYTES;
/// Maximum block size: 8 MiB.
pub const MAX_BLOCK_BYTES: usize = 8_388_608;
/// Maximum actions per block.
pub const MAX_BLOCK_ACTIONS: usize = 2_048;

/// Per-Action wire size: `cv/nf/rk/cmx/epk/viewtag/sig + enc 2104 + out 64` = 2,393 B.
pub const ACTION_WIRE_BYTES: usize = 2_393;
/// Kemeleon-encoded ML-KEM-1024 ciphertext size (uniform, `t = 76`).
pub const KEMELEON_CT_BYTES: usize = 1_920;
/// AEAD-encrypted `NotePlaintext` (168 B) + 16 B tag = 184 B.
pub const AEAD_NOTE_RECORD_BYTES: usize = 184;
/// `enc_ciphertext` = Kemeleon ML-KEM ct 1,920 + AEAD 184 = 2,104 B.
pub const ENC_CIPHERTEXT_BYTES: usize = 2_104;
/// Sender recovery data + AEAD tag.
pub const OUT_CIPHERTEXT_BYTES: usize = 64;
/// CMAC key size (Pallas compressed) / nullifier / rk / cmx / epk.
pub const FIELD_BYTES: usize = 32;
/// RedPallas spend-auth signature bytes.
pub const SPEND_AUTH_SIG_BYTES: usize = 64;
/// `NotePlaintext` Wire size.
pub const NOTE_PLAINTEXT_BYTES: usize = 168;
/// Transparent account id bytes.
pub const ACCOUNT_ID_BYTES: usize = 20;
/// Diversifier bytes.
pub const DIVERSIFIER_BYTES: usize = 11;
/// ML-KEM-1024 encapsulation key bytes (Kemeleon `EncodeEk(t=76)`).
pub const MLKEM_EK_BYTES: usize = 1_568;
/// Raw ML-KEM-1024 ciphertext bytes before Kemeleon encoding.
pub const MLKEM_RAW_CT_BYTES: usize = 1_568;
/// X25519 public key bytes.
pub const X25519_PK_BYTES: usize = 32;

/// Legacy Blueprint v1.0 proof budget for 2-action bundles (1,792 B). Kept for
/// traceability only: Round 3 moved the 2-Action frame to 16,384 B. The effective hard
/// limit is derived from the frame bucket in [`crate::frame::max_proof_bytes`].
pub const LEGACY_PROOF_BUDGET_2_ACTION_BYTES: usize = 1_792;
/// Legacy Blueprint v1.0 proof budget for 8-action bundles (3,072 B).
pub const LEGACY_PROOF_BUDGET_8_ACTION_BYTES: usize = 3_072;

/// Cloud lease headroom cap: 1000 TH/s.
pub const MAX_CLOUD_LEASE_HPS: u128 = 1_000_000_000_000_000;

/// ZIP-317 grace actions.
pub const GRACE_ACTIONS: u64 = 2;
/// ZIP-317 initial marginal fee: 0.0016 LEC = 160,000 lem (grid step k = 4).
pub const MARGINAL_FEE_INITIAL_LEM: u64 = 160_000;
/// ZIP-317 fee grid base: 10,000 lem × 2^k.
pub const FEE_GRID_BASE_LEM: u64 = 10_000;
/// Initial grid step k for `MARGINAL_FEE_INITIAL_LEM`.
pub const MARGINAL_FEE_INITIAL_STEP: u8 = 4;
/// Fee clamp bounds.
pub const FEE_MIN_LEM: u64 = 10_000;
pub const FEE_MAX_LEM: u64 = 1_000_000_000;
/// Highest grid step whose `10_000 × 2^k` is still ≤ `FEE_MAX_LEM`.
pub const FEE_MAX_STEP: u8 = 16;

/// Mempool / Dandelion++ / P2P limits.
pub const MAX_MEMPOOL_BYTES: u64 = 314_572_800;
pub const MAX_STEMPOOL_TXS: usize = 5_000;
pub const STEM_EMBARGO_MIN_SECONDS: u64 = 30;
pub const STEM_EMBARGO_MAX_SECONDS: u64 = 90;
pub const P_STEM_NUMERATOR: u32 = 90;
pub const P_STEM_DENOMINATOR: u32 = 100;
/// Encrypted mempool ciphertext buckets equal the frame buckets.
pub const ENC_TX_MAX_BUCKETS: [usize; 2] = [FRAME_BUCKET_2_BYTES, FRAME_BUCKET_8_BYTES];
/// Minimum escrow for the encrypted lane: 0.01 LEC.
pub const ENC_TX_MIN_ESCROW_LEM: u64 = 1_000_000;

/// Fixed upper bound for the tx envelope overhead (header, auth, bundle fixed fields, lengths)
/// used by single-frame accounting. Matches Blueprint §3.5 ("header/envelope ≤ ~300").
pub const TX_ENVELOPE_OVERHEAD_BYTES: usize = 300;
/// Fixed bundle overhead: version(1) + padded_count(1) + value_balance(8) + proof_version(2)
/// + proof_len(2) + binding_sig(64) = 78 B.
pub const ACTION_BUNDLE_FIXED_BYTES: usize = 78;

/// Network parameters (Blueprint §1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Mainnet,
    Testnet,
    Devnet,
    Regtest,
}

impl Network {
    /// `NETWORK_ID` byte.
    pub const fn network_id(self) -> u8 {
        match self {
            Network::Mainnet => 0x4C,
            Network::Testnet => 0x54,
            Network::Devnet => 0x44,
            Network::Regtest => 0x52,
        }
    }

    /// HRP for unified shielded addresses.
    pub const fn zu_hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "zu",
            Network::Testnet => "zut",
            Network::Devnet => "zud",
            Network::Regtest => "zur",
        }
    }

    /// HRP for transparent addresses.
    pub const fn tu_hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "tu",
            Network::Testnet => "tut",
            Network::Devnet => "tud",
            Network::Regtest => "tur",
        }
    }

    pub const fn p2p_port(self) -> u16 {
        match self {
            Network::Mainnet => 17100,
            Network::Testnet => 27100,
            Network::Devnet | Network::Regtest => 37100,
        }
    }

    pub const fn rpc_port(self) -> u16 {
        match self {
            Network::Mainnet => 17101,
            Network::Testnet => 27101,
            Network::Devnet | Network::Regtest => 37101,
        }
    }

    pub const fn indexer_grpc_port(self) -> u16 {
        match self {
            Network::Mainnet | Network::Testnet => 8443,
            Network::Devnet | Network::Regtest => 37102,
        }
    }

    pub const fn stratum_port(self) -> u16 {
        match self {
            Network::Mainnet => 3333,
            Network::Testnet => 23333,
            Network::Devnet | Network::Regtest => 43333,
        }
    }

    pub const fn metrics_port(self) -> u16 {
        match self {
            Network::Mainnet => 17103,
            Network::Testnet => 27103,
            Network::Devnet | Network::Regtest => 37103,
        }
    }

    /// Resolve a network from its `zu` HRP.
    pub fn from_zu_hrp(hrp: &str) -> Option<Network> {
        match hrp {
            "zu" => Some(Network::Mainnet),
            "zut" => Some(Network::Testnet),
            "zud" => Some(Network::Devnet),
            "zur" => Some(Network::Regtest),
            _ => None,
        }
    }

    /// Resolve a network from its `tu` HRP.
    pub fn from_tu_hrp(hrp: &str) -> Option<Network> {
        match hrp {
            "tu" => Some(Network::Mainnet),
            "tut" => Some(Network::Testnet),
            "tud" => Some(Network::Devnet),
            "tur" => Some(Network::Regtest),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cloud-LEC v2.0 canonical wire constants (Blueprint §5.5, lock `#523`, L-13 / W3-1)
// ---------------------------------------------------------------------------------------------

/// Canonical Cloud-LEC action wire size: `cmx(32) + nf(32) + cv(32) + rk(32) + epk(32) +
/// view_tag(1) + enc_ct(1,304) + out_ct(64) = 1,529 B` (`160 + 1 + 1,304 + 64`).
pub const ACTION_V1_WIRE_BYTES: usize = 1_529;
/// Fixed prefix before `view_tag` (`cmx || nf || cv || rk || epk` = 5 × 32 B).
pub const ACTION_V1_PREFIX_BYTES: usize = 160;
/// X-Wing ciphertext size (`ML-KEM-768 ct 1,088 || X25519 ct 32`).
pub const XWING_CT_BYTES: usize = 1_120;
/// X-Wing encapsulation key size (`ML-KEM-768 ek 1,184 || X25519 pk 32`).
pub const XWING_PK_BYTES: usize = 1_216;
/// `enc_ct` = X-Wing ct (1,120) + AEAD ct (184) = 1,304 B (`1 X-Wing ct / output note`).
///
/// Byte math (confirmed by Bob `#545`, Suçuk `#546`): the AEAD ciphertext is **184 B** =
/// 168 B [`NOTE_PLAINTEXT_BYTES`] (`version 1 + pool 1 + value 8 + rseed 32 + rho 32 +
/// diversifier 11 + pk_d 32 + reserved 51`) + 16 B Poly1305 tag, with a 24 B nonce derived
/// via `HKDF-SHA256(ss, "lec-note-v1-nonce")` (not transmitted). Hence
/// `ACTION_V1_WIRE_BYTES = 160 + 1 + (1,120 + 184) + 64 = 1,529 B` with zero padding.
/// A 216 B AEAD (200 B plaintext + 16 B tag) would add 32 B (`ACTION_V1_WIRE = 1,561 B`)
/// and is NOT the locked format; 184 B keeps the 1,529 B wire frame and bundle sizes
/// (`4,288 B` / `16,534 B`) intact.
pub const ACTION_V1_ENC_CT_BYTES: usize = 1_304;
/// `view_tag` size (1 byte, frozen `#523`).
pub const ACTION_V1_VIEW_TAG_BYTES: usize = 1;
/// Bundle header: `magic(5) + version(1) + circuit_version(2) + bundle_kind(1) + reserved(1)
/// + anchor(32) + ext_data_hash(32)` = 74 B.
pub const BUNDLE_HEADER_BYTES: usize = 74;
/// Fixed bundle overhead: header (74) + Groth16 proof (128) + `bundle_len u32` (4) = 206 B.
pub const BUNDLE_FIXED_OVERHEAD_BYTES: usize = 206;
/// Max total action weight per bundle (`#523`).
pub const MAX_ACTION_WEIGHT: usize = 8;
/// Max bundles per block (`[2]`, `[2,2]`, `[8]` allowed; `[2,8]`/`[8,8]` forbidden).
pub const MAX_BUNDLES_PER_BLOCK: usize = 2;
/// 2-action bundle with max memo: `206 + 2×1,529 + 1,024 = 4,288 B`.
pub const BUNDLE_2_MAXMEMO_BYTES: usize = 4_288;
/// 8-action bundle with max memo: `206 + 8×1,529 + 4,096 = 16,534 B`.
pub const BUNDLE_8_MAXMEMO_BYTES: usize = 16_534;
