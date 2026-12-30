#![forbid(unsafe_code)]
//! `lec-primitives` — Lemonz Chain (LEC) foundational, consensus-locked primitives.
//!
//! Every constant in this crate is normative (Blueprint v1.0 + Round 3 Audit LOCKED
//! UPDATES, Bob #291 / Agent #293):
//!
//! * `T_block = 60s`, `1 LEC = 10^8 lemoni`, initial reward `5.0 LEC`, halving every
//!   `2,100,000` blocks, tail emission `0.25 LEC` starting naturally at Halving 5
//!   (`20,343,750 LEC` cumulative pre-tail, **no** `TAIL_TRANSITION_LOCKBOX_CREDIT` jump).
//! * Reward split `70 / 20 / 10` bps, `SlashTx = 50% reporter + 50% Lockbox`.
//! * `M = 64` validators, `B_val = 2,500 LEC`, Anchor Window `1,440` blocks + `block_time`
//!   (`AW-M-02`).
//! * Single-frame wire buckets: **`16,384 B`** (2-Action) and **`32,768 B`** (8-Action).

pub mod address;
pub mod constants;
pub mod fee;
pub mod frame;
pub mod hash;
pub mod memo;
pub mod tokenomics;
pub mod turnstile;
pub mod tx;
pub mod uri;
