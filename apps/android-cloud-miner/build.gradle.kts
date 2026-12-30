// Top-level build file for the Lemonz Cloud Miner Android control-plane app.
// NOTE: there is intentionally NO dependency on any local PoW / hashing crate
// (lec-equihash, lec-miner, RandomX) — this app is a control plane only and runs
// zero local proof-of-work.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
