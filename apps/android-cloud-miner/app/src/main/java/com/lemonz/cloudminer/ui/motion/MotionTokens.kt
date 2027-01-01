package com.lemonz.cloudminer.ui.motion

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween

/**
 * Motion tokens (blueprint §3.7) — the single place where durations and springs live.
 * Every duration here is a budget, gated at use sites by [rememberActiveVisuals].
 */
object MotionTokens {
    const val INSTANT_MS: Int = 80
    const val FAST_MS: Int = 140
    const val NORMAL_MS: Int = 220
    const val SLOW_MS: Int = 320

    /** Lemon wave on the ZK Eclipse orb when a new block height arrives. */
    const val BLOCK_WAVE_MS: Int = 600

    /** One-shot celebration burst (new block / green deploy). */
    const val CELEBRATE_MS: Int = 900

    /** Soft skeleton shimmer. */
    const val SHIMMER_MS: Int = 1_400

    /** Orb sine breathing in OK/LIVE/SLEEPING states (4 s full cycle). */
    const val ORB_BREATH_MS: Int = 4_000

    /** Orb heartbeat in MINING (0.9 s full cycle). */
    const val ORB_HEARTBEAT_MS: Int = 900

    /** Orbit rotation / FINALIZING pulse / BOOTING ring cycle. */
    const val ORBIT_MS: Int = 2_400

    /** One-shot error shake. */
    const val ERROR_SHAKE_MS: Int = 220

    /** Minimum gap between two celebration bursts (repeat polls must not re-trigger). */
    const val CELEBRATE_COOLDOWN_MS: Long = 8_000L

    /** Hard cap of celebration particles (battery/GPU budget). */
    const val MAX_PARTICLES: Int = 20

    val enterEase: TweenSpec<Float> = tween(durationMillis = NORMAL_MS, easing = FastOutSlowInEasing)
}

/** Spring specs (blueprint §3.7). */
object Springs {
    /** Press feedback on cards/buttons. */
    val press: SpringSpec<Float> = spring(dampingRatio = 0.65f, stiffness = 450f)

    /** Nav/segmented indicator. */
    val indicator: SpringSpec<Float> = spring(dampingRatio = 0.7f, stiffness = 500f)

    /** AnimatedContent between tabs/segments/onboarding stages. */
    val content: SpringSpec<Float> = spring(dampingRatio = 0.8f, stiffness = 380f)

    /** Value changes (counters). */
    val value: SpringSpec<Float> = spring(dampingRatio = 0.8f, stiffness = 300f)
}
