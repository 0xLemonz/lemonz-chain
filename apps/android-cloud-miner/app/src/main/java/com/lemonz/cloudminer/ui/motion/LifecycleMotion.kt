package com.lemonz.cloudminer.ui.motion

import android.animation.ValueAnimator
import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

/**
 * Lifecycle + reduced-motion gate for every infinite/long animation (blueprint §3.7).
 *
 * - [rememberResumed]: true only between `ON_RESUME` and `ON_PAUSE`/`ON_STOP` (going to
 *   the browser or backgrounding the app immediately stops all motion → zero CPU).
 * - [rememberReducedMotion]: true when the system animator duration scale is 0
 *   (`ValueAnimator.areAnimatorsEnabled()` or `Settings.Global.ANIMATOR_DURATION_SCALE == 0`),
 *   tracked live through a [ContentObserver] on that setting. (`LocalMotionDurationScale` is
 *   not available in Compose UI 1.8.2 / BOM 2025.05.01, so the platform signals are read
 *   directly — same semantics, minSdk 29.)
 * - [rememberActiveVisuals]: `rememberResumed() && !rememberReducedMotion()` — the ONLY
 *   condition under which `rememberInfiniteTransition` /
 *   `withInfiniteAnimationFrameNanos` may run in `ui/`.
 */
@Composable
fun rememberResumed(): Boolean {
    val owner = LocalLifecycleOwner.current
    var resumed by remember(owner) {
        mutableStateOf(owner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED))
    }
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> resumed = true
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> resumed = false
                else -> Unit
            }
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    return resumed
}

@Composable
fun rememberReducedMotion(): Boolean {
    val context = LocalContext.current
    var reduced by remember(context) { mutableStateOf(isReducedMotion(context)) }
    DisposableEffect(context) {
        val resolver = context.contentResolver
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reduced = isReducedMotion(context)
            }
        }
        resolver.registerContentObserver(
            Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE),
            false,
            observer,
        )
        onDispose { resolver.unregisterContentObserver(observer) }
    }
    return reduced
}

private fun isReducedMotion(context: Context): Boolean {
    val animatorSetting = try {
        Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
    } catch (_: Exception) {
        1f
    }
    return !ValueAnimator.areAnimatorsEnabled() || animatorSetting == 0f
}

/** True only while the UI is RESUMED and the system has not disabled animations. */
@Composable
fun rememberActiveVisuals(): Boolean = rememberResumed() && !rememberReducedMotion()
