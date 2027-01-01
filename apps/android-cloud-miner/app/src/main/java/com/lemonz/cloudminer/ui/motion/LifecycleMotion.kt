package com.lemonz.cloudminer.ui.motion

import android.animation.ValueAnimator
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalMotionDurationScale
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

/**
 * Lifecycle + reduced-motion gate for every infinite/long animation (blueprint §3.7).
 *
 * - [rememberResumed]: true only between `ON_RESUME` and `ON_PAUSE`/`ON_STOP` (going to
 *   the browser or backgrounding the app immediately stops all motion → zero CPU).
 * - [rememberReducedMotion]: true when the system animator duration scale is 0
 *   (`LocalMotionDurationScale`, `ValueAnimator.areAnimatorsEnabled()` or
 *   `Settings.Global.ANIMATOR_DURATION_SCALE == 0`).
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

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun rememberReducedMotion(): Boolean {
    val scale = LocalMotionDurationScale.current.scaleFactor
    val context = LocalContext.current
    return remember(scale, context) {
        val animatorSetting = try {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        } catch (_: Exception) {
            1f
        }
        scale == 0f || !ValueAnimator.areAnimatorsEnabled() || animatorSetting == 0f
    }
}

/** True only while the UI is RESUMED and the system has not disabled animations. */
@Composable
fun rememberActiveVisuals(): Boolean = rememberResumed() && !rememberReducedMotion()
