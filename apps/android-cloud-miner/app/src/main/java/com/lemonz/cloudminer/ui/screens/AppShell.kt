package com.lemonz.cloudminer.ui.screens

import android.app.Activity
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lemonz.cloudminer.core.AppTab
import com.lemonz.cloudminer.core.CloudNavModel
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.LegacyPoolGate
import com.lemonz.cloudminer.core.MyCloudSection
import com.lemonz.cloudminer.feature.cloud.CloudFlow
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.FloatingPillBottomNav
import com.lemonz.cloudminer.ui.components.GlowScaffold
import com.lemonz.cloudminer.ui.components.InlineNotice
import com.lemonz.cloudminer.ui.motion.Springs
import com.lemonz.cloudminer.ui.screens.home.HomeScreen
import com.lemonz.cloudminer.ui.screens.mycloud.MyCloudScreen
import com.lemonz.cloudminer.ui.screens.vault.VaultSecurityScreen
import com.lemonz.cloudminer.ui.theme.CitrusColors
import kotlinx.coroutines.delay

/**
 * Root shell of the Phase 21C redesign (blueprint §2.2 / §6.2).
 *
 * - Onboarding stages render full-screen inside [GlowScaffold] via [CloudFlow].
 * - The live monitor renders the Floating Pill Bottom Nav with exactly THREE tabs:
 *   `Home / My Cloud / Vault & Security` (`CloudNavModel.visibleTopTabs()`).
 * - `Classic Pool Mode (lec-pool)` is a separate opt-in world: [LegacyPoolFlow] (which
 *   owns the legacy pool view-model and polls `lec-pool`) is only composed when the
 *   persisted [LegacyPoolGate] is explicitly enabled AND the user opened it from
 *   `Vault & Security → Advanced`. Nothing from lec-pool exists before that (A-02).
 */
@Composable
fun AppShell(cloudVm: CloudViewModel) {
    val cloudState by cloudVm.ui.collectAsStateWithLifecycle()
    val lifecycleOwner = LocalLifecycleOwner.current

    // Polling / resume only while the UI is resumed (no background service, no lock veil).
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> cloudVm.onScreenResumed()
                Lifecycle.Event.ON_PAUSE, Lifecycle.Event.ON_STOP -> cloudVm.onScreenPaused()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            cloudVm.onScreenResumed()
        }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            cloudVm.onScreenPaused()
        }
    }

    val persisted = cloudState.persisted
    val legacyGate = LegacyPoolGate(
        enabled = persisted.legacyPoolEnabled,
        ackVersion = persisted.legacyPoolAckVersion,
    )
    var legacyMode by remember { mutableStateOf(false) }
    val stage = cloudState.stage
    LaunchedEffect(stage) {
        if (stage !is CloudStage.LiveMonitorDashboard) legacyMode = false
    }

    when {
        stage is CloudStage.LiveMonitorDashboard && legacyMode && legacyGate.isActive() -> {
            LegacyPoolFlow(onExit = { legacyMode = false })
        }
        stage is CloudStage.LiveMonitorDashboard -> {
            MonitorShell(
                state = cloudState,
                stage = stage,
                vm = cloudVm,
                legacyGate = legacyGate,
                onOpenLegacyPool = { legacyMode = true },
            )
        }
        else -> {
            GlowScaffold { contentModifier ->
                CloudFlow(vm = cloudVm, modifier = contentModifier)
            }
        }
    }
}

@Composable
private fun MonitorShell(
    state: CloudUiState,
    stage: CloudStage.LiveMonitorDashboard,
    vm: CloudViewModel,
    legacyGate: LegacyPoolGate,
    onOpenLegacyPool: () -> Unit,
) {
    val role = state.persisted.role
    val sections = CloudNavModel.visibleSections(role)
    var tab by remember { mutableStateOf(AppTab.HOME) }
    var section by remember { mutableStateOf<MyCloudSection?>(null) }
    val selectedSection = section?.takeIf { it in sections } ?: sections.firstOrNull()
    val activity = LocalContext.current as? Activity
    var exitArmed by remember { mutableStateOf(false) }
    LaunchedEffect(exitArmed) {
        if (exitArmed) {
            delay(2_000L)
            exitArmed = false
        }
    }

    // System Back: Vault/MyCloud → Home; non-first segment → first segment; Home → double
    // back to exit (calm hint shown, never a lock veil).
    BackHandler(enabled = tab != AppTab.HOME) {
        if (tab == AppTab.VAULT_SECURITY) {
            tab = AppTab.HOME
        } else {
            val index = if (selectedSection == null) -1 else sections.indexOf(selectedSection)
            if (index > 0) section = sections.firstOrNull() else tab = AppTab.HOME
        }
    }
    BackHandler(enabled = tab == AppTab.HOME) {
        if (exitArmed) {
            activity?.finish()
        } else {
            exitArmed = true
        }
    }

    GlowScaffold(
        bottomBar = {
            FloatingPillBottomNav(
                selected = tab,
                onSelect = { next ->
                    if (next == AppTab.MY_CLOUD && section == null) section = sections.firstOrNull()
                    tab = next
                },
            )
        },
    ) { contentModifier ->
        Column(modifier = contentModifier) {
            if (exitArmed) {
                InlineNotice(
                    title = "برای خروج دوباره بزن",
                    body = "یا از تب‌های پایین ادامه بده.",
                    tone = CitrusColors.Lemon,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                )
            }
            AnimatedContent(
                targetState = tab,
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                transitionSpec = {
                    fadeIn(animationSpec = Springs.content) togetherWith fadeOut(animationSpec = Springs.content)
                },
                label = "monitorTab",
            ) { current ->
                when (current) {
                    AppTab.HOME -> HomeScreen(
                        state = state,
                        stage = stage,
                        vm = vm,
                        onOpenSection = { target ->
                            section = target
                            tab = AppTab.MY_CLOUD
                        },
                        onOpenVault = { tab = AppTab.VAULT_SECURITY },
                    )
                    AppTab.MY_CLOUD -> MyCloudScreen(
                        state = state,
                        stage = stage,
                        vm = vm,
                        selected = selectedSection,
                        onSelect = { section = it },
                    )
                    AppTab.VAULT_SECURITY -> VaultSecurityScreen(
                        state = state,
                        stage = stage,
                        vm = vm,
                        legacyGate = legacyGate,
                        onOpenLegacyPool = onOpenLegacyPool,
                    )
                }
            }
        }
    }
}
