package com.lemonz.cloudminer.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lemonz.cloudminer.feature.dashboard.DashboardScreen
import com.lemonz.cloudminer.feature.dashboard.MinerViewModel
import com.lemonz.cloudminer.feature.leases.LeasesScreen
import com.lemonz.cloudminer.feature.payouts.PayoutsScreen
import com.lemonz.cloudminer.feature.security.SecurityScreen
import com.lemonz.cloudminer.ui.components.GlowButton
import com.lemonz.cloudminer.ui.components.GlowButtonVariant
import com.lemonz.cloudminer.ui.components.GlowScaffold
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

private val LEGACY_TABS = listOf("Dashboard", "Leases", "Payouts", "Security")

/**
 * `Classic Pool Mode (lec-pool)` — the old four-tab pool dashboard, isolated from the
 * One-Tap app. This composable is only mounted when the user explicitly enabled the
 * gate and pressed «ورود به Classic Pool Mode»; `MinerViewModel` (the only thing that
 * polls `lec-pool`) is created HERE and nowhere else, so a One-Tap user never sees its
 * requests or its E-0510/E-0202 errors (fixes A-02).
 */
@Composable
fun LegacyPoolFlow(onExit: () -> Unit) {
    val vm: MinerViewModel = viewModel()
    val state by vm.ui.collectAsStateWithLifecycle()
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> vm.onScreenResumed()
                Lifecycle.Event.ON_PAUSE -> vm.onScreenPaused()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            vm.onScreenResumed()
        }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            vm.onScreenPaused()
        }
    }
    var legacyTab by remember { mutableIntStateOf(0) }
    BackHandler(enabled = true) { onExit() }

    GlowScaffold(
        bottomBar = {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                shape = CitrusShapes.pill,
                color = CitrusColors.Glass,
                border = BorderStroke(1.dp, CitrusColors.Hairline),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    LEGACY_TABS.forEachIndexed { index, label ->
                        val selected = legacyTab == index
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(999.dp))
                                .then(
                                    if (selected) {
                                        Modifier.background(Brush.linearGradient(CitrusColors.LemonFlow))
                                    } else {
                                        Modifier
                                    },
                                )
                                .clickable(role = Role.Tab) { legacyTab = index }
                                .padding(horizontal = 4.dp, vertical = 10.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelMedium,
                                color = if (selected) CitrusColors.OnLemon else CitrusColors.TextLow,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        },
    ) { contentModifier ->
        Column(modifier = contentModifier) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                GlowButton(
                    text = "بازگشت به حالت جدید",
                    onClick = onExit,
                    variant = GlowButtonVariant.SECONDARY,
                    enHint = "Back to One-Tap",
                )
            }
            Text(
                text = "حالت Classic Pool فعال است — مسیر قدیمی lec-pool",
                style = MaterialTheme.typography.labelLarge,
                color = CitrusColors.Amber,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
            Spacer(Modifier.height(6.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
                when (legacyTab) {
                    0 -> DashboardScreen(
                        state = state,
                        onConnect = { vm.connect() },
                        onAddressChanged = vm::onAddressChanged,
                        onRefresh = { vm.refreshNow() },
                        onRequestPayout = { vm.requestPayout() },
                        onFlushPayouts = { vm.flushPayouts() },
                        onDismissMessage = vm::clearMessage,
                    )
                    1 -> LeasesScreen(
                        state = state,
                        onStartLease = { pool, hps, epochs, fee -> vm.startLease(pool, hps, epochs, fee) },
                        onStopLease = { vm.stopLease() },
                        onRefresh = { vm.refreshNow() },
                    )
                    2 -> PayoutsScreen(
                        state = state,
                        onChangeAddress = { vm.changePayoutAddress(it) },
                        onCancelAddressChange = { vm.cancelAddressChange() },
                        onRefresh = { vm.refreshNow() },
                    )
                    else -> {
                        val pins = remember(state.configSequence, state.transportBlockedCode) { vm.pinCheck() }
                        val cooldown = remember(state.configSequence) { vm.pinCooldown() }
                        val ohttp = remember { vm.ohttpAvailable() }
                        SecurityScreen(
                            state = state,
                            pins = pins,
                            pinCooldownActive = cooldown.first,
                            pinCooldownUntil = cooldown.second,
                            ohttpAvailable = ohttp,
                            onRefreshPins = { vm.refreshPins() },
                        )
                    }
                }
            }
        }
    }
}
