package com.lemonz.cloudminer.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.feature.cloud.CloudFlow
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.feature.dashboard.DashboardScreen
import com.lemonz.cloudminer.feature.dashboard.MinerViewModel
import com.lemonz.cloudminer.feature.leases.LeasesScreen
import com.lemonz.cloudminer.feature.payouts.PayoutsScreen
import com.lemonz.cloudminer.feature.security.SecurityScreen
import com.lemonz.cloudminer.ui.theme.LecColors

private data class Tab(val label: String, val icon: ImageVector)

private val TABS = listOf(
    Tab("Dashboard", Icons.Filled.Dashboard),
    Tab("Leases", Icons.Filled.CloudQueue),
    Tab("Payouts", Icons.Filled.AccountBalanceWallet),
    Tab("Security", Icons.Filled.Security),
    Tab("Cloud", Icons.Filled.CloudUpload),
)

@Composable
fun LemonzRoot(vm: MinerViewModel, cloudVm: CloudViewModel = viewModel()) {
    val state by vm.ui.collectAsStateWithLifecycle()
    val cloudState by cloudVm.ui.collectAsStateWithLifecycle()
    // Land on the live Cloud-LEC One-Tap flow (tab 4). The legacy Dashboard/Leases/Payouts
    // tabs speak the `lec-pool` coordinator API (`/v1/pool/*`), which the default
    // `lec-edge` Worker does not host (404), so opening on them would show a blocked
    // transport banner to a first-time user.
    var tab by rememberSaveable { mutableIntStateOf(4) }
    // First-run single path: until the One-Tap deploy reaches the live monitor, the four
    // legacy tabs are empty/broken placeholders, so the bottom bar stays hidden. A small
    // "Advanced" button lets a curious user reveal the tabs anyway.
    val cloudReady = cloudState.stage is CloudStage.LiveMonitorDashboard
    var advancedUnlocked by rememberSaveable { mutableStateOf(false) }
    val showTabs = cloudReady || advancedUnlocked
    val openAdvanced: () -> Unit = { advancedUnlocked = true }
    // No background lock (Mahdi #13076): switching to the browser/wallet to copy a
    // token or address and coming back never interrupts the flow with a lock screen.
    // Screenshots are allowed too; only the token field stays masked by default.
    // System Back on any non-default tab returns to the Cloud tab instead of exiting.
    BackHandler(enabled = tab != 4) { tab = 4 }

    // Polling only while the UI is resumed (no foreground service / background work).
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
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            vm.onScreenPaused()
        }
    }

    Box(Modifier.fillMaxSize().imePadding()) {
        Scaffold(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding(),
            containerColor = LecColors.Canvas,
            contentWindowInsets = WindowInsets.safeDrawing,
            bottomBar = {
                if (showTabs) {
                    NavigationBar(containerColor = LecColors.Surface1, tonalElevation = 0.dp) {
                        TABS.forEachIndexed { index, t ->
                            NavigationBarItem(
                                selected = tab == index,
                                onClick = { tab = index },
                                icon = { Icon(t.icon, contentDescription = t.label) },
                                label = { Text(t.label, style = MaterialTheme.typography.labelMedium) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = LecColors.Accent,
                                    selectedTextColor = LecColors.Accent,
                                    indicatorColor = LecColors.Surface2,
                                    unselectedIconColor = LecColors.TextTertiary,
                                    unselectedTextColor = LecColors.TextTertiary,
                                ),
                            )
                        }
                    }
                }
            },
        ) { padding ->
            Box(Modifier.padding(padding)) {
                when (tab) {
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
                    else -> if (tab == 3) {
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
                    } else {
                        CloudFlow(
                            vm = cloudVm,
                            onOpenAdvanced = if (showTabs) null else openAdvanced,
                        )
                    }
                }
            }
        }
    }
}
