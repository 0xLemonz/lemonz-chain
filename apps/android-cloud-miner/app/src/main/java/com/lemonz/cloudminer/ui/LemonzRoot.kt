package com.lemonz.cloudminer.ui

import androidx.compose.runtime.Composable
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.screens.AppShell

/**
 * Thin root (Phase 21C): the app now lives in [AppShell], which owns the 3-tab Floating
 * Pill shell (`Home / My Cloud / Vault & Security`), the onboarding flow and the isolated
 * Classic Pool Mode. No legacy pool view-model is created here — that world is only
 * reachable behind `Vault & Security → Advanced → Classic Pool Mode` (fixes A-02).
 */
@Composable
fun LemonzRoot(cloudVm: CloudViewModel = viewModel()) {
    AppShell(cloudVm = cloudVm)
}
