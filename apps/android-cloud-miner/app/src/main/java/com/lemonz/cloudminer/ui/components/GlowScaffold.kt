package com.lemonz.cloudminer.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * The ONE place in the app that applies system-bar / IME insets (blueprint §3.5 / §7.2).
 *
 * Every screen draws inside `content` and must not add its own status bar, navigation bar
 * or IME padding — that was the A-05 double/triple-padding bug. `consumeWindowInsets`
 * tells child layouts (text fields, sheets, scroll containers) that the insets are already
 * handled here, so nothing is applied twice.
 *
 * Layout: `Box` with the dark `#0B0D10` base + [NebulaBackdrop] aura, then a `Column`
 * whose first region is the screen content (`weight(1f)`) and whose optional `bottomBar`
 * (the Floating Pill Bottom Nav) sits at the bottom, already clear of the navigation bar.
 */
@Composable
fun GlowScaffold(
    modifier: Modifier = Modifier,
    bottomBar: (@Composable () -> Unit)? = null,
    content: @Composable (Modifier) -> Unit,
) {
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(CitrusColors.Bg),
    ) {
        NebulaBackdrop(Modifier.fillMaxSize())
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding()
                .consumeWindowInsets(WindowInsets.safeDrawing),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
                content(Modifier.fillMaxSize())
            }
            if (bottomBar != null) {
                bottomBar()
            }
        }
    }
}
