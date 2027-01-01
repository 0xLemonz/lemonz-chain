package com.lemonz.cloudminer

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lemonz.cloudminer.core.PaymentUriGuard
import com.lemonz.cloudminer.core.PaymentUriResult
import com.lemonz.cloudminer.feature.dashboard.MinerViewModel
import com.lemonz.cloudminer.ui.LemonzRoot
import com.lemonz.cloudminer.ui.theme.LemonzCloudMinerTheme

class MainActivity : ComponentActivity() {
    /** Sanitized result of a launch URI, if any (no deep-link receiver is enabled). */
    private var launchPayment: PaymentUriResult? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Edge-to-edge with a dark obsidian theme: transparent system bars + light icons.
        // Screenshots are intentionally allowed everywhere (Mahdi #13076 — no screenshot
        // lock, no recents mask); the token field stays masked by default so an accidental
        // screenshot never reveals the pasted key unless the user taps Show.
        // Anti-tapjacking: touches through obscuring overlays are rejected (checklist #577).
        window.decorView.filterTouchesWhenObscured = true
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )

        // Incoming payment URI guard (lemonz: / ZIP-321): dangerous bidi stripped before
        // display, >1 recipient rejected. This app declares no deep-link intent-filter, so
        // nothing is routable here yet; any future receiver must go through PaymentUriGuard.
        launchPayment = intent?.dataString?.let { PaymentUriGuard.parse(it) }

        setContent {
            LemonzCloudMinerTheme {
                val vm: MinerViewModel = viewModel()
                LemonzRoot(vm)
            }
        }
    }
}
