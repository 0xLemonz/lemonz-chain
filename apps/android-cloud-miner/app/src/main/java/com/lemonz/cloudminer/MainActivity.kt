package com.lemonz.cloudminer

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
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

        // Anti-screenshot / app-switcher masking (balances, addresses, signatures) and
        // anti-tapjacking: touches through obscuring overlays are rejected (checklist #577).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        // Incoming payment URI guard (lemonz: / ZIP-321): dangerous bidi stripped before
        // display, >1 recipient rejected. This app declares no deep-link intent-filter, so
        // nothing is routable here yet; any future receiver must go through PaymentUriGuard.
        launchPayment = intent?.dataString?.let { PaymentUriGuard.parse(it) }

        enableEdgeToEdge()
        setContent {
            LemonzCloudMinerTheme {
                val vm: MinerViewModel = viewModel()
                LemonzRoot(vm)
            }
        }
    }
}
