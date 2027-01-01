package com.lemonz.cloudminer.ui.screens.vault

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.BuildConfig
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.KeyValueRow
import com.lemonz.cloudminer.ui.theme.CitrusColors

/** `Vault & Security → About` (blueprint §2.3): version, one-tap bundle version and the
 * zero-external-dependency statement. */
@Composable
fun AboutCard() {
    GlassCard {
        Text(
            text = "درباره",
            style = MaterialTheme.typography.titleSmall,
            color = CitrusColors.TextHi,
        )
        Spacer(Modifier.height(8.dp))
        KeyValueRow("نسخهٔ اپ", BuildConfig.VERSION_NAME)
        KeyValueRow("نسخهٔ باندل One-Tap", BuildConfig.ONE_TAP_BUNDLE_VERSION)
        Spacer(Modifier.height(6.dp))
        Text(
            text = "ساخته‌شده با Jetpack Compose؛ بدون هیچ Dependency گرافیکی خارجی (بدون Lottie/Coil/فونت خارجی) و بدون WebView.",
            style = MaterialTheme.typography.bodySmall,
            color = CitrusColors.TextLow,
        )
    }
}
