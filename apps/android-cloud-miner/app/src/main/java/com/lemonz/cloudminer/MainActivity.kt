package com.lemonz.cloudminer

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.lemonz.cloudminer.ui.LemonzRoot
import com.lemonz.cloudminer.ui.theme.LemonzGlowTheme

class MainActivity : ComponentActivity() {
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

        setContent {
            // Citrus Glass Dark theme — also the single source of Rtl layout direction.
            LemonzGlowTheme {
                LemonzRoot()
            }
        }
    }
}
