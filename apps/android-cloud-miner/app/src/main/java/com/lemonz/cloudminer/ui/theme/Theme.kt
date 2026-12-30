package com.lemonz.cloudminer.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.TextStyle

private val DarkScheme = darkColorScheme(
    primary = LecColors.Accent,
    onPrimary = LecColors.OnAccent,
    secondary = LecColors.Info,
    onSecondary = LecColors.OnAccent,
    tertiary = LecColors.TrustTor,
    background = LecColors.Canvas,
    onBackground = LecColors.TextPrimary,
    surface = LecColors.Surface1,
    onSurface = LecColors.TextPrimary,
    surfaceVariant = LecColors.Surface2,
    onSurfaceVariant = LecColors.TextSecondary,
    outline = LecColors.BorderSubtle,
    outlineVariant = LecColors.BorderSubtle,
    error = LecColors.Danger,
    onError = LecColors.OnAccent,
)

// The app is dark-first: the light scheme is only a high-contrast fallback, keeping the
// brand accent and semantic colors identical.
private val LightScheme = lightColorScheme(
    primary = LecColors.Accent,
    onPrimary = LecColors.OnAccent,
    secondary = LecColors.Info,
    onSecondary = LecColors.OnAccent,
    background = LecColors.Canvas,
    onBackground = LecColors.TextPrimary,
    surface = LecColors.Surface1,
    onSurface = LecColors.TextPrimary,
    error = LecColors.Danger,
)

@Composable
fun LemonzCloudMinerTheme(
    @Suppress("UNUSED_PARAMETER") darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    // Dark-first by design: ignore the system light preference (Blueprint §8.1).
    MaterialTheme(
        colorScheme = DarkScheme,
        typography = LecTypography,
        content = content,
    )
}

@Suppress("unused")
private val unusedFallback: TextStyle? = null
