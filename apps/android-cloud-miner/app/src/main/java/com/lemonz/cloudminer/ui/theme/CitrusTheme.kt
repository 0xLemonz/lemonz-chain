package com.lemonz.cloudminer.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp

private val CitrusDarkScheme = darkColorScheme(
    primary = CitrusColors.Lemon,
    onPrimary = CitrusColors.OnLemon,
    secondary = CitrusColors.Mint,
    onSecondary = CitrusColors.OnLemon,
    tertiary = CitrusColors.Cyan,
    background = CitrusColors.Bg,
    onBackground = CitrusColors.TextHi,
    surface = CitrusColors.Glass,
    onSurface = CitrusColors.TextHi,
    surfaceVariant = CitrusColors.Glass2,
    onSurfaceVariant = CitrusColors.TextMid,
    outline = CitrusColors.HairlineStrong,
    outlineVariant = CitrusColors.Hairline,
    error = CitrusColors.Coral,
    onError = CitrusColors.OnLemon,
)

private val CitrusMaterialShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

/**
 * The one and only root theme: «Citrus Glass Dark».
 *
 * It is also the ONE source of layout direction for the entire app: Persian-first
 * `LocalLayoutDirection = LayoutDirection.Rtl` is provided here (blueprint §2.4). No
 * screen provides its own layout direction.
 */
@Composable
fun LemonzGlowTheme(content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
        MaterialTheme(
            colorScheme = CitrusDarkScheme,
            typography = CitrusType,
            shapes = CitrusMaterialShapes,
            content = content,
        )
    }
}
