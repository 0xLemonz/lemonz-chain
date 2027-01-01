package com.lemonz.cloudminer.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Spacing scale on a 4 dp grid (blueprint §3.4). */
object GlowSpace {
    val xxs: Dp = 4.dp
    val xs: Dp = 8.dp
    val s: Dp = 12.dp
    val m: Dp = 16.dp
    val l: Dp = 20.dp
    val xl: Dp = 24.dp
    val xxl: Dp = 32.dp
    val huge: Dp = 40.dp
    val screenHorizontal: Dp = 16.dp
    val minTouchTarget: Dp = 48.dp
}

/** Corner radii (blueprint §3.4). */
object GlowRadius {
    val chip: Dp = 12.dp
    val tile: Dp = 16.dp
    val card: Dp = 24.dp
    val sheet: Dp = 24.dp
    val hero: Dp = 28.dp
    val pill: Dp = 999.dp
}

/** Pre-built [RoundedCornerShape]s for the Citrus Glass Dark components. */
object CitrusShapes {
    val chip = RoundedCornerShape(GlowRadius.chip)
    val tile = RoundedCornerShape(GlowRadius.tile)
    val card = RoundedCornerShape(GlowRadius.card)
    val sheet = RoundedCornerShape(GlowRadius.sheet)
    val hero = RoundedCornerShape(GlowRadius.hero)
    val pill = RoundedCornerShape(GlowRadius.pill)
}
