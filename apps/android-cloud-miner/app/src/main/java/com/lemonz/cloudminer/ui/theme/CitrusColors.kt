package com.lemonz.cloudminer.ui.theme

import androidx.compose.ui.graphics.Color

/**
 * «Citrus Glass Dark» — the official Phase 21 Android palette (blueprint §3.2).
 *
 * The legacy locked palette in [LecColors] stays untouched: it is checked token-by-token
 * by `tools/verify_static.mjs` and still backs the legacy `lec-pool` screens.
 */
object CitrusColors {
    // ---- surfaces ---------------------------------------------------------------
    val Bg = Color(0xFF0B0D10)
    val Glass = Color(0xD114171D) // #14171D at 82% opacity
    val Glass2 = Color(0xC71B2028) // #1B2028 at 78% opacity
    val Glass3 = Color(0xFF252C38)
    val Inset = Color(0xFF07090C)

    // ---- hairlines --------------------------------------------------------------
    val Hairline = Color(0x14FFFFFF) // white 8%
    val HairlineStrong = Color(0x2EFFFFFF) // white 18% (focus / active)

    // ---- brand & semantic ---------------------------------------------------------
    val Lemon = Color(0xFFD8FF3E) // Electric Lemon
    val LemonLight = Color(0xFFF0FF8A)
    val LemonDeep = Color(0xFFB6E51E)
    val OnLemon = Color(0xFF0C1200)
    val Mint = Color(0xFF3EF2A4) // LIVE / healthy / finalized
    val Amber = Color(0xFFFFB84D) // WARN
    val Coral = Color(0xFFFF5C6C) // ERROR / danger
    val Cyan = Color(0xFF59D8FF) // info / FINALIZING
    val Violet = Color(0xFFB9A2FF) // sleeping / cold-isolate / paused
    val Pink = Color(0xFFFF7ADC) // fantasy accent

    // ---- text -------------------------------------------------------------------
    val TextHi = Color(0xFFF7FAF2)
    val TextMid = Color(0xFFC9D3EA)
    val TextLow = Color(0xFF9AA7C7)
    val TextDisabled = Color(0xFF6E7BA0)

    // ---- utility ----------------------------------------------------------------
    val Transparent = Color(0x00000000)
    val White = Color(0xFFFFFFFF)

    // ---- gradients (feed into Brush.linearGradient / radialGradient) -----------
    /** Primary action / progress / selected-pill gradient (Electric Lemon → Mint). */
    val LemonFlow: List<Color> = listOf(Lemon, Mint)

    /** Soft background aura behind the ZK Eclipse orb / Hero. */
    val CitrusAura: List<Color> = listOf(Color(0x1AD8FF3E), Color(0x0F3EF2A4), Transparent)

    /** Danger ember gradient. */
    val CoralEmber: List<Color> = listOf(Coral, Color(0xFFFF8A5C))
}

/** Blueprint alias used by the phase notes. */
typealias GlowColors = CitrusColors
