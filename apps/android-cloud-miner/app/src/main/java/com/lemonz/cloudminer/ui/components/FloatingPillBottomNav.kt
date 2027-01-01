package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.AppTab
import com.lemonz.cloudminer.core.CloudNavModel
import com.lemonz.cloudminer.ui.motion.Springs
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Floating Pill Bottom Nav — always exactly the three approved tabs
 * `Home / My Cloud / Vault & Security` (blueprint §2.2).
 *
 * The legacy `lec-pool` tabs never appear here. System-bar insets are applied once by
 * [GlowScaffold] around the whole shell (single-layer insets), so the pill itself adds
 * only its own visual margin.
 */
@Composable
fun FloatingPillBottomNav(
    selected: AppTab,
    onSelect: (AppTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    // The main nav is fixed to the 3 approved tabs — CloudNavModel is the single source.
    val tabs = CloudNavModel.visibleTopTabs()
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        shape = CitrusShapes.pill,
        color = CitrusColors.Glass,
        border = BorderStroke(1.dp, CitrusColors.Hairline),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            tabs.forEach { tab ->
                NavTabItem(
                    tab = tab,
                    selected = tab == selected,
                    onClick = { onSelect(tab) },
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun NavTabItem(
    tab: AppTab,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tint by animateColorAsState(
        targetValue = if (selected) CitrusColors.OnLemon else CitrusColors.TextLow,
        label = "navTabTint",
    )
    val scale by animateFloatAsState(
        targetValue = if (selected) 1.12f else 1f,
        animationSpec = Springs.press,
        label = "navTabScale",
    )
    val pill = RoundedCornerShape(999.dp)
    Box(
        modifier = modifier
            .clip(pill)
            .then(
                if (selected) {
                    Modifier.background(Brush.linearGradient(CitrusColors.LemonFlow))
                } else {
                    Modifier
                },
            )
            .selectable(selected = selected, onClick = onClick, role = Role.Tab)
            .padding(horizontal = 6.dp, vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = tabIcon(tab),
                contentDescription = null,
                tint = tint,
                modifier = Modifier
                    .size(20.dp)
                    .graphicsLayer {
                        scaleX = scale
                        scaleY = scale
                    },
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = tabLabelFa(tab),
                style = MaterialTheme.typography.labelLarge,
                color = tint,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

private fun tabIcon(tab: AppTab): ImageVector = when (tab) {
    AppTab.HOME -> Icons.Filled.Home
    AppTab.MY_CLOUD -> Icons.Filled.CloudQueue
    AppTab.VAULT_SECURITY -> Icons.Filled.Security
}

/** Persian-first labels; the English wire name stays in [AppTab.wire] for logs/tests. */
private fun tabLabelFa(tab: AppTab): String = when (tab) {
    AppTab.HOME -> "خانه"
    AppTab.MY_CLOUD -> "ابر من"
    AppTab.VAULT_SECURITY -> "خزانه و امنیت"
}
