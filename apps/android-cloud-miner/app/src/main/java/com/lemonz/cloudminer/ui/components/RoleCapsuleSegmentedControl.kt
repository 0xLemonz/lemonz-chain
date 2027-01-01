package com.lemonz.cloudminer.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.MyCloudSection
import com.lemonz.cloudminer.ui.theme.CitrusColors
import com.lemonz.cloudminer.ui.theme.CitrusShapes

/**
 * Capsule segmented control for the `My Cloud` sections: `Node / Miner / Shield`
 * (blueprint §2.2). Callers pass the role-scoped list from
 * `CloudNavModel.visibleSections(role)`; the control never invents a section that the
 * current role cannot see.
 */
@Composable
fun RoleCapsuleSegmentedControl(
    sections: List<MyCloudSection>,
    selected: MyCloudSection?,
    onSelect: (MyCloudSection) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (sections.isEmpty()) return
    val pill = RoundedCornerShape(999.dp)
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = pill,
        color = CitrusColors.Glass2,
        border = BorderStroke(1.dp, CitrusColors.Hairline),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            sections.forEach { section ->
                val isSelected = section == selected
                val tint by animateColorAsState(
                    targetValue = if (isSelected) CitrusColors.OnLemon else CitrusColors.TextMid,
                    label = "segmentTint",
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(pill)
                        .then(
                            if (isSelected) {
                                Modifier.background(Brush.linearGradient(CitrusColors.LemonFlow))
                            } else {
                                Modifier
                            },
                        )
                        .selectable(selected = isSelected, onClick = { onSelect(section) }, role = Role.Tab)
                        .padding(horizontal = 6.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = section.label,
                        style = MaterialTheme.typography.labelLarge.copy(textDirection = TextDirection.Ltr),
                        color = tint,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
