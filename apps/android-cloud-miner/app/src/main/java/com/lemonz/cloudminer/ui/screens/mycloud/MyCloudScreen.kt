package com.lemonz.cloudminer.ui.screens.mycloud

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lemonz.cloudminer.core.CloudNavModel
import com.lemonz.cloudminer.core.CloudStage
import com.lemonz.cloudminer.core.MyCloudSection
import com.lemonz.cloudminer.feature.cloud.CloudUiState
import com.lemonz.cloudminer.feature.cloud.CloudViewModel
import com.lemonz.cloudminer.ui.components.GlassCard
import com.lemonz.cloudminer.ui.components.RoleCapsuleSegmentedControl
import com.lemonz.cloudminer.ui.components.StatusChip
import com.lemonz.cloudminer.ui.motion.Springs
import com.lemonz.cloudminer.ui.theme.CitrusColors

/**
 * Tab 2 — `My Cloud` (blueprint §2.2 / §2.3): role-scoped capsule segments
 * `Node / Miner / Shield` (`CloudNavModel.visibleSections(role)`), each rendering its
 * own Hero → Bento → Expandable Details structure. No field from the old dashboard was
 * dropped — the raw fields moved into collapsed accordions.
 */
@Composable
fun MyCloudScreen(
    state: CloudUiState,
    stage: CloudStage.LiveMonitorDashboard,
    vm: CloudViewModel,
    selected: MyCloudSection?,
    onSelect: (MyCloudSection) -> Unit,
) {
    val role = state.persisted.role
    val sections = CloudNavModel.visibleSections(role)
    val current = selected?.takeIf { it in sections } ?: sections.firstOrNull()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
    ) {
        Spacer(Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "ابر من",
                    style = MaterialTheme.typography.titleLarge,
                    color = CitrusColors.TextHi,
                )
                Text(
                    text = if (role != null) "بخش‌های نقش ${role.name}" else "نقشی ثبت نشده است",
                    style = MaterialTheme.typography.bodySmall,
                    color = CitrusColors.TextLow,
                )
            }
            StatusChip(
                text = if (state.offline) "OFFLINE" else "LIVE",
                tone = if (state.offline) CitrusColors.Coral else CitrusColors.Mint,
                pulsing = !state.offline,
            )
        }
        Spacer(Modifier.height(10.dp))
        RoleCapsuleSegmentedControl(
            sections = sections,
            selected = current,
            onSelect = onSelect,
        )
        Spacer(Modifier.height(10.dp))
        if (current == null) {
            GlassCard {
                Text(
                    text = "نقشی برای نمایش بخش‌های ابری ثبت نشده است.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CitrusColors.TextMid,
                )
            }
        } else {
            AnimatedContent(
                targetState = current,
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
                transitionSpec = {
                    fadeIn(animationSpec = Springs.content) togetherWith fadeOut(animationSpec = Springs.content)
                },
                label = "myCloudSection",
            ) { section ->
                when (section) {
                    MyCloudSection.NODE -> NodeSection(state = state, snap = stage.snapshot, vm = vm)
                    MyCloudSection.MINER -> MinerSection(state = state, snap = stage.snapshot, vm = vm)
                    MyCloudSection.SHIELD -> ShieldSection(state = state, snap = stage.snapshot)
                }
            }
        }
    }
}
