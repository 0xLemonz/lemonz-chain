package com.lemonz.cloudminer

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lemonz.cloudminer.feature.dashboard.MinerViewModel
import com.lemonz.cloudminer.ui.LemonzRoot
import com.lemonz.cloudminer.ui.theme.LemonzCloudMinerTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            LemonzCloudMinerTheme {
                val vm: MinerViewModel = viewModel()
                LemonzRoot(vm)
            }
        }
    }
}
