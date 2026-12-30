package com.lemonz.cloudminer

import android.app.Application
import com.lemonz.cloudminer.core.LogScrubber

/** Application entry point. No third-party SDKs, no analytics, no crash reporting. */
class LemonzApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Records only a scrubbed lifecycle note (no address, no device token).
        LogScrubber.safeWarn("app_start", "lemonz cloud miner control-plane")
    }
}
