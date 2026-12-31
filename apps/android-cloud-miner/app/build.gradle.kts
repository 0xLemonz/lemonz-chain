plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.lemonz.cloudminer"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.lemonz.cloudminer"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Control-plane only: zero local PoW, zero analytics/Ad ID.
        buildConfigField("String", "POOL_API_DEFAULT_URL", "\"https://gw1.pool.lemonz.example\"")
        // Bootstrap SPKI SHA-256 pins (comma-separated hex) for the first /v1/pool/pins fetch.
        // Provisioned per release; empty ⇒ fail-closed E-0510 until pinning is configured.
        buildConfigField("String", "BOOTSTRAP_SPKI_PINS", "\"\"")
        // Cloud-LEC Phase 7 One-Tap bundle pins (assets/one-tap/manifest.json).
        buildConfigField("String", "ONE_TAP_BUNDLE_SHA256", "\"038a4a83db9f3cfd6ea2ebba5d4f8ebff904a4b4321ad4241d34138492e5e25e\"")
        buildConfigField("String", "ONE_TAP_BUNDLE_VERSION", "\"1.0.0\"")
        // Risk acknowledgement text version; must equal RISK_ACK_VERSION in core.
        buildConfigField("String", "RISK_ACK_VERSION", "\"p7.1\"")
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    implementation(libs.androidx.security.crypto)
    implementation(libs.kotlinx.coroutines.android)
    debugImplementation(libs.androidx.ui.tooling)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    // HARD RULE (Blueprint §8.6.1 / G12): NO lec-equihash / lec-miner / RandomX / native
    // hashing library dependency — the Android app performs zero local PoW. The artifact
    // scanner (tools/verify_static.mjs) asserts this list stays free of hashing crates.
}
