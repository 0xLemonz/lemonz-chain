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
        // Real live Cloud-LEC edge endpoint (Wave 5, Suçuk #661 — replaces fake gw1.pool.lemonz.example).
        buildConfigField("String", "POOL_API_DEFAULT_URL", "\"https://lec-edge.lemonz-chain.workers.dev\"")
        // Bootstrap SPKI SHA-256 pins (comma-separated hex) for the first /v1/pool/pins fetch.
        // Provisioned per release; empty ⇒ fail-closed E-0510 until pinning is configured.
        buildConfigField("String", "BOOTSTRAP_SPKI_PINS", "\"\"")
        // Cloud-LEC Phase 7 One-Tap bundle pins (assets/one-tap/manifest.json).
        buildConfigField("String", "ONE_TAP_BUNDLE_SHA256", "\"4c4c5b0819ba89a4c108e2e8d6d97cec032ee17765baa034e90ab24c91f80838\"")
        buildConfigField("String", "ONE_TAP_BUNDLE_VERSION", "\"1.0.0\"")
        // Risk acknowledgement text version; must equal RISK_ACK_VERSION in core.
        buildConfigField("String", "RISK_ACK_VERSION", "\"p7.1\"")
    }

    // Optional release signing — enabled ONLY when all four owner environment variables
    // are set at build time:
    //   LEC_ANDROID_KEYSTORE_PATH, LEC_ANDROID_KEYSTORE_PASSWORD,
    //   LEC_ANDROID_KEY_ALIAS, LEC_ANDROID_KEY_PASSWORD
    // Never commit a keystore or password. When any variable is missing the release build
    // falls back to an unsigned APK and debug builds keep their default debug keystore
    // (zero hardcoded secrets). See docs/RELEASE-SIGNING.md.
    val releaseKeystorePath = System.getenv("LEC_ANDROID_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
    val releaseKeystorePassword = System.getenv("LEC_ANDROID_KEYSTORE_PASSWORD")?.takeIf { it.isNotBlank() }
    val releaseKeyAlias = System.getenv("LEC_ANDROID_KEY_ALIAS")?.takeIf { it.isNotBlank() }
    val releaseKeyPassword = System.getenv("LEC_ANDROID_KEY_PASSWORD")?.takeIf { it.isNotBlank() }
    val hasReleaseSigning = listOf(
        releaseKeystorePath,
        releaseKeystorePassword,
        releaseKeyAlias,
        releaseKeyPassword,
    ).all { it != null }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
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
