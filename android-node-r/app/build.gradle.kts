plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.p2pservice.noder"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.p2pservice.noder"
        minSdk = 24
        targetSdk = 34
        versionCode = 220
        versionName = "2.2.0-android"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Sign with debug key by default so non-IT users can sideload directly from CI/Releases
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    // Pure Android SDK UI (zero heavy UI library bloat — keeps APK tiny for old Android 7+ phones!)
}
