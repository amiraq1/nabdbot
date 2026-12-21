plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.amnabd.nabdbot"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.amnabd.nabdbot"
        minSdk = 29
        // Temporary targetSdk 35; ADR-005 targetSdk 36 will be applied with SDK upgrade.
        targetSdk = 35
        versionCode = 5
        versionName = "0.3.0"
        val floorKeys = providers.gradleProperty("floorKeys").orNull ?: "{}"
        val revokedKeys = providers.gradleProperty("revokedFloorKeys").orNull ?: ""
        val googleWebClientId = providers.gradleProperty("googleWebClientId")
            .orElse(providers.environmentVariable("GOOGLE_WEB_CLIENT_ID"))
            .orElse("").get()
        buildConfigField("String", "SECURITY_FLOOR_KEYS", "\"${floorKeys.replace("\\", "\\\\").replace("\"", "\\\"")}\"")
        buildConfigField("String", "SECURITY_FLOOR_REVOKED_KEYS", "\"${revokedKeys.replace("\"", "\\\"")}\"")
        buildConfigField("String", "GOOGLE_WEB_CLIENT_ID", "\"${googleWebClientId.replace("\\", "\\\\").replace("\"", "\\\"")}\"")

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.6")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")

    implementation(platform("androidx.compose:compose-bom:2024.09.03"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    // Lottie Compose (Apache-2.0) for future mascot and icon animations.
    implementation("com.airbnb.android:lottie-compose:6.7.1")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")

    debugImplementation("androidx.compose.ui:ui-tooling")
}
