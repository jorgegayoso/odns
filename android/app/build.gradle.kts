plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing comes from the environment (GitHub secrets in CI):
// ODNS_KEYSTORE (path), ODNS_KEYSTORE_PASSWORD, ODNS_KEY_ALIAS, ODNS_KEY_PASSWORD.
val keystorePath: String? = System.getenv("ODNS_KEYSTORE")

android {
    namespace = "org.jorgegayoso.odns"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.jorgegayoso.odns"
        minSdk = 26
        targetSdk = 35
        versionCode = (System.getenv("ODNS_VERSION_CODE") ?: "1").toInt()
        versionName = System.getenv("ODNS_VERSION_NAME") ?: "dev"
    }

    signingConfigs {
        create("release") {
            if (keystorePath != null) {
                storeFile = file(keystorePath)
                storePassword = System.getenv("ODNS_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ODNS_KEY_ALIAS") ?: "odns"
                keyPassword = System.getenv("ODNS_KEY_PASSWORD") ?: System.getenv("ODNS_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (keystorePath != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    // Built from ../../mobile with: gomobile bind -target=android -androidapi 26 -o app/libs/odnsmobile.aar ./mobile
    implementation(files("libs/odnsmobile.aar"))
}
