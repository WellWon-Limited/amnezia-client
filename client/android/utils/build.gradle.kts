plugins {
    id(libs.plugins.android.library.get().pluginId)
    id(libs.plugins.kotlin.android.get().pluginId)
}

kotlin {
    jvmToolchain(17)
}

fun avpnDevTools(): Boolean =
    providers.environmentVariable("AVPN_DEV_TOOLS").orNull?.lowercase() in setOf("1", "on", "true")

android {
    namespace = "org.amnezia.vpn.util"

    defaultConfig {
        // AVPN (Android developer tools): true only in the test flavour (env AVPN_DEV_TOOLS=1 at build time, the same
        // switch as the CMake option). Release builds get false: Log.kt behaves exactly as upstream.
        buildConfigField("boolean", "AVPN_DEV_TOOLS", avpnDevTools().toString())
    }

    buildFeatures {
        // add BuildConfig class
        buildConfig = true
    }
}

dependencies {
    implementation(libs.androidx.core)
    implementation(libs.kotlinx.coroutines)
    implementation(libs.androidx.security.crypto)
    // AVPN (Android uplink): JVM unit tests of the physical uplink's pure state (src/test)
    testImplementation(kotlin("test-junit"))
}
