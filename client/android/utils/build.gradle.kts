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

    // AVPN: compile the packet relay and its tests only for devtools.
    if (avpnDevTools()) {
        sourceSets.getByName("main").java.srcDir("src/devTools/kotlin")
        sourceSets.getByName("test").java.srcDir("src/devToolsTest/kotlin")
    }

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
    if (avpnDevTools()) implementation("com.google.code.gson:gson:2.10.1")
    implementation(libs.androidx.core)
    implementation(libs.kotlinx.coroutines)
    implementation(libs.androidx.security.crypto)
    // AVPN (Android uplink): JVM unit tests of the physical uplink's pure state (src/test)
    testImplementation(kotlin("test-junit"))
    // AVPN (android2 P7): the session metadata helper (TribeSession) parses with org.json - the android.jar on the
    // unit-test classpath has only throwing stubs, the test needs the real parser (as the xray module)
    testImplementation("org.json:json:20240303")
}
