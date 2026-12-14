plugins {
    id(libs.plugins.android.library.get().pluginId)
    id(libs.plugins.kotlin.android.get().pluginId)
}

kotlin {
    jvmToolchain(17)
}

android {
    namespace = "org.amnezia.vpn.protocol.wireguard"
    // AVPN (§28-A): keeps DirectSplitProtector.protect for jni.c if the app is ever minified
    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
    }
}

dependencies {
    compileOnly(project(":utils"))
    testImplementation(project(":utils")) // AVPN AND-SW9: shared report format
    compileOnly(project(":protocolApi"))
    implementation(libs.kotlinx.coroutines)
    // AVPN (Android userspace RU split, §28-A): JVM unit tests of AwgDirectSplit (src/test). org.json: the android.jar
    // on the unit-test classpath only has throwing stubs.
    testImplementation(kotlin("test-junit"))
    testImplementation("org.json:json:20240303")
}
