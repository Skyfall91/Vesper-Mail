plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "io.vespermail"
    compileSdk = 36
    defaultConfig {
        applicationId = "io.vespermail"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
        externalNativeBuild { cmake { cppFlags += "-std=c++20" } }
    }
    externalNativeBuild { cmake { path = file("src/main/cpp/CMakeLists.txt") } }
}

tasks.register<Exec>("buildRustNative") {
    workingDir = rootProject.projectDir.parentFile.parentFile
    commandLine("sh", "packaging/android/build-native.sh")
}
tasks.named("preBuild").configure { dependsOn("buildRustNative") }
