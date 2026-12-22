import java.io.File

plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.2.21"
}
// CI passes the exact reviewed source SHA, not its workflow-only wrapper.
 // Local unlabelled builds remain visibly unidentified and are not trial artifacts.
val trialSourceSha = providers.gradleProperty("aegisSourceSha").orNull
require(trialSourceSha == null || trialSourceSha.matches(Regex("[0-9a-f]{40}"))) { "Supply exact reviewed source SHA" }
val trialSourceLabel = trialSourceSha?.take(8) ?: "unidentified"
val selectedAbi = providers.gradleProperty("aegisAbi").orElse("arm64-v8a").get()
require(selectedAbi in setOf("arm64-v8a", "x86_64"))
val nativeDir = providers.gradleProperty("aegisNativeDir").orNull
    ?: error("Supply -PaegisNativeDir=<absolute directory of reviewed NDK output>")
val nativeFile = file(nativeDir).resolve("libaegis_node_platform_jni.so")
val workerFile = file(nativeDir).resolve("libaegis_node_cpu_worker.so")
require(workerFile.isFile && workerFile.length() > 0) { "Exact fixed native worker required" }
require(File(nativeDir).isAbsolute && nativeFile.isFile && nativeFile.length() > 0) {
    "Exact ABI-matching native library required"
}
val nativeSources by tasks.registering(Sync::class) {
    from(rootProject.projectDir) { include("NodePlatform.kt", "AndroidProofBridge.kt", "AndroidEnrollmentVault.kt", "AndroidEnrollmentHost.kt", "AndroidConnectEnrollment.kt", "EnrollWireShape.kt") }
    into(layout.buildDirectory.dir("generated/aegisNativeSources"))
}
val nativeLibraries by tasks.registering(Sync::class) {
    from(listOf(nativeFile, workerFile)) { into(selectedAbi) }
    into(layout.buildDirectory.dir("generated/aegisJniLibs"))
}
android {
    namespace = "aegis.node.platform"
    compileSdk = 35
    buildToolsVersion = "34.0.0"
    defaultConfig {
        // Isolated test identity by default; external beta uses the separate `beta` flavor.
        applicationId = "aegis.node.platform.trial"
        minSdk = 29
        targetSdk = 35
        versionCode = 2
        versionName = "0.1.0-trial-$trialSourceLabel"
        ndk { abiFilters += selectedAbi }
        manifestPlaceholders["appLabel"] = "AEGIS Node — Trial"
        manifestPlaceholders["callbackHost"] = "ai-agent-world-staging.tradefabric-ops.workers.dev"
    }
    buildFeatures {
        buildConfig = true
    }
    flavorDimensions += "channel"
    productFlavors {
        create("trial") {
            dimension = "channel"
            applicationId = "aegis.node.platform.trial"
            versionName = "0.1.0-trial-$trialSourceLabel"
            buildConfigField("String", "HUB_ORIGIN", "\"https://ai-agent-world-staging.tradefabric-ops.workers.dev\"")
            buildConfigField("String", "HUB_LABEL", "\"Staging\"")
            buildConfigField("String", "SCOPE_NOTICE", "\"\"")
            manifestPlaceholders["appLabel"] = "AEGIS Node — Trial"
            manifestPlaceholders["callbackHost"] = "ai-agent-world-staging.tradefabric-ops.workers.dev"
        }
        create("beta") {
            dimension = "channel"
            applicationId = "org.aegishome.node.beta"
            versionName = "0.1.0-beta-$trialSourceLabel"
            buildConfigField("String", "HUB_ORIGIN", "\"https://hub.aegishome.org\"")
            buildConfigField("String", "HUB_LABEL", "\"Hub\"")
            // Shown first in the status card; empty it when the beta runs its first real job (ATLAS MAIL-AF3008BB).
            buildConfigField("String", "SCOPE_NOTICE", "\"This beta connects your phone to AEGIS Hub. It does not run jobs yet.\"")
            manifestPlaceholders["appLabel"] = "AEGIS Node Beta"
            manifestPlaceholders["callbackHost"] = "hub.aegishome.org"
        }
    }
    buildTypes {
        debug {
            signingConfig = null
            isMinifyEnabled = false
        }
        create("nondebug") {
            isDebuggable = false
            signingConfig = null
            isMinifyEnabled = false
        }
    }
    // The fixed executable must be extracted by the package manager, not copied to writable app data.
    packaging { jniLibs { useLegacyPackaging = true; keepDebugSymbols += "**/libaegis_node_cpu_worker.so" } }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets.getByName("main").apply {
        java.srcDir(nativeSources.map { it.destinationDir })
        jniLibs.srcDir(nativeLibraries.map { it.destinationDir })
    }
}
kotlin { jvmToolchain(17) }
androidComponents.beforeVariants(androidComponents.selector().withBuildType("release")) {
    it.enable = false
}
androidComponents.beforeVariants(
    androidComponents.selector().withFlavor("channel" to "trial").withBuildType("nondebug")
) {
    it.enable = false
}
tasks.named("preBuild") { dependsOn(nativeSources, nativeLibraries) }
// Export exactly one unsigned debug APK per chosen flavor into app/build/outputs/apk/debug/ for vm_startup_android.sh.
listOf("trial", "beta").forEach { flavor ->
    val cap = flavor.replaceFirstChar { it.uppercase() }
    tasks.register("export${cap}DebugApk") {
        dependsOn("assemble${cap}Debug")
        doLast {
            val srcDir = layout.buildDirectory.dir("outputs/apk/$flavor/debug").get().asFile
            val outDir = layout.buildDirectory.dir("outputs/apk/debug").get().asFile
            if (outDir.exists()) outDir.listFiles()?.forEach { it.deleteRecursively() }
            outDir.mkdirs()
            val apks = srcDir.listFiles()?.filter { it.isFile && it.name.endsWith(".apk") }.orEmpty()
            require(apks.size == 1) { "Expected exactly 1 APK for $flavor debug, found ${apks.size}" }
            apks.single().copyTo(outDir.resolve(apks.single().name), overwrite = true)
        }
    }
}
// Export the single unsigned non-debuggable beta APK (dec:46450) into app/build/outputs/apk/debug/ for vm_startup_android.sh.
tasks.register("exportBetaNondebugApk") {
    dependsOn("assembleBetaNondebug")
    doLast {
        val srcDir = layout.buildDirectory.dir("outputs/apk/beta/nondebug").get().asFile
        val outDir = layout.buildDirectory.dir("outputs/apk/debug").get().asFile
        if (outDir.exists()) outDir.listFiles()?.forEach { it.deleteRecursively() }
        outDir.mkdirs()
        val apks = srcDir.listFiles()?.filter { it.isFile && it.name.endsWith(".apk") }.orEmpty()
        require(apks.size == 1) { "Expected exactly 1 APK for beta nondebug, found ${apks.size}" }
        apks.single().copyTo(outDir.resolve(apks.single().name), overwrite = true)
    }
}
dependencies { testImplementation("junit:junit:4.13.2") }
