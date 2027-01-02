import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.ZipFile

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
// A project's tests (phone-tests-v1): Node.js, the wall that it can not start without, and the try-out of the wall.
val cageFiles = listOf("js", "wall", "wallprobe").map { file(nativeDir).resolve("libaegis_node_$it.so") }
require(cageFiles.all { it.isFile && it.length() > 0 }) { "Node.js and its wall required" }
val nodeSha = rootProject.file("cage/node/SHA256").readLines().single { it.endsWith("-$selectedAbi") }.substringBefore(" ")
/** What a phone gets, read from the finished package: Node.js is ours to the byte, and every native file is laid out for memory pages of 16 KB. */
fun checkPackage(apk: File) = ZipFile(apk).use { zip ->
    val libs = zip.entries().asSequence().filter { it.name.endsWith(".so") }.associate { it.name.substringAfterLast('/') to zip.getInputStream(it).readBytes() }
    require(libs.keys == (listOf(nativeFile, workerFile) + cageFiles).map { it.name }.toSet()) { "Native files of the package: ${libs.keys}" }
    val sha = MessageDigest.getInstance("SHA-256").digest(libs.getValue("libaegis_node_js.so")).joinToString("") { "%02x".format(it) }
    require(sha == nodeSha) { "Node.js in the package is not the file we built: $sha" }
    for ((name, bytes) in libs) {
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN); val at = b.getLong(32).toInt(); val size = b.getShort(54).toInt()
        val loads = (0 until b.getShort(56)).map { at + it * size }.filter { b.getInt(it) == 1 }
        require(loads.isNotEmpty() && loads.all { b.getLong(it + 48) >= 0x4000 }) { "$name is not laid out for pages of 16 KB" }
    }
}
// A library for our own walks knows the test keys alone: an app with it never finds a real update again. It goes into a trial app that was asked for with -PaegisWalk=true.
val nativeText = nativeFile.readBytes().toString(Charsets.ISO_8859_1)
// The keys stand in the library as their 32 bytes.
fun bytesOf(hex: String) = hex.chunked(2).map { it.toInt(16).toChar() }.joinToString("")
val ourKey = bytesOf("8fc2d832ba22f28c5ac181ff123a5784e50ea847a5b3a9799473d9482d3f1b92")
val testKey = bytesOf("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c")
val aegisWalk = providers.gradleProperty("aegisWalk").orNull == "true"
require(nativeText.contains(testKey) == aegisWalk && nativeText.contains(ourKey) != aegisWalk) { if (aegisWalk) "-PaegisWalk=true needs the library of build-native.sh android-walk" else "This library is for our walks: it knows the test keys" }
require(workerFile.readBytes().toString(Charsets.ISO_8859_1).contains("AEGIS-COMPARE-WALK-PLANTED1") == aegisWalk) { "A worker with a planted fault goes into a walk build, and only there" }
require(!aegisWalk || gradle.startParameter.taskNames.none { it.contains("beta", ignoreCase = true) }) { "A walk is a trial app, never the beta" }
require(File(nativeDir).isAbsolute && nativeFile.isFile && nativeFile.length() > 0) {
    "Exact ABI-matching native library required"
}
val nativeSources by tasks.registering(Sync::class) {
    from(rootProject.projectDir) { include("NodePlatform.kt", "AndroidProofBridge.kt", "AndroidEnrollmentVault.kt", "AndroidEnrollmentHost.kt", "AndroidConnectEnrollment.kt", "EnrollWireShape.kt") }
    into(layout.buildDirectory.dir("generated/aegisNativeSources"))
}
val nativeLibraries by tasks.registering(Sync::class) {
    from(listOf(nativeFile, workerFile) + cageFiles) { into(selectedAbi) }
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
        versionCode = 16
        versionName = "0.1.0-trial-$trialSourceLabel"
        ndk { abiFilters += selectedAbi }
        manifestPlaceholders["appLabel"] = "AEGIS Node — Trial"
        manifestPlaceholders["callbackHost"] = "staging.aegishome.org"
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
            buildConfigField("String", "HUB_ORIGIN", "\"https://staging.aegishome.org\"")
            buildConfigField("String", "HUB_LABEL", "\"Staging\"")
            buildConfigField("String", "LAYOUT_SOURCE", "\"${trialSourceSha.orEmpty()}\"")
            buildConfigField("boolean", "SEE_WALK", "true") // SEE: a page of ours in place of the one asked for, in our own walks
            buildConfigField("String", "SCOPE_NOTICE", "\"\"")
            manifestPlaceholders["appLabel"] = "AEGIS Node — Trial"
            manifestPlaceholders["callbackHost"] = "staging.aegishome.org"
        }
        create("beta") {
            dimension = "channel"
            applicationId = "org.aegishome.node.beta"
            versionName = "0.1.0-beta-$trialSourceLabel"
            buildConfigField("String", "HUB_ORIGIN", "\"https://hub.aegishome.org\"")
            buildConfigField("String", "HUB_LABEL", "\"Hub\"")
            buildConfigField("boolean", "SEE_WALK", "false") // SEE: a page of ours in place of the one asked for, in our own walks
            // A sentence shown first in the status card when a build cannot do something its owner expects.
            buildConfigField("String", "SCOPE_NOTICE", "\"\"")
            manifestPlaceholders["appLabel"] = "AEGIS Node"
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
    packaging { jniLibs { useLegacyPackaging = true; keepDebugSymbols += listOf("**/libaegis_node_cpu_worker.so", "**/libaegis_node_js.so", "**/libaegis_node_wall*.so") } }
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
            checkPackage(apks.single())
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
        checkPackage(apks.single())
        apks.single().copyTo(outDir.resolve(apks.single().name), overwrite = true)
    }
}
dependencies { testImplementation("junit:junit:4.13.2") }
