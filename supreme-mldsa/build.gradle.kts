import at.asitplus.gradle.*
import at.asitplus.gradle.modulator.carrier
import org.jetbrains.kotlin.gradle.plugin.mpp.NativeBuildType
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest
import org.jetbrains.kotlin.konan.target.HostManager

plugins {
    id("at.asitplus.signum.buildlogic")
    alias(libs.plugins.modulator)
}

signumConventions {
    // Android Keystore ML-DSA needs API 37, so the device tests run there; the module itself supports API 30+.
    android("at.asitplus.signum.supreme.mldsa", 30, deviceApiLevel = 37)
    mavenPublish(
        name = "Signum Supreme ML-DSA",
        description = "Post-quantum signature operations for Signum Supreme",
    )
    supreme = true
}

// CryptoKit ML-DSA shim: CryptoKit is Swift-only, so a small @objc Swift library is compiled per SDK and consumed via
// cinterop (pattern from Signum's cinterop/AESwift). The static library is embedded into this module's klib.
val mlDsaSwiftSource = file("cinterop/MlDsaSwift/MlDsaSwift.swift")
fun mlDsaSwiftOutput(sdk: String) = layout.buildDirectory.dir("mldsa-swift/$sdk")
val mlDsaSwiftTasks = mapOf(
    "iphoneos" to "arm64-apple-ios15.0",
    "iphonesimulator" to "arm64-apple-ios15.0-simulator",
).mapValues { (sdk, triple) ->
    tasks.register<Exec>("buildMlDsaSwift${sdk.replaceFirstChar { it.titlecase() }}") {
        group = "build"
        description = "Compiles the CryptoKit ML-DSA shim for $sdk"
        val out = mlDsaSwiftOutput(sdk)
        inputs.file(mlDsaSwiftSource)
        outputs.dir(out)
        onlyIf { HostManager.hostIsMac }
        doFirst { out.get().dir("include/MlDsaSwift").asFile.mkdirs() }
        commandLine(
            "xcrun", "--sdk", sdk, "swiftc",
            "-parse-as-library", "-emit-library", "-static",
            "-module-name", "MlDsaSwift",
            "-target", triple,
            "-O", "-whole-module-optimization",
            "-emit-objc-header",
            "-emit-objc-header-path", out.get().file("include/MlDsaSwift/MlDsaSwift-Swift.h").asFile.absolutePath,
            "-o", out.get().file("libMlDsaSwift.a").asFile.absolutePath,
            mlDsaSwiftSource.absolutePath,
        )
    }
}

// The iOS simulator grants keychain access only to binaries carrying these entitlements in their
// `__TEXT,__entitlements` section (as Signum does for its own simulator tests). Without them, the Keychain-backed
// ML-DSA tests fail with errSecNotAvailable / errSecMissingEntitlement.
val iosTestAppIdentifier = "at.asitplus.signum.supreme.mldsa.test"
val iosTestEntitlementsFile = layout.buildDirectory.file("tmp/iosSimTest.entitlements").get().asFile.apply {
    parentFile.mkdirs()
    writeText(
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>application-identifier</key>
            <string>$iosTestAppIdentifier</string>
            <key>keychain-access-groups</key>
            <array>
                <string>$iosTestAppIdentifier</string>
            </array>
        </dict>
        </plist>
        """.trimIndent()
    )
}

kotlin {
    jvm()
    val iosTargets = if (disableAppleTargets) emptyList() else listOf(iosArm64(), iosSimulatorArm64())
    if (HostManager.hostIsMac) iosTargets.forEach { target ->
        val sdk = if (target.name == "iosArm64") "iphoneos" else "iphonesimulator"
        val swiftTask = mlDsaSwiftTasks.getValue(sdk)
        val out = mlDsaSwiftOutput(sdk).get().asFile
        target.compilations.getByName("main").cinterops.create("MlDsaSwift") {
            definitionFile.set(file("cinterop/MlDsaSwift-$sdk.def"))
            includeDirs(out.resolve("include"))
            extraOpts("-libraryPath", out.absolutePath)
            tasks.named(interopProcessingTaskName) { dependsOn(swiftTask) }
        }
        if (sdk == "iphonesimulator") {
            target.binaries.getTest(NativeBuildType.DEBUG)
                .linkerOpts("-sectcreate", "__TEXT", "__entitlements", iosTestEntitlementsFile.absolutePath)
        }
    }

    sourceSets {
        commonMain.dependencies {
            carrier(project(":indispensable-mldsa"))
            carrier(project(":supreme"))
        }

        if (!disableAppleTargets) iosMain {
            kotlin.srcDir(if (HostManager.hostIsMac) "src/iosMain/cryptokit" else "src/iosMain/nocryptokit")
        }

        // Software ML-DSA (in-memory signing, PKCS#8 import, public-key derivation) on both the JVM and Android.
        getByName("androidJvmMain").dependencies {
            implementation(bouncycastle("bcprov", "jdk18on"))
        }
    }
}

// Standalone simulator spawns have no usable Keychain (errSecNotAvailable), which the ML-DSA iOS tests need.
// Run on a booted device instead (as Signum does); the device is booted on demand and left running.
tasks.withType<KotlinNativeSimulatorTest>().configureEach {
    standalone.set(false)
    doFirst {
        providers.exec {
            commandLine("xcrun", "simctl", "boot", device.get())
            isIgnoreExitValue = true
        }.result.get()
        providers.exec {
            commandLine("xcrun", "simctl", "bootstatus", device.get(), "-b")
        }.result.get().assertNormalExitValue()
    }
}
