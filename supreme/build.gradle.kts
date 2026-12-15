@file:OptIn(ExperimentalKotlinGradlePluginApi::class)

import at.asitplus.gradle.*
import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile
import org.jetbrains.kotlin.konan.target.HostManager
import java.io.ByteArrayOutputStream

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.supreme", 30)
    mavenPublish(
        name = "Signum Supreme",
        description = "Kotlin Multiplatform Crypto Provider"
    )
    supreme = true
}

// The iOS simulator grants keychain access based on the `application-identifier` /
// `keychain-access-groups` entitlements *embedded in the Mach-O `__TEXT,__entitlements` section*
// (this is how Xcode signs simulator builds). Without them, keychain calls fail with
// -34018 (errSecMissingEntitlement). The same entitlements must NOT be attached via the code
// signature instead: launchd treats signature-embedded restricted entitlements as requiring a
// provisioning profile and rejects the spawn with a "Security policy issue" (code 163). We
// therefore inject them as a linker section on the simulator test binary only.
val iosTestAppIdentifier = "at.asitplus.signum.supreme.test"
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

// Cross-target raw ECDSA fixtures. A JVM-only compilation (`fixtureGen`, sources in src/jvmFixtureGen) signs raw input
// with Bouncy Castle into a Kotlin source file that is part of commonTest, so every target's tests (JVM, Android device,
// iOS) check the same Bouncy Castle signatures. The generator sees neither Supreme nor commonTest: it is the ground
// truth that Supreme is checked against. Its output is stable (fixed seeds, RFC 6979 nonces).
val rawEcdsaFixturesDir = layout.buildDirectory.dir("generated/rawEcdsaFixtures/commonTest/kotlin")

val generateRawEcdsaFixtures = tasks.register<JavaExec>("generateRawEcdsaFixtures") {
    group = "verification"
    description = "Generates the cross-target raw ECDSA test fixtures (Kotlin source for commonTest)"
    val fixtureGen = kotlin.jvm().compilations.getByName("fixtureGen")
    classpath = files(fixtureGen.output.allOutputs, fixtureGen.runtimeDependencyFiles)
    mainClass.set("at.asitplus.signum.supreme.sign.fixtures.GenerateRawEcdsaFixturesKt")
    val outputDir = rawEcdsaFixturesDir
    outputs.dir(outputDir)
    argumentProviders.add(CommandLineArgumentProvider { listOf(outputDir.get().asFile.absolutePath) })
    doFirst { outputDir.get().asFile.deleteRecursively() }
}

kotlin {
    jvm {
        compilations.create("fixtureGen") {
            defaultSourceSet.dependencies {
                implementation(bouncycastle("bcprov", "jdk18on"))
            }
        }
    }

    val iosTargets = if (disableAppleTargets) listOf() else listOf(iosArm64(), iosSimulatorArm64())
    // Adapted from https://github.com/openwallet-foundation/multipaz
    iosTargets.forEach { target ->
        val platform = when (target.name) {
            "iosArm64" -> "iphoneos"
            "iosSimulatorArm64" -> "iphonesimulator"
            else -> error("Unsupported target ${target.name}")
        }
        if (HostManager.hostIsMac) {
            target.compilations.getByName("main") {
                val cinterop by cinterops.creating {
                    definitionFile.set(file("$rootDir/cinterop/AESwift-$platform.def"))
                    includeDirs.headerFilterOnly("$rootDir/cinterop/build/Release-$platform/include")

                    val interopTask = tasks[interopProcessingTaskName]
                    interopTask.dependsOn(":cinterop:buildIphoneos")
                    interopTask.dependsOn(":cinterop:buildIphonesimulator")
                }

                target.binaries.all {
                    linkerOpts(
                        "-L/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/${platform}/",
                        "-L$rootDir/cinterop/build/Release-${platform}",
                        "-lAESwift"
                    )
                }
            }

            // embed keychain entitlements into the simulator test binary so keychain-backed tests work
            if (platform == "iphonesimulator") {
                target.binaries.getTest(org.jetbrains.kotlin.gradle.plugin.mpp.NativeBuildType.DEBUG)
                    .linkerOpts("-sectcreate", "__TEXT", "__entitlements", iosTestEntitlementsFile.absolutePath)
            }
        }
    }

    sourceSets {
        commonMain.dependencies {
            api(project(":indispensable"))
            implementation(project(":internals"))
            implementation(coroutines())
            implementation(napier()) //TODO: modulator!
            implementation(libs.securerandom) //fix composite build
        }

        commonTest {
            kotlin.srcDir(generateRawEcdsaFixtures)
            dependencies {
                implementation(project(":supreme-mldsa"))
            }
        }

        if(hasAndroidSdk()) androidMain.dependencies {
            implementation("androidx.biometric:biometric:1.2.0-alpha05")
        }

        jvmTest.dependencies {
            implementation("com.lambdaworks:scrypt:1.4.0")
            gradle.startParameter.taskNames.firstOrNull { it.contains("publish") } ?:implementation(project(":internals-test"))
        }
        if (!disableAppleTargets) iosMain {
            if (!HostManager.hostIsMac) kotlin.srcDir("src/iosMain/stubbed")
        }
    }
}

val checkSymmetricCompileFailures by tasks.registering(JavaExec::class) {
    val apiTest = layout.projectDirectory.file(
        "src/commonTest/kotlin/at/asitplus/signum/supreme/symmetric/00ApiTest.kt"
    ).asFile
    val uncommentedApiTest = temporaryDir.resolve(apiTest.name)
    val testCompilation = tasks.named<KotlinCompile>("compileTestKotlinJvm")
    val testClasses = testCompilation.flatMap { it.destinationDirectory }
    val jvmTarget = testCompilation.flatMap { it.compilerOptions.jvmTarget }.map { it.target }
    val libraryClasspath = files(
        tasks.named<Jar>("jvmJar").flatMap { it.archiveFile },
        configurations.named("jvmTestCompileClasspath"),
        testClasses
    )
    description = "Checks that marked symmetric API calls fail to compile."
    inputs.file(apiTest)
    inputs.files(libraryClasspath)
    inputs.property("jvmTarget", jvmTarget)
    classpath(configurations.named("kotlinCompilerClasspath"))
    mainClass.set("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
    args("-no-stdlib", "-no-reflect", "-d", temporaryDir.resolve("classes").path, uncommentedApiTest.path)
    isIgnoreExitValue = true
    val apiMarker = "// expected compile error. do not change comment or the line below"
    fun apiFailureIndices(lines: List<String>) =
        lines.indices.filter { lines[it].trim() == apiMarker }.map { it + 1 }

    doFirst {
        val lines = apiTest.readLines().toMutableList()
        for (index in apiFailureIndices(lines)) {
            val call = lines.getOrNull(index)
            check(call != null && call.trimStart().startsWith("//")) {
                "Expected a commented call at ${apiTest.name}:${index + 1}"
            }
            lines[index] = call.replaceFirst("//", "")
        }
        uncommentedApiTest.writeText(lines.joinToString("\n", postfix = "\n"))
        args("-classpath", libraryClasspath.asPath, "-jvm-target", jvmTarget.get())
        args("-Xfriend-paths=${testClasses.get().asFile.path}")
        errorOutput = ByteArrayOutputStream()
    }
    doLast {
        val diagnostics = errorOutput.toString()
        val errors = Regex("""(?m)^.+\.kt:(\d+):\d+: error:""").findAll(diagnostics)
            .map { it.groupValues[1].toInt() }.toSet()
        val expected = apiFailureIndices(apiTest.readLines()).map { it + 1 }.toSet()
        check(expected.isNotEmpty()) { "No marked compile failures in ${apiTest.name}" }
        check(executionResult.get().exitValue == 1 && errors == expected) {
            "${apiTest.name} missing errors on lines ${expected - errors}\n" +
                "Unexpected errors on lines ${errors - expected}\n$diagnostics"
        }
    }
}
tasks.named("jvmTest") {
    dependsOn(checkSymmetricCompileFailures)
}

//Task alias for github action globbing
tasks.register("assembleSignumSupremeXCFramework") {
    dependsOn("assembleSupremeXCFramework")
}

// Simulator tests need a booted device (Keychain, TLS trust); see runIosSimulatorTestsOnBootedDevice.
runIosSimulatorTestsOnBootedDevice()

exportXCFramework(
    "SignumSupreme",
    transitiveExports = false,
    static = false,
    serialization("json"),
    kmmresult(),
    project(":indispensable"),
    libs.bignum
)
