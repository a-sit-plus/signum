package at.asitplus.gradle

import org.gradle.api.Project
import org.gradle.api.services.BuildService
import org.gradle.api.services.BuildServiceParameters
import org.gradle.process.ExecOperations
import org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest
import java.io.ByteArrayOutputStream
import javax.inject.Inject

/**
 * Runs this project's Kotlin/Native simulator tests on a booted simulator instead of a standalone spawn
 * (`simctl spawn --standalone`, the Kotlin Gradle plugin's default). A standalone process reaches neither the
 * simulator's Keychain (`errSecNotAvailable`) nor its trustd: every TLS trust evaluation fails with OSStatus -26276,
 * which `URLSession` reports as `NSURLErrorDomain` -1202.
 *
 * Simulators are booted on demand. Those that this build booted are shut down when the build finishes, so modules
 * whose tests run in parallel share one simulator; a simulator that was already running stays running.
 */
fun Project.runIosSimulatorTestsOnBootedDevice() {
    val simulators = gradle.sharedServices.registerIfAbsent("iosSimulators", IosSimulatorService::class.java) {}
    tasks.withType(KotlinNativeSimulatorTest::class.java).configureEach {
        standalone.set(false)
        usesService(simulators)
        val device = device
        doFirst { simulators.get().ensureBooted(device.get()) }
    }
}

/** Boots simulators for tests and shuts down, at the end of the build, the ones it booted. */
abstract class IosSimulatorService @Inject constructor(
    private val exec: ExecOperations,
) : BuildService<BuildServiceParameters.None>, AutoCloseable {

    private val bootedByBuild = mutableSetOf<String>()

    @Synchronized
    fun ensureBooted(device: String) {
        val boot = exec.exec {
            commandLine("xcrun", "simctl", "boot", device)
            // Fails if the device is already booted (or booting); bootstatus below covers both cases.
            isIgnoreExitValue = true
            errorOutput = ByteArrayOutputStream()
        }
        if (boot.exitValue == 0) bootedByBuild += device
        exec.exec { commandLine("xcrun", "simctl", "bootstatus", device, "-b") }.assertNormalExitValue()
    }

    @Synchronized
    override fun close() {
        bootedByBuild.forEach { device ->
            exec.exec {
                commandLine("xcrun", "simctl", "shutdown", device)
                isIgnoreExitValue = true
            }
        }
        bootedByBuild.clear()
    }
}
