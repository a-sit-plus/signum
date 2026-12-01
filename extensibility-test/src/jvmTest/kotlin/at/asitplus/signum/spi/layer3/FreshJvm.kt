package at.asitplus.signum.spi.layer3

import java.util.concurrent.TimeUnit

/**
 * Layer 3 gadget: runs [mainClass] (a class with a `public static void main(String[])`) in a pristine JVM that shares
 * this test's class path, so the child starts with an empty service registry.
 *
 * Returns the exit code and the last line of the child's combined stdout/stderr.
 */
fun runInFreshJvm(mainClass: Class<*>, vararg args: String): Pair<Int, String> {
    val java = System.getProperty("java.home") + "/bin/java"
    val process = ProcessBuilder(
        java, "-cp", System.getProperty("java.class.path"), mainClass.name, *args
    ).redirectErrorStream(true).start()
    try {
        check(process.waitFor(30, TimeUnit.SECONDS)) { "child JVM did not terminate" }
        val output = process.inputStream.bufferedReader().use { it.readText() }
        return process.exitValue() to output.trim().lineSequence().last()
    } finally {
        if (process.isAlive) process.destroyForcibly()
    }
}
