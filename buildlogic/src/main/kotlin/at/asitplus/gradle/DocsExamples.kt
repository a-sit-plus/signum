package at.asitplus.gradle

import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.tasks.testing.AbstractTestTask

/*
 * Documentation examples wiring (see DOCS_MIGRATION_PLAN.md §3.3).
 *
 * Examples are TestBalloon suites in the package `at.asitplus.signum.examples.<module>` inside regular test source
 * sets. When a docs task is requested (`docsExamples*`, `mkDocs*`) or `-Psignum.docs.examplesOnly=true` is set, the
 * build runs in *docs mode*: every test task (JVM, native) is filtered to the examples package, and the Android
 * device-test instrumentation receives the same pattern via `TESTBALLOON_INCLUDE_PATTERNS`, which TestBalloon
 * evaluates on the device. Docs mode must not be mixed with full test runs in the same invocation.
 */

/** TestBalloon include pattern selecting all documentation example suites. */
const val DOCS_EXAMPLES_PATTERN = "at.asitplus.signum.examples.*"

private val docsTaskPrefixes = listOf("docsExamples", "mkDocs")

/** Plain test tasks that must not run in the same invocation as docs mode (they would be silently filtered). */
private val plainTestTaskNames = setOf("test", "allTests", "check", "jvmTest", "iosSimulatorArm64Test", "pixelAVDAndroidDeviceTest")

val Project.docsExamplesMode: Boolean
    get() {
        val requested = gradle.startParameter.taskNames.map { it.substringAfterLast(':') }
        val viaTasks = requested.any { name -> docsTaskPrefixes.any { name.startsWith(it) } }
        val viaProperty = providers.gradleProperty("signum.docs.examplesOnly").orNull == "true"
        if (viaTasks || viaProperty) {
            val clash = requested.filter { it in plainTestTaskNames }
            if (clash.isNotEmpty()) throw GradleException(
                "Docs mode filters all test tasks to $DOCS_EXAMPLES_PATTERN, so it cannot be combined with " +
                    "full test runs in one invocation. Run $clash separately."
            )
        }
        return viaTasks || viaProperty
    }

/** True if the project contains any documentation example sources. */
val Project.hasDocsExamples: Boolean
    get() = layout.projectDirectory.dir("src").asFile.listFiles().orEmpty().any { sourceSet ->
        sourceSet.resolve("kotlin/at/asitplus/signum/examples").isDirectory
    }

/**
 * Applies the docs-mode test filter and registers the per-project `docsExamples*` alias tasks.
 * Called by the Signum conventions for every project.
 */
internal fun Project.configureDocsExamples() {
    if (docsExamplesMode) {
        tasks.withType(AbstractTestTask::class.java).configureEach {
            filter.includeTestsMatching(DOCS_EXAMPLES_PATTERN)
            filter.isFailOnNoMatchingTests = false
            // docs builds always re-run the examples, so a green docs build proves they currently pass
            outputs.upToDateWhen { false }
        }
    }
    if (!hasDocsExamples) return

    val aliases = mapOf(
        "docsExamplesJvmTest" to "jvmTest",
        "docsExamplesIosSimulatorArm64Test" to "iosSimulatorArm64Test",
        "docsExamplesPixelAVDAndroidDeviceTest" to "pixelAVDAndroidDeviceTest",
    )
    aliases.forEach { (alias, target) ->
        tasks.register(alias) {
            group = "documentation"
            description = "Runs only the documentation examples ($DOCS_EXAMPLES_PATTERN) via $target."
            dependsOn(target)
        }
    }
    afterEvaluate {
        if (docsExamplesMode) {
            // The aggregate (`docsExamples`, `mkDocs*`) needs every target; a single alias needs only its own target
            // (e.g. the Linux CI job runs just `docsExamplesPixelAVDAndroidDeviceTest`).
            val requested = gradle.startParameter.taskNames.map { it.substringAfterLast(':') }
            val needsAll = requested.any { it == "docsExamples" || it.startsWith("mkDocs") }
            val missing = aliases.filterKeys { needsAll || it in requested }.values
                .filter { tasks.findByName(it) == null }
            if (missing.isNotEmpty()) throw GradleException(
                "${project.path} has documentation examples, but $missing is unavailable on this host. " +
                    "The docs build needs JVM, iOS simulator (macOS, Apple targets enabled) and the pixelAVD " +
                    "managed device (Android SDK)."
            )
        }
    }
}
