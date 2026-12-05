package at.asitplus.gradle

import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.tasks.testing.AbstractTestTask
import org.gradle.kotlin.dsl.extra
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension

/*
 * Documentation examples wiring.
 *
 * Examples are TestBalloon suites in the package `at.asitplus.signum.examples.<module>` inside regular test source
 * sets. When a docs task is requested (`docsExamples*`, `mkDocs*`) or `-Psignum.docs.examplesOnly=true` is set, the
 * build runs in *docs mode*: every test task (JVM, native, JS) is filtered to the examples package, and the Android
 * device-test instrumentation receives the same pattern via `TESTBALLOON_INCLUDE_PATTERNS`, which TestBalloon
 * evaluates on the device. Docs mode must not be mixed with full test runs in the same invocation.
 *
 * Each examples module runs its examples on a set of [DocsTarget]s: by default JVM, iOS simulator and the pixelAVD
 * managed device. A module can declare a different set with `signumConventions { docsExampleTargets(...) }`.
 */

/** TestBalloon include pattern selecting all documentation example suites. */
const val DOCS_EXAMPLES_PATTERN = "at.asitplus.signum.examples.*"

/** A target on which documentation examples are run, with its alias task and the underlying test task. */
enum class DocsTarget(val alias: String, val testTask: String, val requirement: String) {
    JVM("docsExamplesJvmTest", "jvmTest", "a JVM target"),
    IOS_SIMULATOR("docsExamplesIosSimulatorArm64Test", "iosSimulatorArm64Test", "macOS with Apple targets enabled"),
    ANDROID_DEVICE("docsExamplesPixelAVDAndroidDeviceTest", "pixelAVDAndroidDeviceTest", "the Android SDK (pixelAVD managed device)"),
    JS_NODE("docsExamplesJsNodeTest", "jsNodeTest", "a JS target with nodejs()"),
}

/** Targets used when a module declares nothing: JVM, iOS simulator and the pixelAVD managed device. */
val DEFAULT_DOCS_TARGETS = setOf(DocsTarget.JVM, DocsTarget.IOS_SIMULATOR, DocsTarget.ANDROID_DEVICE)

private const val DOCS_TARGETS_KEY = "signum.docs.targets"

private val docsTaskPrefixes = listOf("docsExamples", "mkDocs")

/** Plain test tasks that must not run in the same invocation as docs mode (they would be silently filtered). */
private val plainTestTaskNames = setOf("test", "allTests", "check") + DocsTarget.entries.map { it.testTask }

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

/** The targets this module's documentation examples run on. */
@Suppress("UNCHECKED_CAST")
val Project.docsExampleTargets: Set<DocsTarget>
    get() = (extra.properties[DOCS_TARGETS_KEY] as Set<DocsTarget>?) ?: DEFAULT_DOCS_TARGETS

/** Declares the targets this module's documentation examples run on (replaces [DEFAULT_DOCS_TARGETS]). */
fun Project.docsExampleTargets(vararg targets: DocsTarget) {
    require(targets.isNotEmpty()) { "At least one documentation example target is required" }
    extra[DOCS_TARGETS_KEY] = targets.toSet()
}

/** Makes Supreme available to shared examples on the data modules' JVM, Android and iOS targets. */
fun KotlinMultiplatformExtension.useSupremeForDocsExamples() {
    val examplesPackage = "at/asitplus/signum/examples"
    val commonTest = sourceSets.getByName("commonTest")
    // Keep snippet paths in commonTest while leaving the existing JS, Wasm and native test targets intact.
    commonTest.kotlin.exclude("$examplesPackage/**")
    val supremeExamplesTest = sourceSets.create("supremeExamplesTest") {
        dependsOn(commonTest)
        kotlin.srcDir("src/commonTest/kotlin/$examplesPackage")
        dependencies { implementation(project(":supreme")) }
    }
    sourceSets.matching { it.name in setOf("jvmTest", "androidDeviceTest", "iosTest") }.configureEach {
        dependsOn(supremeExamplesTest)
    }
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
    // Registered after evaluation, so that a module's own docsExampleTargets(...) declaration is honoured.
    afterEvaluate {
        if (!hasDocsExamples) return@afterEvaluate
        val targets = docsExampleTargets
        targets.forEach { target ->
            tasks.register(target.alias) {
                group = "documentation"
                description = "Runs only the documentation examples ($DOCS_EXAMPLES_PATTERN) via ${target.testTask}."
                dependsOn(target.testTask)
            }
        }
        if (docsExamplesMode) {
            // The aggregate (`docsExamples`, `mkDocs*`) needs every declared target; a single alias needs only its
            // own target (e.g. the Linux CI job runs just `docsExamplesPixelAVDAndroidDeviceTest`).
            val requested = gradle.startParameter.taskNames.map { it.substringAfterLast(':') }
            val examplesVerified = providers.gradleProperty("signum.docs.examplesVerified").orNull == "true"
            val needsAll = requested.any { it == "docsExamples" || (it.startsWith("mkDocs") && !examplesVerified) }
            val missing = targets.filter { needsAll || it.alias in requested }
                .filter { tasks.findByName(it.testTask) == null }
            if (missing.isNotEmpty()) throw GradleException(
                "${project.path} has documentation examples for ${targets.joinToString()}, but " +
                    missing.joinToString { "${it.testTask} (needs ${it.requirement})" } + " is unavailable on this host."
            )
        }
    }
}
