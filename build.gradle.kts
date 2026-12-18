import at.asitplus.gradle.dokka
import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget
import java.time.Duration

plugins {
    val kotlinVer = System.getenv("KOTLIN_VERSION_ENV")?.ifBlank { null } ?: libs.versions.kotlin.get()
    val testballoonVer = System.getenv("TESTBALLOON_VERSION_OVERRIDE")?.ifBlank { null } ?: libs.versions.testballoon.get()

    alias(libs.plugins.asp)
    kotlin("multiplatform") version kotlinVer apply false
    kotlin("plugin.serialization") version kotlinVer apply false
    id("com.android.kotlin.multiplatform.library") version libs.versions.agp.get() apply (false)
    id("de.infix.testBalloon") version testballoonVer apply false
}
group = "at.asitplus.signum"
subprojects {
    repositories {
        mavenLocal()
        maven("https://maven.pkg.github.com/a-sit-plus/awesn1") {
            credentials {
                username = findProperty("gpr.user") as String? ?: System.getenv("GITHUB_ACTOR")
                password = findProperty("gpr.key") as String? ?: System.getenv("GITHUB_TOKEN")
            }
            content { includeGroup("at.asitplus.awesn1") }
            mavenContent { snapshotsOnly() }
        }
    }
}
//work around nexus publish bug
val indispensableVersion: String by extra
version = indispensableVersion

nexusPublishing {
    transitionCheckOptions {
        maxRetries.set(400)
        delayBetween.set(Duration.ofSeconds(20))
    }
    connectTimeout.set(Duration.ofMinutes(15))
    clientTimeout.set(Duration.ofMinutes(40))
}
//end work around nexus publish bug


val dokkaDir = rootProject.layout.buildDirectory.dir("docs")
dokka {
    dokkaPublications.html{
        outputDirectory.set(dokkaDir)
    }
}

subprojects {
    if (!name.startsWith("internals") && name != "examples-cryptography-kotlin") {
        rootProject.dependencies.add("dokka", this)
    }
}

allprojects {
    apply(plugin = "org.jetbrains.dokka")
    group = rootProject.group
}

tasks.register<Copy>("copyChangelog") {
    into(rootDir.resolve("docs/docs"))
    from("CHANGELOG.md")
}
tasks.register<Copy>("copyAppLegend") {
    into(rootDir.resolve("docs/docs/assets"))
    from("demoapp/legend.png")
    from("demoapp/app.png")
}

// --- Documentation examples (see buildlogic DocsExamples.kt) -------------------------------------------------------
// Running any docs task switches the build into docs mode (see buildlogic DocsExamples.kt): all test tasks are
// filtered to the example suites in `at.asitplus.signum.examples`, which then run on JVM, iOS simulator and pixelAVD.
val androidDeviceExamplesVerified =
    providers.gradleProperty("signum.docs.androidDeviceExamplesVerified").orNull == "true"
// CI only: Test Everything already runs every example (they are ordinary tests) on all targets for the same commit,
// so the docs check skips them and only builds the manual. The legacy migration build still runs.
val examplesVerified = providers.gradleProperty("signum.docs.examplesVerified").orNull == "true"
// CI only, ticked by hand in Publish Pages: skips the iOS simulator example run, whose test binaries take long to link.
// Test Everything runs the same examples on the iOS simulator for every PR.
val skipIosSimulatorExamples =
    providers.gradleProperty("signum.docs.skipIosSimulatorExamples").orNull == "true"
// Strict by default: any verbatim code or dangling region fails the docs build. `-Psignum.docs.strictSnippets=false`
// only reports violations (useful while restructuring pages locally; never in CI).
val strictSnippets = providers.gradleProperty("signum.docs.strictSnippets").orNull != "false"

val migrationLegacyExamples by tasks.registering(Exec::class) {
    group = "documentation"
    workingDir(rootDir)
    commandLine("./gradlew", "-p", "docs/migration-legacy", "--console=plain", "jvmTest", "compileAndroidMain", "compileKotlinIosSimulatorArm64")
}

val docsExamples by tasks.registering {
    group = "documentation"
    description = "Runs documentation examples on each module's declared targets."
    dependsOn(migrationLegacyExamples)
    subprojects.forEach { p ->
        dependsOn(p.tasks.matching {
            it.name.startsWith("docsExamples") &&
                !(androidDeviceExamplesVerified && it.name == "docsExamplesPixelAVDAndroidDeviceTest") &&
                !(skipIosSimulatorExamples && it.name == "docsExamplesIosSimulatorArm64Test")
        })
    }
    doFirst {
        if (androidDeviceExamplesVerified) logger.lifecycle(
            "  > Skipping pixelAVD example run: signum.docs.androidDeviceExamplesVerified=true " +
                "(CI only, the android-examples job already ran them for this commit)"
        )
        if (skipIosSimulatorExamples) logger.lifecycle(
            "  > Skipping iOS simulator example run: signum.docs.skipIosSimulatorExamples=true " +
                "(CI only, Test Everything runs them for every PR)"
        )
    }
}

val syncReadmeSnippets by tasks.registering(Exec::class) {
    group = "documentation"
    description = "Regenerates the README code slice from region `readme-slice`."
    workingDir(rootDir)
    commandLine("python3", "-I", "docs/tools/check_docs_snippets.py", "--sync-readme")
}

val checkDocsSnippets by tasks.registering(Exec::class) {
    group = "documentation"
    description = "Fails on verbatim code in the manual and on unused, missing or misplaced example regions."
    mustRunAfter(syncReadmeSnippets)
    workingDir(rootDir)
    commandLine(
        listOf("python3", "-I", "docs/tools/check_docs_snippets.py") + if (strictSnippets) listOf("--strict") else listOf()
    )
}

tasks.register<Copy>("mkDocsPrepare") {
    dependsOn("dokkaGenerate")
    dependsOn("copyChangelog")
    dependsOn("copyAppLegend")
    dependsOn(syncReadmeSnippets, checkDocsSnippets)
    if (examplesVerified) {
        dependsOn(migrationLegacyExamples)
        doFirst {
            logger.lifecycle(
                "  > Skipping example runs: signum.docs.examplesVerified=true " +
                    "(CI only, Test Everything runs them for this commit)"
            )
        }
    } else dependsOn(docsExamples)
    into(rootDir.resolve("docs/docs/dokka"))
    from(dokkaDir)
}

tasks.register<Exec>("mkDocsBuild") {
    dependsOn(tasks.named("mkDocsPrepare"))
    workingDir("${rootDir}/docs")
    // MKDOCS lets a local virtualenv's mkdocs be used even when the Gradle daemon's PATH lacks it
    commandLine(System.getenv("MKDOCS")?.ifBlank { null } ?: "mkdocs", "build", "--clean", "--strict")
}

// The publishing workflow's entry point. The hand-made social cards are put in place by docs/tools/social_cards_hook.py.
tasks.register("mkDocsSite") {
    dependsOn("mkDocsBuild")
}


