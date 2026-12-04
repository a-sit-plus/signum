import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.indispensable.josef.mldsa")
    mavenPublish(
        name = "Josef ML-DSA",
        description = "Kotlin Multiplatform bridge between Indispensable Josef and Indispensable ML-DSA",
    )
    versionFamily = VersionFamily.MLDSA
    // The examples sign with Supreme ML-DSA (src/supremeTest), which this module tests on the JVM and the iOS simulator only
    docsExampleTargets(DocsTarget.JVM, DocsTarget.IOS_SIMULATOR)
    // modulator bridge: consumers applying modulator get it automatically when they depend on both carriers
    modulatedBridge(project(":indispensable-josef"), project(":indispensable-mldsa"))
}

kotlin {
    indispensableTargets()

    sourceSets {
        // Signing and verification tests need Supreme ML-DSA, which exists on the JVM, Android and iOS only. They live
        // in src/supremeTest and run on the JVM and the iOS simulator. Not on the Android device: supreme-mldsa needs
        // API 30+, above this module's minSdk.
        val supremeTest = create("supremeTest") {
            dependsOn(commonTest.get())
            dependencies { implementation(project(":supreme-mldsa")) }
        }
        jvmTest {
            dependsOn(supremeTest)
            dependencies {
                gradle.startParameter.taskNames.firstOrNull { it.contains("publish") }
                    ?: implementation(project(":internals-test"))
            }
        }
        matching { it.name == "iosTest" }.configureEach { dependsOn(supremeTest) }
    }
}
