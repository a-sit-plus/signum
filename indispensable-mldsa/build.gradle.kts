import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.indispensable.mldsa")
    mavenPublish(
        name = "Indispensable ML-DSA",
        description = "Kotlin Multiplatform post-quantum signature algorithms and formats",
    )
    versionFamily = VersionFamily.MLDSA
}

kotlin {
    indispensableTargets()

    sourceSets.commonMain.dependencies {
        api(project(":indispensable"))
    }
}
