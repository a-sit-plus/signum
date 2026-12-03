import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.indispensable.pqc")
    mavenPublish(
        name = "Indispensable PQC",
        description = "Kotlin Multiplatform post-quantum signature algorithms and formats",
    )
}

kotlin {
    indispensableTargets()

    sourceSets.commonMain.dependencies {
        api(project(":indispensable"))
    }
}
