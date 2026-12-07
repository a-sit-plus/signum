import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.indispensable.cosef")
    mavenPublish(
        name = "Indispensable COSEF",
        description = "Kotlin Multiplatform Crypto Library - COSE Addons"
    )
}

kotlin {
    indispensableTargets()
    useSupremeForDocsExamples()

    sourceSets {
        commonMain {
            dependencies {
                api(project(":indispensable"))
                implementation(project(":internals"))
                api(serialization("cbor"))
                implementation(libs.multibase)
                implementation(libs.bignum) //Intellij bug work-around
            }
        }
        commonTest.dependencies {
            implementation(kotlin("test")) // for the ported kotlinx-serialization-cbor tests (kotlinx.serialization package)
            // common, not JVM only: commonTest uses its CBOR generators (Arb.cborDataItem)
            gradle.startParameter.taskNames.firstOrNull { it.contains("publish") } ?:implementation(project(":internals-test"))
        }
    }
}
exportXCFramework(
    "IndispensableCosef",
    transitiveExports = false,
    static = false,
    serialization("cbor"),
    kmmresult(),
    project(":indispensable"),
    libs.awesn1.crypto,
    libs.awesn1.oids,
    libs.bignum

)
