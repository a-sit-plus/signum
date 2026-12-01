import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.indispensable.pkix")
    mavenPublish(
        name = "Indispensable PKIX",
        description = "Kotlin Multiplatform Crypto Library - Typed X.509 PKIX extensions and attributes"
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
                implementation(libs.bignum) //Intellij bug work-around
                api(libs.cidre)
                api(libs.urikmp)
            }
        }

        commonTest.dependencies {
            implementation(kmmresult())
        }

        jvmTest {
            dependencies {
                implementation(project(":supreme"))
                gradle.startParameter.taskNames.firstOrNull { it.contains("publish") } ?:implementation(project(":internals-test"))
            }
        }
    }
}

exportXCFramework(
    "IndispensablePkix",
    transitiveExports = false,
    static = false,
    serialization("json"),
    datetime(),
    project(":indispensable"),
    libs.awesn1.crypto,
    libs.awesn1.oids,
    libs.bignum,
    libs.cidre,
    libs.urikmp
)
