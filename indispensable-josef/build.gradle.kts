import at.asitplus.gradle.*

plugins {
    id("at.asitplus.signum.buildlogic")
}


signumConventions {
    android("at.asitplus.signum.indispensable.josef")
    mavenPublish(
        name = "Indispensable JOSEF",
        description = "Kotlin Multiplatform Crypto Library - JOSE Addons"
    )
}


kotlin {
    indispensableTargets()
    useSupremeForDocsExamples()

    sourceSets {
        commonMain.dependencies {
            api(project(":indispensable"))
            api(kmmresult())
            implementation(project(":internals"))
            api(libs.multibase)
            implementation(libs.bignum) //Intellij bug work-around
        }

        jvmTest.dependencies {
            implementation(project(":supreme"))
            implementation(libs.jose)
            gradle.startParameter.taskNames.firstOrNull { it.contains("publish") } ?:implementation(project(":internals-test"))
        }
    }
}

exportXCFramework(
    "IndispensableJosef",
    transitiveExports = false,
    static = false,
    serialization("json"),
    datetime(),
    kmmresult(),
    project(":indispensable"),
    libs.awesn1.crypto,
    libs.awesn1.oids,
    libs.bignum

)
