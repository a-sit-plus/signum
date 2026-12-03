import java.util.Properties

plugins {
    kotlin("multiplatform")
    alias(libs.plugins.modulator)
}

val signumRoot = rootDir.resolve("../../..")
val signumVersions = Properties().apply {
    signumRoot.resolve("gradle.properties").inputStream().use(::load)
}
val data = "at.asitplus.signum:indispensable-mldsa:${signumVersions.getProperty("indispensableVersion")}"
val supreme = "at.asitplus.signum:supreme:${signumVersions.getProperty("supremeVersion")}"

repositories {
    exclusiveContent {
        forRepository {
            maven { url = uri(providers.gradleProperty("stagingRepository").orNull ?: signumRoot.resolve("repo")) }
        }
        filter { includeGroup("at.asitplus.signum") }
    }
    mavenCentral()
}

kotlin {
    jvm()
    js { nodejs() }

    listOf(iosArm64(), iosSimulatorArm64()).forEach {
        it.binaries.framework {
            baseName = "MlDsaPublicationConsumer"
        }
    }

    sourceSets {
        commonMain.dependencies {
            implementation(data)
        }
        listOf(jvmMain, iosMain).forEach {
            it.configure {
                kotlin.srcDir("src/operations/kotlin")
                dependencies {
                    implementation(data)
                    implementation(supreme)
                }
            }
        }
    }
}
