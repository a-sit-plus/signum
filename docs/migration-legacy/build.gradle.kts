plugins {
    kotlin("multiplatform") version "2.4.10"
    id("com.android.kotlin.multiplatform.library") version "9.1.1"
}

val indispensableVersion = "3.26.0"
val supremeVersion = "0.16.0"

kotlin {
    jvm()
    android {
        namespace = "at.asitplus.signum.legacy"
        compileSdk = 36
        minSdk = 30
    }
    iosSimulatorArm64()

    sourceSets {
        commonMain.dependencies {
            implementation("at.asitplus.signum:indispensable:$indispensableVersion")
            implementation("at.asitplus.signum:indispensable-asn1:$indispensableVersion")
            implementation("at.asitplus.signum:indispensable-josef:$indispensableVersion")
            implementation("at.asitplus.signum:indispensable-cosef:$indispensableVersion")
            implementation("at.asitplus.signum:supreme:$supremeVersion")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("io.kotest:kotest-assertions-core:6.0.4")
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
        }
    }
}
