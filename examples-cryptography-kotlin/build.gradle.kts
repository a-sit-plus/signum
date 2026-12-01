import at.asitplus.gradle.DocsTarget
import at.asitplus.gradle.signumConventions

plugins {
    id("at.asitplus.signum.buildlogic")
}

signumConventions {
    android("at.asitplus.signum.examples.ck")
    docsExampleTargets(DocsTarget.JS_NODE)
}

val cryptographyKotlinVersion = "0.6.0"

kotlin {
    js { nodejs() }

    sourceSets.jsTest.dependencies {
        implementation(project(":indispensable"))
        implementation("dev.whyoleg.cryptography:cryptography-core:$cryptographyKotlinVersion")
        implementation("dev.whyoleg.cryptography:cryptography-provider-webcrypto:$cryptographyKotlinVersion")
    }
}
