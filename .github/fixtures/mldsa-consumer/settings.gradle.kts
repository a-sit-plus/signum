pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
    val catalog = file("../../../gradle/libs.versions.toml")
    val kotlinVersion = providers.environmentVariable("KOTLIN_VERSION_ENV").orNull?.ifBlank { null }
        ?: Regex("""(?m)^kotlin = "([^"]+)"$""").find(catalog.readText())!!.groupValues[1]
    plugins {
        kotlin("multiplatform") version kotlinVersion
    }
}

dependencyResolutionManagement {
    versionCatalogs {
        create("libs") { from(files("../../../gradle/libs.versions.toml")) }
    }
}

rootProject.name = "mldsa-publication-consumer"
include(":consumer")
