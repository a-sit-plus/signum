rootProject.name = "CryptoTest-App"
include(":composeApp")

pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
        mavenCentral()

        mavenLocal()
        maven {
            url =
                uri("https://raw.githubusercontent.com/a-sit-plus/gradle-conventions-plugin/mvn/repo")
            name = "aspConventions"
        }
        maven("https://central.sonatype.com/repository/maven-snapshots/")
    }
}

includeBuild("..") {
    dependencySubstitution {
        substitute(module("at.asitplus.signum:supreme")).using(project(":supreme"))
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
