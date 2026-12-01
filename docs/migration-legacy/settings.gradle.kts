// Standalone build for the legacy (Signum 3.26.0 / Supreme 0.16.0) snippets of the migration guide.
// It must never include the root build, so that the published legacy artifacts are used.
pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositories {
        // No mavenLocal(): locally published Signum builds must not shadow the released legacy versions.
        google()
        mavenCentral()
    }
}
rootProject.name = "signum-migration-legacy"
