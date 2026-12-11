import at.asitplus.gradle.*
import java.nio.file.Files
import java.nio.file.StandardCopyOption

plugins {
    id("at.asitplus.signum.buildlogic")
}

abstract class CaseFoldingSources : ValueSource<File, CaseFoldingSources.Parameters> {
    interface Parameters : ValueSourceParameters {
        val dataFile: RegularFileProperty
        val sourceDirectory: DirectoryProperty
    }

    override fun obtain(): File {
        val directory = parameters.sourceDirectory.get().asFile
        val output = directory.resolve("at/asitplus/signum/indispensable/pki/CaseFoldingMap.kt")
        val source = buildString {
            appendLine("// Generated from Unicode 17.0.0 CaseFolding.txt. See CaseFolding.LICENSE.txt.")
            appendLine("package at.asitplus.signum.indispensable.pki")
            appendLine()
            appendLine("internal object CaseFoldingMap {")
            appendLine("    private val mappings = mapOf(")
            for (line in parameters.dataFile.get().asFile.readLines()) {
                val fields = line.substringBefore('#').split(';').map(String::trim)
                val status = fields.getOrNull(1)
                if (status != "C" && status != "F") continue
                val replacement = fields[2].split(' ').joinToString("") { hex ->
                    Character.toChars(hex.toInt(16)).joinToString("") { char ->
                        "\\u" + char.code.toString(16).padStart(4, '0')
                    }
                }
                appendLine("        0x${fields[0]} to \"$replacement\",")
            }
            appendLine("    )")
            appendLine()
            appendLine("    operator fun get(codePoint: Int): String? = mappings[codePoint]")
            appendLine("}")
        }
        output.parentFile.mkdirs()
        val temporaryFile = Files.createTempFile(output.parentFile.toPath(), output.name, ".tmp")
        try {
            Files.writeString(temporaryFile, source)
            Files.move(
                temporaryFile,
                output.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } finally {
            Files.deleteIfExists(temporaryFile)
        }
        return directory
    }
}

// Evaluate during configuration and when Gradle checks a cached configuration.
val caseFoldingSources = providers.of(CaseFoldingSources::class) {
    parameters.dataFile.set(layout.projectDirectory.file("src/commonMain/resources/CaseFolding.txt"))
    parameters.sourceDirectory.set(layout.projectDirectory.dir("gen/commonMain"))
}.get()


signumConventions {
    android("at.asitplus.signum.indispensable")
    mavenPublish(
        name = "Indispensable",
        description = "Kotlin Multiplatform Crypto Core Library, Datatypes and ASN.1 Parser+Encoder"
    )
}


kotlin {
    indispensableTargets()
    useSupremeForDocsExamples()

    sourceSets {
        commonMain { kotlin.srcDir(caseFoldingSources) }

        commonMain.dependencies {
            api(kmmresult())
            api(serialization("json"))
            api(libs.awesn1.crypto)
            api(libs.awesn1.oids)
            api(libs.awesn1.io)
            api(libs.multibase)
            api(libs.bignum)
            implementation(project(":internals"))
            api(libs.securerandom)
            api(coroutines())
        }

        commonTest.dependencies {
            implementation(coroutines())
        }

        jvmTest.dependencies {
            gradle.startParameter.taskNames.firstOrNull { it.contains("publish") } ?:implementation(project(":internals-test"))
            implementation(libs.icu4j)
        }

        androidJvmMain {
            dependencies {
                api(bouncycastle("bcpkix"))
                api(coroutines("jvm"))
            }
        }
    }
}

exportXCFramework(
    "Indispensable",
    transitiveExports = false,
    static = false,
    serialization("json"),
    kmmresult(),
    libs.awesn1.crypto,
    libs.awesn1.oids,
    libs.bignum
)

// Name-matching spike: third-party fuzz corpora and name vectors, vendored as src/jvmTest/resources/nameCorpora/corpora.tar.gz
// (pinned commits; both repositories are Apache-2.0, see the README next to it). The tests read only the tarball.
// To refresh it, change a commit below and run ./gradlew :indispensable:refreshNameCorpora (maintainers only: needs sh,
// git and network access; never part of a normal build).
val nameCorporaDir = layout.buildDirectory.dir("nameCorpora")
val nameCorpora = mapOf(
    "boringssl" to Triple(
        "https://github.com/google/boringssl.git",
        "df4897da95e3951167c49fc6969b263fe42baad0",
        listOf(
            "fuzz/cert_corpus",
            "fuzz/verify_name_match_fuzzer_corpus",
            "fuzz/verify_name_match_normalizename_fuzzer_corpus",
            "fuzz/verify_name_match_verifynameinsubtree_fuzzer_corpus",
            "pki/testdata/verify_name_match_unittest/names",
            "LICENSE",
        )
    ),
    "openssl-fuzz-corpora" to Triple(
        "https://github.com/openssl/fuzz-corpora.git",
        "9f780c2b4b8e96cdcf17792f3d6ade354cccb04a",
        listOf("x509", "LICENSE.txt")
    ),
)
val fetchNameCorpora by tasks.registering(Exec::class) {
    group = "verification"
    description = "Fetches the pinned name-matching corpora into build/nameCorpora (needs sh and git)."
    val target = nameCorporaDir.get().asFile
    outputs.dir(target)
    val script = nameCorpora.entries.joinToString("\n") { (name, spec) ->
        val (url, sha, paths) = spec
        """
        set -e
        d="${target.absolutePath}/$name"
        rm -rf "${'$'}d" && mkdir -p "${'$'}d" && cd "${'$'}d"
        git init -q
        git remote add origin $url
        git sparse-checkout set --no-cone ${paths.joinToString(" ") { "/$it" }}
        git fetch -q --depth 1 --filter=blob:none origin $sha
        git checkout -q FETCH_HEAD
        rm -rf .git
        """.trimIndent()
    }
    commandLine("sh", "-c", script)
}
val refreshNameCorpora by tasks.registering(Tar::class) {
    group = "verification"
    description = "Re-fetches the pinned name-matching corpora and vendors them as a tarball into the jvmTest resources."
    dependsOn(fetchNameCorpora)
    from(nameCorporaDir)
    destinationDirectory = layout.projectDirectory.dir("src/jvmTest/resources/nameCorpora")
    // One gzip stream compresses the ~1100 small inputs about four times better than per-entry zip deflate.
    archiveFileName = "corpora.tar.gz"
    compression = Compression.GZIP
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
tasks.withType<Test>().configureEach {
    systemProperty("signum.nameReport", layout.buildDirectory.dir("reports/nameMatching").get().asFile.absolutePath)
}
