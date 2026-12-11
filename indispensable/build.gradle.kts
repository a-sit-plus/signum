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
            appendLine("// Generated from Unicode 17.0.0 CaseFolding.txt. See Unicode.LICENSE.txt.")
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

/**
 * Generates the normalization and character-property tables of RFC 4518 string preparation (`UnicodeTables.kt`)
 * from UnicodeData.txt and CompositionExclusions.txt. The tables are compact strings, parsed lazily at runtime:
 * a JVM method or string constant could not hold them as Kotlin literals.
 */
abstract class UnicodeTableSources : ValueSource<File, UnicodeTableSources.Parameters> {
    interface Parameters : ValueSourceParameters {
        val unicodeData: RegularFileProperty
        val compositionExclusions: RegularFileProperty
        val sourceDirectory: DirectoryProperty
    }

    private class Entry(val category: String, val combiningClass: Int, val compatibility: Boolean, val decomposition: List<Int>?)

    override fun obtain(): File {
        val entries = HashMap<Int, Entry>()
        val categoryRanges = mutableListOf<Triple<Int, Int, String>>()
        var rangeStart = -1
        for (line in parameters.unicodeData.get().asFile.readLines()) {
            if (line.isBlank()) continue
            val fields = line.split(';')
            val cp = fields[0].toInt(16)
            when {
                fields[1].endsWith(", First>") -> rangeStart = cp
                fields[1].endsWith(", Last>") -> categoryRanges += Triple(rangeStart, cp, fields[2])
                else -> {
                    val mapping = fields[5]
                    entries[cp] = Entry(
                        category = fields[2],
                        combiningClass = fields[3].toInt(),
                        compatibility = mapping.startsWith("<"),
                        decomposition = mapping.substringAfter("> ").takeIf { mapping.isNotEmpty() }?.split(' ')?.map { it.toInt(16) },
                    )
                }
            }
        }
        val excluded = parameters.compositionExclusions.get().asFile.readLines()
            .map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }.map { it.toInt(16) }.toSet()

        fun combiningClass(cp: Int) = entries[cp]?.combiningClass ?: 0
        fun decompose(cp: Int, out: MutableList<Int>) {
            val decomposition = entries[cp]?.decomposition
            if (decomposition == null) out += cp else decomposition.forEach { decompose(it, out) }
        }
        fun hex(cp: Int) = cp.toString(16)
        fun ranges(codePoints: Collection<Int>): List<String> {
            val sorted = codePoints.sorted()
            val result = mutableListOf<String>()
            var i = 0
            while (i < sorted.size) {
                var j = i
                while (j + 1 < sorted.size && sorted[j + 1] == sorted[j] + 1) j++
                result += if (i == j) hex(sorted[i]) else "${hex(sorted[i])}-${hex(sorted[j])}"
                i = j + 1
            }
            return result
        }
        fun rangesWhere(predicate: (String) -> Boolean): List<String> =
            ranges(entries.filterValues { predicate(it.category) }.keys) +
                categoryRanges.filter { predicate(it.third) }.map { "${hex(it.first)}-${hex(it.second)}" }

        // Full compatibility decompositions (NFKD of a single code point, before canonical ordering).
        val decompositions = entries.filterValues { it.decomposition != null }.keys.sorted().map { cp ->
            "${hex(cp)}:" + buildList { decompose(cp, this) }.joinToString(" ", transform = ::hex)
        }
        // Primary composites: canonical pairs, minus the full composition exclusions (the exclusions file,
        // singletons, and decompositions of or into non-starters).
        val compositions = entries.filter { (cp, e) ->
            !e.compatibility && e.decomposition?.size == 2 && cp !in excluded &&
                e.combiningClass == 0 && combiningClass(e.decomposition[0]) == 0
        }.keys.sorted().map { cp -> entries.getValue(cp).decomposition!!.joinToString(" ", transform = ::hex) + " " + hex(cp) }
        val combiningClasses = entries.filterValues { it.combiningClass != 0 }.keys.sorted()
            .map { "${hex(it)}:${entries.getValue(it).combiningClass}" }

        fun table(name: String, doc: String, items: List<String>) = buildString {
            appendLine("    /** $doc */")
            appendLine("    val $name: Array<String> = arrayOf(")
            val chunk = StringBuilder()
            for (item in items) {
                if (chunk.length + item.length > 16_000) { appendLine("        \"$chunk\","); chunk.clear() }
                chunk.append(item).append(';')
            }
            if (chunk.isNotEmpty()) appendLine("        \"$chunk\",")
            appendLine("    )")
        }

        val source = buildString {
            appendLine("// Generated from Unicode 17.0.0 UnicodeData.txt and CompositionExclusions.txt. See Unicode.LICENSE.txt.")
            appendLine("package at.asitplus.signum.indispensable.pki")
            appendLine()
            appendLine("/** Character data for RFC 4518 string preparation. Entries are ';'-separated, code points in hex. */")
            appendLine("internal object UnicodeTables {")
            append(table("decompositions", "`cp:d1 d2 …`: full compatibility decomposition (Hangul syllables excluded).", decompositions))
            append(table("compositions", "`first second composite`: primary composites.", compositions))
            append(table("combiningClasses", "`cp:class` for every code point with a non-zero canonical combining class.", combiningClasses))
            append(table("assigned", "Ranges of assigned code points (any general category but Cn).", rangesWhere { true }))
            append(table("privateUse", "Ranges of private-use code points (Co).", rangesWhere { it == "Co" }))
            append(table("combiningMarks", "Ranges of combining marks (Mn, Mc, Me).", rangesWhere { it == "Mn" || it == "Mc" || it == "Me" }))
            appendLine("}")
        }
        val directory = parameters.sourceDirectory.get().asFile
        val output = directory.resolve("at/asitplus/signum/indispensable/pki/UnicodeTables.kt")
        output.parentFile.mkdirs()
        val temporaryFile = Files.createTempFile(output.parentFile.toPath(), output.name, ".tmp")
        try {
            Files.writeString(temporaryFile, source)
            Files.move(temporaryFile, output.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } finally {
            Files.deleteIfExists(temporaryFile)
        }
        return directory
    }
}

// Evaluate during configuration and when Gradle checks a cached configuration.
// The Unicode data files live outside the resources, so that they are not packaged into the artifacts.
val caseFoldingSources = providers.of(CaseFoldingSources::class) {
    parameters.dataFile.set(layout.projectDirectory.file("unicode/CaseFolding.txt"))
    parameters.sourceDirectory.set(layout.projectDirectory.dir("gen/commonMain"))
}.get()
val unicodeTableSources = providers.of(UnicodeTableSources::class) {
    parameters.unicodeData.set(layout.projectDirectory.file("unicode/UnicodeData.txt"))
    parameters.compositionExclusions.set(layout.projectDirectory.file("unicode/CompositionExclusions.txt"))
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
        commonMain {
            // Both generators write into gen/commonMain.
            kotlin.srcDir(caseFoldingSources)
            check(unicodeTableSources == caseFoldingSources)
        }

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
