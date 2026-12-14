import at.asitplus.gradle.*
import java.nio.file.Files
import java.nio.file.StandardCopyOption

plugins {
    id("at.asitplus.signum.buildlogic")
}

/**
 * Generates the Unicode tables of RFC 4518 string preparation (`UnicodeTables.kt`) from the Unicode Character Database
 * files in `unicode/`. Every table is a list of records: ';'-separated, each a ' '-separated list of hex numbers. They
 * are strings, parsed lazily at runtime, because a JVM method or string constant could not hold them as literals.
 */
abstract class UnicodeTableSources : ValueSource<File, UnicodeTableSources.Parameters> {
    interface Parameters : ValueSourceParameters {
        val unicodeDirectory: DirectoryProperty
        val sourceDirectory: DirectoryProperty
    }

    private class Entry(val category: String, val combiningClass: Int, val canonical: List<Int>?)

    override fun obtain(): File {
        val ucd = parameters.unicodeDirectory.get().asFile
        fun lines(file: String) = ucd.resolve(file).readLines().map { it.substringBefore('#').trim() }.filter { it.isNotEmpty() }
        fun codePoints(field: String) = field.trim().split(' ').filter { it.isNotEmpty() }.map { it.toInt(16) }
        fun range(field: String) = field.trim().split("..").map { it.toInt(16) }.let { it.first()..it.last() }

        val entries = HashMap<Int, Entry>()
        val categoryRanges = mutableListOf<Pair<IntRange, String>>()
        var rangeStart = -1
        for (line in lines("UnicodeData.txt")) {
            val fields = line.split(';')
            val cp = fields[0].toInt(16)
            when {
                fields[1].endsWith(", First>") -> rangeStart = cp
                fields[1].endsWith(", Last>") -> categoryRanges += (rangeStart..cp) to fields[2]
                else -> entries[cp] = Entry(fields[2], fields[3].toInt(), fields[5].takeUnless { it.isEmpty() || it.startsWith("<") }?.let(::codePoints))
            }
        }
        val excluded = lines("CompositionExclusions.txt").map { it.toInt(16) }.toSet()

        // NFKC_Casefold (UAX #44): the mapping of each code point. An empty mapping removes the code point.
        val casefold = sortedMapOf<Int, List<Int>>()
        val casefoldRemoved = mutableListOf<Int>()
        for (line in lines("DerivedNormalizationProps.txt")) {
            val fields = line.split(';')
            if (fields.size < 3 || fields[1].trim() != "NFKC_CF") continue
            val mapping = codePoints(fields[2])
            for (cp in range(fields[0])) if (mapping.isEmpty()) casefoldRemoved += cp else casefold[cp] = mapping
        }

        fun combiningClass(cp: Int) = entries[cp]?.combiningClass ?: 0
        fun decompose(cp: Int): List<Int> = entries[cp]?.canonical?.flatMap(::decompose) ?: listOf(cp)
        fun ranges(codePoints: Iterable<Int>): List<List<Int>> {
            val result = mutableListOf<MutableList<Int>>()
            for (cp in codePoints.sorted()) {
                val last = result.lastOrNull()
                if (last != null && last.last() + 1 == cp) { if (last.size == 1) last += cp else last[1] = cp } else result += mutableListOf(cp)
            }
            return result
        }
        fun rangesWhere(predicate: (String) -> Boolean): List<List<Int>> =
            (ranges(entries.filterValues { predicate(it.category) }.keys) +
                categoryRanges.filter { predicate(it.second) }.map { listOf(it.first.first, it.first.last) }).sortedBy { it.first() }

        val tables = linkedMapOf(
            "casefold" to ("`cp m1 m2 …`: the NFKC_Casefold mapping, where it is not the identity and not empty." to
                casefold.map { (cp, mapping) -> listOf(cp) + mapping }),
            "casefoldRemoved" to ("`first [last]`: ranges that NFKC_Casefold maps to nothing." to ranges(casefoldRemoved)),
            "decompositions" to ("`cp d1 d2 …`: full canonical decomposition (Hangul syllables excluded)." to
                entries.filterValues { it.canonical != null }.keys.sorted().map { listOf(it) + decompose(it) }),
            // Primary composites: canonical pairs, minus the full composition exclusions (the exclusions file,
            // singletons, and decompositions of or into non-starters).
            "compositions" to ("`first second composite`: primary composites." to
                entries.filter { (cp, e) -> e.canonical?.size == 2 && cp !in excluded && e.combiningClass == 0 && combiningClass(e.canonical[0]) == 0 }
                    .keys.sorted().map { entries.getValue(it).canonical!! + it }),
            "combiningClasses" to ("`cp class`: every non-zero canonical combining class." to
                entries.filterValues { it.combiningClass != 0 }.keys.sorted().map { listOf(it, combiningClass(it)) }),
            "assigned" to ("`first [last]`: assigned code points (any general category but Cn)." to rangesWhere { true }),
            "privateUse" to ("`first [last]`: private-use code points (Co)." to rangesWhere { it == "Co" }),
            "combiningMarks" to ("`first [last]`: combining marks (Mn, Mc, Me)." to rangesWhere { it == "Mn" || it == "Mc" || it == "Me" }),
        )

        val source = buildString {
            appendLine("// Generated from the Unicode 17.0.0 files UnicodeData.txt, CompositionExclusions.txt and")
            appendLine("// DerivedNormalizationProps.txt by indispensable/build.gradle.kts. See Unicode.LICENSE.txt.")
            appendLine("package at.asitplus.signum.indispensable.pki")
            appendLine()
            appendLine("/** Unicode character data for RFC 4518 string preparation, as records (see [records]). */")
            appendLine("internal object UnicodeTables {")
            for ((name, table) in tables) {
                val (doc, records) = table
                appendLine("    /** $doc */")
                appendLine("    val $name: Array<String> = arrayOf(")
                val chunk = StringBuilder()
                for (record in records) {
                    val text = record.joinToString(" ") { it.toString(16) }
                    if (chunk.length + text.length > 16_000) { appendLine("        \"$chunk\","); chunk.clear() }
                    chunk.append(text).append(';')
                }
                if (chunk.isNotEmpty()) appendLine("        \"$chunk\",")
                appendLine("    )")
            }
            appendLine("}")
        }
        val directory = parameters.sourceDirectory.get().asFile
        val output = directory.resolve("at/asitplus/signum/indispensable/pki/UnicodeTables.kt")
        output.parentFile.mkdirs()
        directory.resolve("at/asitplus/signum/indispensable/pki/CaseFoldingMap.kt").delete()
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

// Evaluated during configuration and when Gradle checks a cached configuration.
// The Unicode data files live outside the resources, so that they are not packaged into the artifacts.
val unicodeTableSources = providers.of(UnicodeTableSources::class) {
    parameters.unicodeDirectory.set(layout.projectDirectory.dir("unicode"))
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
            kotlin.srcDir(unicodeTableSources)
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
