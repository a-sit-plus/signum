package at.asitplus.signum.indispensable.pki.nameprep

import java.io.File

/** Collects the divergence report. Tests record into it; the last test writes it. */
internal object DivergenceReport {
    private const val EXAMPLES = 6

    private class Bucket(var count: Int = 0, val examples: MutableList<String> = mutableListOf())

    private val tables = linkedMapOf<String, LinkedHashMap<Pair<String, String>, Bucket>>()
    private val notes = linkedMapOf<String, MutableList<String>>()

    @Synchronized
    fun record(section: String, row: String, column: String, example: String? = null) {
        val bucket = tables.getOrPut(section) { linkedMapOf() }.getOrPut(row to column) { Bucket() }
        bucket.count++
        if (example != null && bucket.examples.size < EXAMPLES) bucket.examples += example
    }

    @Synchronized
    fun note(section: String, text: String) { notes.getOrPut(section) { mutableListOf() } += text }

    fun count(section: String, row: String, column: String) = tables[section]?.get(row to column)?.count ?: 0

    @Synchronized
    fun render(): String = buildString {
        appendLine("# Name Matching Divergence Report")
        appendLine()
        appendLine("Reference: RFC 5280 Section 7.1 matching with strict RFC 4518 preparation at Unicode 3.2 (jvmTest `nameprep`).")
        appendLine("Implementations: Signum (`Name`), Bouncy Castle (`X500Name`: BCStyle for matching, RFC4519Style for strings), JCA (`X500Principal`).")
        appendLine()
        for ((section, table) in tables) {
            appendLine("## $section")
            appendLine()
            notes[section]?.forEach { appendLine(it); appendLine() }
            val rows = table.keys.map { it.first }.distinct()
            val columns = table.keys.map { it.second }.distinct()
            appendLine("| | " + columns.joinToString(" | ") + " |")
            appendLine("|---|" + columns.joinToString("") { "---:|" })
            for (row in rows) appendLine("| $row | " + columns.joinToString(" | ") { (table[row to it]?.count ?: 0).toString() } + " |")
            appendLine()
            val withExamples = table.filterValues { it.examples.isNotEmpty() }
            if (withExamples.isNotEmpty()) {
                appendLine("<details><summary>Examples</summary>")
                appendLine()
                for ((key, bucket) in withExamples) {
                    appendLine("**${key.first} / ${key.second}**")
                    appendLine()
                    bucket.examples.forEach { appendLine("- `${it.replace("`", "'")}`") }
                    appendLine()
                }
                appendLine("</details>")
                appendLine()
            }
        }
        notes.filterKeys { it !in tables }.forEach { (section, texts) ->
            appendLine("## $section"); appendLine(); texts.forEach { appendLine(it); appendLine() }
        }
    }

    fun write(): File {
        val dir = File(System.getProperty("signum.nameReport") ?: "build/reports/nameMatching").apply { mkdirs() }
        return File(dir, "report.md").apply { writeText(render()) }
    }
}

/** How one implementation's verdict on a pair compares with the reference. */
internal fun verdict(impl: NameImpl, a: ByteArray, b: ByteArray, referenceMatch: Boolean): String {
    val pa = impl.tryParse(a).getOrNull() ?: return "rejects"
    val pb = impl.tryParse(b).getOrNull() ?: return "rejects"
    val match = impl.matches(pa, pb)
    if (match == referenceMatch) return "agrees"
    val causes = runCatching { ReferenceName.parse(a).undefinedCauses + ReferenceName.parse(b).undefinedCauses }.getOrDefault(emptySet())
    // Where the reference fell back to exact DER (RFC 4518: Undefined), a disagreement is about strictness, not about matching.
    return if (causes.isNotEmpty()) "differs on Undefined" else if (match) "false match" else "missed match"
}

internal fun ByteArray.hex() = toHexString()

internal fun isDisagreement(verdict: String) = verdict == "false match" || verdict == "missed match" || verdict == "differs on Undefined"

/** The reference's Undefined causes of a pair, for examples. */
internal fun undefinedNote(a: ByteArray, b: ByteArray): String =
    runCatching { (ReferenceName.parse(a).undefinedCauses + ReferenceName.parse(b).undefinedCauses).sorted() }.getOrNull()
        ?.takeIf { it.isNotEmpty() }?.joinToString(prefix = " [Undefined: ", postfix = "]").orEmpty()

/** Describes a name for examples: the reference's view of every attribute. */
internal fun describe(der: ByteArray): String = runCatching {
    ReferenceName.parse(der).rdns.joinToString(",") { rdn ->
        rdn.joinToString("+") { a ->
            val shortOid = a.oid.removePrefix("2.5.4.")
            val value = a.text?.let { t -> t.codePointList().joinToString("") { cp -> if (cp in 0x21..0x7E) cp.toChar().toString() else "<%04X>".format(cp) } } ?: a.value.derEncoded.hex()
            "$shortOid=${a.type?.name?.lowercase() ?: "raw"}:$value"
        }
    }
}.getOrElse { "unparseable ${der.hex().take(60)}" }

/** Transformations of a name's string attributes. The reference decides whether the result still matches. */
internal enum class Mutation(val description: String) {
    CASE_SWAP("invert the case of every letter"),
    EXTRA_SPACES("add leading, trailing and inner spaces"),
    UNICODE_SPACES("replace spaces by NBSP / IDEOGRAPHIC SPACE, add TAB"),
    INVISIBLES("insert SOFT HYPHEN and ZERO WIDTH SPACE"),
    FULLWIDTH("replace ASCII by fullwidth compatibility forms"),
    DECOMPOSED("canonical decomposition (NFD)"),
    SHARP_S("replace 'ss' by 'ß' (folds back to 'ss')"),
    TO_UTF8("re-encode as UTF8String"),
    TO_BMP("re-encode as BMPString"),
    TO_UNIVERSAL("re-encode as UniversalString"),
    TO_PRINTABLE("re-encode as PrintableString where possible"),
    UNSORTED_SET("multi-valued RDNs in non-DER order"),
    CHANGE_LETTER("change one letter (negative control)");

    /** Applies the mutation, or `null` where it does not apply to this name. */
    fun apply(name: ReferenceName): ByteArray? {
        if (this == UNSORTED_SET) {
            if (name.rdns.none { it.size > 1 }) return null
            return ReferenceName(name.rdns.map { it.reversed() }).encode(sortSets = false)
        }
        var changed = false
        val mutated = ReferenceName(name.rdns.map { rdn ->
            rdn.map { attribute ->
                val text = attribute.text ?: return@map attribute
                val type = attribute.type!!
                val (newText, preferredType) = when (this) {
                    CASE_SWAP -> text.swapCase() to type
                    EXTRA_SPACES -> (" " + text.replace(" ", "   ") + "  ") to type
                    UNICODE_SPACES -> (" " + text.replace(' ', '　') + "\t") to StringType.UTF8
                    INVISIBLES -> (text.take(1) + "­" + text.drop(1) + "​") to StringType.UTF8
                    FULLWIDTH -> text.map { if (it.code in 0x21..0x7E) (it.code + 0xFEE0).toChar() else it }.joinToString("") to StringType.UTF8
                    DECOMPOSED -> Unicode32.nfd(text.codePointList()).codePointString() to StringType.UTF8
                    SHARP_S -> (if ("ss" in text) text.replace("ss", "ß") else return@map attribute) to StringType.UTF8
                    TO_UTF8 -> text to StringType.UTF8
                    TO_BMP -> text to StringType.BMP
                    TO_UNIVERSAL -> text to StringType.UNIVERSAL
                    TO_PRINTABLE -> text to StringType.PRINTABLE
                    CHANGE_LETTER -> {
                        val i = text.indexOfFirst { it.isLetter() }.takeIf { it >= 0 } ?: return@map attribute
                        val replacement = if (text[i].lowercaseChar() == 'q') 'x' else 'q'
                        (text.substring(0, i) + replacement + text.substring(i + 1)) to type
                    }
                    UNSORTED_SET -> error("handled above")
                }
                val newType = listOf(preferredType, StringType.UTF8).first { it.encode(newText) != null }
                if (newText == text && newType == type) return@map attribute
                changed = true
                ReferenceAttribute(attribute.oid, newType, newText, newType.primitive(newType.encode(newText)!!))
            }
        })
        return if (changed) mutated.encode() else null
    }
}

private fun String.swapCase() = buildString {
    this@swapCase.codePoints().forEach { cp ->
        appendCodePoint(when {
            Character.isUpperCase(cp) -> Character.toLowerCase(cp)
            Character.isLowerCase(cp) -> Character.toUpperCase(cp)
            else -> cp
        })
    }
}
