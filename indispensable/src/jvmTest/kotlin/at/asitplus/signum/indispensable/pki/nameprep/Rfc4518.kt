package at.asitplus.signum.indispensable.pki.nameprep

/** Tables of RFC 3454 (stringprep), parsed from the RFC text between its `Start Table` and `End Table` markers. */
internal object Rfc3454 {
    private val text = Unicode32.resourceLines("rfc3454.txt")
    private val entry = Regex("""^([0-9A-F]{4,6})(?:-([0-9A-F]{4,6}))?(?:;\s*([0-9A-F ]*)\s*;.*|;.*)?$""")

    private fun tableLines(name: String): List<MatchResult> {
        val start = text.indexOfFirst { it.trim() == "----- Start Table $name -----" }
        val end = text.indexOfFirst { it.trim() == "----- End Table $name -----" }
        require(start >= 0 && end > start) { "RFC 3454 table $name not found" }
        // Page headers and footers inside a table do not match the entry pattern.
        return text.subList(start + 1, end).mapNotNull { entry.matchEntire(it.trim()) }
    }

    /** A set table such as A.1 or C.3, as code point ranges. */
    fun ranges(name: String): List<IntRange> = tableLines(name).map { m ->
        val first = m.groupValues[1].toInt(16)
        val last = m.groupValues[2].takeIf { it.isNotEmpty() }?.toInt(16) ?: first
        first..last
    }

    /** A mapping table such as B.1 or B.2. */
    fun mapping(name: String): Map<Int, List<Int>> = tableLines(name).associate { m ->
        m.groupValues[1].toInt(16) to m.groupValues[3].trim().split(' ').filter { it.isNotEmpty() }.map { it.toInt(16) }
    }
}

/** RFC 4519 / RFC 4517 equality matching rules that RFC 4518 Section 2.6 distinguishes. */
internal enum class MatchingRule { CASE_IGNORE, CASE_EXACT, NUMERIC_STRING, TELEPHONE_NUMBER }

/**
 * Reference implementation of LDAP string preparation (RFC 4518), strictly at Unicode 3.2, for stored values
 * (RFC 5280 Section 7.1: "attributes MUST be treated as stored values", so unassigned code points are prohibited).
 */
internal object Rfc4518 {

    private val rfcText = Unicode32.resourceLines("rfc4518.txt").joinToString(" ") { it.trim() }

    /**
     * The two "complete list" sentences of Section 2.2, parsed from the RFC text:
     * the first lists the control code points mapped to nothing, the second the separators mapped to SPACE.
     */
    private val completeLists: List<List<IntRange>> =
        Regex("""The following is a complete list of these code points: (.+?)\.\s""")
            .findAll(rfcText).map { m ->
                m.groupValues[1].split(',').map { it.trim().removePrefix("U+") }.map { item ->
                    val parts = item.split('-').map { it.trim().toInt(16) }
                    parts.first()..parts.last()
                }
            }.toList()
            .also { require(it.size == 2) { "expected two complete lists in RFC 4518 Section 2.2, found ${it.size}" } }

    /** Section 2.2, first paragraph. The RFC prints the variation selectors as "FF00-FE0F"; they are U+FE00-FE0F. */
    private val namedMapToNothing = listOf(0x00AD..0x00AD, 0x1806..0x1806, 0x034F..0x034F, 0x180B..0x180D, 0xFE00..0xFE0F, 0xFFFC..0xFFFC)

    /** Section 2.2, second paragraph. */
    private val controlsMapToSpace = listOf(0x0009..0x000D, 0x0085..0x0085)

    val mapToNothing: Set<Int> = (namedMapToNothing + completeLists[0] + listOf(0x200B..0x200B)).flatten().toSet()
    val mapToSpace: Set<Int> = (controlsMapToSpace + completeLists[1]).flatten().toSet()

    private val caseFold: Map<Int, List<Int>> = Rfc3454.mapping("B.2")

    private val prohibited: List<IntRange> =
        Rfc3454.ranges("A.1") + Rfc3454.ranges("C.8") + Rfc3454.ranges("C.3") + Rfc3454.ranges("C.4") +
            Rfc3454.ranges("C.5") + listOf(0xFFFD..0xFFFD)

    fun isProhibited(cp: Int) = prohibited.any { cp in it }

    /** Steps 2 (map) to 4 (prohibit). Returns `null` where RFC 4518 says the assertion evaluates to Undefined. */
    fun mapNormalizeProhibit(value: String, foldCase: Boolean): List<Int>? {
        val mapped = ArrayList<Int>(value.length)
        for (cp in value.codePointList()) when {
            cp in mapToNothing -> Unit
            cp in mapToSpace -> mapped += 0x20
            foldCase -> mapped += caseFold[cp] ?: listOf(cp)
            else -> mapped += cp
        }
        val normalized = Unicode32.nfkc(mapped)
        return normalized.takeIf { it.none(::isProhibited) }
    }

    /** All six steps. Step 1 (transcode) has already happened: [value] is Unicode. Step 5 (bidi) is a no-op. */
    fun prepare(value: String, rule: MatchingRule): String? {
        val foldCase = rule != MatchingRule.CASE_EXACT
        val cps = mapNormalizeProhibit(value, foldCase) ?: return null
        return insignificantCharacters(cps, rule).codePointString()
    }

    /** Section 2.6. A space (or hyphen) is one followed by no combining mark. */
    fun insignificantCharacters(cps: List<Int>, rule: MatchingRule): List<Int> {
        fun isSpaceAt(i: Int) = cps[i] == 0x20 && (i + 1 == cps.size || !Unicode32.isCombiningMark(cps[i + 1]))
        fun isHyphenAt(i: Int) = cps[i] in HYPHENS && (i + 1 == cps.size || !Unicode32.isCombiningMark(cps[i + 1]))
        return when (rule) {
            MatchingRule.NUMERIC_STRING -> cps.filterIndexed { i, _ -> !isSpaceAt(i) }
            MatchingRule.TELEPHONE_NUMBER -> cps.filterIndexed { i, _ -> !isSpaceAt(i) && !isHyphenAt(i) }
            MatchingRule.CASE_IGNORE, MatchingRule.CASE_EXACT -> {
                if (cps.indices.all(::isSpaceAt)) return listOf(0x20, 0x20)
                val first = cps.indices.first { !isSpaceAt(it) }
                val last = cps.indices.last { !isSpaceAt(it) }
                buildList {
                    add(0x20)
                    var i = first
                    while (i <= last) {
                        if (isSpaceAt(i)) {
                            while (isSpaceAt(i)) i++
                            add(0x20); add(0x20)
                        } else add(cps[i++])
                    }
                    add(0x20)
                }
            }
        }
    }

    /** Section 2.6.3. */
    private val HYPHENS = setOf(0x002D, 0x058A, 0x2010, 0x2011, 0x2212, 0xFE63, 0xFF0D)
}
