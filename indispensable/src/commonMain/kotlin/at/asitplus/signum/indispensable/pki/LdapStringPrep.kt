package at.asitplus.signum.indispensable.pki

/**
 * LDAP string preparation for `caseIgnoreMatch` (RFC 4518), the matching rule RFC 5280 Section 7.1 prescribes for
 * distinguished names.
 *
 * Steps 2 to 6 run on Unicode text (step 1, transcoding, happens when an attribute value is decoded):
 *
 * 1. **Map** (Section 2.2): the listed soft hyphens, joiners, variation selectors and control characters are removed;
 *    other control characters that act as whitespace and every space separator become SPACE; all characters are
 *    case-folded (full case folding, `CaseFolding.txt` statuses C and F). Like RFC 3454 Table B.2, the case mapping
 *    is closed under NFKC: each character is folded and compatibility-decomposed until neither changes it, before
 *    normalization reorders combining marks (U+037A becomes SPACE + U+03B9, not SPACE + U+0345).
 * 2. **Normalize** (Section 2.3): NFKC. Should a composition produce a character that folds, folding and NFKC
 *    repeat.
 * 3. **Prohibit** (Section 2.4): unassigned and private-use code points, non-characters, surrogates, the
 *    deprecated format characters of RFC 3454 Table C.8 and U+FFFD make the value Undefined ([prepare] returns `null`).
 * 4. **Bidi** (Section 2.5): nothing to do.
 * 5. **Insignificant characters** (Section 2.6.1): leading and trailing spaces are dropped and inner runs of spaces
 *    collapse, so that only words and their order count.
 *
 * **Deliberate deviation:** RFC 4518 is defined over Unicode 3.2. We use the Unicode 17.0.0 tables instead (case
 * folding, decompositions, composition exclusions and assigned code points). On characters assigned in Unicode 3.2,
 * this changes the result for 46 code points only: five CJK compatibility ideographs whose decompositions Unicode
 * Corrigendum #4 corrected, and 41 capital letters (Georgian, U+04C0, U+2132, U+2183) whose lower-case forms were
 * encoded later. In exchange, text using characters added since 2002 matches case-insensitively instead of being
 * Undefined. Unicode's stability policies freeze normalization and case folding of assigned characters, so a later
 * table update only affects code points that are unassigned (and so Undefined) today.
 */
internal object LdapStringPrep {

    /** Section 2.2: code points mapped to nothing. */
    internal val MAP_TO_NOTHING = intRanges(
        0x0000..0x0008, 0x000E..0x001F, 0x007F..0x0084, 0x0086..0x009F, 0x00AD..0x00AD, 0x034F..0x034F,
        0x06DD..0x06DD, 0x070F..0x070F, 0x1806..0x1806, 0x180B..0x180E, 0x200B..0x200F, 0x202A..0x202E,
        0x2060..0x2063, 0x206A..0x206F, 0xFE00..0xFE0F, 0xFEFF..0xFEFF, 0xFFF9..0xFFFC, 0x1D173..0x1D17A,
        0xE0001..0xE0001, 0xE0020..0xE007F,
    )

    /** Section 2.2: code points mapped to SPACE (the whitespace controls and every Zs, Zl and Zp of Unicode 3.2). */
    internal val MAP_TO_SPACE = intRanges(
        0x0009..0x000D, 0x0020..0x0020, 0x0085..0x0085, 0x00A0..0x00A0, 0x1680..0x1680, 0x2000..0x200A,
        0x2028..0x2029, 0x202F..0x202F, 0x205F..0x205F, 0x3000..0x3000,
    )

    /** RFC 3454 Table C.8 (change display properties or deprecated), prohibited by Section 2.4. */
    private val DISPLAY_PROPERTY_CHANGES = intRanges(0x0340..0x0341, 0x200E..0x200F, 0x202A..0x202E, 0x206A..0x206F)

    /**
     * Prepares [value] for comparison, or returns `null` if RFC 4518 makes it Undefined: then it matches only an
     * identical value. Two values match if and only if their prepared forms are equal.
     */
    fun prepare(value: String): String? {
        val input = value.codePointsOrNull() ?: return null
        val mapped = IntList(input.size + 2)
        for (i in 0 until input.size) {
            val cp = input[i]
            when {
                cp in MAP_TO_NOTHING -> Unit
                cp in MAP_TO_SPACE -> mapped.add(0x20)
                else -> mapped.addCaseMapped(cp, depth = 0)
            }
        }
        var normalized = Nfkc.normalize(mapped)
        repeat(MAX_ROUNDS) {
            val folded = normalized.folded() ?: return@repeat
            normalized = Nfkc.normalize(folded)
        }
        for (i in 0 until normalized.size) if (isProhibited(normalized[i])) return null
        return insignificantSpaces(normalized)
    }

    private fun isProhibited(cp: Int) =
        cp == 0xFFFD || cp in 0xD800..0xDFFF || (cp and 0xFFFE) == 0xFFFE || cp in 0xFDD0..0xFDEF ||
            cp in DISPLAY_PROPERTY_CHANGES || cp !in Nfkc.assigned || cp in Nfkc.privateUse

    /** Fold and compatibility decomposition reach a fixed point within a few steps; this bounds hostile input anyway. */
    private const val MAX_DEPTH = 8
    private const val MAX_ROUNDS = 3

    /** Adds the case mapping of [cp], closed under compatibility decomposition (the construction of Table B.2). */
    private fun IntList.addCaseMapped(cp: Int, depth: Int) {
        val replacement = if (depth < MAX_DEPTH) CaseFoldingMap[cp]?.codePointsOrNull()?.toIntArray() ?: Nfkc.decomposition(cp) else null
        if (replacement == null) add(cp) else replacement.forEach { addCaseMapped(it, depth + 1) }
    }

    /** The case mapping of this normalized text, or `null` if it is already case-folded. */
    private fun IntList.folded(): IntList? {
        if ((0 until size).none { CaseFoldingMap[this[it]] != null }) return null
        return IntList(size).also { out -> for (i in 0 until size) out.addCaseMapped(this[i], depth = 0) }
    }

    /** Section 2.6.1. A SPACE followed by a combining mark is part of that character, not a space. */
    private fun insignificantSpaces(cps: IntList): String {
        fun isSpaceAt(i: Int) = cps[i] == 0x20 && (i + 1 == cps.size || cps[i + 1] !in Nfkc.combiningMarks)
        val first = (0 until cps.size).firstOrNull { !isSpaceAt(it) } ?: return "  "
        val last = (0 until cps.size).last { !isSpaceAt(it) }
        return buildString {
            append(' ')
            var i = first
            while (i <= last) {
                if (isSpaceAt(i)) {
                    while (isSpaceAt(i)) i++
                    append("  ")
                } else appendCodePoint(cps[i++])
            }
            append(' ')
        }
    }
}

/** NFKC over the Unicode 17.0.0 tables of [UnicodeTables], with algorithmic Hangul (Unicode Section 3.12). */
internal object Nfkc {
    private const val S_BASE = 0xAC00
    private const val L_BASE = 0x1100
    private const val V_BASE = 0x1161
    private const val T_BASE = 0x11A7
    private const val L_COUNT = 19
    private const val V_COUNT = 21
    private const val T_COUNT = 28
    private const val N_COUNT = V_COUNT * T_COUNT
    private const val S_COUNT = L_COUNT * N_COUNT

    private fun entries(table: Array<String>): Sequence<String> =
        table.asSequence().flatMap { it.splitToSequence(';') }.filter { it.isNotEmpty() }

    private val decompositions: Map<Int, IntArray> by lazy {
        entries(UnicodeTables.decompositions).associate { entry ->
            entry.substringBefore(':').toInt(16) to entry.substringAfter(':').split(' ').map { it.toInt(16) }.toIntArray()
        }
    }

    private val compositions: Map<Long, Int> by lazy {
        entries(UnicodeTables.compositions).associate { entry ->
            val (first, second, composite) = entry.split(' ').map { it.toInt(16) }
            pairKey(first, second) to composite
        }
    }

    private val combiningClasses: Map<Int, Int> by lazy {
        entries(UnicodeTables.combiningClasses).associate { it.substringBefore(':').toInt(16) to it.substringAfter(':').toInt() }
    }

    val assigned by lazy { CodePointRanges(entries(UnicodeTables.assigned)) }
    val privateUse by lazy { CodePointRanges(entries(UnicodeTables.privateUse)) }
    val combiningMarks by lazy { CodePointRanges(entries(UnicodeTables.combiningMarks)) }

    private fun pairKey(first: Int, second: Int) = (first.toLong() shl 21) or second.toLong()

    private fun combiningClass(cp: Int) = combiningClasses[cp] ?: 0

    /** The full compatibility decomposition of [cp], or `null` if it has none. Hangul syllables are left to [normalize]. */
    fun decomposition(cp: Int): IntArray? = decompositions[cp]

    fun normalize(input: IntList): IntList {
        val decomposed = IntList(input.size + 4)
        for (i in 0 until input.size) decompose(input[i], decomposed)
        canonicalOrder(decomposed)
        return compose(decomposed)
    }

    private fun decompose(cp: Int, out: IntList) {
        val sIndex = cp - S_BASE
        if (sIndex in 0 until S_COUNT) {
            out.add(L_BASE + sIndex / N_COUNT)
            out.add(V_BASE + (sIndex % N_COUNT) / T_COUNT)
            val t = T_BASE + sIndex % T_COUNT
            if (t != T_BASE) out.add(t)
            return
        }
        val decomposition = decompositions[cp]
        if (decomposition == null) out.add(cp) else decomposition.forEach(out::add)
    }

    /** Stable sort of every run of non-starters by combining class. */
    private fun canonicalOrder(cps: IntList) {
        var i = 1
        while (i < cps.size) {
            val ccc = combiningClass(cps[i])
            if (ccc != 0 && combiningClass(cps[i - 1]) > ccc) {
                val tmp = cps[i]; cps[i] = cps[i - 1]; cps[i - 1] = tmp
                i = maxOf(1, i - 1)
            } else i++
        }
    }

    private fun composePair(first: Int, second: Int): Int? {
        val lIndex = first - L_BASE
        if (lIndex in 0 until L_COUNT) {
            val vIndex = second - V_BASE
            if (vIndex in 0 until V_COUNT) return S_BASE + (lIndex * V_COUNT + vIndex) * T_COUNT
        }
        val sIndex = first - S_BASE
        if (sIndex in 0 until S_COUNT && sIndex % T_COUNT == 0) {
            val tIndex = second - T_BASE
            if (tIndex in 1 until T_COUNT) return first + tIndex
        }
        return compositions[pairKey(first, second)]
    }

    /** The canonical composition algorithm (UAX #15), on a canonically ordered decomposition. */
    private fun compose(cps: IntList): IntList {
        if (cps.size == 0) return cps
        var starterPos = 0
        var starter = cps[0]
        var lastClass = if (combiningClass(starter) != 0) 256 else 0
        var compPos = 1
        for (decompPos in 1 until cps.size) {
            val ch = cps[decompPos]
            val chClass = combiningClass(ch)
            val composite = composePair(starter, ch)
            if (composite != null && (lastClass < chClass || lastClass == 0)) {
                cps[starterPos] = composite
                starter = composite
            } else {
                if (chClass == 0) {
                    starterPos = compPos
                    starter = ch
                }
                lastClass = chClass
                cps[compPos++] = ch
            }
        }
        cps.truncate(compPos)
        return cps
    }
}

/** A set of code points, as sorted, disjoint ranges. */
internal class CodePointRanges(entries: Sequence<String>) {
    private val starts: IntArray
    private val ends: IntArray

    init {
        val ranges = entries.map { entry ->
            val start = entry.substringBefore('-').toInt(16)
            start to (entry.substringAfter('-', "").ifEmpty { null }?.toInt(16) ?: start)
        }.sortedBy { it.first }.toList()
        starts = IntArray(ranges.size) { ranges[it].first }
        ends = IntArray(ranges.size) { ranges[it].second }
    }

    operator fun contains(cp: Int): Boolean {
        var low = 0
        var high = starts.size - 1
        while (low <= high) {
            val mid = (low + high) ushr 1
            when {
                cp < starts[mid] -> high = mid - 1
                cp > ends[mid] -> low = mid + 1
                else -> return true
            }
        }
        return false
    }
}

private fun intRanges(vararg ranges: IntRange): CodePointRanges =
    CodePointRanges(ranges.asSequence().map { "${it.first.toString(16)}-${it.last.toString(16)}" })

/** A growable list of `Int`s without boxing. */
internal class IntList(capacity: Int) {
    private var values = IntArray(maxOf(capacity, 4))
    var size = 0
        private set

    operator fun get(index: Int) = values[index]
    operator fun set(index: Int, value: Int) { values[index] = value }

    fun add(value: Int) {
        if (size == values.size) values = values.copyOf(size * 2)
        values[size++] = value
    }

    fun truncate(newSize: Int) { size = newSize }

    fun toList(): List<Int> = List(size) { values[it] }

    fun toIntArray(): IntArray = values.copyOf(size)
}

/** The code points of this string, or `null` if it contains an unpaired surrogate. */
internal fun String.codePointsOrNull(): IntList? {
    val out = IntList(length)
    var i = 0
    while (i < length) {
        val c = this[i++]
        when {
            c.isHighSurrogate() && i < length && this[i].isLowSurrogate() ->
                out.add(0x10000 + ((c.code - 0xD800) shl 10) + (this[i++].code - 0xDC00))
            c.isSurrogate() -> return null
            else -> out.add(c.code)
        }
    }
    return out
}

internal fun StringBuilder.appendCodePoint(cp: Int) {
    if (cp < 0x10000) append(cp.toChar())
    else {
        append((0xD800 + ((cp - 0x10000) shr 10)).toChar())
        append((0xDC00 + ((cp - 0x10000) and 0x3FF)).toChar())
    }
}
