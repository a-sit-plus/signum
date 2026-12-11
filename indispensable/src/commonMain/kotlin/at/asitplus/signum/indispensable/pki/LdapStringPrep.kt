package at.asitplus.signum.indispensable.pki

/**
 * LDAP string preparation for `caseIgnoreMatch` (RFC 4518), the matching rule RFC 5280 Section 7.1 prescribes for
 * distinguished names.
 *
 * These steps follow transcoding (Section 2.1), which happens when an attribute value is decoded:
 *
 * 1. **Prohibit** (Section 2.4): unassigned and private-use code points, non-characters, surrogates and U+FFFD make the
 *    value Undefined ([prepare] returns `null`). We check the input, as RFC 3454 Section 7 does for unassigned code
 *    points. The other prohibited characters (RFC 3454 Table C.8) cannot survive steps 2 and 3: Section 2.2 maps them
 *    to nothing, or NFKC replaces them.
 * 2. **Map** (Section 2.2): the listed soft hyphens, joiners, variation selectors and control characters are removed,
 *    the other whitespace controls and every space separator become SPACE.
 * 3. **Case fold and normalize** (Sections 2.2 and 2.3): [NfkcCasefold], Unicode's own closure of case folding under
 *    NFKC. RFC 3454 Table B.2 is built the same way.
 * 4. **Bidi** (Section 2.5): nothing to do.
 * 5. **Insignificant characters** (Section 2.6.1): leading and trailing spaces are dropped and inner runs of spaces
 *    collapse, so that only words and their order count.
 *
 * **Deliberate deviations:**
 *
 * * RFC 4518 is defined over Unicode 3.2. We use the Unicode 17.0.0 tables instead. On characters assigned in
 *   Unicode 3.2, this changes the result for five CJK compatibility ideographs whose decompositions Unicode
 *   Corrigendum #4 corrected, and for capital letters (Georgian, U+04C0, U+2132, U+2183) whose lower-case forms were
 *   encoded later. In exchange, text using characters added since 2002 matches case-insensitively instead of being
 *   Undefined. Unicode's stability policies freeze normalization and case folding of assigned characters, so a later
 *   table update only affects code points that are unassigned (and so Undefined) today.
 * * `NFKC_Casefold` also removes default-ignorable code points that RFC 4518 keeps: of those assigned in Unicode 3.2,
 *   the Hangul fillers U+115F, U+1160, U+3164 and U+FFA0, and the Khmer inherent vowels U+17B4 and U+17B5. They are
 *   invisible, so ignoring them makes look-alike names match rather than differ.
 */
internal object LdapStringPrep {

    /** Section 2.2: code points mapped to nothing. */
    private val MAP_TO_NOTHING = CodePointRanges.of(
        0x0000..0x0008, 0x000E..0x001F, 0x007F..0x0084, 0x0086..0x009F, 0x00AD..0x00AD, 0x034F..0x034F,
        0x06DD..0x06DD, 0x070F..0x070F, 0x1806..0x1806, 0x180B..0x180E, 0x200B..0x200F, 0x202A..0x202E,
        0x2060..0x2063, 0x206A..0x206F, 0xFE00..0xFE0F, 0xFEFF..0xFEFF, 0xFFF9..0xFFFC, 0x1D173..0x1D17A,
        0xE0001..0xE0001, 0xE0020..0xE007F,
    )

    /** Section 2.2: code points mapped to SPACE (the whitespace controls and every Zs, Zl and Zp of Unicode 3.2). */
    private val MAP_TO_SPACE = CodePointRanges.of(
        0x0009..0x000D, 0x0020..0x0020, 0x0085..0x0085, 0x00A0..0x00A0, 0x1680..0x1680, 0x2000..0x200A,
        0x2028..0x2029, 0x202F..0x202F, 0x205F..0x205F, 0x3000..0x3000,
    )

    private val assigned by lazy { CodePointRanges(records(UnicodeTables.assigned)) }
    private val privateUse by lazy { CodePointRanges(records(UnicodeTables.privateUse)) }
    private val combiningMarks by lazy { CodePointRanges(records(UnicodeTables.combiningMarks)) }

    /**
     * Prepares [value] for comparison, or returns `null` if RFC 4518 makes it Undefined: then it matches only an
     * identical value. Two values match if and only if their prepared forms are equal.
     */
    fun prepare(value: String): String? {
        val input = value.codePointsOrNull() ?: return null
        val mapped = IntList(input.size)
        for (i in 0 until input.size) {
            val cp = input[i]
            when {
                cp !in assigned || cp in privateUse || cp == 0xFFFD -> return null
                cp in MAP_TO_NOTHING -> Unit
                cp in MAP_TO_SPACE -> mapped.add(0x20)
                else -> mapped.add(cp)
            }
        }
        return insignificantSpaces(NfkcCasefold.apply(mapped))
    }

    /** Section 2.6.1. A SPACE followed by a combining mark is part of that character, not a space. */
    private fun insignificantSpaces(cps: IntList): String {
        fun isSpaceAt(i: Int) = cps[i] == 0x20 && (i + 1 == cps.size || cps[i + 1] !in combiningMarks)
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
