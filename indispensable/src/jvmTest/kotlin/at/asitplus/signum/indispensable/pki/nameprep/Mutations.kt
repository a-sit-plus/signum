package at.asitplus.signum.indispensable.pki.nameprep

import java.text.Normalizer

/**
 * Changes to the text values of a name, each re-encoded in [encodeAs] or else in the original string type (or
 * UTF8String where neither can hold the result). The oracle decides whether the result still matches the original.
 */
internal enum class Mutation(val description: String, val encodeAs: StringType? = null, val change: (String) -> String? = { it }) {
    CASE_SWAP("invert the case of every letter", change = { it.swapCase() }),
    EXTRA_SPACES("add leading, trailing and inner spaces", change = { " " + it.replace(" ", "   ") + "  " }),
    UNICODE_SPACES("replace spaces by IDEOGRAPHIC SPACE, add TAB", change = { " " + it.replace(' ', '　') + "\t" }),
    INVISIBLES("insert SOFT HYPHEN and ZERO WIDTH SPACE", change = { it.take(1) + "­" + it.drop(1) + "​" }),
    FULLWIDTH("replace ASCII by fullwidth forms", change = { s -> s.map { if (it.code in 0x21..0x7E) it + 0xFEE0 else it }.joinToString("") }),
    DECOMPOSED("canonical decomposition (NFD)", change = { Normalizer.normalize(it, Normalizer.Form.NFD) }),
    SHARP_S("replace 'ss' by 'ß'", change = { it.takeIf { "ss" in it }?.replace("ss", "ß") }),
    TO_UTF8("re-encode as UTF8String", StringType.UTF8),
    TO_BMP("re-encode as BMPString", StringType.BMP),
    TO_UNIVERSAL("re-encode as UniversalString", StringType.UNIVERSAL),
    TO_PRINTABLE("re-encode as PrintableString", StringType.PRINTABLE),
    CHANGE_LETTER("change one letter (negative control)", change = { it.replaceFirstLetter() }),
    UNSORTED_SET("put multi-valued RDNs in non-DER order");

    /** The mutated name as DER, or `null` where the mutation does not change it. */
    fun apply(name: OracleName): ByteArray? {
        val mutated = when (this) {
            UNSORTED_SET -> name.takeIf { it.rdns.any { rdn -> rdn.size > 1 } }?.let { OracleName(it.rdns.map(List<OracleAttribute>::reversed)) }
            else -> OracleName(name.rdns.map { rdn -> rdn.map { mutate(it) ?: it } })
        } ?: return null
        return mutated.encode(sortSets = this != UNSORTED_SET).takeUnless { it.contentEquals(name.encode()) }
    }

    private fun mutate(attribute: OracleAttribute): OracleAttribute? {
        val text = change(attribute.text ?: return null) ?: return null
        val value = listOfNotNull(encodeAs, attribute.type, StringType.UTF8).firstNotNullOfOrNull { it.encode(text) } ?: return null
        return OracleAttribute(attribute.oid, value)
    }
}

private fun String.swapCase() = map { if (it.isUpperCase()) it.lowercaseChar() else it.uppercaseChar() }.joinToString("")

private fun String.replaceFirstLetter(): String? {
    val i = indexOfFirst { it.isLetter() }.takeIf { it >= 0 } ?: return null
    return replaceRange(i, i + 1, if (this[i].lowercaseChar() == 'q') "x" else "q")
}
