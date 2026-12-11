package at.asitplus.signum.indispensable.pki.nameprep

import java.text.Normalizer

/** Transformations of a name's string attributes. The oracle decides whether the result still matches the original. */
internal enum class Mutation(val description: String) {
    CASE_SWAP("invert the case of every letter"),
    EXTRA_SPACES("add leading, trailing and inner spaces"),
    UNICODE_SPACES("replace spaces by IDEOGRAPHIC SPACE, add TAB"),
    INVISIBLES("insert SOFT HYPHEN and ZERO WIDTH SPACE"),
    FULLWIDTH("replace ASCII by fullwidth compatibility forms"),
    DECOMPOSED("canonical decomposition (NFD)"),
    SHARP_S("replace 'ss' by 'ß'"),
    TO_UTF8("re-encode as UTF8String"),
    TO_BMP("re-encode as BMPString"),
    TO_UNIVERSAL("re-encode as UniversalString"),
    TO_PRINTABLE("re-encode as PrintableString where possible"),
    UNSORTED_SET("multi-valued RDNs in non-DER order"),
    CHANGE_LETTER("change one letter (negative control)");

    /** Applies the mutation, or `null` where it does not apply to this name. */
    fun apply(name: OracleName): ByteArray? {
        if (this == UNSORTED_SET) {
            if (name.rdns.none { it.size > 1 }) return null
            return OracleName(name.rdns.map { it.reversed() }).encode(sortSets = false)
        }
        var changed = false
        val mutated = OracleName(name.rdns.map { rdn ->
            rdn.map { attribute ->
                val text = attribute.text ?: return@map attribute
                val type = attribute.type!!
                val (newText, preferredType) = when (this) {
                    CASE_SWAP -> text.swapCase() to type
                    EXTRA_SPACES -> (" " + text.replace(" ", "   ") + "  ") to type
                    UNICODE_SPACES -> (" " + text.replace(' ', '　') + "\t") to StringType.UTF8
                    INVISIBLES -> (text.take(1) + "­" + text.drop(1) + "​") to StringType.UTF8
                    FULLWIDTH -> text.map { if (it.code in 0x21..0x7E) (it.code + 0xFEE0).toChar() else it }.joinToString("") to StringType.UTF8
                    DECOMPOSED -> Normalizer.normalize(text, Normalizer.Form.NFD) to StringType.UTF8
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
                OracleAttribute(attribute.oid, newType, newText, newType.primitive(newType.encode(newText)!!))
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
