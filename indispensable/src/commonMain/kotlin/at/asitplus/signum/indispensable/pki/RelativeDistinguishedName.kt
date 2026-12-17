package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.catchingUnwrappedAs
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.realSourceRepresentation

/**
 * An RFC 5280 `RelativeDistinguishedName`: one component of a [Name]. It holds one attribute or, rarely, several
 * (`CN=Alice+O=ACME`), in no particular order.
 *
 * Deliberate deviation from RFC 5280: an RDN holds at most one attribute of each type. RFC 5280 Section 4.1.2.4
 * defines an RDN as `SET SIZE (1..MAX) OF AttributeTypeAndValue` and lets a type repeat, so `L=a+L=b`, and even
 * `L=a+L=a`, are valid there. Creating, parsing or decoding such an RDN throws an [Asn1Exception] instead, and so does
 * decoding a certificate or CSR whose names contain one. CAs practically never issue them, and they are ambiguous:
 * under RFC 5280, `L=a+L=a` does not match `L=a`, which a set of attributes cannot express.
 *
 * [equals] sorts the attributes by type and never hashes them, so its cost stays linear in the size of untrusted
 * input. An RDN parsed or decoded by Signum holds [attrsAndValues] in a set that does not hash them either: it iterates
 * in source order and finds an attribute by a binary search over the types.
 */
class RelativeDistinguishedName(
    val attrsAndValues: Set<AttributeTypeAndValue>,
    performValidation: Boolean = true,
) : WithSourceRepresentation {
    override val sourceRepresentation = SourceRepresentationStorage()

    constructor(singleItem: AttributeTypeAndValue) : this(setOf(singleItem))

    /**
     * [attrsAndValues] sorted by type. [equals] and [hashCode] work on this list and never put attributes into a
     * hash-based collection: the hashes of decoded attributes are attacker-controlled, and a hash-based set of
     * colliding attributes costs one `equals` call per pair.
     */
    private val byType: List<AttributeTypeAndValue> = attrsAndValues.sortedBy { it.oid }

    internal fun hasValidStructure(): Boolean = attrsAndValues.isNotEmpty() && attrsAndValues.allDistinctByOids()

    init {
        if (performValidation && !hasValidStructure()) throw Asn1Exception("Invalid RelativeDistinguishedName structure!")
    }

    /**
     * Matches RDNs as RFC 5280 Section 7.1 prescribes: two RDNs are equal if they hold the same attributes in any
     * order, where attributes match if their types are equal and their values match under `caseIgnoreMatch`, with
     * the string preparation of RFC 4518. That ignores case (full Unicode case folding), compatibility forms (NFKC),
     * invisible characters such as soft hyphens and zero-width spaces, leading and trailing spaces, and the length of
     * runs of spaces. The string type does not count: a PrintableString matches a UTF8String or BMPString with the
     * same text.
     *
     * The same rule applies to every attribute type with a text value, including types no provider interprets. Values
     * without well-defined text (TeletexString, invalid encodings, non-string values) and values that RFC 4518 makes
     * Undefined (private-use or unassigned code points) match only identical values.
     *
     * Deliberate deviations from RFC 4518: the tables are those of Unicode 17.0.0, not Unicode 3.2, and case folding
     * and NFKC are Unicode's `NFKC_Casefold`. This changes the result for 52 characters assigned in Unicode 3.2: five
     * CJK compatibility ideographs that Unicode Corrigendum #4 corrected, 41 capital letters whose lower-case forms
     * were encoded later, and six invisible default-ignorable characters that are now ignored. Text with characters
     * added since Unicode 3.2 gets case-insensitive matching instead of an exact comparison.
     */
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RelativeDistinguishedName) return false
        return matchKeys == other.matchKeys
    }

    /** Consistent with [equals]: hashes the prepared values. */
    override fun hashCode(): Int = matchKeys.hashCode()

    /**
     * The prepared attributes that [equals] compares, in the order of [byType]. An RDN holds one attribute per type,
     * so this order is canonical; RDNs created without validation that repeat a type are not supported.
     */
    private val matchKeys: List<Any> by lazy { byType.map(::matchKey) }

    /**
     * The string representation of RFC 4514 Section 2.2, for example `CN=Alice+UID=alice`: the attributes as
     * `type=value`, sorted by OID and joined by `+`. Types and values are written exactly as [Name.toString]
     * describes, including `#` and hex for values without well-defined text. [fromString] parses the result back
     * into an equal RDN. Equal RDNs can have different strings (`CN=Alice` equals `CN=alice`), so compare them with
     * [equals].
     */
    override fun toString(): String = byType.joinToString("+") { it.rfc4514String() }

    companion object {
        /** Creates a single-attribute RDN from its ASN.1 representation. */
        operator fun invoke(singleItem: X500AttributeTypeAndValue): RelativeDistinguishedName =
            RelativeDistinguishedName(AttributeTypeAndValue.fromAsn1(singleItem))

        /** Parse a single RDN string (e.g., "CN=John Doe+O=Company"). */
        fun fromString(rdnStr: String): RelativeDistinguishedName {
            val atvs = rdnStr.splitRespectingEscapeAndQuotes('+').map { AttributeTypeAndValue.fromString(it.trimUnescapedWhitespace()) }
            return ofDistinctTypes(atvs)
        }

        /**
         * Creates an RDN from parsed or decoded [attributes]. Checks for a repeated attribute type before identical
         * attributes collapse into the set, so that `L=a+L=a` is rejected like `L=a+L=b`.
         */
        internal fun ofDistinctTypes(attributes: List<AttributeTypeAndValue>): RelativeDistinguishedName {
            if (!attributes.allDistinctByOids()) throw Asn1Exception("RelativeDistinguishedName repeats an attribute type")
            return RelativeDistinguishedName(AttributesOfDistinctTypes(attributes, attributes.sortedBy { it.oid }))
        }

        internal fun String.splitRespectingEscapeAndQuotes(vararg delimiters: Char): List<String> {
            val parts = mutableListOf<String>()
            val sb = StringBuilder()
            var escaped = false
            var inQuotes = false

            this.forEach { c ->
                when {
                    escaped -> {
                        sb.append('\\').append(c)
                        escaped = false
                    }

                    c == '\\' -> escaped = true
                    c == '"' -> {
                        sb.append(c)
                        inQuotes = !inQuotes
                    }

                    c in delimiters && !inQuotes -> {
                        parts.add(sb.toString())
                        sb.clear()
                    }

                    else -> sb.append(c)
                }
            }

            if (escaped) sb.append('\\')
            parts.add(sb.toString())
            return parts
        }
    }
}

/**
 * Attributes of distinct types as a [Set], without hashing them. Iterates in the order of [attributes];
 * [contains] does a binary search over [byType], the same attributes sorted by type.
 */
private class AttributesOfDistinctTypes(
    private val attributes: List<AttributeTypeAndValue>,
    private val byType: List<AttributeTypeAndValue>,
) : AbstractSet<AttributeTypeAndValue>() {
    override val size get() = attributes.size
    override fun iterator() = attributes.iterator()
    override fun contains(element: AttributeTypeAndValue): Boolean {
        val index = byType.binarySearch { it.oid.compareTo(element.oid) }
        return index >= 0 && byType[index] == element
    }
}

/** An attribute value prepared by RFC 4518. */
private data class PreparedValue(val oid: ObjectIdentifier, val prepared: String)

/** A text value that RFC 4518 makes Undefined: it matches only the identical text. */
private data class UndefinedValue(val oid: ObjectIdentifier, val text: String)

/**
 * The text an attribute value carries: that of a [TextAttributeTypeAndValue], or of an attribute no provider
 * interprets whose DER value is a character string with well-defined text.
 */
@OptIn(SignumInternals::class)
private fun AttributeTypeAndValue.matchableText(): String? = when (this) {
    is TextAttributeTypeAndValue -> text
    is AttributeTypeAndValue.Unknown -> (realSourceRepresentation as? X500AttributeTypeAndValue)?.value?.directoryStringText()
    else -> null
}

/**
 * What [RelativeDistinguishedName.equals] compares an attribute by. Attributes without text, including typed attributes
 * of other providers, compare as themselves, by their own `equals`.
 */
private fun matchKey(attribute: AttributeTypeAndValue): Any {
    val text = attribute.matchableText() ?: return attribute
    return LdapStringPrep.prepare(text)?.let { PreparedValue(attribute.oid, it) } ?: UndefinedValue(attribute.oid, text)
}

/** An open attribute family. Only interpreted subtypes expose semantic values. */
interface AttributeTypeAndValue : Identifiable, WithSourceRepresentation {
    @SignumInternals
    class Unknown internal constructor(
        override val oid: ObjectIdentifier,
        source: Any,
        lookupResult: () -> UnsupportedCryptoException,
    ) : AttributeTypeAndValue, ServiceLoader.UnknownShim(source, lookupResult)

    object OID {
        val commonName = ObjectIdentifier("2.5.4.3")
        val countryName = ObjectIdentifier("2.5.4.6")
        val localityName = ObjectIdentifier("2.5.4.7")
        val stateOrProvinceName = ObjectIdentifier("2.5.4.8")
        val streetAddress = ObjectIdentifier("2.5.4.9")
        val organizationName = ObjectIdentifier("2.5.4.10")
        val organizationalUnitName = ObjectIdentifier("2.5.4.11")
        val title = ObjectIdentifier("2.5.4.12")
        val telephoneNumber = ObjectIdentifier("2.5.4.20")
        val surname = ObjectIdentifier("2.5.4.4")
        val serialNumber = ObjectIdentifier("2.5.4.5")
        val name = ObjectIdentifier("2.5.4.41")
        val givenName = ObjectIdentifier("2.5.4.42")
        val initials = ObjectIdentifier("2.5.4.43")
        val generationQualifier = ObjectIdentifier("2.5.4.44")
        val dnQualifier = ObjectIdentifier("2.5.4.46")
        val domainComponent = ObjectIdentifier("0.9.2342.19200300.100.1.25")
        val userId = ObjectIdentifier("0.9.2342.19200300.100.1.1")
        val emailAddress = ObjectIdentifier("1.2.840.113549.1.9.1")
    }

    companion object {
        init { Signum.installIndispensable() }

        /** Constructs an attribute from a string like `CN=Alice`. */
        fun fromString(str: String) = catchingUnwrappedAs(a = ::UnsupportedCryptoException) {
            // An attribute type never contains '=', so the first one separates type and value.
            val separator = str.indexOf('=')
            if (separator < 0) throw Asn1Exception("Invalid ATV string: $str")
            fromString(str.substring(0, separator), str.substring(separator + 1))
        }.getOrThrow()

        /** Constructs an attribute from a type-value pair. */
        fun fromString(type: String, value: String): AttributeTypeAndValue = catchingUnwrappedAs(a = ::UnsupportedCryptoException) {
            // covered options:
            // oid=kotlinstring
            // oid=#hexstring
            // alias=kotlinstring
            // alias=#hexstring
            // Legacy forms (RFC 1779, RFC 2253 Section 4) prefix a dotted OID with "OID." in any case.
            val key = type.trim().let { if (it.length > 4 && it.startsWith("OID.", ignoreCase = true) && it[4].isDigit()) it.substring(4) else it }
            val oid =
                if (key.firstOrNull()?.isDigit() == true) {
                    // digit: dot-notation OID
                    AttributeTypeAndValueProvider.Key(ObjectIdentifier(key))
                } else {
                    // not digit: string alias
                    AttributeTypeAndValueProvider.Key(key.uppercase())
                }

            // Only SPACE separates in RFC 4514: a value that starts with another space character and then '#' is a string.
            val v = value.trim(' ')
            // RFC 4514 §2.4 uses hex-encoded BER. The built-in fallback accepts DER.
            val resolvedValue =
                if (v.firstOrNull() == '#') {
                    require(v.length > 1)
                    require(v.length % 2 == 1)
                    AttributeTypeAndValueProvider.Value(v.substring(1).hexToByteArray())
                } else {
                    AttributeTypeAndValueProvider.Value(unescapeRfc4514(value))
                }

            ServiceLoader.load<AttributeTypeAndValueProvider>().get(type) {
                decodeATV(oid, resolvedValue)
            }
        }.getOrThrow()
    }
}

/** Text is semantic; its original ASN.1 string tag belongs to the retained representation. */
open class TextAttributeTypeAndValue(
    final override val oid: ObjectIdentifier,
    val text: String,
) : AttributeTypeAndValue {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun equals(other: Any?): Boolean = other is TextAttributeTypeAndValue && oid == other.oid && text == other.text
    override fun hashCode(): Int = 31 * oid.hashCode() + text.hashCode()

    /**
     * The string representation of RFC 4514 Section 2.3, `type=value`, for example `CN=Alice`. Type and value are
     * written exactly as [Name.toString] describes. [AttributeTypeAndValue.fromString] parses the result back into an
     * equal attribute.
     *
     * Final, so that every text attribute prints the same way. An attribute without well-defined text
     * ([AttributeTypeAndValue.Unknown]) has the `toString()` of all unknown values; its RFC 4514 form, with `#` and
     * hex, appears in [RelativeDistinguishedName.toString] and [Name.toString].
     */
    final override fun toString(): String = rfc4514String()
}

/**
 * Writes this attribute as `type=value` in RFC 4514 form (Section 2.3), with the type's short name where a provider
 * knows one, the dotted OID otherwise. A text value is escaped as Section 2.4 prescribes and keeps every character;
 * a value without well-defined text is written as `#` and its hex-encoded DER. See [Name.toString].
 */
internal fun AttributeTypeAndValue.rfc4514String(): String {
    // Look up by OID so text providers can also re-emit opaque attributes.
    val (keyString, valueString) = ServiceLoader.load<AttributeTypeAndValueProvider>()
        .get(oid) { encodeATV(this@rfc4514String) }
    return buildString {
        // append key
        when (keyString) {
            is AttributeTypeAndValueProvider.OID -> append(keyString.oid.toString())
            is AttributeTypeAndValueProvider.StringAlias -> append(keyString.str.uppercase())
        }
        // append delimiter
        append('=')
        // append value
        when (valueString) {
            is AttributeTypeAndValueProvider.StringValue -> append(escapeRfc4514Value(valueString.str))
            is AttributeTypeAndValueProvider.ByteArrayValue -> {
                append('#')
                append(valueString.bytes.toHexString())
            }
        }
    }
}

/** Whether the character at [index] is escaped, that is, preceded by an odd number of backslashes. */
private fun String.isEscapedAt(index: Int): Boolean {
    var backslashes = 0
    var i = index - 1
    while (i >= 0 && this[i] == '\\') { backslashes++; i-- }
    return backslashes % 2 == 1
}

/**
 * Trims the SPACEs (U+0020) that are not escaped: `"CN=a\\ "` keeps its escaped trailing space. Other space
 * characters, such as TAB or NO-BREAK SPACE, are part of the value in RFC 4514.
 */
internal fun String.trimUnescapedWhitespace(): String {
    val start = indexOfFirst { it != ' ' }.takeIf { it >= 0 } ?: return ""
    var end = length
    while (end > start && this[end - 1] == ' ' && !isEscapedAt(end - 1)) end--
    return substring(start, end)
}

private fun Char.hexValue(): Int = when (this) {
    in '0'..'9' -> this - '0'
    in 'a'..'f' -> this - 'a' + 10
    in 'A'..'F' -> this - 'A' + 10
    else -> -1
}

/**
 * Turns an RFC 4514 attribute value string into its raw text: removes legacy RFC 1779 quotes, resolves escapes and
 * trims the result. A backslash followed by two hex digits is
 * a byte of the value's UTF-8 encoding (RFC 4514 Section 2.4); consecutive pairs form one multi-byte character, and
 * an invalid UTF-8 sequence throws. A backslash followed by any other character is that character.
 */
private fun unescapeRfc4514(value: String): String {
    var s = value.trimUnescapedWhitespace()
    val quoted = s.length >= 2 && s.first() == '"' && s.last() == '"' && !s.isEscapedAt(s.length - 1)
    if (quoted) s = s.substring(1, s.length - 1)
    val out = StringBuilder(s.length)
    // each escaped byte takes three characters, so this holds every run of them
    val pendingBytes = ByteArray(s.length / 3)
    var pendingCount = 0
    fun flush() {
        if (pendingCount == 0) return
        out.append(pendingBytes.decodeToString(0, pendingCount, throwOnInvalidSequence = true))
        pendingCount = 0
    }
    var i = 0
    while (i < s.length) {
        val c = s[i]
        if (c != '\\') { flush(); out.append(c); i++; continue }
        if (i + 1 >= s.length) break // dangling trailing backslash: drop
        val high = s[i + 1].hexValue()
        val low = if (i + 2 < s.length) s[i + 2].hexValue() else -1
        if (high >= 0 && low >= 0) {
            pendingBytes[pendingCount++] = ((high shl 4) or low).toByte()
            i += 3
        } else {
            flush(); out.append(s[i + 1]); i += 2
        }
    }
    flush()
    // Leading and trailing spaces are insignificant (RFC 4518 Section 2.6.1), escaped or not; toString() trims them too.
    return out.toString().trim(' ')
}

/**
 * Escapes a raw attribute value into RFC 4514 string form (Section 2.4), so that parsing gives the value back:
 * the characters `" + , ; < > \ =` and a leading `#` get a backslash, control characters (such as TAB) become hex
 * pairs of their UTF-8 encoding, and every other character is written as is. Leading and trailing SPACEs are
 * dropped: they are insignificant (RFC 4518 Section 2.6.1), and parsing drops them too.
 */
private fun escapeRfc4514Value(input: String): String {
    val value = input.trim(' ')
    return buildString {
        if (value.firstOrNull() == '#') append('\\') // a literal leading '#', not a hexstring
        value.forEach { c ->
            when {
                c.isISOControl() -> c.toString().encodeToByteArray().forEach { append('\\').append(it.toHexString(HexFormat.UpperCase)) }
                c in RFC4514_SPECIALS -> append('\\').append(c)
                else -> append(c)
            }
        }
    }
}

private const val RFC4514_SPECIALS = ",+<>;\"\\="
