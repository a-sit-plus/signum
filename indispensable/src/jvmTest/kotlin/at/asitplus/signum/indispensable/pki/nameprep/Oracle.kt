package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.awesn1.Asn1CustomStructure
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.BERTags
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.parse
import at.asitplus.catchingUnwrapped
import com.ibm.icu.text.StringPrep
import com.ibm.icu.text.StringPrepParseException
import java.nio.ByteBuffer
import java.nio.charset.Charset
import java.util.Locale

/*
 * The oracle for name matching: RFC 5280 Section 7.1, with the string preparation of RFC 4518 at Unicode 3.2.
 * ICU4J prepares the strings, JDK charsets decode them, awesn1 reads the DER structure. Written here are only the
 * parts no library covers: insignificant spaces, the matching key, and where Signum deviates by decision.
 */

/** RFC 4518 string preparation: ICU4J's `RFC4518_LDAP_CI` profile, plus what ICU leaves out. */
internal object Rfc4518 {
    private val icu = StringPrep.getInstance(StringPrep.RFC4518_LDAP_CI)
    private val space = Regex(" (?!\\p{M})")

    /** Steps 2 to 4 (map, normalize, prohibit), or `null` if the value is Undefined. ICU lets U+FFFD through. */
    fun mapNormalizeProhibit(value: String): String? = try {
        icu.prepare(value, StringPrep.DEFAULT).takeUnless { '�' in it }
    } catch (_: StringPrepParseException) {
        null
    }

    fun prepare(value: String): String? = mapNormalizeProhibit(value)?.let(::insignificantSpaces)

    /**
     * Section 2.6.1: words joined by two spaces, framed by one space, or two spaces if there are no words. A space
     * followed by a combining mark belongs to the mark.
     */
    fun insignificantSpaces(value: String): String =
        value.split(space).filter { it.isNotEmpty() }.let { words -> if (words.isEmpty()) "  " else words.joinToString("  ", " ", " ") }
}

/**
 * The string types with well-defined text (RFC 4518 Section 2.1), decoded strictly by the JDK. TeletexString is not
 * among them: Signum keeps it opaque (decision D7), and so does the oracle.
 */
internal enum class StringType(val tag: UByte, private val charset: Charset) {
    UTF8(BERTags.UTF8_STRING, Charsets.UTF_8),
    NUMERIC(BERTags.NUMERIC_STRING, Charsets.US_ASCII),
    PRINTABLE(BERTags.PRINTABLE_STRING, Charsets.US_ASCII),
    IA5(BERTags.IA5_STRING, Charsets.US_ASCII),
    VISIBLE(BERTags.VISIBLE_STRING, Charsets.US_ASCII),
    UNIVERSAL(BERTags.UNIVERSAL_STRING, Charset.forName("UTF-32BE")),
    BMP(BERTags.BMP_STRING, Charsets.UTF_16BE);

    /** The text of [content], or `null` if it is invalid. BMPString is UCS-2, so it has no surrogate pairs. */
    fun decode(content: ByteArray): String? = catchingUnwrapped { charset.newDecoder().decode(ByteBuffer.wrap(content)).toString() }
        .getOrNull()?.takeUnless { this == BMP && it.any(Char::isSurrogate) }

    /** A value of this type holding [text], or `null` if the type cannot hold it. */
    fun encode(text: String): Asn1Primitive? = text
        .takeIf { charset.newEncoder().canEncode(it) && decode(it.toByteArray(charset)) == it }
        ?.takeUnless { this == PRINTABLE && it.any { c -> c !in PRINTABLE_CHARACTERS } }
        ?.let { Asn1Primitive(tag, it.toByteArray(charset)) }

    companion object {
        fun of(value: Asn1Element) = entries.find { value is Asn1Primitive && value.tag.tagClass == TagClass.UNIVERSAL && value.tag.tagValue == it.tag.toULong() }
    }
}

private const val PRINTABLE_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?"

internal class OracleAttribute(val oid: String, val value: Asn1Element) {
    val type = StringType.of(value)
    val text = type?.decode(value.asPrimitive().content)
}

private const val DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"

/** telephoneNumber, x121Address, internationalISDNNumber: RFC 4518 Sections 2.6.2 and 2.6.3 give them their own rules. */
private val NOT_DIRECTORY_STRINGS = setOf("2.5.4.20", "2.5.4.24", "2.5.4.25")

/** A `Name`, equal to another exactly when RFC 5280 Section 7.1 says they match. */
internal class OracleName(val rdns: List<List<OracleAttribute>>) {

    /**
     * Each RDN as the sorted list of its attributes: a text value prepared by RFC 4518, any other value (and a text
     * value that RFC 4518 makes Undefined) as its DER.
     */
    private val key: List<List<String>> by lazy { rdns.map { rdn -> rdn.map(::key).sorted() } }

    private fun key(attribute: OracleAttribute): String {
        val text = attribute.text
        val prepared = when {
            text == null -> null
            // RFC 5280 Section 7.3: domainComponent matches like a DNS name, ASCII case-insensitively.
            attribute.oid == DOMAIN_COMPONENT -> text.takeIf { t -> t.all { it.code < 0x80 } }?.lowercase(Locale.ROOT)
            else -> Rfc4518.prepare(text)
        }
        return "${attribute.oid}=" + (prepared ?: "#" + attribute.value.derEncoded.toHexString())
    }

    /** Why Signum, by a documented decision, may differ from the oracle on this name, or `null` if it may not. */
    val deviation: String? by lazy {
        val attributes = rdns.flatten()
        when {
            rdns.any { rdn -> rdn.distinctBy { it.oid }.size != rdn.size } -> "repeated attribute type (D10)"
            attributes.any { it.oid == DOMAIN_COMPONENT || it.oid in NOT_DIRECTORY_STRINGS } -> "own matching rule (D9)"
            attributes.any { it.text != null && Rfc4518.prepare(it.text) == null } -> "Undefined at Unicode 3.2 (D5)"
            else -> null
        }
    }

    override fun equals(other: Any?) = other is OracleName && key == other.key
    override fun hashCode() = key.hashCode()
    override fun toString() = rdns.joinToString(",") { rdn -> rdn.joinToString("+") { "${it.oid}=${it.text?.hex() ?: it.value.derEncoded.toHexString()}" } }

    /** DER, except that [sortSets] `false` keeps the attributes of each RDN in their given order. */
    fun encode(sortSets: Boolean = true): ByteArray = Asn1Sequence(rdns.map { rdn ->
        val attributes = rdn.map { Asn1Sequence(listOf(ObjectIdentifier(it.oid).encodeToTlv(), it.value)) }
        if (sortSets) Asn1Set(attributes) else Asn1CustomStructure(attributes, BERTags.SET)
    }).derEncoded

    companion object {
        /** `Name ::= SEQUENCE OF SET SIZE (1..MAX) OF SEQUENCE { type OBJECT IDENTIFIER, value ANY }` */
        fun parse(der: ByteArray) = OracleName(Asn1Element.parse(der).asSequence().children.map { rdn ->
            rdn.asSet().children.ifEmpty { throw Asn1Exception("empty RDN") }.map { attribute ->
                val (type, value) = attribute.asSequence().children.also { if (it.size != 2) throw Asn1Exception("not { type, value }") }
                OracleAttribute(ObjectIdentifier.decodeFromTlv(type.asPrimitive()).toString(), value)
            }
        })

        fun parseOrNull(der: ByteArray): OracleName? = catchingUnwrapped { parse(der) }.getOrNull()
    }
}

/** The code points of this string in hex, for failure messages. */
internal fun String.hex() = codePoints().toArray().joinToString(" ") { "%04X".format(it) }
