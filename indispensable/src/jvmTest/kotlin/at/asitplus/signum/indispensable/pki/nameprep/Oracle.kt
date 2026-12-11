package at.asitplus.signum.indispensable.pki.nameprep

import at.asitplus.awesn1.Asn1CustomStructure
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.Asn1Structure
import at.asitplus.awesn1.BERTags
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.TagClass
import at.asitplus.awesn1.encoding.parse
import at.asitplus.catchingUnwrapped
import com.ibm.icu.lang.UCharacter
import com.ibm.icu.lang.UCharacterCategory
import com.ibm.icu.text.StringPrep
import com.ibm.icu.text.StringPrepParseException
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/*
 * The oracle for Signum's name matching: RFC 5280 Section 7.1, with the string preparation of RFC 4518, strictly at
 * Unicode 3.2.
 *
 * Steps 2 to 4 of RFC 4518 (map, normalize, prohibit) are ICU4J's StringPrep with its RFC4518_LDAP_CI profile, used
 * as a black box. Only what ICU does not implement is written here: transcoding the ASN.1 string types (step 1),
 * insignificant space handling (step 6, checked against the RFC's own text in OracleTest), and the structure of a
 * Name.
 */
internal object Rfc4518Oracle {
    private val icu: StringPrep = StringPrep.getInstance(StringPrep.RFC4518_LDAP_CI)

    /**
     * Steps 2 to 4, by ICU, for stored values (unassigned code points are prohibited). `null` where RFC 4518 makes the
     * value Undefined. ICU passes U+FFFD through, which Section 2.4 prohibits.
     */
    fun mapNormalizeProhibit(value: String): List<Int>? = try {
        icu.prepare(value, StringPrep.DEFAULT).codePointList().takeIf { 0xFFFD !in it }
    } catch (_: StringPrepParseException) {
        null
    }

    /** All six steps of `caseIgnoreMatch` preparation. Step 1 has happened: [value] is Unicode. Step 5 (bidi) is a no-op. */
    fun prepare(value: String): String? = mapNormalizeProhibit(value)?.let(::insignificantSpaces)?.codePointString()

    /** Section 2.6.1. A SPACE followed by a combining mark is not a space. All-space input becomes two spaces. */
    fun insignificantSpaces(cps: List<Int>): List<Int> {
        fun isSpaceAt(i: Int) = cps[i] == 0x20 && (i + 1 == cps.size || !isCombiningMark(cps[i + 1]))
        if (cps.indices.all(::isSpaceAt)) return listOf(0x20, 0x20)
        val first = cps.indices.first { !isSpaceAt(it) }
        val last = cps.indices.last { !isSpaceAt(it) }
        return buildList {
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

    private fun isCombiningMark(cp: Int) = UCharacter.getType(cp).let {
        it == UCharacterCategory.NON_SPACING_MARK.toInt() || it == UCharacterCategory.COMBINING_SPACING_MARK.toInt() ||
            it == UCharacterCategory.ENCLOSING_MARK.toInt()
    }
}

/**
 * ASN.1 string types that can appear in a DirectoryString or in other naming attributes. Transcoding (RFC 4518
 * step 1) is strict: invalid content makes the value Undefined.
 */
internal enum class StringType(val tag: UByte) {
    NUMERIC(BERTags.NUMERIC_STRING), PRINTABLE(BERTags.PRINTABLE_STRING), TELETEX(BERTags.T61_STRING), IA5(BERTags.IA5_STRING),
    VISIBLE(BERTags.VISIBLE_STRING), UNIVERSAL(BERTags.UNIVERSAL_STRING), UTF8(BERTags.UTF8_STRING), BMP(BERTags.BMP_STRING);

    fun primitive(content: ByteArray) = Asn1Primitive(tag, content)

    companion object {
        fun of(element: Asn1Element) = entries.firstOrNull {
            element is Asn1Primitive && element.tag.tagClass == TagClass.UNIVERSAL && element.tag.tagValue == it.tag.toULong()
        }
    }

    /** RFC 4518 Section 2.1 (transcode). `null` if the content is not valid for the type. */
    fun decode(content: ByteArray): String? = when (this) {
        UTF8 -> strictUtf8(content)
        PRINTABLE -> ascii(content)?.takeIf { s -> s.all { it in PRINTABLE_CHARS } }
        IA5 -> ascii(content)
        VISIBLE -> ascii(content)?.takeIf { s -> s.all { it.code in 0x20..0x7E } }
        NUMERIC -> ascii(content)?.takeIf { s -> s.all { it == ' ' || it in '0'..'9' } }
        // "As there is no standard for mapping TeletexString values to Unicode, the mapping is left a local matter."
        // We read it as ISO 8859-1, like most implementations.
        TELETEX -> String(content, Charsets.ISO_8859_1)
        BMP -> if (content.size % 2 != 0) null else buildString {
            // UCS-2: a surrogate code unit is not a character, and must not fuse with its neighbour.
            for (i in content.indices step 2) {
                val unit = ((content[i].toInt() and 0xFF) shl 8) or (content[i + 1].toInt() and 0xFF)
                if (unit in 0xD800..0xDFFF) return null
                appendCodePoint(unit)
            }
        }
        UNIVERSAL -> if (content.size % 4 != 0) null else buildString {
            for (i in content.indices step 4) {
                val cp = ByteBuffer.wrap(content, i, 4).int
                if (cp !in 0..0x10FFFF || cp in 0xD800..0xDFFF) return null
                appendCodePoint(cp)
            }
        }
    }

    /** Encodes [text] in this type, or `null` if the type cannot represent it. */
    fun encode(text: String): ByteArray? = when (this) {
        UTF8 -> text.toByteArray(Charsets.UTF_8)
        PRINTABLE -> text.takeIf { s -> s.all { it in PRINTABLE_CHARS } }?.toByteArray(Charsets.US_ASCII)
        IA5 -> text.takeIf { s -> s.all { it.code < 0x80 } }?.toByteArray(Charsets.US_ASCII)
        VISIBLE -> text.takeIf { s -> s.all { it.code in 0x20..0x7E } }?.toByteArray(Charsets.US_ASCII)
        NUMERIC -> text.takeIf { s -> s.all { it == ' ' || it in '0'..'9' } }?.toByteArray(Charsets.US_ASCII)
        TELETEX -> text.takeIf { s -> s.all { it.code < 0x100 } }?.toByteArray(Charsets.ISO_8859_1)
        BMP -> text.takeIf { s -> s.codePoints().allMatch { it < 0x10000 } }?.toByteArray(Charsets.UTF_16BE)
        UNIVERSAL -> ByteBuffer.allocate(text.codePointCount(0, text.length) * 4).also { b -> text.codePoints().forEach { b.putInt(it) } }.array()
    }
}

private val PRINTABLE_CHARS = ('A'..'Z').toSet() + ('a'..'z') + ('0'..'9') + " '()+,-./:=?".toSet()
private fun ascii(content: ByteArray) = content.takeIf { b -> b.all { it >= 0 } }?.let { String(it, Charsets.US_ASCII) }
private fun strictUtf8(content: ByteArray): String? = try {
    Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(content)).toString()
} catch (_: java.nio.charset.CharacterCodingException) { null }

internal object Oids {
    const val DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25"

    /** Attribute types that are no DirectoryString: RFC 4518 gives them their own matching rules (Sections 2.6.2, 2.6.3). */
    val NOT_DIRECTORY_STRINGS = setOf("2.5.4.20", "2.5.4.24", "2.5.4.25")
}

/** One attribute as the oracle understands it. */
internal data class OracleAttribute(val oid: String, val type: StringType?, val text: String?, val value: Asn1Element)

/**
 * A DER `Name` as the oracle reads it: `SEQUENCE OF SET SIZE (1..MAX) OF SEQUENCE { OID, ANY }`, matched as RFC 5280
 * Section 7.1 prescribes. Equal exactly when the names match.
 */
internal class OracleName(val rdns: List<List<OracleAttribute>>) {

    /**
     * The matching key: each RDN a multiset of prepared attributes, in RDN order. An attribute whose value RFC 4518
     * makes Undefined falls back to its exact DER encoding, so that the relation stays reflexive.
     */
    private val key: List<List<String>> by lazy { rdns.map { rdn -> rdn.map(::attributeKey).sorted() } }

    /**
     * Why Signum, by a documented decision, may legitimately differ from this oracle on this name, or `null` if it may
     * not. Tests compare Signum with the oracle only on names without a deviation.
     */
    val deviation: String? by lazy {
        val attributes = rdns.flatten()
        when {
            rdns.any { rdn -> rdn.map { it.oid }.toSet().size != rdn.size } -> "repeated attribute type (D10)"
            attributes.any { it.type == StringType.TELETEX } -> "TeletexString (D7)"
            attributes.any { it.oid == Oids.DOMAIN_COMPONENT || it.oid in Oids.NOT_DIRECTORY_STRINGS } -> "own matching rule (D9)"
            attributes.any { attributeKey(it).contains("=raw:") } -> "Undefined value (D5, D8)"
            else -> null
        }
    }

    override fun equals(other: Any?) = other is OracleName && key == other.key
    override fun hashCode() = key.hashCode()
    override fun toString() = describe()

    /** DER, except that [sortSets] `false` keeps each RDN's attributes in their given order. */
    fun encode(sortSets: Boolean = true): ByteArray = Asn1Sequence(rdns.map { rdn ->
        val atvs = rdn.map { Asn1Sequence(listOf(ObjectIdentifier(it.oid).encodeToTlv(), it.value)) }
        if (sortSets) Asn1Set(atvs) else Asn1CustomStructure(atvs, BERTags.SET)
    }).derEncoded

    /** Every attribute, with string values written out and other characters as `<XXXX>`, for failure messages. */
    fun describe(): String = rdns.joinToString(",") { rdn ->
        rdn.joinToString("+") { a ->
            val value = a.text?.codePointList()?.joinToString("") { cp -> if (cp in 0x21..0x7E) cp.toChar().toString() else "<%04X>".format(cp) }
                ?: a.value.derEncoded.toHexString()
            "${a.oid.removePrefix("2.5.4.")}=${a.type?.name?.lowercase() ?: "raw"}:$value"
        }
    }

    companion object {
        fun parse(der: ByteArray): OracleName {
            val name = Asn1Element.parse(der)
            if (name.tag != Asn1Element.Tag.SEQUENCE) throw Asn1Exception("Name is not a SEQUENCE")
            return OracleName((name as Asn1Structure).children.map { set ->
                if (set.tag != Asn1Element.Tag.SET) throw Asn1Exception("RDN is not a SET")
                val atvs = (set as Asn1Structure).children
                if (atvs.isEmpty()) throw Asn1Exception("empty RDN")
                atvs.map { atv ->
                    if (atv.tag != Asn1Element.Tag.SEQUENCE) throw Asn1Exception("ATV is not a SEQUENCE")
                    val parts = (atv as Asn1Structure).children
                    if (parts.size != 2 || parts[0].tag != Asn1Element.Tag.OID) throw Asn1Exception("ATV is not { OID, value }")
                    val type = StringType.of(parts[1])
                    OracleAttribute(
                        ObjectIdentifier.decodeFromTlv(parts[0].asPrimitive()).toString(),
                        type,
                        type?.decode(parts[1].asPrimitive().content),
                        parts[1],
                    )
                }
            })
        }

        /** The oracle's reading of [der], or `null` if it is no valid `Name`. */
        fun parseOrNull(der: ByteArray): OracleName? = catchingUnwrapped { parse(der) }.getOrNull()

        private fun attributeKey(attribute: OracleAttribute): String {
            val text = attribute.text
            val prepared = when {
                text == null -> null
                // RFC 5280 Section 7.3: domainComponent is compared case-insensitively, as DNS names are (7.2).
                attribute.oid == Oids.DOMAIN_COMPONENT -> text.takeIf { t -> t.all { it.code < 0x80 } }?.lowercase(java.util.Locale.ROOT)
                else -> Rfc4518Oracle.prepare(text)
            }
            return if (prepared != null) "${attribute.oid}=p:$prepared"
            else "${attribute.oid}=raw:${attribute.value.derEncoded.toHexString()}"
        }
    }
}

internal fun String.codePointList(): List<Int> = codePoints().toArray().toList()
internal fun List<Int>.codePointString(): String = buildString { this@codePointString.forEach { appendCodePoint(it) } }
internal fun List<Int>.hex() = joinToString(" ") { it.toString(16).uppercase().padStart(4, '0') }
internal fun ByteArray.hex() = toHexString()
