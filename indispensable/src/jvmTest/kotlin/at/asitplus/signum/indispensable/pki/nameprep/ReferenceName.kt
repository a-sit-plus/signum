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
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * ASN.1 string types that can appear in a DirectoryString or in other naming attributes.
 *
 * awesn1 parses and encodes the structure; transcoding the content (RFC 4518 step 1) is done here, strictly, because
 * it is part of the semantics under test: invalid content must make the comparison Undefined, where awesn1's string
 * decoding substitutes U+FFFD.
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
    const val TELEPHONE_NUMBER = "2.5.4.20"
    const val X121_ADDRESS = "2.5.4.24"
    const val INTERNATIONAL_ISDN_NUMBER = "2.5.4.25"

}

/** One attribute as the reference understands it. */
internal data class ReferenceAttribute(val oid: String, val type: StringType?, val text: String?, val value: Asn1Element)

/**
 * The reference parse of a DER `Name`: a strict structural read plus RFC 5280 Section 7.1 matching.
 * Structure: `SEQUENCE OF SET SIZE (1..MAX) OF SEQUENCE { OID, ANY }`.
 */
internal class ReferenceName(val rdns: List<List<ReferenceAttribute>>) {

    /**
     * The matching key. Two names match (RFC 5280 Section 7.1) exactly when their keys are equal.
     * An attribute whose value cannot be transcoded or prepared (RFC 4518: Undefined) falls back to its exact DER
     * encoding, so that the relation stays reflexive.
     */
    val key: List<List<String>> by lazy { rdns.map { rdn -> rdn.map(::attributeKey).sorted() } }

    /** Why some attribute had to be compared by its exact DER encoding (RFC 4518: Undefined). Empty if none did. */
    val undefinedCauses: Set<String> by lazy {
        rdns.flatten().mapNotNull { a ->
            when {
                a.type == null -> "non-string value"
                a.text == null -> "invalid ${a.type.name.lowercase()} content"
                attributeKey(a).contains("=raw:") -> if (a.oid == Oids.DOMAIN_COMPONENT) "non-ASCII domainComponent" else "prohibited code point"
                else -> null
            }
        }.toSet()
    }

    override fun equals(other: Any?) = other is ReferenceName && key == other.key
    override fun hashCode() = key.hashCode()

    /** DER, except that [sortSets] `false` keeps each RDN's attributes in their given order. */
    fun encode(sortSets: Boolean = true): ByteArray = Asn1Sequence(rdns.map { rdn ->
        val atvs = rdn.map { Asn1Sequence(listOf(ObjectIdentifier(it.oid).encodeToTlv(), it.value)) }
        if (sortSets) Asn1Set(atvs) else Asn1CustomStructure(atvs, BERTags.SET)
    }).derEncoded

    companion object {
        fun parse(der: ByteArray): ReferenceName {
            val name = Asn1Element.parse(der)
            if (name.tag != Asn1Element.Tag.SEQUENCE) throw Asn1Exception("Name is not a SEQUENCE")
            return ReferenceName((name as Asn1Structure).children.map { set ->
                if (set.tag != Asn1Element.Tag.SET) throw Asn1Exception("RDN is not a SET")
                val atvs = (set as Asn1Structure).children
                if (atvs.isEmpty()) throw Asn1Exception("empty RDN")
                atvs.map { atv ->
                    if (atv.tag != Asn1Element.Tag.SEQUENCE) throw Asn1Exception("ATV is not a SEQUENCE")
                    val parts = (atv as Asn1Structure).children
                    if (parts.size != 2 || parts[0].tag != Asn1Element.Tag.OID) throw Asn1Exception("ATV is not { OID, value }")
                    val type = StringType.of(parts[1])
                    ReferenceAttribute(
                        ObjectIdentifier.decodeFromTlv(parts[0].asPrimitive()).toString(),
                        type,
                        type?.decode(parts[1].asPrimitive().content),
                        parts[1],
                    )
                }
            })
        }

        fun matchingRule(oid: String) = when (oid) {
            Oids.TELEPHONE_NUMBER -> MatchingRule.TELEPHONE_NUMBER
            Oids.X121_ADDRESS, Oids.INTERNATIONAL_ISDN_NUMBER -> MatchingRule.NUMERIC_STRING
            else -> MatchingRule.CASE_IGNORE
        }

        fun attributeKey(attribute: ReferenceAttribute): String {
            val text = attribute.text
            val prepared = when {
                text == null -> null
                // RFC 5280 Section 7.3: domainComponent is compared case-insensitively, as DNS names are (7.2).
                // It is an IA5String; we accept any string type that carries ASCII, since a DNS label is ASCII anyway.
                attribute.oid == Oids.DOMAIN_COMPONENT ->
                    text.takeIf { t -> t.all { it.code < 0x80 } }?.lowercase(java.util.Locale.ROOT)
                else -> Rfc4518.prepare(text, matchingRule(attribute.oid))
            }
            return if (prepared != null) "${attribute.oid}=p:$prepared"
            else "${attribute.oid}=raw:${attribute.value.derEncoded.toHexString()}"
        }

    }
}
