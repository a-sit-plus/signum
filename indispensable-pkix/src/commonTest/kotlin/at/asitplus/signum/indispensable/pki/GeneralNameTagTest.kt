package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.asn1TagValue
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.SerializationException

private const val CONSTRUCTED = 0x20
private const val CONTEXT_SPECIFIC = 0x80

/**
 * An RFC 5280 Section 4.2.1.6 `GeneralName` alternative with a valid [content].
 *
 * [flippedContent] is content for the same tag with the other constructed bit. It has to be well-formed for that bit, so
 * that only the tag can be the reason for a rejection.
 */
private class Alternative(
    val name: String,
    val number: Int,
    val constructed: Boolean,
    val content: String,
    val flippedContent: String = content,
) {
    fun encode(
        tagClass: Int = CONTEXT_SPECIFIC,
        number: Int = this.number,
        constructed: Boolean = this.constructed,
        content: String = this.content,
    ): ByteArray {
        val bytes = content.hexToByteArray()
        val tag = tagClass or (if (constructed) CONSTRUCTED else 0) or number
        return byteArrayOf(tag.toByte(), bytes.size.toByte()) + bytes
    }
}

/** An IA5String holding "a.b": what an explicitly tagged string alternative would contain. */
private const val EXPLICIT_STRING = "1603612e62"

private val alternatives = listOf(
    Alternative("otherName", 0, true, "06032a0304a0030c0178"),
    Alternative("rfc822Name", 1, false, "6140622e63", EXPLICIT_STRING),
    Alternative("dNSName", 2, false, "612e62", EXPLICIT_STRING),
    Alternative("x400Address", 3, true, "3000"),
    Alternative("directoryName", 4, true, "300c310a300806035504030c0178"),
    Alternative("ediPartyName", 5, true, "a1030c0178"),
    Alternative("uniformResourceIdentifier", 6, false, "68747470733a2f2f612e62", EXPLICIT_STRING),
    Alternative("iPAddress", 7, false, "7f000001", "04047f000001"),
    Alternative("registeredID", 8, false, "2a0304", "06032a0304"),
)

/** Fails unless [der] is a well-formed element that no `GeneralName` alternative matches. */
private fun shouldBeRejectedForItsTag(der: ByteArray) {
    Asn1Element.parse(der).derEncoded shouldBe der
    // the message tells a tag mismatch from malformed content, which throws a SerializationException too
    shouldThrow<SerializationException> { GeneralName.fromAsn1(der) }.message shouldContain "No CHOICE alternative"
}

val GeneralNameTagTest by matrixSuite {
    data("alternative", alternatives, nameFn = { it.name }) - { alternative ->
        "decodes with its own tag and re-encodes byte for byte" {
            val der = alternative.encode()
            val decoded = GeneralName.fromAsn1(der)
            decoded.asn1TagValue shouldBe alternative.number.toULong()
            decoded.asn1.toDer() shouldBe der
        }
        "is rejected with the other constructed bit" {
            shouldBeRejectedForItsTag(
                alternative.encode(constructed = !alternative.constructed, content = alternative.flippedContent)
            )
        }
        data(
            "is rejected in another tag class",
            listOf("APPLICATION" to 0x40, "PRIVATE" to 0xc0),
            nameFn = { it.first },
        ) test { (_, tagClass) ->
            shouldBeRejectedForItsTag(alternative.encode(tagClass = tagClass))
        }
    }

    "an INTEGER is not a dNSName, although both have tag number 2" {
        shouldBeRejectedForItsTag("020101".hexToByteArray())
    }
    "the unassigned context-specific tag 9 is rejected" {
        shouldBeRejectedForItsTag("8903612e62".hexToByteArray())
    }
}
