package at.asitplus.signum.indispensable.io

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.int
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString

/** [decodeBase64UrlStrict] accepts the canonical unpadded base64url encoding of a byte string and nothing else. */
val Base64UrlStrictDecodingTest by matrixSuite {
    property("The canonical encoding decodes to its bytes", Arb.byteArray(Arb.int(0..64), Arb.byte()), iterations = 500) test { bytes ->
        bytes.encodeToString(Base64UrlStrict).decodeBase64UrlStrict() shouldBe bytes
    }

    class Spelling(val name: String, val encoded: String)
    "Every other spelling is rejected" - {
        listOf(
            Spelling("the standard alphabet's '+'", "-_+A"),
            Spelling("the standard alphabet's '/'", "-_/A"),
            Spelling("padding", "AAA="),
            Spelling("full padding", "AA=="),
            Spelling("a space", "AA AA"),
            Spelling("a line break", "AAAA\nAAAA"),
            Spelling("a non-ASCII letter", "AAAä"),
            Spelling("nonzero trailing bits after one byte", "AB"),
            Spelling("nonzero trailing bits after two bytes", "AAB"),
            Spelling("an impossible length", "AAAAA"),
        ).asData(nameFn = { it.name }) test { case ->
            shouldThrow<IllegalArgumentException> { case.encoded.decodeBase64UrlStrict() }
        }
    }
}
