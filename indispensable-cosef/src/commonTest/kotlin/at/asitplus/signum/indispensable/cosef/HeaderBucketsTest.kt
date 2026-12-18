@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.encoding.Encoder

private val EMPTY = CborRaw.deserialize("A0".hexBytes())

private fun decode(protected: String, unprotected: String = "A0") =
    CoseHeaderWrapped.fromParts(TestCoseHeader.serializer(), protected.hexBytes(), CborRaw.deserialize(unprotected.hexBytes()))

val HeaderBucketsTest by matrixSuite {
    "Negative numeric labels encode correctly with upstream serialization" {
        val bytes = coseCompliantSerializer.encodeToByteArray(NegativeHeader.serializer(), NegativeHeader("x"))
        bytes.hex() shouldBe "A13A000100006178"
        coseCompliantSerializer.decodeFromByteArray(NegativeHeader.serializer(), bytes) shouldBe NegativeHeader("x")
    }

    "x5chain alternatives do not consume the following field" {
        for (encoded in listOf("A21821420102106178", "A2182182420102420304106178")) {
            val decoded = decode(encoded)
            decoded.header.type shouldBe CoseContentType.MediaType("x")
            decoded.header.certificateChain!!.first().hex() shouldBe "0102"
        }
        for (bad in listOf("A1182101", "A118218101", "A118214201", "A1182182420102", "A1182180")) {
            shouldThrowAny { decode(bad) }
        }
    }

    "Duplicate labels are rejected in a bucket and across buckets, including unknown labels" {
        shouldThrowAny { decode("A2012601390100") }
        shouldThrowAny { decode("A2012601390100".replace("01390100", "0126")) }
        // unknown labels the model does not declare
        shouldThrowAny { decode("A23A0001000001" + "3A0001000002") }
        shouldThrowAny { decode("A1" + "3A0001000001", "A1" + "3A0001000002") }
        shouldThrowAny { decode("A1" + "6170" + "01", "A1" + "6170" + "02") }
        shouldThrowAny { CoseHeaderWrapped(DuplicateHeader(first = 3, second = 4), DuplicateHeader.serializer()) }
        // optional properties that are absent are not present parameters
        val wrapped = CoseHeaderWrapped(TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256), TestCoseHeader.serializer())
        wrapped.protectedLabels shouldBe setOf(CoseIdentifier.Numeric(1))
        wrapped.unprotectedLabels shouldBe emptySet()
    }

    "Labels the model does not declare are reported and kept" {
        val decoded = decode("A2" + "0126" + "3A00010000" + "01", "A2" + "6170" + "02" + "04" + "4101")
        decoded.header.algorithm shouldBe CoseAlgorithm.Signature.ES256
        decoded.header.keyId!!.hex() shouldBe "01"
        decoded.protectedLabels shouldBe setOf(CoseIdentifier.Numeric(1), CoseIdentifier.Numeric(-65537))
        decoded.unprotectedLabels shouldBe setOf(CoseIdentifier.Text("p"), CoseIdentifier.Numeric(4))
        decoded.unprotectedHeader.encoded.hex() shouldBe "A2617002044101"
    }

    "Placement splits one header into buckets" {
        val header = TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256, keyId = byteArrayOf(1), type = CoseContentType.MediaType("x"))
        val wrapped = CoseHeaderWrapped(header, TestCoseHeader.serializer(), setOf(CoseIdentifier.Numeric(4)))
        wrapped.header shouldBe header
        wrapped.unprotectedLabels shouldBe setOf(CoseIdentifier.Numeric(4))
        wrapped.protectedLabels shouldBe setOf(CoseIdentifier.Numeric(1), CoseIdentifier.Numeric(16))
        wrapped.unprotectedHeader.encoded.hex() shouldBe "A1044101"
        CoseHeaderWrapped.fromParts(TestCoseHeader.serializer(), wrapped.plainProtectedHeader, wrapped.unprotectedHeader) shouldBe wrapped
        // a fully unprotected header leaves an empty protected bucket, encoded as h''
        val unprotected = CoseHeaderWrapped(TestCoseHeader(type = CoseContentType.MediaType("x")), TestCoseHeader.serializer(), setOf(CoseIdentifier.Numeric(16)))
        unprotected.plainProtectedHeader.size shouldBe 0
        // labels that are not emitted are not reported
        CoseHeaderWrapped(TestCoseHeader(type = CoseContentType.MediaType("x")), TestCoseHeader.serializer(), setOf(CoseIdentifier.Numeric(4)))
            .unprotectedLabels shouldBe emptySet()
    }

    "Integer and text unions retain following fields and reject malformed alternatives" {
        for (encoded in listOf("A203183C106178", "A2036463626F72106178", "A2028110106178")) {
            decode(encoded).header.type shouldBe CoseContentType.MediaType("x")
        }
        for (bad in listOf("A10381", "A10318", "A1036463", "A102811A", "A1028180")) {
            shouldThrowAny { decode(bad) }
        }
    }

    "Buckets must be untagged maps with integer or text labels" {
        shouldThrowAny { decode("80") }
        shouldThrowAny { decode("A0", "C1A0") }
        shouldThrowAny { decode("A1" + "4101" + "01") }
        shouldThrowAny { decode("A1" + "C101" + "01") }
        shouldThrowAny { CoseHeaderWrapped.fromParts(TestCoseHeader.serializer(), byteArrayOf(), CborRaw.deserialize("80".hexBytes())) }
    }

    "crit is nonempty, protected, unique, and refers to present parameters" {
        shouldThrowAny { decode("A10280") }
        shouldThrowAny { CoseHeaderWrapped(TestCoseHeader(crit = emptyList()), TestCoseHeader.serializer()) }
        // crit referring to a missing parameter
        shouldThrowAny { decode("A102813A00010000") }
        // crit referring to an unknown, but present protected parameter
        decode("A2" + "02813A00010000" + "3A00010000" + "01").header.crit shouldBe listOf(CoseIdentifier.Numeric(-65537))
        // crit referring to an unprotected parameter, crit in the unprotected bucket, duplicates, crit itself
        shouldThrowAny { decode("A102813A00010000", "A13A0001000001") }
        shouldThrowAny { decode("A0", "A1028110") }
        shouldThrowAny { decode("A1028102") }
        shouldThrowAny { decode("A2" + "02821010" + "106178") }
    }

    "IV and Partial IV are mutually exclusive across buckets" {
        shouldThrowAny { decode("A1054101", "A1064101") }
    }

    "Header round trips reject changed authentication parameters and retain decoded nonauthentication values" {
        val header = TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256, keyId = byteArrayOf(1), type = CoseContentType.MediaType("original"))
        for (changed in listOf(
            header.copy(algorithm = CoseAlgorithm.Signature.RS256),
            header.copy(keyId = byteArrayOf(2)),
            header.copy(crit = listOf(CoseIdentifier.Numeric(16))),
        )) {
            val serializer = object : KSerializer<TestCoseHeader> by TestCoseHeader.serializer() {
                override fun serialize(encoder: Encoder, value: TestCoseHeader) = TestCoseHeader.serializer().serialize(encoder, changed)
            }
            shouldThrowAny { CoseHeaderWrapped(header, serializer) }
        }
        val serializer = object : KSerializer<TestCoseHeader> by TestCoseHeader.serializer() {
            override fun serialize(encoder: Encoder, value: TestCoseHeader) = TestCoseHeader.serializer().serialize(encoder, value.copy(type = CoseContentType.MediaType("NORMALIZED")))
        }
        CoseHeaderWrapped(header, serializer).header.type shouldBe CoseContentType.MediaType("NORMALIZED")
        header.type shouldBe CoseContentType.MediaType("original")
    }

    "Equality covers header and placement" {
        val header = TestCoseHeader(algorithm = CoseAlgorithm.Signature.ES256, keyId = byteArrayOf(1))
        CoseHeaderWrapped(header, TestCoseHeader.serializer()) shouldBe CoseHeaderWrapped(header, TestCoseHeader.serializer())
        (CoseHeaderWrapped(header, TestCoseHeader.serializer()) ==
                CoseHeaderWrapped(header, TestCoseHeader.serializer(), setOf(CoseIdentifier.Numeric(4)))) shouldBe false
        EMPTY.type shouldBe CborRaw.Type.MAP
    }
}

@Serializable
private data class NegativeHeader(@CborLabel(-65537) val required: String) : CoseHeader

@Serializable
private data class DuplicateHeader(@CborLabel(1) val first: Int = 1, @CborLabel(1) val second: Int = 2) : CoseHeader
