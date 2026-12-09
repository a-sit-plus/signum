package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerializationException

private fun coseKey(hex: String) =
    coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), hex.replace(" ", "").hexBytes())

private fun CoseKey.cbor() = CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), this))

/**
 * Pins how _Indispensable Cosef_ treats values it does not know, mirroring _Indispensable Josef_'s
 * `JoseUnknownValuesTest`. Several of these are known limitations, shared with josef: a test that starts failing here
 * means the behaviour changed, and the manual (`indispensable-cosef.md`, "Unknown Values") must change with it.
 */
val CoseUnknownValuesTest by matrixSuite {

    "an unknown kty" - {
        // {1: 1 (OKP), -1: 6 (Ed25519), -2: h'010203'}
        val key = coseKey("a3 01 01 20 06 21 43 010203")

        "decodes to a null type" { key.type.shouldBeNull() }
        "is not written back" { key.cbor()[1L].shouldBeNull() }
    }

    "an unknown crv is not written back" {
        // {1: 2 (EC2), -1: 99, -2: h'010203', -3: h'010203'}
        coseKey("a4 01 02 20 1863 21 43 010203 22 43 010203").cbor()[-1L].shouldBeNull()
    }

    "an unknown COSE_Key label is dropped" {
        // {1: 3 (RSA), -1: h'010203', -2: h'010001', 99: true}
        coseKey("a4 01 03 20 43 010203 21 43 010001 1863 f5").cbor()[99L].shouldBeNull()
    }

    "a private key parameter is dropped" {
        // {1: 2 (EC2), -1: 1, -2: h'010203', -3: h'010203', -4: h'09'}
        coseKey("a5 01 02 20 01 21 43 010203 22 43 010203 23 41 09").cbor()[-4L].shouldBeNull()
    }

    "an unknown COSE_Key alg keeps its identifier" {
        // {1: 2 (EC2), 3: -47 (ES256K)}
        coseKey("a2 01 02 03 38 2e").algorithm shouldBe CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(-47))
    }

    "duplicate key_ops merge silently" {
        // {1: 4 (Symmetric), 4: [1, 1], -1: h'010203'}
        coseKey("a3 01 04 04 82 01 01 20 43 010203").operations shouldBe setOf(CoseKeyOperation.SIGN)
    }

    "an unknown header alg fails decoding" {
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(TestCoseHeader.serializer(), "a101382e".hexBytes())
        }
    }

    "a key set" - {
        "keeps a key with an unknown kty, with a null type" {
            // [{1: 1 (OKP), -1: 6 (Ed25519), -2: h'010203'}, {1: 4 (Symmetric), -1: h'010203'}]
            val set = coseCompliantSerializer.decodeFromByteArray(
                CoseKeySet.serializer(),
                "82 a3 01 01 20 06 21 43 010203 a2 01 04 20 43 010203".replace(" ", "").hexBytes(),
            )
            set.keys shouldHaveSize 2
            set.keys.map { it.type } shouldBe listOf(null, CoseKeyType.SYMMETRIC)
        }

        "fails as a whole on one malformed key" {
            // [{1: 2 (EC2), -2: 42}, {1: 4 (Symmetric), -1: h'010203'}]
            shouldThrow<SerializationException> {
                coseCompliantSerializer.decodeFromByteArray(
                    CoseKeySet.serializer(),
                    "82 a2 01 02 21 18 2a a2 01 04 20 43 010203".replace(" ", "").hexBytes(),
                )
            }
        }
    }
}
