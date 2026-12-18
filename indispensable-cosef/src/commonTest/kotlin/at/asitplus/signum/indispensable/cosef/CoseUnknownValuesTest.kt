package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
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
        // {1: 5 (HSS-LMS), -1: h'010203'}
        val key = coseKey("a2 01 05 20 43 010203")

        "decodes to an UNKNOWN type keeping its value" { key.type shouldBe CoseKeyType.UNKNOWN(5) }
        "drops the key type parameters" { key.keyParams.shouldBeNull() }
        "is written back" { key.cbor()[1L].shouldNotBeNull().long() shouldBe 5L }
        "differs from an UNKNOWN type with another value" {
            key.type shouldNotBe CoseKeyType.UNKNOWN(6)
        }
    }

    // so that code matching an UNKNOWN value keeps working once the value gets a constant
    "an UNKNOWN value equals the constant with the same wire value" - {
        data(
            "constant",
            listOf(
                CoseKeyType.UNKNOWN(2) to CoseKeyType.EC2,
                CoseEllipticCurve.UNKNOWN(1) to CoseEllipticCurve.P256,
                CoseKeyOperation.UNKNOWN(CoseIdentifier.Numeric(1)) to CoseKeyOperation.SIGN,
            ),
            nameFn = { (_, constant) -> "${constant::class.simpleName} $constant" },
        ) test { (unknown, constant) ->
            unknown shouldBe constant
            constant shouldBe unknown
            unknown.hashCode() shouldBe constant.hashCode()
        }
        "and an UNKNOWN curve maps to the constant's curve" {
            CoseEllipticCurve.UNKNOWN(1).toEcCurve() shouldBe ECCurve.SECP_256_R_1
        }
    }

    "an unknown crv" - {
        // {1: 2 (EC2), -1: 99, -2: h'010203', -3: h'010203'}
        val key = coseKey("a4 01 02 20 1863 21 43 010203 22 43 010203")
        val curve = key.keyParams.shouldBeInstanceOf<CoseKeyParams.EcKeyParams<*>>().curve

        "decodes to an UNKNOWN curve keeping its value" { curve shouldBe CoseEllipticCurve.UNKNOWN(99) }
        "is written back" { key.cbor()[-1L].shouldNotBeNull().long() shouldBe 99L }
        "has no ECCurve" {
            shouldThrow<UnsupportedCryptoException> { curve.shouldNotBeNull().toEcCurve() }
        }
        "yields no public key" {
            shouldThrow<UnsupportedCryptoException> { key.toPublicKey() }
        }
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
        "keeps a key with an unknown kty, with an UNKNOWN type" {
            // [{1: 5 (HSS-LMS), -1: h'010203'}, {1: 4 (Symmetric), -1: h'010203'}]
            val set = coseCompliantSerializer.decodeFromByteArray(
                CoseKeySet.serializer(),
                "82 a2 01 05 20 43 010203 a2 01 04 20 43 010203".replace(" ", "").hexBytes(),
            )
            set.keys shouldHaveSize 2
            set.keys.map { it.type } shouldBe listOf(CoseKeyType.UNKNOWN(5), CoseKeyType.SYMMETRIC)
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
