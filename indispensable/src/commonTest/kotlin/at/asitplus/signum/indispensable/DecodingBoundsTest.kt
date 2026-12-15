package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.crypto.EcdsaSigValue
import at.asitplus.awesn1.crypto.Sec1EcPrivateKeyInfo
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.int

private fun BigInteger.unsigned() = toByteArray()

/**
 * Attacker-sized numbers are rejected before bignum arithmetic: EC coordinates, ECDSA scalars, EC private scalars,
 * and RSA private components. Serial numbers: see TbsCertificateEncodingTest.
 */
val DecodingBoundsTest by matrixSuite {

    "EC coordinates" - {
        BuiltInECCurve.entries.asData(nameFn = { it.name }) - { curve ->
            val g = curve.generator
            val n = curve.coordinateLength.bytes.toInt()

            "leading zero padding up to twice the coordinate length decodes to the same point" - {
                listOf(1, n).asData(nameFn = { "$it zero bytes" }) test { padding ->
                    val padded = ByteArray(padding) + g.xBytes
                    EcdsaPublicKey.fromUncompressed(curve, padded, g.yBytes).publicPoint shouldBe g
                    EcdsaPublicKey.fromCompressed(curve, padded, g.yCompressed).publicPoint shouldBe g
                }
            }

            "coordinates longer than twice the coordinate length are rejected" {
                val tooLong = ByteArray(n + 1) + g.xBytes
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromUncompressed(curve, tooLong, g.yBytes) }
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromCompressed(curve, tooLong, g.yCompressed) }
            }

            "a significant byte beyond the coordinate length is rejected" {
                val tooLong = byteArrayOf(1) + g.xBytes
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromUncompressed(curve, tooLong, g.yBytes) }
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromCompressed(curve, tooLong, g.yCompressed) }
            }

            "x + p is not accepted as an alias of x" {
                val aliased = (g.x.residue + curve.modulus).unsigned()
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromUncompressed(curve, aliased, g.yBytes) }
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromCompressed(curve, aliased, g.yCompressed) }
            }

            "the field modulus itself is rejected as a coordinate" {
                shouldThrow<IllegalArgumentException> {
                    EcdsaPublicKey.fromUncompressed(curve, curve.modulus.unsigned(), g.yBytes)
                }
            }

            property(
                "oversized random coordinates are rejected",
                Arb.byteArray(Arb.int(2 * n + 1, 64 * 1024), Arb.byte()),
                iterations = 32,
            ) test { oversized ->
                shouldThrow<IllegalArgumentException> { EcdsaPublicKey.fromUncompressed(curve, oversized, g.yBytes) }
            }
        }
    }

    "ECDSA scalars" - {
        val limit = EcdsaSignature.MAX_SCALAR_BYTES

        "P1363 signatures up to twice the scalar limit decode" {
            EcdsaSignature.fromP1363Bytes(ByteArray(2 * limit) { 1 }).r.toByteArray().size shouldBe limit
        }

        "P1363 signatures beyond twice the scalar limit are rejected" {
            shouldThrow<IllegalArgumentException> { EcdsaSignature.fromP1363Bytes(ByteArray(2 * limit + 2) { 1 }) }
        }

        "DER signatures with an oversized scalar are rejected" {
            val huge = Asn1Integer.fromUnsignedByteArray(ByteArray(limit + 1) { 1 })
            val der = Signum.Der.encodeToByteArray(EcdsaSigValue.serializer(), EcdsaSigValue(huge, Asn1Integer(1)))
            shouldThrow<Throwable> { EcdsaSignature.fromRawSignatureValue(der) }
        }
    }

    "EC private scalars" - {
        BuiltInECCurve.entries.asData(nameFn = { it.name }) - { curve ->
            "zero is rejected" {
                shouldThrow<IllegalArgumentException> { EcdsaPrivateKey.WithPublicKey(BigInteger.ZERO, curve) }
            }
            "the group order is rejected rather than reduced" {
                shouldThrow<IllegalArgumentException> { EcdsaPrivateKey.WithPublicKey(curve.order, curve) }
            }
            "order + 1 is not accepted as an alias of 1" {
                shouldThrow<IllegalArgumentException> {
                    EcdsaPrivateKey.WithPublicKey(curve.order + BigInteger.ONE, curve)
                }
            }
            "a SEC1 scalar longer than the curve's order is rejected" {
                val sec1 = Sec1EcPrivateKeyInfo(
                    privateKey = byteArrayOf(1) + ByteArray(curve.scalarLength.bytes.toInt()),
                    parameters = curve.oid, publicKey = null,
                )
                shouldThrow<Throwable> { EcdsaPrivateKey.fromAsn1.SEC1(sec1) }
            }
        }
    }

    "RSA private components" - {
        fun key(privateKey: BigInteger = RsaTestKey.d, otherPrimeInfos: List<RsaPrivateKey.PrimeInfo>? = null) =
            RsaTestKey.privateKey(privateKey, otherPrimeInfos)

        "a consistent two-prime key is accepted" {
            key().publicKey shouldBe RsaTestKey.publicKey
        }

        "a private exponent of at least n is rejected" {
            shouldThrow<IllegalArgumentException> { key(privateKey = RsaTestKey.d + RsaTestKey.n) }
        }

        "an additional prime longer than n is rejected before arithmetic" {
            val huge = BigInteger.fromByteArray(ByteArray(8 * 1024) { -1 }, Sign.POSITIVE)
            shouldThrow<IllegalArgumentException> {
                key(otherPrimeInfos = listOf(RsaPrivateKey.PrimeInfo(huge, BigInteger.ONE, BigInteger.ONE)))
            }
        }
    }
}
