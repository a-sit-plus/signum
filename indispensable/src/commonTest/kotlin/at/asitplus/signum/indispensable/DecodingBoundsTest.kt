package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.crypto.EcdsaSigValue
import at.asitplus.awesn1.crypto.Sec1EcPrivateKeyInfo
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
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
private fun hex(s: String) = BigInteger.parseString(s, 16)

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
        val n = hex("b81d46ca2d4273639cec85705434624629df2d012671963b662ff9de28ffae8961abc56f1d51e4c69c3942351684e312020e69e7f71020a57beb3bd06b3a4267")
        val d = hex("23f08b160239bb7e916e5629f435f98d0ab566fa977f8abcf3989fe4ef09e20ed87ce738a0162cd238b968c193e2ec235069819f4554c9188b84c672ce52a2b9")
        val p = hex("dd346bdfba7a9465e1c00f9fa890b359ee2b5c8fed6f2b63dc565cf1c51bad5d")
        val q = hex("d51347eb7d8507e3e8c42103ad4c6a06b5add2842485b6ef86b39689ddfb2e93")
        val dp = hex("6f110520feb6d1901e3b9b1ca53c9271131efe88ddc4b5da9c2558e1a4007399")
        val dq = hex("c3ba0f61a18e96fde32e6e893b22ab6e786b30aad405c45268b10542a5977b63")
        val qi = hex("191c41348a0308bfd1f55a1e5c1e8d4ea1b8999da4f8a56e276184094d08e32d")
        val publicKey = RsaPublicKey(n, BigInteger(65537))
        fun key(privateKey: BigInteger = d, otherPrimeInfos: List<RsaPrivateKey.PrimeInfo>? = null) =
            RsaPrivateKey(publicKey, privateKey, p, q, dp, dq, qi, otherPrimeInfos)

        "a consistent two-prime key is accepted" {
            key().publicKey shouldBe publicKey
        }

        "a private exponent of at least n is rejected" {
            shouldThrow<IllegalArgumentException> { key(privateKey = d + n) }
        }

        "an additional prime longer than n is rejected before arithmetic" {
            val huge = BigInteger.fromByteArray(ByteArray(8 * 1024) { -1 }, Sign.POSITIVE)
            shouldThrow<IllegalArgumentException> {
                key(otherPrimeInfos = listOf(RsaPrivateKey.PrimeInfo(huge, BigInteger.ONE, BigInteger.ONE)))
            }
        }
    }
}
