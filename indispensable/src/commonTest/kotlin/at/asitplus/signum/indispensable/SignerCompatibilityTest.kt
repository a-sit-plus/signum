package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** A signer that only reports its algorithm and key; [Signer.isCompatibleWith] never signs. */
private class StubSigner(override val signatureAlgorithm: SignatureAlgorithm, override val publicKey: PublicKey) : Signer {
    override suspend fun sign(data: SignatureInput): SignatureResult<*> = error("not used")
}

/** An RSA public key of [size] (only these sizes are supported). */
private fun rsaKeyOf(size: RsaPublicKey.Size) = RsaPublicKey(
    Asn1Integer.fromUnsignedByteArray(ByteArray((size.number / 8u).toInt()) { 0x01 }.apply { this[0] = 0x80.toByte() }),
    Asn1Integer(65537),
)

private val RsaAlgorithm.minimumBits get() = minimumKeySize.toUInt() * 8u

/** The smallest supported key size meeting the algorithm's minimum. */
private val RsaAlgorithm.smallestAdmittedSize get() = RsaPublicKey.Size.entries.first { it.number >= minimumBits }

/** The largest supported key size below the algorithm's minimum, if any. */
private val RsaAlgorithm.largestTooSmallSize get() = RsaPublicKey.Size.entries.lastOrNull { it.number < minimumBits }

private val curves = listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)

private val rsaAlgorithms = listOf(RsaAlgorithm.Padding.PKCS1, RsaAlgorithm.Padding.PSS).flatMap { padding ->
    listOf(Digest.SHA256, Digest.SHA384, Digest.SHA512).map { RsaAlgorithm(padding, it) }
}

val SignerCompatibilityTest by matrixSuite {

    "ECDSA" - {
        data(curves, nameFn = { it.name }) - { curve ->
            val key = curve.generator.asPublicKey()
            val other = curves.first { it !== curve }
            val bound = EcdsaAlgorithm(Digest.SHA256, curve)

            "a curveless signer is compatible with a curveless algorithm" {
                StubSigner(EcdsaAlgorithm.withSHA256, key).isCompatibleWith(EcdsaAlgorithm.withSHA256) shouldBe true
            }
            "a curveless signer is compatible with an algorithm bound to its key's curve" {
                StubSigner(EcdsaAlgorithm.withSHA256, key).isCompatibleWith(bound) shouldBe true
            }
            "a curve-bound signer is compatible with a curveless algorithm" {
                StubSigner(bound, key).isCompatibleWith(EcdsaAlgorithm.withSHA256) shouldBe true
            }
            "a signer is incompatible with an algorithm bound to another curve" {
                StubSigner(EcdsaAlgorithm.withSHA256, key)
                    .isCompatibleWith(EcdsaAlgorithm(Digest.SHA256, other)) shouldBe false
            }
            "a signer whose algorithm requires another curve than its key's is incompatible" {
                StubSigner(EcdsaAlgorithm(Digest.SHA256, other), key)
                    .isCompatibleWith(EcdsaAlgorithm.withSHA256) shouldBe false
            }
            "a signer is incompatible with another digest" {
                StubSigner(EcdsaAlgorithm.withSHA256, key).isCompatibleWith(EcdsaAlgorithm.withSHA384) shouldBe false
            }
            "a signer is incompatible with RSA" {
                StubSigner(EcdsaAlgorithm.withSHA256, key)
                    .isCompatibleWith(RsaAlgorithm(RsaAlgorithm.Padding.PKCS1, Digest.SHA256)) shouldBe false
            }
        }
        "a signer with an RSA key is incompatible" {
            StubSigner(EcdsaAlgorithm.withSHA256, rsaKeyOf(RsaPublicKey.Size.RSA_2048))
                .isCompatibleWith(EcdsaAlgorithm.withSHA256) shouldBe false
        }
    }

    "RSA" - {
        // Only algorithms whose minimum exceeds some supported key size have a too-small key to test with.
        data(
            "below the minimum key size",
            rsaAlgorithms.filter { it.largestTooSmallSize != null },
            nameFn = { "${it.parameters.type} ${it.digest}" },
        ) test { algorithm ->
            StubSigner(algorithm, rsaKeyOf(algorithm.largestTooSmallSize!!)).isCompatibleWith(algorithm) shouldBe false
        }
        data(rsaAlgorithms, nameFn = { "${it.parameters.type} ${it.digest}" }) - { algorithm ->
            "the smallest supported key size meeting the minimum is compatible" {
                StubSigner(algorithm, rsaKeyOf(algorithm.smallestAdmittedSize)).isCompatibleWith(algorithm) shouldBe true
            }
            "a signer with another padding is incompatible" {
                val otherPadding = RsaAlgorithm.Padding.entries.first { it != algorithm.parameters.type }
                StubSigner(RsaAlgorithm(otherPadding, algorithm.digest), rsaKeyOf(RsaPublicKey.Size.RSA_4096))
                    .isCompatibleWith(algorithm) shouldBe false
            }
            "a signer with an EC key is incompatible" {
                StubSigner(algorithm, ECCurve.SECP_256_R_1.generator.asPublicKey()).isCompatibleWith(algorithm) shouldBe false
            }
        }
    }
}
