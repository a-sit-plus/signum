package at.asitplus.signum.indispensable

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.symmetric.BlockCipher
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm.Companion.AES_128
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm.Companion.AES_192
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm.Companion.AES_256
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

private val ecdsaPresets = setOf(EcdsaAlgorithm.withSHA256, EcdsaAlgorithm.withSHA384, EcdsaAlgorithm.withSHA512)
private val rsaPresets = setOf(
    RsaAlgorithm.withSHA256andPKCS1Padding, RsaAlgorithm.withSHA384andPKCS1Padding, RsaAlgorithm.withSHA512andPKCS1Padding,
    RsaAlgorithm.withSHA256andPSSPadding, RsaAlgorithm.withSHA384andPSSPadding, RsaAlgorithm.withSHA512andPSSPadding,
)

private val curveTable = listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)

@OptIn(HazardousMaterials::class)
private fun aesAlgorithms(aes: SymmetricEncryptionAlgorithm.Companion.AESDefinition) = listOf(
    aes.GCM, aes.ECB, aes.ECB_NOPADDING, aes.CBC.PLAIN,
    aes.CBC.HMAC.SHA_256, aes.CBC.HMAC.SHA_384, aes.CBC.HMAC.SHA_512, aes.CBC.HMAC.SHA_1,
    aes.WRAP.RFC3394,
)

/** The reviewed source of truth: the built-in symmetric algorithms, in declaration order. */
private val symmetricTable: List<SymmetricEncryptionAlgorithm<*, *>> =
    listOf(SymmetricEncryptionAlgorithm.ChaCha20Poly1305) +
        aesAlgorithms(AES_128) + aesAlgorithms(AES_192) + aesAlgorithms(AES_256)

val BuiltInEntriesTest by matrixSuite {
    "signature algorithms" {
        SignatureAlgorithm.entries shouldBe ecdsaPresets + rsaPresets
        EcdsaAlgorithm.entries shouldBe ecdsaPresets
        RsaAlgorithm.entries shouldBe rsaPresets
    }

    "digests are exactly the well-known digests" {
        Digest.entries shouldBe WellKnownDigest.entries
    }

    "curves" - {
        "entries are exactly the built-ins" {
            ECCurve.entries shouldBe curveTable.toSet()
        }
        data(curveTable, nameFn = { it.name }) test { curve ->
            (ECCurve.withOid(curve.oid) === curve) shouldBe true
            (ECCurve.valueOf(curve.name) === curve) shouldBe true
        }
        "unknown OID and name throw" {
            shouldThrow<IllegalArgumentException> { ECCurve.withOid(ObjectIdentifier("1.3.6.1.4.1.55555.99")) }
            shouldThrow<IllegalArgumentException> { ECCurve.valueOf("no such curve") }
        }
    }

    "symmetric encryption algorithms" - {
        "entries are exactly the table, in order" {
            SymmetricEncryptionAlgorithm.entries.toList() shouldBe symmetricTable
        }
        data(listOf(AES_128, AES_192, AES_256), nameFn = { "AES-${it.keySize.bits}" }) test { aes ->
            @OptIn(HazardousMaterials::class)
            run {
                aes.entries shouldBe aesAlgorithms(aes).toSet()
                aes.WRAP.entries shouldBe setOf(aes.WRAP.RFC3394)
                aes.CBC.entries shouldBe setOf(
                    aes.CBC.PLAIN, aes.CBC.HMAC.SHA_256, aes.CBC.HMAC.SHA_384, aes.CBC.HMAC.SHA_512, aes.CBC.HMAC.SHA_1,
                )
                aes.CBC.HMAC.entries shouldBe setOf(
                    aes.CBC.HMAC.SHA_256, aes.CBC.HMAC.SHA_384, aes.CBC.HMAC.SHA_512, aes.CBC.HMAC.SHA_1,
                )
            }
        }
        "AES view" {
            SymmetricEncryptionAlgorithm.AES.entries shouldBe
                (aesAlgorithms(AES_128) + aesAlgorithms(AES_192) + aesAlgorithms(AES_256)).toSet()
        }
    }

    "modes of operation" {
        BlockCipher.ModeOfOperation.entries shouldBe setOf(
            BlockCipher.ModeOfOperation.GCM, BlockCipher.ModeOfOperation.CBC, BlockCipher.ModeOfOperation.ECB,
        )
    }
}
