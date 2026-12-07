package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer

private class CoseRow(
    val constant: CoseAlgorithm,
    val name: String,
    val coseValue: Int,
    /** a [SignatureAlgorithm], [MessageAuthenticationCode], [SymmetricEncryptionAlgorithm] or [Digest]; null for HPKE */
    val algorithm: Any? = null,
    /** HPKE rows only: kem_id, kdf_id, aead_id */
    val hpkeIds: Triple<Int, Int, Int>? = null,
)

/** The reviewed source of truth: one row per declared constant. */
private val coseTable = listOf(
    CoseRow(CoseAlgorithm.Signature.ES256, "ES256", -7, EcdsaAlgorithm(Digest.SHA256)),
    CoseRow(CoseAlgorithm.Signature.ESP256, "ESP256", -9, EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1)),
    CoseRow(CoseAlgorithm.Signature.ES384, "ES384", -35, EcdsaAlgorithm(Digest.SHA384)),
    CoseRow(CoseAlgorithm.Signature.ESP384, "ESP384", -51, EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)),
    CoseRow(CoseAlgorithm.Signature.ES512, "ES512", -36, EcdsaAlgorithm(Digest.SHA512)),
    CoseRow(CoseAlgorithm.Signature.ESP512, "ESP512", -52, EcdsaAlgorithm(Digest.SHA512, ECCurve.SECP_521_R_1)),
    CoseRow(CoseAlgorithm.Signature.PS256, "PS256", -37, RsaAlgorithm.withSHA256andPSSPadding),
    CoseRow(CoseAlgorithm.Signature.PS384, "PS384", -38, RsaAlgorithm.withSHA384andPSSPadding),
    CoseRow(CoseAlgorithm.Signature.PS512, "PS512", -39, RsaAlgorithm.withSHA512andPSSPadding),
    CoseRow(CoseAlgorithm.Signature.RS256, "RS256", -257, RsaAlgorithm.withSHA256andPKCS1Padding),
    CoseRow(CoseAlgorithm.Signature.RS384, "RS384", -258, RsaAlgorithm.withSHA384andPKCS1Padding),
    CoseRow(CoseAlgorithm.Signature.RS512, "RS512", -259, RsaAlgorithm.withSHA512andPKCS1Padding),
    CoseRow(CoseAlgorithm.Signature.RS1, "RS1", -65535, RsaAlgorithm(RsaAlgorithm.Parameters.Pkcs1Padded(Digest.SHA1))),
    CoseRow(CoseAlgorithm.MAC.HS256_64, "HS256_64", 4, HMAC.SHA256.truncatedTo(64.bit)),
    CoseRow(CoseAlgorithm.MAC.HS256, "HS256", 5, HMAC.SHA256),
    CoseRow(CoseAlgorithm.MAC.HS384, "HS384", 6, HMAC.SHA384),
    CoseRow(CoseAlgorithm.MAC.HS512, "HS512", 7, HMAC.SHA512),
    CoseRow(CoseAlgorithm.MAC.UNOFFICIAL_HS1, "UNOFFICIAL_HS1", -2341169, HMAC.SHA1),
    CoseRow(CoseAlgorithm.SymmetricEncryption.A128GCM, "A128GCM", 1, SymmetricEncryptionAlgorithm.AES_128.GCM),
    CoseRow(CoseAlgorithm.SymmetricEncryption.A192GCM, "A192GCM", 2, SymmetricEncryptionAlgorithm.AES_192.GCM),
    CoseRow(CoseAlgorithm.SymmetricEncryption.A256GCM, "A256GCM", 3, SymmetricEncryptionAlgorithm.AES_256.GCM),
    CoseRow(CoseAlgorithm.SymmetricEncryption.ChaCha20Poly1305, "ChaCha20Poly1305", 24, SymmetricEncryptionAlgorithm.ChaCha20Poly1305),
    CoseRow(CoseAlgorithm.Hash.SHA1, "SHA1", -14, Digest.SHA1),
    CoseRow(CoseAlgorithm.Hash.SHA256, "SHA256", -16, Digest.SHA256),
    CoseRow(CoseAlgorithm.Hash.SHA384, "SHA384", -43, Digest.SHA384),
    CoseRow(CoseAlgorithm.Hash.SHA512, "SHA512", -44, Digest.SHA512),
    CoseRow(CoseAlgorithm.HPKE_0, "HPKE_0", 35, hpkeIds = Triple(0x10, 0x1, 0x1)),
    CoseRow(CoseAlgorithm.HPKE_1, "HPKE_1", 37, hpkeIds = Triple(0x11, 0x2, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_2, "HPKE_2", 39, hpkeIds = Triple(0x12, 0x3, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_3, "HPKE_3", 41, hpkeIds = Triple(0x20, 0x1, 0x1)),
    CoseRow(CoseAlgorithm.HPKE_4, "HPKE_4", 42, hpkeIds = Triple(0x20, 0x1, 0x3)),
    CoseRow(CoseAlgorithm.HPKE_5, "HPKE_5", 43, hpkeIds = Triple(0x21, 0x3, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_6, "HPKE_6", 44, hpkeIds = Triple(0x21, 0x3, 0x3)),
    CoseRow(CoseAlgorithm.HPKE_7, "HPKE_7", 45, hpkeIds = Triple(0x10, 0x1, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_0_KE, "HPKE_0_KE", 46, hpkeIds = Triple(0x10, 0x1, 0x1)),
    CoseRow(CoseAlgorithm.HPKE_1_KE, "HPKE_1_KE", 47, hpkeIds = Triple(0x11, 0x2, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_2_KE, "HPKE_2_KE", 48, hpkeIds = Triple(0x12, 0x3, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_3_KE, "HPKE_3_KE", 49, hpkeIds = Triple(0x20, 0x1, 0x1)),
    CoseRow(CoseAlgorithm.HPKE_4_KE, "HPKE_4_KE", 50, hpkeIds = Triple(0x20, 0x1, 0x3)),
    CoseRow(CoseAlgorithm.HPKE_5_KE, "HPKE_5_KE", 51, hpkeIds = Triple(0x21, 0x3, 0x2)),
    CoseRow(CoseAlgorithm.HPKE_6_KE, "HPKE_6_KE", 52, hpkeIds = Triple(0x21, 0x3, 0x3)),
    CoseRow(CoseAlgorithm.HPKE_7_KE, "HPKE_7_KE", 53, hpkeIds = Triple(0x10, 0x1, 0x2)),
)

private val CoseAlgorithm.hpkeIds: Triple<Int, Int, Int>?
    get() = when (this) {
        is CoseAlgorithm.HPKE -> Triple(kem_id, kdf_id, aead_id)
        is CoseAlgorithm.HPKE_KE -> Triple(kem_id, kdf_id, aead_id)
        else -> null
    }

private val CoseAlgorithm.indispensableAlgorithm: Any?
    get() = when (this) {
        is CoseAlgorithm.Signature -> algorithm
        is CoseAlgorithm.MAC -> algorithm
        is CoseAlgorithm.SymmetricEncryption -> algorithm
        is CoseAlgorithm.Hash -> digest
        else -> null
    }

val CoseAlgorithmConversionsTest by matrixSuite {
    "entries are exactly the table" {
        val all = coseTable.map { it.constant }
        CoseAlgorithm.entries shouldBe all.toSet()
        CoseAlgorithm.Symmetric.entries shouldBe all.filterIsInstance<CoseAlgorithm.Symmetric>().toSet()
        CoseAlgorithm.DataIntegrity.entries shouldBe all.filterIsInstance<CoseAlgorithm.DataIntegrity>().toSet()
        CoseAlgorithm.Signature.entries shouldBe all.filterIsInstance<CoseAlgorithm.Signature>().toSet()
        CoseAlgorithm.MAC.entries shouldBe all.filterIsInstance<CoseAlgorithm.MAC>().toSet()
        CoseAlgorithm.SymmetricEncryption.entries shouldBe all.filterIsInstance<CoseAlgorithm.SymmetricEncryption>().toSet()
        CoseAlgorithm.Hash.entries shouldBe all.filterIsInstance<CoseAlgorithm.Hash>().toSet()
        CoseAlgorithm.HPKE.entries shouldBe all.filterIsInstance<CoseAlgorithm.HPKE>().toSet()
        CoseAlgorithm.HPKE_KE.entries shouldBe all.filterIsInstance<CoseAlgorithm.HPKE_KE>().toSet()
    }

    data(coseTable, nameFn = { it.name }) test { row ->
        val constant = row.constant
        constant.identifier shouldBe CoseIdentifier.Numeric(row.coseValue)

        val cbor = coseCompliantSerializer.encodeToByteArray(CoseAlgorithmSerializer, constant)
        cbor.contentEquals(coseCompliantSerializer.encodeToByteArray(Int.serializer(), row.coseValue)) shouldBe true
        coseCompliantSerializer.decodeFromByteArray(CoseAlgorithmSerializer, cbor) shouldBe constant

        constant.indispensableAlgorithm shouldBe row.algorithm
        constant.hpkeIds shouldBe row.hpkeIds

        when (constant) {
            is CoseAlgorithm.Signature -> (row.algorithm as SignatureAlgorithm).toCoseAlgorithm() shouldBe constant
            is CoseAlgorithm.MAC -> (row.algorithm as MessageAuthenticationCode).toCoseAlgorithm() shouldBe constant
            is CoseAlgorithm.SymmetricEncryption ->
                (row.algorithm as SymmetricEncryptionAlgorithm<*, *>).toCoseAlgorithm() shouldBe constant
            is CoseAlgorithm.Hash -> {
                (row.algorithm as Digest).toCoseAlgorithm() shouldBe constant
                coseCompliantSerializer.decodeFromByteArray(CoseHashAlgorithmSerializer, cbor) shouldBe constant
            }
            else -> {}
        }
    }

    "HPKE algorithms are serializable with the algorithm serializer, like the other algorithm objects" - {
        "the HPKE family" { (CoseAlgorithm.HPKE.serializer() as Any) shouldBe CoseAlgorithmSerializer }
        "an HPKE object" { (CoseAlgorithm.HPKE_3.serializer() as Any) shouldBe CoseAlgorithmSerializer }
        "the HPKE_KE family" { (CoseAlgorithm.HPKE_KE.serializer() as Any) shouldBe CoseAlgorithmSerializer }
        "an HPKE_KE object" { (CoseAlgorithm.HPKE_3_KE.serializer() as Any) shouldBe CoseAlgorithmSerializer }
    }

    "the hash serializer rejects non-hash algorithms" {
        val es256 = coseCompliantSerializer.encodeToByteArray(Int.serializer(), -7)
        shouldThrow<SerializationException> {
            coseCompliantSerializer.decodeFromByteArray(CoseHashAlgorithmSerializer, es256)
        }
    }
}
