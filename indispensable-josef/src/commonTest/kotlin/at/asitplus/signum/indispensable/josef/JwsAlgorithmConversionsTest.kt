package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.serialization.json.Json

private class JwsRow(
    val constant: JwsAlgorithm,
    val identifier: String,
    /** a [SignatureAlgorithm] or a [MessageAuthenticationCode] */
    val algorithm: Any,
)

/** The reviewed source of truth: one row per declared constant. */
private val jwsTable = listOf(
    JwsRow(JwsAlgorithm.Signature.ES256, "ES256", EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1)),
    JwsRow(JwsAlgorithm.Signature.ES384, "ES384", EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)),
    JwsRow(JwsAlgorithm.Signature.ES512, "ES512", EcdsaAlgorithm(Digest.SHA512, ECCurve.SECP_521_R_1)),
    JwsRow(JwsAlgorithm.Signature.PS256, "PS256", RsaAlgorithm.withSHA256andPSSPadding),
    JwsRow(JwsAlgorithm.Signature.PS384, "PS384", RsaAlgorithm.withSHA384andPSSPadding),
    JwsRow(JwsAlgorithm.Signature.PS512, "PS512", RsaAlgorithm.withSHA512andPSSPadding),
    JwsRow(JwsAlgorithm.Signature.RS256, "RS256", RsaAlgorithm.withSHA256andPKCS1Padding),
    JwsRow(JwsAlgorithm.Signature.RS384, "RS384", RsaAlgorithm.withSHA384andPKCS1Padding),
    JwsRow(JwsAlgorithm.Signature.RS512, "RS512", RsaAlgorithm.withSHA512andPKCS1Padding),
    JwsRow(JwsAlgorithm.Signature.NON_JWS_SHA1_WITH_RSA, "RS1", RsaAlgorithm(RsaAlgorithm.Parameters.Pkcs1Padded(Digest.SHA1))),
    JwsRow(JwsAlgorithm.MAC.HS256, "HS256", HMAC.SHA256),
    JwsRow(JwsAlgorithm.MAC.HS384, "HS384", HMAC.SHA384),
    JwsRow(JwsAlgorithm.MAC.HS512, "HS512", HMAC.SHA512),
    JwsRow(JwsAlgorithm.MAC.UNOFFICIAL_HS1, "H1", HMAC.SHA1),
)

val JwsAlgorithmConversionsTest by matrixSuite {
    "entries are exactly the table" {
        val all = jwsTable.map { it.constant }
        JwsAlgorithm.entries shouldBe all.toSet()
        JwsAlgorithm.Signature.entries shouldBe all.filterIsInstance<JwsAlgorithm.Signature>().toSet()
        JwsAlgorithm.Signature.EC.entries shouldBe all.filterIsInstance<JwsAlgorithm.Signature.EC>().toSet()
        JwsAlgorithm.Signature.RSA.entries shouldBe all.filterIsInstance<JwsAlgorithm.Signature.RSA>().toSet()
        JwsAlgorithm.MAC.entries shouldBe all.filterIsInstance<JwsAlgorithm.MAC>().toSet()
    }

    data(jwsTable, nameFn = { it.identifier }) test { row ->
        row.constant.identifier shouldBe row.identifier

        val json = Json.encodeToString(JwsAlgorithmSerializer, row.constant)
        json shouldBe "\"${row.identifier}\""
        Json.decodeFromString(JwsAlgorithmSerializer, json) shouldBe row.constant

        when (val constant = row.constant) {
            is JwsAlgorithm.Signature -> {
                constant.algorithm shouldBe row.algorithm
                (row.algorithm as SignatureAlgorithm).toJwsAlgorithm() shouldBe constant
                if (constant is JwsAlgorithm.Signature.EC) {
                    EcdsaAlgorithm((row.algorithm as EcdsaAlgorithm).digest).toJwsAlgorithm() shouldBe constant
                }
            }
            is JwsAlgorithm.MAC -> {
                constant.algorithm shouldBe row.algorithm
                (row.algorithm as MessageAuthenticationCode).toJwsAlgorithm() shouldBe constant
            }
        }
    }
}
