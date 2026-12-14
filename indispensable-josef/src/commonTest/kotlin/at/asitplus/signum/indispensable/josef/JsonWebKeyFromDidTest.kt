package at.asitplus.signum.indispensable.josef

import at.asitplus.io.MultiBase
import at.asitplus.io.multibaseDecode
import at.asitplus.io.multibaseEncode
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** Every spelling of a did:key that decodes gives the JWK the same, canonical `kid`. */
val JsonWebKeyFromDidTest by matrixSuite {
    val did = ECCurve.SECP_256_R_1.generator.asPublicKey().didEncoded
    val id = did.removePrefix("did:key:")

    "the canonical did:key is the kid" {
        JsonWebKey.fromDid(did).keyId shouldBe did
    }

    "another multibase spelling gets the canonical did:key as kid" {
        val base64 = "did:key:" + id.multibaseDecode()!!.multibaseEncode(MultiBase.Base.BASE64)
        JsonWebKey.fromDid(base64).keyId shouldBe did
    }

    "a fragment naming the key stays in the kid" {
        JsonWebKey.fromDid("$did#$id").keyId shouldBe "$did#$id"
    }
}
