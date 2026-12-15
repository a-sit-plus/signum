package at.asitplus.signum.indispensable

import at.asitplus.io.MultiBase
import at.asitplus.io.multibaseDecode
import at.asitplus.io.multibaseEncode
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * did:key is base58btc only (W3C did:key, "Format"), and a verification method's fragment names the key's own
 * multibase value. Decoding accepts other multibase encodings of a key, which is documented leniency; a fragment that
 * names anything else is rejected.
 */
val DidKeySpellingTest by matrixSuite {
    val key = ECCurve.SECP_256_R_1.generator.asPublicKey()
    val canonical = key.didEncoded
    val methodSpecificId = canonical.removePrefix("did:key:")
    val payload = methodSpecificId.multibaseDecode()!!

    "the canonical base58btc did:key decodes to its key" {
        PublicKey.fromDid(canonical) shouldBe key
    }

    "a did:key in another multibase encoding decodes to the same key" - {
        MultiBase.Base.entries
            .filter { it != MultiBase.Base.BASE58_BTC }
            .asData(nameFn = { it.name }) test { base ->
                PublicKey.fromDid("did:key:" + payload.multibaseEncode(base)) shouldBe key
            }
    }

    "a fragment naming a different key is rejected" {
        shouldThrow<IllegalArgumentException> { PublicKey.fromDid("$canonical#zDnaeSomethingElse") }
    }

    "a fragment naming the key's own multibase value is accepted" {
        PublicKey.fromDid("$canonical#$methodSpecificId") shouldBe key
    }
}
