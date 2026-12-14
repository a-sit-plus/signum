// Target: module `indispensable`, source set `commonTest`
// Path:   indispensable/src/commonTest/kotlin/at/asitplus/signum/indispensable/SweepSpiDidKeyCanonicalTest.kt
package at.asitplus.signum.indispensable

import at.asitplus.io.MultiBase
import at.asitplus.io.multibaseDecode
import at.asitplus.io.multibaseEncode
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe

/**
 * did:key is base58btc only (W3C did:key, "Format": `did:key:` + MULTIBASE(base58-btc, MULTICODEC(type, raw))), and a
 * verification-method fragment names the key's own multibase value. Every other spelling of the same key is a second
 * identifier for one key.
 */
val SweepSpiDidKeyCanonicalTest by matrixSuite {
    val key = ECCurve.SECP_256_R_1.generator.asPublicKey()
    val canonical = key.didEncoded
    val methodSpecificId = canonical.removePrefix("did:key:")
    val payload = methodSpecificId.multibaseDecode()!!

    "the canonical base58btc did:key decodes to its key" {
        PublicKey.fromDid(canonical) shouldBe key
    }

    "a did:key in any multibase other than base58btc is rejected" - {
        MultiBase.Base.entries
            .filter { it != MultiBase.Base.BASE58_BTC }
            .asData(nameFn = { it.name }) test { base ->
                shouldThrowAny { PublicKey.fromDid("did:key:" + payload.multibaseEncode(base)) }
            }
    }

    "a fragment naming a different key is rejected" {
        shouldThrowAny { PublicKey.fromDid("$canonical#zDnaeSomethingElse") }
    }

    "a fragment naming the key's own multibase value is accepted" {
        PublicKey.fromDid("$canonical#$methodSpecificId") shouldBe key
    }
}
