// Target: module `supreme`, source set `commonTest`
// Path:   supreme/src/commonTest/kotlin/at/asitplus/signum/supreme/asymmetric/SweepCryptoHpkeUncompressedEncTest.kt
//
// Finding: HPKE.DHKEM.DeserializePublicKey (HPKE.kt:357) delegates to EcdsaPublicKey.fromAnsiX963Bytes, which also
// accepts SEC1 *compressed* points. RFC 9180 Section 7.1.1 fixes enc and pkXm to the uncompressed encoding of length
// Npk (= Nenc). Decap therefore accepts a second, shorter encoding of enc.
//
// Expected to FAIL on the current code: both "rejects ..." tests, with "Expected exception
// IllegalArgumentException but no exception was thrown".
package at.asitplus.signum.supreme.asymmetric

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

private class KemCase(val name: String, val kem: HPKE.DHKEM)

private val nistKems = listOf(
    KemCase("DHKEM(P-256, HKDF-SHA256)", HPKE.KEM.DHKEM_P256_HKDF_SHA256),
    KemCase("DHKEM(P-384, HKDF-SHA384)", HPKE.KEM.DHKEM_P384_HKDF_SHA384),
    KemCase("DHKEM(P-521, HKDF-SHA512)", HPKE.KEM.DHKEM_P521_HKDF_SHA512),
)

val SweepCryptoHpkeUncompressedEncTest by matrixSuite {
    "DHKEM over NIST curves" - {
        "accepts the uncompressed encoding of Npk bytes" - {
            nistKems.asData(nameFn = { it.name }) test { case ->
                val (_, pk) = case.kem.GenerateKeyPair()
                val encoded = case.kem.SerializePublicKey(pk)
                encoded.size shouldBe case.kem.Npk.bytes.toInt()
                case.kem.SerializePublicKey(case.kem.DeserializePublicKey(encoded)) shouldBe encoded
            }
        }
        "rejects a compressed public key in DeserializePublicKey" - {
            nistKems.asData(nameFn = { it.name }) test { case ->
                val (_, pk) = case.kem.GenerateKeyPair()
                val compressed = pk.asPublicKey().toAnsiX963Encoded(useCompressed = true)
                shouldThrow<IllegalArgumentException> { case.kem.DeserializePublicKey(compressed) }
            }
        }
        "rejects a compressed enc in Decap" - {
            nistKems.asData(nameFn = { it.name }) test { case ->
                val (sk, pk) = case.kem.GenerateKeyPair()
                val enc = case.kem.Encap(pk).encapsulatedSecret
                val compressedEnc = case.kem.DeserializePublicKey(enc).asPublicKey()
                    .toAnsiX963Encoded(useCompressed = true)
                shouldThrow<IllegalArgumentException> { case.kem.Decap(compressedEnc, sk) }
            }
        }
    }
}
