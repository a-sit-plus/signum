import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.entries
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.cosef.coseKid
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.cosef.toCoseKey
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import kotlin.random.Random

val ConversionTests by matrixSuite {
    "COSE -> SigAlg -> COSE is stable" - {

        "All" - {
            data(CoseAlgorithm.Signature.entries) test {
                it.algorithm.toCoseAlgorithm() shouldBe it
            }
            data(CoseAlgorithm.MAC.entries) test {
                when (val mac = it.algorithm) {
                    is HMAC -> mac.toCoseAlgorithm() shouldBe it
                    is MessageAuthenticationCode.Truncated -> mac.toCoseAlgorithm() shouldBe it
                    else -> error("Unexpected MAC $mac")
                }
            }
        }
        "Specialized Signature Algorithms" - {
            data(CoseAlgorithm.Signature.entries) test {
                it.toCoseAlgorithm() shouldBe it
            }
            data(CoseAlgorithm.MAC.entries) test {
                it.toCoseAlgorithm() shouldBe it
            }
        }
    }
    "COSE -> SigAlg -> COSE" - {
        data(CoseAlgorithm.Signature.entries) - {
            it.algorithm.asn1.toRepresentation().let { x509 ->
                if (it.algorithm is EcdsaAlgorithm && (it.algorithm as EcdsaAlgorithm).requiredCurve != null) {
                    "Curve information is lost" {
                        val algorithm = SignatureAlgorithm.fromAsn1(x509).toCoseAlgorithm()
                        algorithm shouldNotBe it
                        algorithm.toString().takeLast(3) shouldBe it.toString().takeLast(3)
                        algorithm.toString().take(2) shouldBe it.toString().take(2)
                    }
                } else {
                    "is stable" {
                        SignatureAlgorithm.fromAsn1(x509).toCoseAlgorithm() shouldBe it
                    }
                }
            }
        }
    }

    "Regression test: COSE key (no keyId) -> PublicKey -> COSE key (no keyId)" {
        val key = randomPublicKey().toCoseKey()
        key.keyId shouldBe null
        val cpk = key.toPublicKey()
        cpk.toCoseKey().keyId shouldBe null
        val kid = Random.nextBytes(16)
        cpk.toCoseKey(keyId = kid).keyId shouldBe kid
    }

    // The ReplaceWith of the deprecated PublicKey.toCoseKey(algorithm, keyId), with the arguments as variables.
    "The replacement of the deprecated toCoseKey" - {
        // decoded from a COSE key with alg, which the public key retains
        val publicKey = randomPublicKey().coseKey.copy(algorithm = CoseAlgorithm.Signature.ES256).toPublicKey()

        "keeps the alg of the key without an algorithm, as toCoseKey() does" {
            val algorithm: CoseAlgorithm.Signature? = null
            val keyId = publicKey.coseKid
            val replacement = publicKey.coseKey.copy(algorithm = algorithm ?: publicKey.coseKey.algorithm, keyId = keyId)
            replacement shouldBe publicKey.toCoseKey()
            replacement.algorithm shouldBe CoseAlgorithm.Signature.ES256
        }

        "sets the given algorithm and key ID, as toCoseKey(algorithm, keyId) does" {
            val algorithm: CoseAlgorithm.Signature? = CoseAlgorithm.Signature.ES256
            val keyId = Random.nextBytes(16)
            publicKey.coseKey.copy(algorithm = algorithm ?: publicKey.coseKey.algorithm, keyId = keyId) shouldBe
                    publicKey.toCoseKey(algorithm, keyId)
        }
    }
}

private fun randomPublicKey() =
    (KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        .genKeyPair().public as ECPublicKey).toPublicKey()
