@file:OptIn(ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerializationException

private fun okpBytes(hex: String) = hex.replace(" ", "").hexBytes()
private fun okpKey(hex: String) = coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), okpBytes(hex))
private fun CoseKey.encoded() = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), this)

/** The Ed25519 public key of RFC 8032 Section 7.1, test 1 (the key of RFC 8037 Appendix A.2). */
private const val ED25519_X = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

/** `{1: 1 (OKP), -1: 6 (Ed25519), -2: x}`, the minimal form. */
private const val OKP_KEY = "a3 01 01 20 06 21 5820 $ED25519_X"

/** `{1: 1 (OKP), 2: h'6b31' (kid), -1: 6 (Ed25519), -2: x, -4: h'09' (d)}` */
private const val OKP_KEY_WITH_KID_AND_D = "a5 01 01 02 42 6b31 20 06 21 5820 $ED25519_X 23 41 09"

/**
 * OKP keys (RFC 9053 Section 7.2): _Indispensable Cosef_ knows their wire format and their thumbprint parameters
 * (RFC 9679 Section 4.1), but converts them only through registered providers.
 */
val CoseOkpKeyTest by matrixSuite {

    "an Ed25519 OKP key" - {
        val key = okpKey(OKP_KEY)

        "decodes to the OKP key type" { key.type shouldBeSameInstanceAs CoseKeyType.OKP }
        "decodes to OKP key parameters" - {
            val params = key.keyParams.shouldBeInstanceOf<CoseKeyParams.OkpParams>()
            "keeping its curve as an UNKNOWN curve" { params.curve shouldBe CoseEllipticCurve.UNKNOWN(6) }
            "keeping its public key in x" { params.x shouldBe ED25519_X.hexBytes() }
        }
        "re-encodes to the received bytes" { key.encoded() shouldBe okpBytes(OKP_KEY) }
        "is its own minimal key" { key.toMinimalCoseKey() shouldBe key }
        "has the SHA-256 of its minimal encoding as thumbprint" {
            key.coseKeyThumbprint() shouldBe "866eefbd6718c8846cd7ddfe43fc74ab1daac4538ff8514ea2ec2d410a415743".hexBytes()
        }
        "has no public key without a provider" { shouldThrow<UnsupportedCryptoException> { key.toPublicKey() } }
        "has key parameters that convert only through the whole key" {
            shouldThrow<UnsupportedCryptoException> { key.keyParams!!.toPublicKey() }
        }
    }

    "an OKP key with kid and the private key d" - {
        val key = okpKey(OKP_KEY_WITH_KID_AND_D)

        "keeps its kid" { key.keyId shouldBe "6b31".hexBytes() }
        "drops d" { key.encoded() shouldBe okpBytes("a4 01 01 02 42 6b31 20 06 21 5820 $ED25519_X") }
        "reduces to kty, crv and x for its thumbprint" { key.toMinimalCoseKey().encoded() shouldBe okpBytes(OKP_KEY) }
    }

    "OKP key parameters" - {
        "equal parameters with the same curve and x" {
            CoseKeyParams.OkpParams(CoseEllipticCurve.UNKNOWN(7), byteArrayOf(1)) shouldBe
                    CoseKeyParams.OkpParams(CoseEllipticCurve.UNKNOWN(7), byteArrayOf(1))
        }
        "differ from parameters on another curve" {
            CoseKeyParams.OkpParams(CoseEllipticCurve.UNKNOWN(7), byteArrayOf(1)) shouldNotBe
                    CoseKeyParams.OkpParams(CoseEllipticCurve.UNKNOWN(6), byteArrayOf(1))
        }
        "under another key type fail encoding" {
            val params = CoseKeyParams.OkpParams(CoseEllipticCurve.UNKNOWN(6), byteArrayOf(1))
            val key = CoseKey(type = CoseKeyType.EC2, keyParams = params)
            shouldThrow<SerializationException> { key.encoded() }
        }
    }

    data(
        "OKP keys without a required parameter have no thumbprint",
        listOf(
            "without crv" to "a2 01 01 21 5820 $ED25519_X",
            "without x" to "a2 01 01 20 06",
            "with a text crv" to "a3 01 01 20 67 45643235353139 21 5820 $ED25519_X",
        ),
        nameFn = { it.first },
    ) test { (_, hex) ->
        shouldThrow<IllegalArgumentException> { okpKey(hex).coseKeyThumbprint() }
    }
}
