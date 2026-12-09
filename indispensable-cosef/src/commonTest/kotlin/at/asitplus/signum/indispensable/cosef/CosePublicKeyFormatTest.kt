package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.internals.sha256
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.Sign
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException

private fun decode(bytes: ByteArray): CoseKey = coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes)
private fun encode(key: CoseKey): ByteArray = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), key)

/** The example COSE key of RFC 9679 Section 6: a P-256 key whose `kid` is its thumbprint. */
private const val RFC9679_KEY =
    "A50102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE108D" +
            "E439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0CA7CA7E9" +
            "EECD0084D19C025820496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FA" +
            "DD1669DA253EC"

/** RFC 9679 Section 6: the COSE key of [RFC9679_KEY] with its required parameters only, deterministically encoded. */
private const val RFC9679_MINIMAL_KEY =
    "A40102200121582065EDA5A12577C2BAE829437FE338701A10AAA375E1BB5B5DE" +
            "108DE439C08551D2258201E52ED75701163F7F9E40DDF9F341B3DC9BA860AF7E0" +
            "CA7CA7E9EECD0084D19C"

/** RFC 9679 Section 6: the SHA-256 thumbprint of [RFC9679_KEY]. */
private const val RFC9679_THUMBPRINT = "496BD8AFADF307E5B08C64B0421BF9DC01528A344A43BDA88FADD1669DA253EC"

/** RFC 9679 Section 5.7: the thumbprint URI of [RFC9679_KEY]. */
private const val RFC9679_THUMBPRINT_URI = "urn:ietf:params:oauth:ckt:sha-256:SWvYr63zB-WwjGSwQhv53AFSijRKQ72oj63RZp2iU-w"

/** `{1: 7 (AKP), 2: h'6B6964', 3: -7 (ES256), -1: h'00010203'}`, in label order. */
private const val AKP_KEY = "A4010702436B69640326204400010203"

/** The required parameters of [AKP_KEY] (RFC 9964 Section 6), deterministically encoded: `{1: 7, 3: -7, -1: h'00010203'}`. */
private const val AKP_MINIMAL_KEY = "A30107032620" + "4400010203"

/** COSE keys as the representation of public keys, the AKP key type and the COSE Key Thumbprint (RFC 9679). */
val CosePublicKeyFormatTest by matrixSuite {

    "the COSE key of RFC 9679 Section 6" - {
        "reduces to the published required parameters" {
            encode(decode(RFC9679_KEY.hexBytes()).toMinimalCoseKey()).hex() shouldBe RFC9679_MINIMAL_KEY
        }
        "has the published thumbprint" {
            decode(RFC9679_KEY.hexBytes()).coseKeyThumbprint().hex() shouldBe RFC9679_THUMBPRINT
        }
        "has the published thumbprint URI" {
            decode(RFC9679_KEY.hexBytes()).coseKeyThumbprintUri shouldBe RFC9679_THUMBPRINT_URI
        }
        "has the same thumbprint with a compressed point (RFC 9679 Section 4.2)" {
            val key = decode(RFC9679_KEY.hexBytes()).toPublicKey() as EcdsaPublicKey
            val compressed = CoseKey(
                type = CoseKeyType.EC2,
                keyParams = CoseKeyParams.EcYBoolParams(CoseEllipticCurve.P256, key.xBytes, key.yCompressed == Sign.POSITIVE),
            )
            compressed.coseKeyThumbprint().hex() shouldBe RFC9679_THUMBPRINT
        }

        "converted to a public key" - {
            "re-encodes to the COSE key it was decoded from" {
                val coseKey = decode(RFC9679_KEY.hexBytes())
                coseKey.toPublicKey().coseKey shouldBeSameInstanceAs coseKey
            }
            "carries its kid as coseKid" {
                decode(RFC9679_KEY.hexBytes()).toPublicKey().coseKid?.hex() shouldBe RFC9679_THUMBPRINT
            }
        }
    }

    "a public key not decoded from a COSE key" - {
        val decoded = decode(RFC9679_KEY.hexBytes())
        val params = decoded.keyParams as CoseKeyParams.EcYByteArrayParams
        // The provider itself retains nothing; only CoseKey.toPublicKey() does.
        fun freshKey() = IndispensableCoseKeyFormats.decodeFromCose(decoded)!!

        "encodes to kty and its key parameters only" {
            val fresh = freshKey()
            fresh.coseKey shouldBe CoseKey(
                type = CoseKeyType.EC2,
                keyParams = CoseKeyParams.EcYByteArrayParams(params.curve, params.x, params.y),
            )
        }
        "encodes without its coseKid" {
            val fresh = freshKey().also { it.coseKid = byteArrayOf(1, 2, 3) }
            fresh.coseKey.keyId shouldBe null
        }

        @Suppress("DEPRECATION")
        "is converted by the deprecated toCoseKey with its coseKid and the given algorithm" {
            val fresh = freshKey().also { it.coseKid = byteArrayOf(1, 2, 3) }
            fresh.toCoseKey(CoseAlgorithm.Signature.ES256) shouldBe
                    fresh.coseKey.copy(algorithm = CoseAlgorithm.Signature.ES256, keyId = byteArrayOf(1, 2, 3))
        }
    }

    "an EC2 key without y" - {
        val decoded = decode(RFC9679_KEY.hexBytes()).keyParams as CoseKeyParams.EcYByteArrayParams
        val incomplete = CoseKey(
            type = CoseKeyType.EC2,
            keyParams = CoseKeyParams.EcYByteArrayParams(decoded.curve, decoded.x, null),
        )
        "does not convert, with the built-in provider's complaint as diagnostic" {
            shouldThrow<UnsupportedCryptoException> { incomplete.toPublicKey() }.message shouldContain "y-coordinate"
        }
        "has no thumbprint" {
            shouldThrow<IllegalArgumentException> { incomplete.coseKeyThumbprint() }
        }
    }

    "AKP COSE keys" - {
        "decode with kty AKP" {
            decode(AKP_KEY.hexBytes()).type shouldBeSameInstanceAs CoseKeyType.AKP
        }
        "decode their alg" {
            decode(AKP_KEY.hexBytes()).algorithm shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
        }
        "decode their pub" {
            decode(AKP_KEY.hexBytes()).keyParams.shouldBeInstanceOf<CoseKeyParams.AkpParams>().pub shouldBe
                    byteArrayOf(0, 1, 2, 3)
        }
        "encode in label order" {
            encode(decode(AKP_KEY.hexBytes())).hex() shouldBe AKP_KEY
        }
        "reduce to kty, alg and pub (RFC 9964 Section 6)" {
            encode(decode(AKP_KEY.hexBytes()).toMinimalCoseKey()).hex() shouldBe AKP_MINIMAL_KEY
        }
        "hash their required parameters for the thumbprint" {
            decode(AKP_KEY.hexBytes()).coseKeyThumbprint() shouldBe AKP_MINIMAL_KEY.hexBytes().sha256()
        }
        "do not convert to a public key without a provider for their alg" {
            shouldThrow<UnsupportedCryptoException> { decode(AKP_KEY.hexBytes()).toPublicKey() }
        }
        "keep their parameters from converting on their own" {
            shouldThrow<UnsupportedCryptoException> { CoseKeyParams.AkpParams(byteArrayOf(0, 1, 2, 3)).toPublicKey() }
        }

        data(
            "malformed AKP COSE keys",
            listOf(
                "without alg" to "A201072044" + "00010203",
                "without pub" to "A201070326",
            ),
            nameFn = { it.first },
        ) test { (_, hex) ->
            shouldThrow<SerializationException> { decode(hex.hexBytes()) }
        }

        // {1: 7 (AKP), 3: -7 (ES256), -1: h'00010203', <label>: h'FFFF'}: priv is not modelled, -3 is no AKP parameter
        data(
            "AKP COSE keys decode without",
            listOf(
                "the private key (label -2)" to "A40107032620440001020321" + "42FFFF",
                "label -3" to "A40107032620440001020322" + "42FFFF",
            ),
            nameFn = { it.first },
        ) test { (_, hex) ->
            decode(hex.hexBytes()) shouldBe CoseKey(
                type = CoseKeyType.AKP,
                algorithm = CoseAlgorithm.Signature.ES256,
                keyParams = CoseKeyParams.AkpParams(byteArrayOf(0, 1, 2, 3)),
            )
        }
    }

    "thumbprints" - {
        "of symmetric keys hash kty and k only" {
            val key = CoseKey(
                type = CoseKeyType.SYMMETRIC,
                keyId = byteArrayOf(1),
                algorithm = CoseAlgorithm.MAC.HS256,
                keyParams = CoseKeyParams.SymmKeyParams(byteArrayOf(9, 9)),
            )
            key.toMinimalCoseKey() shouldBe CoseKey(type = CoseKeyType.SYMMETRIC, keyParams = CoseKeyParams.SymmKeyParams(byteArrayOf(9, 9)))
        }
        "of AKP keys without alg fail" {
            shouldThrow<IllegalArgumentException> {
                CoseKey(type = CoseKeyType.AKP, keyParams = CoseKeyParams.AkpParams(byteArrayOf(1))).coseKeyThumbprint()
            }
        }
    }
}
