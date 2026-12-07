package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseKeyType
import at.asitplus.signum.indispensable.cosef.CosePublicKeyFormatProvider
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.coseKid
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.cosef.toCoseKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlin.random.Random

private fun decodeCoseKey(bytes: ByteArray): CoseKey =
    coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes)

private fun encodeCoseKey(key: CoseKey): ByteArray = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), key)

/** ML-DSA public keys as AKP COSE keys (RFC 9964 Section 3), checked against the keys of RFC 9964 Appendix A.2. */
val MlDsaAkpCoseKeyTest by matrixSuite {
    Signum.installCosefMlDsa()

    "installCosefMlDsa registers the AKP key format once" {
        Signum.installCosefMlDsa()
        ServiceLoader.load<CosePublicKeyFormatProvider>().count { it === MlDsaCoseKeyFormat } shouldBe 1
    }

    data(
        "RFC 9964 Appendix A.2 COSE keys",
        listOf(rfc9964Figure7MlDsa65, rfc9964Figure8MlDsa87),
        nameFn = { it.name },
    ) - { example ->
        val case = mlDsaCoseCases.single { it.coseValue == example.coseValue }

        "are private keys as published, which decode as their public key, without priv" {
            decodeCoseKey(example.key) shouldBe decodeCoseKey(example.publicKey)
        }

        "without priv" - {
            "decode with the bridge's algorithm as alg" {
                decodeCoseKey(example.publicKey).algorithm shouldBeSameInstanceAs case.algorithm
            }
            "convert to the ML-DSA public key of raw_public_key" {
                val key = decodeCoseKey(example.publicKey).toPublicKey().shouldBeInstanceOf<MlDsaPublicKey>()
                key.parameterSet shouldBe case.parameterSet
                key.rawBytes shouldBe example.rawPublicKey
            }
            "carry their kid as the key's coseKid" {
                val coseKey = decodeCoseKey(example.publicKey)
                coseKey.toPublicKey().coseKid shouldBe coseKey.keyId
            }
            "re-encode to the COSE key they were decoded from" {
                val coseKey = decodeCoseKey(example.publicKey)
                coseKey.toPublicKey().coseKey shouldBeSameInstanceAs coseKey
            }
            "have the COSE Key Thumbprint as kid (RFC 9964 Section 6)" {
                val coseKey = decodeCoseKey(example.publicKey)
                coseKey.coseKeyThumbprint() shouldBe coseKey.keyId
            }
            "keep their kid when the key is encoded anew" {
                MlDsaPublicKey(case.parameterSet, example.rawPublicKey).coseKey.coseKeyThumbprint() shouldBe
                        decodeCoseKey(example.publicKey).keyId
            }
        }
    }

    "the COSE key of RFC 9964 Figure 6 (ML-DSA-44)" - {
        val coseKey = decodeCoseKey(rfc9964Figure6MlDsa44.key)
        "decodes with its unknown alg -48 kept" {
            coseKey.algorithm shouldBe CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(-48))
        }
        "does not convert to a public key" {
            shouldThrow<UnsupportedCryptoException> { coseKey.toPublicKey() }
        }
    }

    data("ML-DSA public keys", mlDsaCoseCases, nameFn = { it.toString() }) - { case ->
        val publicKeyLength = case.parameterSet.publicKeyLength.bytes.toInt()
        val key = MlDsaPublicKey(case.parameterSet, Random.nextBytes(publicKeyLength))

        "encode to an AKP COSE key with kty, alg and pub only" {
            key.coseKey shouldBe CoseKey(
                type = CoseKeyType.AKP,
                algorithm = case.algorithm,
                keyParams = CoseKeyParams.AkpParams(key.rawBytes),
            )
        }
        "encode with the bridge's algorithm as alg" {
            key.coseKey.algorithm shouldBeSameInstanceAs case.algorithm
        }
        "round trip through the CBOR of their COSE key" {
            decodeCoseKey(encodeCoseKey(key.coseKey)).toPublicKey() shouldBe key
        }

        @Suppress("DEPRECATION")
        "toCoseKey (deprecated)" - {
            "keeps the alg of the key without an algorithm" {
                key.toCoseKey().algorithm shouldBeSameInstanceAs case.algorithm
            }
            "accepts the key's own algorithm" {
                key.toCoseKey(case.algorithm).algorithm shouldBeSameInstanceAs case.algorithm
            }
            "rejects another algorithm" {
                shouldThrow<IllegalArgumentException> { key.toCoseKey(CoseAlgorithm.Signature.ES256) }
            }
        }

        "without pub do not decode" {
            // {1: 7 (AKP), 3: alg}
            val withoutPub = byteArrayOf(0xA2.toByte(), 0x01, 0x07, 0x03) +
                    coseCompliantSerializer.encodeToByteArray(Int.serializer(), case.coseValue)
            shouldThrow<SerializationException> { decodeCoseKey(withoutPub) }.message shouldContain "pub"
        }

        property(
            "with a pub of any other length do not convert",
            Arb.byteArray(Arb.int(0..2 * publicKeyLength).filter { it != publicKeyLength }, Arb.byte()),
            iterations = 32,
            nameFn = { "${it.size} bytes" },
        ) test { pub ->
            shouldThrow<UnsupportedCryptoException> {
                CoseKey(type = CoseKeyType.AKP, algorithm = case.algorithm, keyParams = CoseKeyParams.AkpParams(pub))
                    .toPublicKey()
            }
        }
    }

    "the bridge declines" - {
        "AKP keys of other algorithms" {
            MlDsaCoseKeyFormat.decodeFromCose(
                CoseKey(
                    type = CoseKeyType.AKP,
                    algorithm = CoseAlgorithm.Signature.ES256,
                    keyParams = CoseKeyParams.AkpParams(Random.nextBytes(32))
                )
            ).shouldBeNull()
        }
        "keys of other key types, even with an ML-DSA alg" {
            MlDsaCoseKeyFormat.decodeFromCose(
                CoseKey(
                    type = CoseKeyType.SYMMETRIC,
                    algorithm = mlDsaCoseCases.first().algorithm,
                    keyParams = CoseKeyParams.SymmKeyParams(Random.nextBytes(32))
                )
            ).shouldBeNull()
        }
    }
}
