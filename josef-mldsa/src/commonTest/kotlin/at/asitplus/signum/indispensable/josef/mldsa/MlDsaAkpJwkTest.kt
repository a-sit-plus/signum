@file:OptIn(ExperimentalStdlibApi::class)

package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwkPublicKeyFormatProvider
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.jwkId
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
import kotlin.random.Random

/** An AKP JWK of RFC 9964 Appendix A.1: the figure's `jwk` member, decoded anew on every access. */
private class Rfc9964AkpJwk(val figure: Int, val identifier: String, private val json: String, rawPublicKeyHex: String) {
    val rawPublicKey = rawPublicKeyHex.hexToByteArray()
    val jwk: JsonWebKey get() = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
    override fun toString() = "Figure $figure ($identifier)"
}

private val payload = TestPayload("alice")

/** ML-DSA public keys as AKP JWKs (RFC 9964 Section 3), checked against the AKP JWKs of RFC 9964 Appendix A.1. */
val MlDsaAkpJwkTest by matrixSuite {
    Signum.installJosefMlDsa()

    val supportedJwks = listOf(
        Rfc9964AkpJwk(4, "ML-DSA-65", RFC9964_FIGURE_4_JWK, RFC9964_FIGURE_4_RAW_PUBLIC_KEY),
        Rfc9964AkpJwk(5, "ML-DSA-87", RFC9964_FIGURE_5_JWK, RFC9964_FIGURE_5_RAW_PUBLIC_KEY),
    )
    val figure3 = Rfc9964AkpJwk(3, "ML-DSA-44", RFC9964_FIGURE_3_JWK, RFC9964_FIGURE_3_RAW_PUBLIC_KEY)

    "installJosefMlDsa registers the AKP key format once" {
        Signum.installJosefMlDsa()
        ServiceLoader.load<JwkPublicKeyFormatProvider>().count { it === MlDsaJwkFormat } shouldBe 1
    }

    data("RFC 9964 Appendix A.1 AKP JWKs", supportedJwks, nameFn = { it.toString() }) - { example ->
        val case = parameterSetCases.single { it.identifier == example.identifier }

        "decode with the bridge's algorithm as alg" {
            example.jwk.algorithm shouldBeSameInstanceAs case.jwsAlgorithm
        }
        "convert to the ML-DSA public key of raw_public_key" {
            val key = example.jwk.toPublicKey().shouldBeInstanceOf<MlDsaPublicKey>()
            key.parameterSet shouldBe case.set
            key.rawBytes shouldBe example.rawPublicKey
        }
        "carry their kid as the key's jwkId" {
            val jwk = example.jwk
            jwk.toPublicKey().jwkId shouldBe jwk.keyId
        }
        "re-encode to the JWK they were decoded from" {
            val jwk = example.jwk
            jwk.toPublicKey().jsonWebKey shouldBeSameInstanceAs jwk
        }
        "have the AKP JWK thumbprint as kid (RFC 9964 Section 6)" {
            val jwk = example.jwk
            jwk.jwkThumbprint.substringAfterLast(':') shouldBe jwk.keyId
        }
        "keep their kid when the key is encoded anew" {
            val jwk = example.jwk
            MlDsaPublicKey(case.set, example.rawPublicKey).jsonWebKey.jwkThumbprint shouldBe jwk.jwkThumbprint
        }
    }

    "the AKP JWK of RFC 9964 Figure 3 (ML-DSA-44)" - {
        "decodes with an unknown alg" {
            figure3.jwk.algorithm.shouldBeInstanceOf<JsonWebAlgorithm.UNKNOWN>().identifier shouldBe "ML-DSA-44"
        }
        "does not convert to a public key" {
            shouldThrow<UnsupportedCryptoException> { figure3.jwk.toPublicKey() }
        }
        "still has the AKP JWK thumbprint as kid, since the thumbprint keeps the unknown alg" {
            val jwk = figure3.jwk
            jwk.jwkThumbprint.substringAfterLast(':') shouldBe jwk.keyId
        }
    }

    data("ML-DSA public keys", parameterSetCases, nameFn = { it.identifier }) - { case ->
        val publicKeyLength = case.set.publicKeyLength.bytes.toInt()
        val key = MlDsaPublicKey(case.set, Random.nextBytes(publicKeyLength))

        "encode to an AKP JWK with kty, alg and pub only" {
            key.jsonWebKey shouldBe JsonWebKey(type = JwkType.AKP, algorithm = case.jwsAlgorithm, pub = key.rawBytes)
        }
        "encode with the bridge's algorithm as alg" {
            key.jsonWebKey.algorithm shouldBeSameInstanceAs case.jwsAlgorithm
        }
        "round trip through the JSON of their JWK" {
            val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key.jsonWebKey)
            joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe key
        }

        "without pub" - {
            val jwk = JsonWebKey(type = JwkType.AKP, algorithm = case.jwsAlgorithm)
            "do not convert, with the bridge's complaint as diagnostic" {
                shouldThrow<UnsupportedCryptoException> { jwk.toPublicKey() }.message shouldContain "requires pub"
            }
            "have no thumbprint" {
                shouldThrow<IllegalArgumentException> { jwk.jwkThumbprint }
            }
        }

        property(
            "with a pub of any other length do not convert",
            Arb.byteArray(Arb.int(0..2 * publicKeyLength).filter { it != publicKeyLength }, Arb.byte()),
            iterations = 32,
            nameFn = { "${it.size} bytes" },
        ) test { pub ->
            shouldThrow<UnsupportedCryptoException> {
                JsonWebKey(type = JwkType.AKP, algorithm = case.jwsAlgorithm, pub = pub).toPublicKey()
            }
        }
    }

    "the bridge declines" - {
        "AKP JWKs of other algorithms" {
            MlDsaJwkFormat.decodeFromJwk(
                JsonWebKey(type = JwkType.AKP, algorithm = JwsAlgorithm.Signature.ES256, pub = Random.nextBytes(32))
            ).shouldBeNull()
        }
        "JWKs of other key types, even with an ML-DSA alg" {
            val case = parameterSetCases.first()
            MlDsaJwkFormat.decodeFromJwk(
                JsonWebKey(type = JwkType.EC, algorithm = case.jwsAlgorithm, pub = Random.nextBytes(32))
            ).shouldBeNull()
        }
    }

    "jwk headers" - {
        data(parameterSetCases, nameFn = { it.identifier }) - { case ->
            "with the signer's AKP JWK pass the key check and are signed" {
                val signer = fixedMlDsaSigner(case.set)
                val jwk = signer.publicKey.jsonWebKey
                JwsSigner(listOf(signer)).signCompact(TestHeader(case.jwsAlgorithm, jsonWebKey = jwk), payload)
                    .header.jsonWebKey shouldBe jwk
            }
        }
        "with another key's AKP JWK fail before signing" {
            val example = supportedJwks.first()
            val case = parameterSetCases.single { it.identifier == example.identifier }
            val signer = CountingSigner(fixedMlDsaSigner(case.set))
            shouldThrow<IllegalArgumentException> {
                JwsSigner(listOf(signer)).signCompact(TestHeader(case.jwsAlgorithm, jsonWebKey = example.jwk), payload)
            }.message shouldBe "Signer public key does not match the JWS header JWK"
            signer.calls shouldBe 0
        }
    }
}
