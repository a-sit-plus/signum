package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsAlgorithmSerializer
import at.asitplus.signum.indispensable.josef.JwsRaw
import at.asitplus.signum.indispensable.josef.JwsSignatureAlgorithmProvider
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.joseBytes
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import kotlinx.serialization.SerializationException
import kotlin.random.Random

private val payload = TestPayload("alice")

private fun decodeAlgorithm(identifier: String) =
    joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"$identifier\"")

private fun jwkAlgorithm(identifier: String) =
    joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{"kty":"EC","alg":"$identifier"}""").algorithm

/** Decoding, encoding, identifiers and signer selection of the JOSE ML-DSA bridge; no cryptography involved. */
val MlDsaJwsTest by matrixSuite {
    Signum.installJosefMlDsa()

    "the provider claims no algorithm other than ML-DSA" {
        MlDsaJwsSignatureAlgorithms.encodeToJws(EcdsaAlgorithm.withSHA256).shouldBeNull()
    }

    "installJosefMlDsa" - {
        "is idempotent: the provider is registered once" {
            Signum.installJosefMlDsa()
            ServiceLoader.load<JwsSignatureAlgorithmProvider>().count { it === MlDsaJwsSignatureAlgorithms } shouldBe 1
        }
    }

    "supported parameter sets" - {
        data(parameterSetCases, nameFn = { it.identifier }) - { case ->
            "have the RFC 9964 identifier" {
                case.jwsAlgorithm.identifier shouldBe case.identifier
            }
            "are the provider's stored value through the companion getter" {
                case.jwsAlgorithm shouldBeSameInstanceAs
                        MlDsaJwsSignatureAlgorithms.knownJwsAlgorithms.single { it.identifier == case.identifier }
            }
            "denote pure ML-DSA of the parameter set" {
                case.jwsAlgorithm.algorithm shouldBe case.signatureAlgorithm
            }
            "are among the JWS signature entries" {
                JwsAlgorithm.Signature.entries.any { it === case.jwsAlgorithm } shouldBe true
            }
            "decode from their identifier to the stored value" {
                decodeAlgorithm(case.identifier) shouldBeSameInstanceAs case.jwsAlgorithm
            }
            "are what toJwsAlgorithm maps the ML-DSA algorithm to" {
                case.signatureAlgorithm.toJwsAlgorithm() shouldBeSameInstanceAs case.jwsAlgorithm
            }
            "are claimed by the provider for the ML-DSA algorithm" {
                MlDsaJwsSignatureAlgorithms.encodeToJws(case.signatureAlgorithm) shouldBeSameInstanceAs case.jwsAlgorithm
            }
            "decode from JsonWebKey.alg to the stored value" {
                jwkAlgorithm(case.identifier) shouldBeSameInstanceAs case.jwsAlgorithm
            }
        }
    }

    "ML-DSA-44 (unsupported)" - {
        "is not among the JWS signature entries" {
            JwsAlgorithm.Signature.entries.filter { it.identifier == "ML-DSA-44" }.shouldBeEmpty()
        }
        "is rejected by the JWS algorithm serializer" {
            shouldThrow<SerializationException> { decodeAlgorithm("ML-DSA-44") }
        }
        "the RFC 9964 Figure 3 JWS header is rejected at decode" {
            shouldThrow<SerializationException> { rfc9964Figure3.decodeHeader() }
        }
        "decodes as UNKNOWN in JsonWebKey.alg" {
            jwkAlgorithm("ML-DSA-44").shouldBeInstanceOf<JsonWebAlgorithm.UNKNOWN>().identifier shouldBe "ML-DSA-44"
        }
    }

    "RFC 9964 Appendix A.1 headers" - {
        data(rfc9964SupportedFigures, nameFn = { it.toString() }) - { example ->
            "decode to the bridge's algorithm" {
                example.decodeHeader().algorithm shouldBeSameInstanceAs
                        parameterSetCases.single { it.identifier == example.identifier }.jwsAlgorithm
            }
            "carry a signature that decodes to an MlDsaSignature of the received bytes" {
                val signature = JwsRaw.getSignature(example.decodeHeader().algorithm, example.raw.plainSignature)
                signature.shouldBeInstanceOf<MlDsaSignature>().rawBytes shouldBe example.raw.plainSignature
            }
        }
    }

    "signature values" - {
        data(parameterSetCases, nameFn = { it.identifier }) - { case ->
            val bytes = Random.nextBytes(case.signatureLength)
            val decoded = JwsRaw.getSignature(case.jwsAlgorithm, bytes)

            "decode to an MlDsaSignature of the received bytes" {
                decoded.shouldBeInstanceOf<MlDsaSignature>().rawBytes shouldBe bytes
            }
            "retain their JwsSignatureValue source" {
                decoded.sourceFormat shouldBe "JwsSignatureValue"
            }
            "re-encode to the received bytes" {
                decoded.joseBytes shouldBe bytes
            }
            "equal a constructed signature, ignoring the source" {
                decoded shouldBe MlDsaSignature(bytes)
            }
            "compute X.509 fresh and keep their JWS source" {
                decoded.asn1.toRepresentation() shouldBe MlDsaSignature(bytes).asn1.toRepresentation()
                decoded.sourceFormat shouldBe "JwsSignatureValue"
            }
            "constructed have no source" {
                MlDsaSignature(bytes).sourceFormat shouldBe "<no source>"
            }
            "constructed encode to their raw bytes" {
                MlDsaSignature(bytes).joseBytes shouldBe bytes
            }
            property(
                "of any other length are rejected at decode",
                Arb.byteArray(Arb.int(0..2 * case.signatureLength).filter { it != case.signatureLength }, Arb.byte()),
                iterations = 64,
                nameFn = { "${it.size} bytes" },
            ) test { wrong ->
                shouldThrow<SerializationException> { JwsRaw.getSignature(case.jwsAlgorithm, wrong) }
            }
            property(
                "of a length matching no parameter set are refused when encoding",
                Arb.int(0..2 * case.signatureLength).filter { len -> parameterSetCases.none { it.signatureLength == len } },
                iterations = 32,
                nameFn = { "$it bytes" },
            ) test { length ->
                shouldThrow<IllegalArgumentException> {
                    MlDsaJwsSignatureAlgorithms.encodeToJws(MlDsaSignature(ByteArray(length)))
                }
            }
            "of the other parameter set's length are rejected at decode" {
                val other = parameterSetCases.single { it.set != case.set }
                shouldThrow<SerializationException> {
                    JwsRaw.getSignature(case.jwsAlgorithm, Random.nextBytes(other.signatureLength))
                }
            }
        }
    }

    "signer selection" - {
        data(parameterSetCases, nameFn = { it.identifier }) - { case ->
            val other = parameterSetCases.single { it.set != case.set }

            "selects a signer of the same parameter set" {
                JwsSigner(listOf(fixedMlDsaSigner(case.set)))
                    .signCompact(TestHeader(case.jwsAlgorithm), payload).header.algorithm shouldBeSameInstanceAs case.jwsAlgorithm
            }
            "selects no signer of the other parameter set" {
                shouldThrow<IllegalArgumentException> {
                    JwsSigner(listOf(fixedMlDsaSigner(other.set))).signCompact(TestHeader(case.jwsAlgorithm), payload)
                }
            }
            "picks the signer of the same parameter set among both" {
                JwsSigner(listOf(fixedMlDsaSigner(other.set, marker = 2), fixedMlDsaSigner(case.set, marker = 3)))
                    .signCompact(TestHeader(case.jwsAlgorithm), payload).signature shouldBe
                        MlDsaSignature(ByteArray(case.signatureLength) { 3 })
            }

            "by key ID" - {
                val signers = listOf(
                    fixedMlDsaSigner(case.set, keyId = "first", marker = 4),
                    fixedMlDsaSigner(case.set, keyId = "second", marker = 5),
                )
                "selects the signer whose key carries the header's kid" {
                    JwsSigner(signers).signCompact(TestHeader(case.jwsAlgorithm, keyId = "second"), payload)
                        .signature shouldBe MlDsaSignature(ByteArray(case.signatureLength) { 5 })
                }
                "selects no signer for an unknown kid" {
                    shouldThrow<IllegalArgumentException> {
                        JwsSigner(signers).signCompact(TestHeader(case.jwsAlgorithm, keyId = "third"), payload)
                    }
                }
                "selects no signer without a kid if several match" {
                    shouldThrow<IllegalArgumentException> {
                        JwsSigner(signers).signCompact(TestHeader(case.jwsAlgorithm), payload)
                    }
                }
            }
        }
    }
}
