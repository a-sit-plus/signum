package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.io.NonEmptyByteArrayListBase64Serializer
import at.asitplus.signum.indispensable.io.NonEmptyByteArrayListBase64UrlSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

/** Received certificate chains stay DER bytes; [CertificateChain] and the attestations' parsed properties parse them. */
val EncodedCertificateChainTest by matrixSuite {
    val certificate = Certificate.fromAsn1(certificatePem)
    val der = certificate.asn1.toDer()
    // SEQUENCE { INTEGER 1 }: DER, but no certificate
    val garbage = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)

    "CertificateChain" - {
        "parses every certificate, leaf first" {
            CertificateChain(listOf(der, der)) shouldBe listOf(certificate, certificate)
        }
        "rejects an empty list with an IllegalArgumentException" {
            shouldThrow<IllegalArgumentException> { CertificateChain(emptyList()) }
        }
        "rejects DER that is no certificate with a SerializationException" {
            shouldThrow<SerializationException> { CertificateChain(listOf(der, garbage)) }
        }
    }

    "The non-empty byte array list serializers" - {
        listOf(NonEmptyByteArrayListBase64Serializer, NonEmptyByteArrayListBase64UrlSerializer).asData(
            nameFn = { it.descriptor.serialName }
        ) - { serializer ->
            "decode a malformed certificate without parsing it" {
                val decoded = Json.decodeFromString(serializer, Json.encodeToString(serializer, listOf(der, garbage)))
                decoded shouldHaveSize 2
                decoded[1] shouldBe garbage
            }
            "reject an empty array with a SerializationException" {
                shouldThrow<SerializationException> { Json.decodeFromString(serializer, "[]") }
            }
        }
    }

    "A self attestation" - {
        val attestation = SelfAttestation(certificate)
        val json = Json.encodeToString<Attestation>(attestation)
        "keeps its wire format of one base64url string" {
            Json.parseToJsonElement(json).toString() shouldBe """{"typ":"self","x5c":"${der.encodeToBase64Url()}"}"""
        }
        "round-trips with equal bytes" {
            Attestation.fromJSON(json) shouldBe attestation
        }
        "built from a certificate returns that certificate" {
            attestation.certificate shouldBeSameInstanceAs certificate
        }
        "decoded parses its certificate on access" {
            Attestation.fromJSON(json).shouldBeInstanceOf<SelfAttestation>().certificate shouldBe certificate
        }
        "with a malformed certificate" - {
            val decoded = Attestation.fromJSON("""{"typ":"self","x5c":"${garbage.encodeToBase64Url()}"}""")
                .shouldBeInstanceOf<SelfAttestation>()
            "decodes and keeps its bytes" {
                decoded.rawCertificate shouldBe garbage
            }
            "throws when the certificate is accessed, on every access" {
                shouldThrow<SerializationException> { decoded.certificate }
                shouldThrow<SerializationException> { decoded.certificate }
            }
        }
    }

    "An Android key attestation" - {
        "decoded parses its chain on access" {
            val decoded = Attestation.fromJSON(Json.encodeToString<Attestation>(AndroidKeystoreAttestation(listOf(der, der))))
                .shouldBeInstanceOf<AndroidKeystoreAttestation>()
            decoded.certificateChain shouldBe listOf(certificate, certificate)
        }
        "with a malformed certificate" - {
            val decoded = Attestation.fromJSON(Json.encodeToString<Attestation>(AndroidKeystoreAttestation(listOf(der, garbage))))
                .shouldBeInstanceOf<AndroidKeystoreAttestation>()
            "decodes and keeps its bytes" {
                decoded.rawCertificateChain[1] shouldBe garbage
            }
            "throws when the chain is accessed, on every access" {
                shouldThrow<SerializationException> { decoded.certificateChain }
                shouldThrow<SerializationException> { decoded.certificateChain }
            }
        }
        "equals one with the same bytes in other arrays" {
            AndroidKeystoreAttestation(listOf(der.copyOf())) shouldBe AndroidKeystoreAttestation(listOf(der.copyOf()))
        }
        "hashes like one with the same bytes in other arrays" {
            AndroidKeystoreAttestation(listOf(der.copyOf())).hashCode() shouldBe
                AndroidKeystoreAttestation(listOf(der.copyOf())).hashCode()
        }
        "differs from one with the certificates in another order" {
            AndroidKeystoreAttestation(listOf(der, garbage)) shouldNotBe AndroidKeystoreAttestation(listOf(garbage, der))
        }
    }
}

private fun ByteArray.encodeToBase64Url(): String =
    kotlin.io.encoding.Base64.UrlSafe.withPadding(kotlin.io.encoding.Base64.PaddingOption.ABSENT).encode(this)

/** A self-signed P-384 certificate. */
private val certificatePem = """
    -----BEGIN CERTIFICATE-----
    MIIBnDCCASOgAwIBAgICEmcwCgYIKoZIzj0EAwMwHjEcMBoGA1UEAwwTU2lnbnVt
    IERvY3MgRXhhbXBsZTAgFw0yNjEyMDcxMzM4MjhaGA8yMTI2MTExMzEzMzgyOFow
    HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTB2MBAGByqGSM49AgEGBSuB
    BAAiA2IABP3GHGKTu1ALadOgdT4yrMpTtI5sxpeTSoTC40ocOHNWxWw9FLsTYTKv
    iP4KUdCz9sIR896gwjaI+Viwbx225hHtMgCKgM02uDSkQhKmxFQHxi6637Vo31M3
    Inh5ZqQfIqMyMDAwHQYDVR0OBBYEFCHQjy+jP8cfRN7+F3f2y3miAy09MA8GA1Ud
    EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDZwAwZAIwDuQ2fIn6hwUrLAYSVsFwB0N+
    OCif6amcaYbkEk9SDgmYSRcqNzsrTTlfOCCuKVS/AjBodhf4DLjNgCKX9bKB6JsA
    U9M3j7ZfZucPGRpG8wLR4JhLDRRYSS2nMfG7/PbrxRA=
    -----END CERTIFICATE-----
""".trimIndent()
