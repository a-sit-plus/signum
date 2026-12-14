package at.asitplus.signum.indispensable

import at.asitplus.signum.indispensable.io.CertificateChainBytesBase64UrlSerializer
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json

val CertificateChainBytesTest by matrixSuite {
    val certificate = Certificate.fromAsn1(certificatePem)
    val der = certificate.asn1.toDer()
    val garbage = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)

    "A malformed certificate" - {
        val chain = CertificateChainBytes(listOf(der, garbage))
        "does not stop the chain from being built" {
            chain.size shouldBe 2
        }
        "fails when the chain is parsed, on every access" {
            shouldThrow<SerializationException> { chain.parsed }
            shouldThrow<SerializationException> { chain.parsed }
        }
        "decodes from JSON and fails only when parsed" {
            val json = Json.encodeToString(CertificateChainBytesBase64UrlSerializer, chain)
            val decoded = Json.decodeFromString(CertificateChainBytesBase64UrlSerializer, json)
            decoded shouldBe chain
            shouldThrow<SerializationException> { decoded.parsed }
        }
    }

    "An empty chain is rejected with a SerializationException" {
        shouldThrow<SerializationException> { CertificateChainBytes(emptyList<ByteArray>()) }
    }

    "Chains with the same bytes are equal and hash alike" {
        val a = CertificateChainBytes(listOf(der.copyOf()))
        val b = CertificateChainBytes(listOf(der.copyOf()))
        a shouldBe b
        a.hashCode() shouldBe b.hashCode()
    }

    "Chains in a different order are not equal" {
        CertificateChainBytes(listOf(der, garbage)) shouldNotBe CertificateChainBytes(listOf(garbage, der))
    }

    "A chain built from bytes does not share them with the caller" {
        val bytes = der.copyOf()
        val chain = CertificateChainBytes(listOf(bytes))
        bytes[bytes.lastIndex] = (bytes.last() + 1).toByte()
        chain.encoded.single() shouldBe der
    }

    "A chain built from certificates" - {
        val chain = CertificateChainBytes(listOf(certificate))
        "returns those certificates as parsed" {
            chain.parsed.single() shouldBeSameInstanceAs certificate
        }
        "equals the chain built from their bytes" {
            chain shouldBe CertificateChainBytes(listOf(der))
        }
    }

    "A self attestation" - {
        val attestation = SelfAttestation(certificate)
        val json = Json.encodeToString<Attestation>(attestation)
        "keeps its wire format of one base64url string" {
            Json.parseToJsonElement(json).toString() shouldBe
                """{"typ":"self","x5c":"${der.encodeToBase64Url()}"}"""
        }
        "round-trips" {
            Attestation.fromJSON(json) shouldBe attestation
        }
        "with a malformed certificate decodes, and fails only when the certificate is accessed" {
            val decoded = Attestation.fromJSON("""{"typ":"self","x5c":"${garbage.encodeToBase64Url()}"}""")
                .shouldBeInstanceOf<SelfAttestation>()
            shouldThrow<SerializationException> { decoded.certificate }
        }
    }

    "An Android key attestation with a malformed certificate decodes, and fails only when parsed" {
        val chain = CertificateChainBytes(listOf(garbage))
        val decoded = Attestation.fromJSON(Json.encodeToString<Attestation>(AndroidKeystoreAttestation(chain)))
            .shouldBeInstanceOf<AndroidKeystoreAttestation>()
        decoded.certificateChain shouldBe chain
        shouldThrow<SerializationException> { decoded.certificateChain.parsed }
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
