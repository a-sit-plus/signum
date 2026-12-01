package at.asitplus.signum.legacy.asn1

import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.X509SignatureAlgorithm
import at.asitplus.signum.indispensable.asn1.Asn1Element
import at.asitplus.signum.indispensable.asn1.Asn1Sequence
import at.asitplus.signum.indispensable.asn1.encoding.Asn1
import at.asitplus.signum.indispensable.asn1.encoding.parse
import at.asitplus.signum.indispensable.asn1.encodeToPEM
import at.asitplus.signum.indispensable.pki.X509Certificate
import io.kotest.matchers.shouldBe
import kotlin.test.Test

private val legacyPublicKeyPem = """
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgjyXZYcEscy6lVaLJak6IHXlf93H
    0f6PjH/jTZ/NA+y6ezmZmnD1HryMwYxrBpjZY3KjDUzsz5US0x6LYCEpNQ==
    -----END PUBLIC KEY-----
""".trimIndent()

private val legacyCertificatePem = """
    -----BEGIN CERTIFICATE-----
    MIIBYDCCAQagAwIBAgICEmcwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTU2lnbnVt
    IERvY3MgRXhhbXBsZTAgFw0yNjExMzAyMDE3MzNaGA8yMTI2MTEwNjIwMTczM1ow
    HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTBZMBMGByqGSM49AgEGCCqG
    SM49AwEHA0IABII8l2WHBLHMupVWiyWpOiB15X/dx9H+j4x/402fzQPsuns5mZpw
    9R68jMGMawaY2WNyow1M7M+VEtMei2AhKTWjMjAwMB0GA1UdDgQWBBS9P9l8ukrG
    jqVG8q6zSI5nB8gjijAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUC
    IEYaUTt3AFEWHqbjOefASqnWLtm6jljwfC5F9VEurROAAiEA7xRzWjl00X1+iupv
    8gYoE/AzAPsT0ZYe5VkkUx9pM1g=
    -----END CERTIFICATE-----
""".trimIndent()

private val legacyPublicKeyDer = CryptoPublicKey.decodeFromPem(legacyPublicKeyPem).getOrThrow().encodeToDer()
private val legacyCertificateDer = X509Certificate.decodeFromPem(legacyCertificatePem).getOrThrow().encodeToDer()

class LegacyAsn1Examples {
    @Test
    fun legacyAsn1KeyFormats() {
        // --8<-- [start:legacy-asn1-key]
        /* (1)! */ val fromDer = CryptoPublicKey.decodeFromDer(legacyPublicKeyDer)
        /* (2)! */ val fromPem = CryptoPublicKey.decodeFromPem(legacyPublicKeyPem).getOrThrow()
        /* (3)! */ val fromTlv = CryptoPublicKey.decodeFromTlv(Asn1Element.parse(legacyPublicKeyDer) as Asn1Sequence)

        /* (4)! */ val der = fromDer.encodeToDer()
        /* (5)! */ val pem = fromPem.encodeToPEM().getOrThrow()
        /* (6)! */ val tlv = fromTlv.encodeToTlv()
        // --8<-- [end:legacy-asn1-key]
        fromDer shouldBe fromPem
        fromTlv shouldBe fromPem
        CryptoPublicKey.decodeFromDer(der) shouldBe fromPem
        CryptoPublicKey.decodeFromPem(pem).getOrThrow() shouldBe fromPem
        CryptoPublicKey.decodeFromTlv(tlv) shouldBe fromPem
    }

    @Test
    fun legacyAlgorithmIdentifiersUsedTlvEncoding() {
        // --8<-- [start:legacy-asn1-algorithm]
        /* (1)! */ val algorithm = X509SignatureAlgorithm.ES256
        /* (2)! */ val tlv = algorithm.encodeToTlv()
        /* (3)! */ val decoded = X509SignatureAlgorithm.decodeFromTlv(tlv)
        // --8<-- [end:legacy-asn1-algorithm]
        decoded shouldBe algorithm
    }

    @Test
    fun legacyAsn1StructuresEmbeddedEncodableValues() {
        val key = CryptoPublicKey.decodeFromPem(legacyPublicKeyPem).getOrThrow()
        // --8<-- [start:legacy-asn1-builder]
        /* (1)! */ val structure = Asn1.Sequence { +key.encodeToTlv() }
        // --8<-- [end:legacy-asn1-builder]
        structure.children.single() shouldBe key.encodeToTlv()
    }

    @Test
    fun legacyCertificatesDecodedFromPemAndDer() {
        // --8<-- [start:legacy-asn1-certificate]
        /* (1)! */ val fromPem = X509Certificate.decodeFromPem(legacyCertificatePem).getOrThrow()
        /* (2)! */ val fromDer = X509Certificate.decodeFromDer(legacyCertificateDer)
        // --8<-- [end:legacy-asn1-certificate]
        fromDer shouldBe fromPem
    }
}
