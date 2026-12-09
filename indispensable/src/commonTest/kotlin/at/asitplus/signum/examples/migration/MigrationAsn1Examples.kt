package at.asitplus.signum.examples.migration

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/*
 * Current counterparts of the legacy ASN.1 examples (`docs/migration-legacy/.../asn1/LegacyAsn1Examples.kt`),
 * used by `migration.md`. Same fixtures, same structure.
 */

private val publicKeyPem = """
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgjyXZYcEscy6lVaLJak6IHXlf93H
    0f6PjH/jTZ/NA+y6ezmZmnD1HryMwYxrBpjZY3KjDUzsz5US0x6LYCEpNQ==
    -----END PUBLIC KEY-----
""".trimIndent()

private val certificatePem = """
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

private val publicKeyDer = PublicKey.fromAsn1(publicKeyPem).asn1.toDer()
private val certificateDer = Certificate.fromAsn1(certificatePem).asn1.toDer()

/** The SEQUENCE of the builder example, embedding [publicKey] as its third element. */
private fun keyAnnouncement(publicKey: PublicKey) = Asn1.Sequence {
    +Asn1.Int(1)
    +Asn1.Utf8String("signing key")
    +publicKey.asn1.toTlv()
}

val MigrationAsn1Examples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "A public key" - {
        "re-encodes to its DER, a PEM of itself and its TLV" {
            // --8<-- [start:migration-asn1-key]
        /* (1)! */ val fromDer = PublicKey.fromAsn1(publicKeyDer)
        /* (2)! */ val fromPem = PublicKey.fromAsn1(publicKeyPem)
        /* (3)! */ val fromTlv = PublicKey.fromAsn1(Asn1Element.parse(publicKeyDer))

        /* (4)! */ val der = fromDer.asn1.toDer()
        /* (5)! */ val pem = fromPem.asn1.toPem()
        /* (6)! */ val tlv = fromTlv.asn1.toTlv()
            // --8<-- [end:migration-asn1-key]
            der.contentEquals(publicKeyDer) shouldBe true
            PublicKey.fromAsn1(pem) shouldBe fromPem
            tlv.derEncoded.contentEquals(publicKeyDer) shouldBe true
        }
        "decodes from DER like from PEM" {
            PublicKey.fromAsn1(publicKeyDer) shouldBe PublicKey.fromAsn1(publicKeyPem)
        }
        "decodes from TLV like from PEM" {
            PublicKey.fromAsn1(Asn1Element.parse(publicKeyDer)) shouldBe PublicKey.fromAsn1(publicKeyPem)
        }
    }

    "An algorithm identifier decodes from its TLV" {
        // --8<-- [start:migration-asn1-algorithm]
    /* (1)! */ val algorithm = EcdsaAlgorithm.withSHA256
    /* (2)! */ val tlv = algorithm.asn1.toTlv()
    /* (3)! */ val decoded = SignatureAlgorithm.fromAsn1(tlv)
        // --8<-- [end:migration-asn1-algorithm]
        decoded shouldBe algorithm
    }

    "An awesn1 SEQUENCE built around a Signum public key" - {
        "has three elements" {
            val publicKey = PublicKey.fromAsn1(publicKeyPem)
            // --8<-- [start:migration-asn1-builder]
            val keyAnnouncement = Asn1.Sequence {
                +Asn1.Int(1)
                +Asn1.Utf8String("signing key")
            /* (1)! */ +publicKey.asn1.toTlv()
            }
            // --8<-- [end:migration-asn1-builder]
            keyAnnouncement.children.size shouldBe 3
        }
        "holds the public key as its third element" {
            val publicKey = PublicKey.fromAsn1(publicKeyPem)
            PublicKey.fromAsn1(keyAnnouncement(publicKey).children[2]) shouldBe publicKey
        }
    }

    "A certificate" - {
        "re-encodes to its DER and a PEM of itself" {
            // --8<-- [start:migration-asn1-certificate]
        /* (1)! */ val fromPem = Certificate.fromAsn1(certificatePem)
        /* (2)! */ val fromDer = Certificate.fromAsn1(certificateDer)

        /* (3)! */ val der = fromPem.asn1.toDer()
        /* (4)! */ val pem = fromDer.asn1.toPem()
            // --8<-- [end:migration-asn1-certificate]
            der.contentEquals(certificateDer) shouldBe true
            Certificate.fromAsn1(pem) shouldBe fromPem
        }
        "decodes from DER like from PEM" {
            Certificate.fromAsn1(certificateDer) shouldBe Certificate.fromAsn1(certificatePem)
        }
    }
}
