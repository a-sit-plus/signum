package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.toJcaCertificate
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

/** The example ECDSA-with-SHA-384 signature, parsed from its JCA (DER) encoding. */
private fun jcaSignature() = EcdsaAlgorithm.withSHA384.parseJCASignature(hexToBytes(CoreExampleFixtures.signatureDerHex))

val JcaConversionExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "The example public key in the JCA" - {
        "converts back to itself" {
            val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            // --8<-- [start:core-jca-pubkey]
        /* (1)! */ val jcaKey: java.security.PublicKey = publicKey.toJcaPublicKey()
        /* (2)! */ val backAgain: PublicKey = jcaKey.toPublicKey()
            // --8<-- [end:core-jca-pubkey]
            backAgain shouldBe publicKey
        }
        "is an EC key" {
            PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).toJcaPublicKey().algorithm shouldBe "EC"
        }
    }

    "The example private key in the JCA" - {
        "converts back to itself" {
            val privateKey = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem)
            // --8<-- [start:core-jca-privkey]
        /* (1)! */ val jcaKey: java.security.PrivateKey = privateKey.toJcaPrivateKey()
        /* (2)! */ val backAgain: PrivateKey = jcaKey.toPrivateKey()
            // --8<-- [end:core-jca-privkey]
            backAgain shouldBe privateKey
        }
        "is an EC key" {
            PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem).toJcaPrivateKey().algorithm shouldBe "EC"
        }
    }

    "The example signature in the JCA" - {
        "verifies with a JCA Signature instance" {
            val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            val derSignature = hexToBytes(CoreExampleFixtures.signatureDerHex)
            val message = CoreExampleFixtures.signedMessage
            // --8<-- [start:core-jca-signature]
            val algorithm = EcdsaAlgorithm.withSHA384
        /* (1)! */ val signature = algorithm.parseJCASignature(derSignature)
        /* (2)! */ val jca = algorithm.getJCASignatureInstance()
            jca.initVerify(publicKey.toJcaPublicKey())
            jca.update(message)
        /* (3)! */ val valid = jca.verify(signature.jcaSignatureBytes)
            // --8<-- [end:core-jca-signature]
            valid shouldBe true
        }
        "parses as an ECDSA signature" {
            (jcaSignature() is EcdsaSignature) shouldBe true
        }
        "re-encodes to the JCA bytes it was parsed from" {
            jcaSignature().jcaSignatureBytes.toList() shouldBe hexToBytes(CoreExampleFixtures.signatureDerHex).toList()
        }
    }

    "The example certificate in the JCA" - {
        "converts back to itself" {
            val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem)
            // --8<-- [start:core-jca-certificate]
        /* (1)! */ val jcaCertificate: java.security.cert.X509Certificate = certificate.toJcaCertificate()
        /* (2)! */ val backAgain: Certificate = jcaCertificate.toKmpCertificate()
            // --8<-- [end:core-jca-certificate]
            backAgain shouldBe certificate
        }
        "has the example subject" {
            Certificate.fromAsn1(CoreExampleFixtures.certificatePem).toJcaCertificate()
                .subjectX500Principal.name shouldBe "CN=Signum Docs Example"
        }
    }
}
