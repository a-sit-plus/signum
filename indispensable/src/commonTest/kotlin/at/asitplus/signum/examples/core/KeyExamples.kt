package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.fromAsn1
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

val KeyExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "The example PEM public key" - {
        "re-parses from its DER encoding to itself" {
            // --8<-- [start:core-pubkey-pem-der]
        /* (1)! */ val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
            val der: ByteArray = publicKey.asn1.toDer()
        /* (2)! */ val reparsed = PublicKey.fromAsn1(der)
            // --8<-- [end:core-pubkey-pem-der]
            reparsed shouldBe publicKey
        }
        "decodes as a P-384 ECDSA key" {
            PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
                .shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_384_R_1
        }
        "re-encodes to the same PEM" {
            PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem).asn1.toPem() shouldBe CoreExampleFixtures.publicKeyPem
        }
    }

    "The example private key in PKCS#8 and SEC1" - {
        "re-encodes to the PKCS#8 and SEC1 PEM it was decoded from" {
            // --8<-- [start:core-privkey-pkcs8-sec1]
        /* (1)! */ val fromPkcs8 = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem)
        /* (2)! */ val fromSec1 = PrivateKey.fromAsn1(CoreExampleFixtures.sec1PrivateKeyPem)
            val pkcs8Pem = @OptIn(SecretExposure::class) fromPkcs8.asn1.toPem()
        /* (3)! */ val sec1Pem = @OptIn(SecretExposure::class) (fromSec1 as EcdsaPrivateKey).asn1.sec1.toPem()
            // --8<-- [end:core-privkey-pkcs8-sec1]
            pkcs8Pem shouldBe CoreExampleFixtures.pkcs8PrivateKeyPem
            sec1Pem shouldBe CoreExampleFixtures.sec1PrivateKeyPem
        }
        "decodes to the same key from both" {
            PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem) shouldBe
                PrivateKey.fromAsn1(CoreExampleFixtures.sec1PrivateKeyPem)
        }
    }

    "A private key rebuilt from the example's scalar" - {
        "derives the example public key" {
            val privateKey = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem) as EcdsaPrivateKey
            // --8<-- [start:core-pubkey-derive]
        /* (1)! */ val scalar = @OptIn(SecretExposure::class) privateKey.privateKey
        /* (2)! */ val derived = EcdsaPrivateKey.WithPublicKey(scalar, ECCurve.SECP_384_R_1)
            val publicKey = derived.publicKey
            // --8<-- [end:core-pubkey-derive]
            publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        }
        "equals the decoded private key" {
            val privateKey = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem) as EcdsaPrivateKey
            EcdsaPrivateKey.WithPublicKey(@OptIn(SecretExposure::class) privateKey.privateKey, ECCurve.SECP_384_R_1) shouldBe privateKey
        }
    }
}
