package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.asn1
import at.asitplus.signum.indispensable.sign.fromAsn1
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

val KeyExamples by testSuite {

    test("core-pubkey-pem-der") {
        // --8<-- [start:core-pubkey-pem-der]
        /* (1)! */ val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        val der: ByteArray = publicKey.asn1.toDer()
        /* (2)! */ val reparsed = PublicKey.fromAsn1(der)
        // --8<-- [end:core-pubkey-pem-der]
        publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_256_R_1
        reparsed shouldBe publicKey
        publicKey.asn1.toPem() shouldBe CoreExampleFixtures.publicKeyPem
    }

    test("core-privkey-pkcs8-sec1") {
        // --8<-- [start:core-privkey-pkcs8-sec1]
        /* (1)! */ val fromPkcs8 = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem)
        /* (2)! */ val fromSec1 = PrivateKey.fromAsn1(CoreExampleFixtures.sec1PrivateKeyPem)
        val pkcs8Pem = fromPkcs8.asn1.toPem()
        /* (3)! */ val sec1Pem = (fromSec1 as EcdsaPrivateKey).asn1.sec1.toPem()
        // --8<-- [end:core-privkey-pkcs8-sec1]
        fromPkcs8 shouldBe fromSec1
        pkcs8Pem shouldBe CoreExampleFixtures.pkcs8PrivateKeyPem
        sec1Pem shouldBe CoreExampleFixtures.sec1PrivateKeyPem
    }

    test("core-pubkey-derive") {
        val privateKey = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem) as EcdsaPrivateKey
        // --8<-- [start:core-pubkey-derive]
        /* (1)! */ val scalar = privateKey.privateKey
        /* (2)! */ val derived = EcdsaPrivateKey.WithPublicKey(scalar, ECCurve.SECP_256_R_1)
        val publicKey = derived.publicKey
        // --8<-- [end:core-pubkey-derive]
        publicKey shouldBe PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        derived shouldBe privateKey
    }
}
