package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.toJcaCertificate
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toKmpCertificate
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val JcaConversionExamples by testSuite {

    test("core-jca-pubkey") {
        val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        // --8<-- [start:core-jca-pubkey]
        val jcaKey: java.security.PublicKey = publicKey.toJcaPublicKey() /* (1)! */
        val backAgain: PublicKey = jcaKey.toPublicKey() /* (2)! */
        // --8<-- [end:core-jca-pubkey]
        jcaKey.algorithm shouldBe "EC"
        backAgain shouldBe publicKey
    }

    test("core-jca-privkey") {
        val privateKey = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem)
        // --8<-- [start:core-jca-privkey]
        val jcaKey: java.security.PrivateKey = privateKey.toJcaPrivateKey() /* (1)! */
        val backAgain: PrivateKey = jcaKey.toPrivateKey() /* (2)! */
        // --8<-- [end:core-jca-privkey]
        jcaKey.algorithm shouldBe "EC"
        backAgain shouldBe privateKey
    }

    test("core-jca-signature") {
        val publicKey = PublicKey.fromAsn1(CoreExampleFixtures.publicKeyPem)
        val derSignature = hexToBytes(CoreExampleFixtures.signatureDerHex)
        val message = CoreExampleFixtures.signedMessage
        // --8<-- [start:core-jca-signature]
        val algorithm = SignatureAlgorithm.ECDSAwithSHA256
        val signature = algorithm.parseJCASignature(derSignature) /* (1)! */
        val jca = algorithm.getJCASignatureInstance() /* (2)! */
        jca.initVerify(publicKey.toJcaPublicKey())
        jca.update(message)
        val valid = jca.verify(signature.jcaSignatureBytes) /* (3)! */
        // --8<-- [end:core-jca-signature]
        valid shouldBe true
        (signature is EcdsaSignature) shouldBe true
        signature.jcaSignatureBytes.toList() shouldBe derSignature.toList()
    }

    test("core-jca-certificate") {
        val certificate = Certificate.fromAsn1(CoreExampleFixtures.certificatePem)
        // --8<-- [start:core-jca-certificate]
        val jcaCertificate: java.security.cert.X509Certificate = certificate.toJcaCertificate() /* (1)! */
        val backAgain: Certificate = jcaCertificate.toKmpCertificate() /* (2)! */
        // --8<-- [end:core-jca-certificate]
        jcaCertificate.subjectX500Principal.name shouldBe "CN=Signum Docs Example"
        backAgain shouldBe certificate
    }
}
