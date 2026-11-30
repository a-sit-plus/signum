package at.asitplus.signum.examples.pkix

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.TrustAnchor
import at.asitplus.signum.indispensable.pki.TrustStore
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

/** Trust anchors and trust stores for `indispensable-pkix.md`. These are plain data, no validation takes place. */
val TrustExamples by testSuite {
    test("A trust anchor is built from a certificate or from a name and a key") {
        val (leaf, issuer) = Certificate.fromAsn1.list(foreignChainPem).toList()

        // --8<-- [start:pkix-trustanchor]
        val certificateAnchor = TrustAnchor.Certificate(issuer)
        val keyAnchor = TrustAnchor.PublicKey(issuer.publicKey, issuer.tbsCertificate.subjectName)

        val certificateMatches = certificateAnchor.matchesCertificate(issuer)
        val keyMatches = keyAnchor.matchesCertificate(issuer)
        val leafMatches = certificateAnchor.matchesCertificate(leaf)
        // --8<-- [end:pkix-trustanchor]
        certificateMatches shouldBe true
        keyMatches shouldBe true
        leafMatches shouldBe false
        certificateAnchor.principal shouldBe issuer.tbsCertificate.subjectName
        certificateAnchor.publicKey shouldBe issuer.publicKey
        keyAnchor.cert shouldBe null
        keyAnchor.matchesCertificate(leaf) shouldBe false
    }

    test("A trust store hands out a fixed set of anchors") {
        val issuer = Certificate.fromAsn1.list(foreignChainPem).last()

        // --8<-- [start:pkix-truststore]
        val anchor = TrustAnchor.Certificate(issuer)
        val trustStore = TrustStore(setOf(anchor))

        val anchors = trustStore.anchors
        // --8<-- [end:pkix-truststore]
        anchors.size shouldBe 1
        anchors.single() shouldBe anchor
        anchors.single().matchesCertificate(issuer) shouldBe true
    }
}
