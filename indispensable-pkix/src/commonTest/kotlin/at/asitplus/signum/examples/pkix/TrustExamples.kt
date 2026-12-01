package at.asitplus.signum.examples.pkix

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.TrustAnchor
import at.asitplus.signum.indispensable.pki.TrustStore
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.pki.root
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

/** Trust anchors and trust stores for `indispensable-pkix.md`. These are plain data, no validation takes place. */
val TrustExamples by testSuite {
    test("A trust anchor is built from a certificate or from a name and a key") {
        // --8<-- [start:pkix-trustanchor]
        /* (1)! */ val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
        val leaf = chain.leaf
        val issuer = chain.root

        /* (2)! */ val certificateAnchor = TrustAnchor.Certificate(issuer)
        /* (3)! */ val keyAnchor = TrustAnchor.PublicKey(issuer.publicKey, issuer.tbsCertificate.subjectName)

        /* (4)! */ val certificateMatches = certificateAnchor.matchesCertificate(issuer)
        val keyMatches = keyAnchor.matchesCertificate(issuer)
        /* (5)! */ val leafMatches = certificateAnchor.matchesCertificate(leaf)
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
        // --8<-- [start:pkix-truststore]
        /* (1)! */ val issuer = Certificate.fromAsn1.list(foreignChainPem).toList().root
        /* (2)! */ val anchor = TrustAnchor.Certificate(issuer)
        /* (3)! */ val trustStore = TrustStore(setOf(anchor))

        /* (4)! */ val anchors = trustStore.anchors
        // --8<-- [end:pkix-truststore]
        anchors.size shouldBe 1
        anchors.single() shouldBe anchor
        anchors.single().matchesCertificate(issuer) shouldBe true
    }
}
