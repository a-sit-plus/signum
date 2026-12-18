package at.asitplus.signum.examples.pkix

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.ExperimentalPkiApi
import at.asitplus.signum.indispensable.pki.TrustAnchor
import at.asitplus.signum.indispensable.pki.TrustStore
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.pki.root
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private fun foreignChain() = Certificate.fromAsn1.list(foreignChainPem).toList()

/** Trust anchors and trust stores for `indispensable-pkix.md`. These are plain data, no validation takes place. */
val TrustExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "A trust anchor" - {
        "built from a certificate or from a name and a key matches the issuer but not the leaf" {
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
        }
        "built from a certificate" - {
            "takes its principal from the subject name" {
                val issuer = foreignChain().root
                TrustAnchor.Certificate(issuer).principal shouldBe issuer.tbsCertificate.subjectName
            }
            "takes the certificate's public key" {
                val issuer = foreignChain().root
                TrustAnchor.Certificate(issuer).publicKey shouldBe issuer.publicKey
            }
        }
        "built from a name and a key" - {
            "has no certificate" {
                val issuer = foreignChain().root
                TrustAnchor.PublicKey(issuer.publicKey, issuer.tbsCertificate.subjectName).cert shouldBe null
            }
            "does not match the leaf" {
                val chain = foreignChain()
                val issuer = chain.root
                TrustAnchor.PublicKey(issuer.publicKey, issuer.tbsCertificate.subjectName)
                    .matchesCertificate(chain.leaf) shouldBe false
            }
        }
    }

    "A trust store" - {
        "hands out the anchors it was built with" {
            // --8<-- [start:pkix-truststore]
        /* (1)! */ val issuer = Certificate.fromAsn1.list(foreignChainPem).toList().root
        /* (2)! */ val anchor = TrustAnchor.Certificate(issuer)

        /* (3)! */ @OptIn(ExperimentalPkiApi::class)
            val trustStore = TrustStore(setOf(anchor))

            @OptIn(ExperimentalPkiApi::class)
        /* (4)! */ val anchors = trustStore.anchors
            // --8<-- [end:pkix-truststore]
            anchors.size shouldBe 1
            anchors.single() shouldBe anchor
        }
        "hands out anchors that match their certificate" {
            val issuer = foreignChain().root
            @OptIn(ExperimentalPkiApi::class)
            TrustStore(setOf(TrustAnchor.Certificate(issuer))).anchors.single().matchesCertificate(issuer) shouldBe true
        }
    }
}
