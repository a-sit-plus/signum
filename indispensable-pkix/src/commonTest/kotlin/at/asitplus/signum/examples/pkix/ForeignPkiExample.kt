package at.asitplus.signum.examples.pkix

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.pki.root
import at.asitplus.signum.indispensable.pki.attributes.commonNames
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.SubjectKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.toRfc2253String
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.io.encoding.Base64

private fun foreignLeaf() = Certificate.fromAsn1.list(foreignChainPem).toList().leaf

private fun malformedExtension() = CertificateExtension.fromAsn1("300c0603551d200101ff04023001".hexToByteArray())

/** E3: working with someone else's PKI. [foreignChainPem] is a chain issued by a third party. */
val ForeignPkiExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installPkix()

    "A foreign chain" - {
        "parses into a leaf and the root that issued it" {
            // --8<-- [start:pkix-foreign-parse]
        /* (1)! */ Signum.installPkix()

        /* (2)! */ val chain: CertificateChain = Certificate.fromAsn1.list(foreignChainPem).toList()
        /* (3)! */ val leaf = chain.leaf
        /* (4)! */ val root = chain.root
            // --8<-- [end:pkix-foreign-parse]
            chain shouldHaveSize 2
            leaf.tbsCertificate.issuerName shouldBe root.tbsCertificate.subjectName
        }
        "is read through typed extensions and names" {
            val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
            val leaf = chain.leaf
            val root = chain.root

            // --8<-- [start:pkix-foreign-typed]
        /* (1)! */ val keyUsage = leaf.findExtension<KeyUsage>()
            val authorityKey = leaf.findExtension<AuthorityKeyIdentifier>()
        /* (2)! */ val rootIsCa = root.findExtension<BasicConstraints>()
            val rootKeyId = root.findExtension<SubjectKeyIdentifier>()

        /* (3)! */ val subjectCommonName = leaf.tbsCertificate.subjectName.commonNames.single().text
        /* (4)! */ val issuerName = leaf.tbsCertificate.issuerName.toRfc2253String()
            // --8<-- [end:pkix-foreign-typed]
            keyUsage?.keyUsage shouldBe setOf(UsageBit.DIGITAL_SIGNATURE, UsageBit.DECIPHER_ONLY)
            authorityKey?.keyIdentifier?.toList() shouldBe listOf<Byte>(1, 2, 3, 4)
            rootIsCa?.ca shouldBe true
            rootKeyId?.keyIdentifier?.toList() shouldBe authorityKey?.keyIdentifier?.toList()
            subjectCommonName shouldBe "*.google.com"
            issuerName shouldBe "CN=FakeCertificateAuthority,OU=Eng,O=Google,L=London,ST=London,C=GB"
        }
        "has a critical KeyUsage on its leaf" {
            foreignLeaf().findExtension<KeyUsage>()?.critical shouldBe true
        }
        "limits the path length of its root to 10" {
            Certificate.fromAsn1.list(foreignChainPem).toList().root
                .findExtension<BasicConstraints>()?.pathLenConstraint shouldBe 10u
        }
    }

    "An extension nobody knows" - {
        "stays readable with its OID and criticality" {
            val leaf = foreignLeaf()

            // --8<-- [start:pkix-foreign-unknown]
        /* (1)! */ val criticalExtensions = leaf.tbsCertificate.extensions.filter { it.critical }
            val criticalOids = criticalExtensions.map { it.oid }

        /* (2)! */ @OptIn(SignumInternals::class)
            val unknown = leaf.tbsCertificate.extensions
                .filterIsInstance<CertificateExtension.Unknown>()
                .map { it.oid to it.critical }
        /* (3)! */ val (unknownOid, unknownIsCritical) = unknown.single()
            // --8<-- [end:pkix-foreign-unknown]
            criticalOids shouldContain ObjectIdentifier("2.5.29.15.9.9.9.9")
            unknownOid shouldBe ObjectIdentifier("2.5.29.15.9.9.9.9")
            unknownIsCritical shouldBe true
        }
        "counts among the two critical extensions of the leaf" {
            foreignLeaf().tbsCertificate.extensions.filter { it.critical } shouldHaveSize 2
        }
        "is listed among the critical extension OIDs of the leaf" {
            foreignLeaf().criticalExtensionOids shouldContain ObjectIdentifier("2.5.29.15.9.9.9.9")
        }
        "is not lost" {
            foreignLeaf().tbsCertificate.extensions shouldHaveSize 3
        }
    }

    "Re-encoding a parsed chain of two certificates yields the original bytes" {
        // --8<-- [start:pkix-foreign-reencode]
    /* (1)! */ val originals = Regex("-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----")
            .findAll(foreignChainPem)
            .map { Base64.Mime.decode(it.groupValues[1]) }
            .toList()

    /* (2)! */ val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
    /* (3)! */ val reencoded = chain.map { it.asn1.toDer() }

    /* (4)! */ reencoded.map { it.toList() } shouldBe originals.map { it.toList() }
        // --8<-- [end:pkix-foreign-reencode]
        originals shouldHaveSize 2
    }

    "A malformed extension body" - {
        "re-encodes exactly" {
            // --8<-- [start:pkix-foreign-malformed]
        /* (1)! */ val der = "300c0603551d200101ff04023001".hexToByteArray()

        /* (2)! */ val extension = CertificateExtension.fromAsn1(der)
        /* (3)! */ val reencoded = extension.asn1.toDer()
        /* (4)! */ reencoded.toList() shouldBe der.toList()
            // --8<-- [end:pkix-foreign-malformed]
        }
        "is kept as an unknown extension" {
            @OptIn(SignumInternals::class)
            malformedExtension().shouldBeInstanceOf<CertificateExtension.Unknown>()
        }
        "keeps its OID" {
            malformedExtension().oid shouldBe ObjectIdentifier("2.5.29.32")
        }
        "keeps its criticality" {
            malformedExtension().critical shouldBe true
        }
    }
}
