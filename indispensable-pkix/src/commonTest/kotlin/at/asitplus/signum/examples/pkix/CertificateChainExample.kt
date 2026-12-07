package at.asitplus.signum.examples.pkix

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.serverAuth
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.pki.root
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.SubjectAlternativeName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.ExtendedKeyUsage
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.SubjectKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

/** E1: a mini PKI. A root CA, an intermediate CA and a leaf certificate are created and exported as PEM. */
val CertificateChainExample by testSuite {
    test("A root, an intermediate and a leaf certificate are created with Supreme signers") {
        // --8<-- [start:pkix-chain-keys]
    /* (1)! */ Signum.installSupreme()
    /* (2)! */ Signum.installPkix()

    /* (3)! */ val validFrom = Instant.parse("2025-01-01T00:00:00Z")
        val validUntil = Instant.parse("2035-01-01T00:00:00Z")

    /* (4)! */ val rootSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
        val intermediateSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
        val leafSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
        // --8<-- [end:pkix-chain-keys]

        // --8<-- [start:pkix-chain-root]
    /* (1)! */ val rootName = Name(listOf(
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Root CA")),
        ))
    /* (2)! */ suspend fun keyIdentifier(publicKey: PublicKey) = Digest.SHA256.digest(publicKey.asn1.toDer())
        val rootKeyId = keyIdentifier(rootSigner.publicKey)

    /* (3)! */ val root = rootSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(1),
                signatureAlgorithm = rootSigner.signatureAlgorithm,
            /* (4)! */ issuerName = rootName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = rootName,
                publicKey = rootSigner.publicKey,
                extensions = listOf(
                /* (5)! */ BasicConstraints(ca = true, pathLenConstraint = 1u),
                /* (6)! */ KeyUsage(UsageBit.KEY_CERT_SIGN, UsageBit.CRL_SIGN),
                /* (7)! */ SubjectKeyIdentifier(rootKeyId),
                /* (8)! */ AuthorityKeyIdentifier(keyIdentifier = rootKeyId),
                ),
            )
        )
        // --8<-- [end:pkix-chain-root]
        root.findExtension<BasicConstraints>() shouldBe BasicConstraints(ca = true, pathLenConstraint = 1u)
        rootSigner.makeVerifier().verify(root)
        root.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
            root.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()
        rootKeyId.toList() shouldBe Digest.SHA256.digest(root.publicKey.asn1.toDer()).toList()

        // --8<-- [start:pkix-chain-intermediate]
    /* (1)! */ val intermediateName = Name(listOf(
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Issuing CA")),
        ))
        val intermediateKeyId = keyIdentifier(intermediateSigner.publicKey)

    /* (2)! */ val intermediate = rootSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(2),
                signatureAlgorithm = rootSigner.signatureAlgorithm,
            /* (3)! */ issuerName = rootName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = intermediateName,
            /* (4)! */ publicKey = intermediateSigner.publicKey,
                extensions = listOf(
                /* (5)! */ BasicConstraints(ca = true, pathLenConstraint = 0u),
                    KeyUsage(UsageBit.KEY_CERT_SIGN, UsageBit.CRL_SIGN),
                /* (6)! */ SubjectKeyIdentifier(intermediateKeyId),
                /* (7)! */ AuthorityKeyIdentifier(keyIdentifier = rootKeyId),
                ),
            )
        )
        // --8<-- [end:pkix-chain-intermediate]
        intermediate.findExtension<BasicConstraints>()?.pathLenConstraint shouldBe 0u
        intermediate.tbsCertificate.issuerName shouldBe root.tbsCertificate.subjectName
        rootSigner.makeVerifier().verify(intermediate)
        intermediate.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
            root.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()

        // --8<-- [start:pkix-chain-leaf]
    /* (1)! */ val leafKeyId = keyIdentifier(leafSigner.publicKey)

    /* (2)! */ val leaf = intermediateSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(3),
                signatureAlgorithm = intermediateSigner.signatureAlgorithm,
            /* (3)! */ issuerName = intermediateName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = Name(listOf(RelativeDistinguishedName(CommonName("www.example.com")))),
                publicKey = leafSigner.publicKey,
                extensions = listOf(
                /* (4)! */ BasicConstraints(ca = false),
                /* (5)! */ KeyUsage(UsageBit.DIGITAL_SIGNATURE),
                /* (6)! */ ExtendedKeyUsage(setOf(KnownOIDs.serverAuth)),
                /* (7)! */ SubjectAlternativeName(listOf(DNSName("www.example.com"), DNSName("example.com"))),
                    SubjectKeyIdentifier(leafKeyId),
                /* (8)! */ AuthorityKeyIdentifier(keyIdentifier = intermediateKeyId),
                ),
            )
        )
        // --8<-- [end:pkix-chain-leaf]
        leaf.findExtension<ExtendedKeyUsage>()?.keyUsages shouldBe setOf(KnownOIDs.serverAuth)
        leaf.findExtension<SubjectAlternativeName>()?.generalNames shouldBe
            listOf(DNSName("www.example.com"), DNSName("example.com"))
        leaf.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe intermediateKeyId.toList()
        leaf.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
            intermediate.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()
        intermediateSigner.makeVerifier().verify(leaf)

        // --8<-- [start:pkix-chain-pem]
    /* (1)! */ val chain: CertificateChain = listOf(leaf, intermediate, root)
    /* (2)! */ val chainPem = chain.joinToString("\n") { it.asn1.toPem() }
        // --8<-- [end:pkix-chain-pem]
        chainPem.lines().count { it == "-----BEGIN CERTIFICATE-----" } shouldBe 3
        chain.leaf shouldBe leaf
        chain.root shouldBe root
        val parsed = Certificate.fromAsn1.list(chainPem).toList()
        parsed shouldHaveSize 3
        parsed.map { it.tbsCertificate.subjectName } shouldBe chain.map { it.tbsCertificate.subjectName }
        parsed.map { it.asn1.toDer().toList() } shouldBe chain.map { it.asn1.toDer().toList() }
    }
}
