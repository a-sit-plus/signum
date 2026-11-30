package at.asitplus.signum.examples.pkix

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.serverAuth
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.iosEncoded
import at.asitplus.signum.indispensable.pki.Certificate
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
        Signum.installSupreme()
        Signum.installPkix()

        val validFrom = Instant.parse("2025-01-01T00:00:00Z")
        val validUntil = Instant.parse("2035-01-01T00:00:00Z")

        val rootSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        val intermediateSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        val leafSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
        // --8<-- [end:pkix-chain-keys]

        // --8<-- [start:pkix-chain-root]
        val rootName = Name(listOf(
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Root CA")),
        ))
        val rootKeyId = Digest.SHA1.digest(rootSigner.publicKey.iosEncoded)

        val root = rootSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(1),
                signatureAlgorithm = rootSigner.signatureAlgorithm,
                issuerName = rootName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = rootName,
                publicKey = rootSigner.publicKey,
                extensions = listOf(
                    BasicConstraints(ca = true, pathLenConstraint = 1u),
                    KeyUsage(UsageBit.KEY_CERT_SIGN, UsageBit.CRL_SIGN),
                    SubjectKeyIdentifier(rootKeyId),
                ),
            )
        )
        // --8<-- [end:pkix-chain-root]
        root.isSelfIssued shouldBe true
        root.findExtension<BasicConstraints>() shouldBe BasicConstraints(ca = true, pathLenConstraint = 1u)
        rootSigner.makeVerifier().verify(root)

        // --8<-- [start:pkix-chain-intermediate]
        val intermediateName = Name(listOf(
            RelativeDistinguishedName(Organization("Example PKI")),
            RelativeDistinguishedName(CommonName("Example Issuing CA")),
        ))
        val intermediateKeyId = Digest.SHA1.digest(intermediateSigner.publicKey.iosEncoded)

        val intermediate = rootSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(2),
                signatureAlgorithm = rootSigner.signatureAlgorithm,
                issuerName = rootName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = intermediateName,
                publicKey = intermediateSigner.publicKey,
                extensions = listOf(
                    BasicConstraints(ca = true, pathLenConstraint = 0u),
                    KeyUsage(UsageBit.KEY_CERT_SIGN, UsageBit.CRL_SIGN),
                    SubjectKeyIdentifier(intermediateKeyId),
                    AuthorityKeyIdentifier(keyIdentifier = rootKeyId),
                ),
            )
        )
        // --8<-- [end:pkix-chain-intermediate]
        intermediate.isSelfIssued shouldBe false
        intermediate.findExtension<BasicConstraints>()?.pathLenConstraint shouldBe 0u
        intermediate.tbsCertificate.issuerName shouldBe root.tbsCertificate.subjectName
        rootSigner.makeVerifier().verify(intermediate)

        // --8<-- [start:pkix-chain-leaf]
        val leafKeyId = Digest.SHA1.digest(leafSigner.publicKey.iosEncoded)

        val leaf = intermediateSigner.sign(
            TbsCertificate(
                serialNumber = BigInteger.fromInt(3),
                signatureAlgorithm = intermediateSigner.signatureAlgorithm,
                issuerName = intermediateName,
                validFrom = validFrom,
                validUntil = validUntil,
                subjectName = Name(listOf(RelativeDistinguishedName(CommonName("www.example.com")))),
                publicKey = leafSigner.publicKey,
                extensions = listOf(
                    BasicConstraints(ca = false),
                    KeyUsage(UsageBit.DIGITAL_SIGNATURE),
                    ExtendedKeyUsage(setOf(KnownOIDs.serverAuth)),
                    SubjectAlternativeName(listOf(DNSName("www.example.com"), DNSName("example.com"))),
                    SubjectKeyIdentifier(leafKeyId),
                    AuthorityKeyIdentifier(keyIdentifier = intermediateKeyId),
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
        val chain = listOf(leaf, intermediate, root)
        val chainPem = chain.joinToString("\n") { it.asn1.toPem() }
        // --8<-- [end:pkix-chain-pem]
        chainPem.lines().count { it == "-----BEGIN CERTIFICATE-----" } shouldBe 3
        val parsed = Certificate.fromAsn1.list(chainPem).toList()
        parsed shouldHaveSize 3
        parsed.map { it.tbsCertificate.subjectName } shouldBe chain.map { it.tbsCertificate.subjectName }
        parsed.map { it.asn1.toDer().toList() } shouldBe chain.map { it.asn1.toDer().toList() }
    }
}
