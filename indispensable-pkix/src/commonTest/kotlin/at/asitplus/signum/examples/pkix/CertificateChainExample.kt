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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import kotlin.time.Instant

/** The key identifier the example derives: the SHA-256 digest of the DER-encoded public key. */
private suspend fun keyIdentifier(publicKey: PublicKey) = Digest.SHA256.digest(publicKey.asn1.toDer())

private suspend fun p384Signer() = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }

/** Everything the example creates, rebuilt the same way, for the checks that are not part of a snippet. */
private class MiniPki(
    val validFrom: Instant,
    val validUntil: Instant,
    val rootSigner: Signer,
    val intermediateSigner: Signer,
    val leafSigner: Signer,
    val rootName: Name,
    val intermediateName: Name,
    val rootKeyId: ByteArray,
    val intermediateKeyId: ByteArray,
    val root: Certificate,
    val intermediate: Certificate,
    val leaf: Certificate,
)

private suspend fun miniPki(): MiniPki {
    val validFrom = Instant.parse("2025-01-01T00:00:00Z")
    val validUntil = Instant.parse("2035-01-01T00:00:00Z")
    val rootSigner = p384Signer()
    val intermediateSigner = p384Signer()
    val leafSigner = p384Signer()
    val rootName = Name(listOf(
        RelativeDistinguishedName(Organization("Example PKI")),
        RelativeDistinguishedName(CommonName("Example Root CA")),
    ))
    val intermediateName = Name(listOf(
        RelativeDistinguishedName(Organization("Example PKI")),
        RelativeDistinguishedName(CommonName("Example Issuing CA")),
    ))
    val rootKeyId = keyIdentifier(rootSigner.publicKey)
    val intermediateKeyId = keyIdentifier(intermediateSigner.publicKey)
    val leafKeyId = keyIdentifier(leafSigner.publicKey)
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
                AuthorityKeyIdentifier(keyIdentifier = rootKeyId),
            ),
        )
    )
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
    return MiniPki(
        validFrom, validUntil, rootSigner, intermediateSigner, leafSigner, rootName, intermediateName,
        rootKeyId, intermediateKeyId, root, intermediate, leaf,
    )
}

/** E1: a mini PKI. A root CA, an intermediate CA and a leaf certificate are created and exported as PEM. */
val CertificateChainExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    Signum.installPkix()

    "The key setup" - {
        "creates a distinct Supreme signer per certificate within one validity window" {
            // --8<-- [start:pkix-chain-keys]
        /* (1)! */ Signum.installSupreme()
        /* (2)! */ Signum.installPkix()

        /* (3)! */ val validFrom = Instant.parse("2025-01-01T00:00:00Z")
            val validUntil = Instant.parse("2035-01-01T00:00:00Z")

        /* (4)! */ val rootSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
            val intermediateSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
            val leafSigner = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1; digest = Digest.SHA384 } }
            // --8<-- [end:pkix-chain-keys]
            setOf(rootSigner.publicKey, intermediateSigner.publicKey, leafSigner.publicKey) shouldHaveSize 3
            (validFrom < validUntil) shouldBe true
        }
    }

    "The root certificate" - {
        "is a CA that allows one intermediate below it" {
            val pki = miniPki()
            val validFrom = pki.validFrom
            val validUntil = pki.validUntil
            val rootSigner = pki.rootSigner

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
        }
        "is signed by the root key" {
            val pki = miniPki()
            pki.rootSigner.makeVerifier().verify(pki.root)
        }
        "names its own key as its authority key" {
            val root = miniPki().root
            root.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
                root.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()
        }
        "derives its key identifier from its public key" {
            val pki = miniPki()
            pki.rootKeyId.toList() shouldBe Digest.SHA256.digest(pki.root.publicKey.asn1.toDer()).toList()
        }
    }

    "The intermediate certificate" - {
        "is a CA that allows no CA below it" {
            val pki = miniPki()
            val validFrom = pki.validFrom
            val validUntil = pki.validUntil
            val rootSigner = pki.rootSigner
            val intermediateSigner = pki.intermediateSigner
            val rootName = pki.rootName
            val rootKeyId = pki.rootKeyId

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
        }
        "is issued by the root" {
            val pki = miniPki()
            pki.intermediate.tbsCertificate.issuerName shouldBe pki.root.tbsCertificate.subjectName
        }
        "is signed by the root key" {
            val pki = miniPki()
            pki.rootSigner.makeVerifier().verify(pki.intermediate)
        }
        "names the root key as its authority key" {
            val pki = miniPki()
            pki.intermediate.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
                pki.root.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()
        }
    }

    "The leaf certificate" - {
        "is for server authentication" {
            val pki = miniPki()
            val validFrom = pki.validFrom
            val validUntil = pki.validUntil
            val intermediateSigner = pki.intermediateSigner
            val leafSigner = pki.leafSigner
            val intermediateName = pki.intermediateName
            val intermediateKeyId = pki.intermediateKeyId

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
        }
        "names its host names as subject alternative names" {
            miniPki().leaf.findExtension<SubjectAlternativeName>()?.generalNames shouldBe
                listOf(DNSName("www.example.com"), DNSName("example.com"))
        }
        "names the intermediate key as its authority key" {
            val pki = miniPki()
            pki.leaf.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe pki.intermediateKeyId.toList()
            pki.leaf.findExtension<AuthorityKeyIdentifier>()?.keyIdentifier?.toList() shouldBe
                pki.intermediate.findExtension<SubjectKeyIdentifier>()?.keyIdentifier?.toList()
        }
        "is signed by the intermediate key" {
            val pki = miniPki()
            pki.intermediateSigner.makeVerifier().verify(pki.leaf)
        }
    }

    "The chain exported as PEM" - {
        "holds three certificates" {
            val pki = miniPki()
            val leaf = pki.leaf
            val intermediate = pki.intermediate
            val root = pki.root

            // --8<-- [start:pkix-chain-pem]
        /* (1)! */ val chain: CertificateChain = listOf(leaf, intermediate, root)
        /* (2)! */ val chainPem = chain.joinToString("\n") { it.asn1.toPem() }
            // --8<-- [end:pkix-chain-pem]
            chainPem.lines().count { it == "-----BEGIN CERTIFICATE-----" } shouldBe 3
        }
        "starts with the leaf and ends with the root" {
            val pki = miniPki()
            val chain: CertificateChain = listOf(pki.leaf, pki.intermediate, pki.root)
            chain.leaf shouldBe pki.leaf
            chain.root shouldBe pki.root
        }
        "parses back into the same certificates" {
            val pki = miniPki()
            val chain: CertificateChain = listOf(pki.leaf, pki.intermediate, pki.root)
            val parsed = Certificate.fromAsn1.list(chain.joinToString("\n") { it.asn1.toPem() }).toList()
            parsed shouldHaveSize 3
            parsed.map { it.tbsCertificate.subjectName } shouldBe chain.map { it.tbsCertificate.subjectName }
            parsed.map { it.asn1.toDer().toList() } shouldBe chain.map { it.asn1.toDer().toList() }
        }
    }
}
