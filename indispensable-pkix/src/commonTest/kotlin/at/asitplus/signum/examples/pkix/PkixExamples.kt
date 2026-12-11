package at.asitplus.signum.examples.pkix

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.SubjectAlternativeName
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.attributes.commonNames
import at.asitplus.signum.indispensable.pki.attributes.Country
import at.asitplus.signum.indispensable.pki.attributes.Organization
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.pki.toRfc4514String
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.signum.indispensable.pki.x500.DirectoryName
import at.asitplus.signum.indispensable.pki.x500.IPAddressName
import at.asitplus.signum.indispensable.pki.x500.RFC822Name
import at.asitplus.signum.indispensable.pki.x500.RegisteredIDName
import at.asitplus.signum.indispensable.pki.x500.UriName
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

/** The general names of the general names example, decoded from their SubjectAlternativeName. */
private fun decodedGeneralNames() = CertificateExtension.fromAsn1(
    SubjectAlternativeName(listOf(
        DNSName("www.example.com"),
        RFC822Name("admin@example.com"),
        UriName("https://example.com/device"),
        IPAddressName.fromString("192.0.2.10"),
        IPAddressName.fromString("2001:db8::/32"),
        DirectoryName(Name.fromString("CN=Example Device,O=Example PKI")),
        RegisteredIDName(ObjectIdentifier("1.2.3.4")),
    )).asn1.toDer()
).shouldBeInstanceOf<SubjectAlternativeName>().generalNames

/** General documentation snippets for `indispensable-pkix.md`. */
val PkixExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installPkix()

    "Installing PKIX makes extensions decode into typed classes" {
        // --8<-- [start:pkix-install]
    /* (1)! */ Signum.installPkix()

    /* (2)! */ val extension = CertificateExtension.fromAsn1(BasicConstraints(ca = true).asn1.toDer())
        // --8<-- [end:pkix-install]
        extension.shouldBeInstanceOf<BasicConstraints>().ca shouldBe true
    }

    "Typed extensions are read from a certificate, absent ones as null" {
        // --8<-- [start:pkix-ext-read]
    /* (1)! */ val leaf = Certificate.fromAsn1.list(foreignChainPem).toList().leaf

    /* (2)! */ val keyUsage = leaf.findExtension<KeyUsage>()
        val authorityKey = leaf.findExtension<AuthorityKeyIdentifier>()
    /* (3)! */ val basicConstraints = leaf.findExtension<BasicConstraints>()
        // --8<-- [end:pkix-ext-read]
        keyUsage?.keyUsage shouldBe setOf(UsageBit.DIGITAL_SIGNATURE, UsageBit.DECIPHER_ONLY)
        authorityKey?.keyIdentifier?.toList() shouldBe listOf<Byte>(1, 2, 3, 4)
        basicConstraints shouldBe null
    }

    "A BasicConstraints extension built from its fields" - {
        "decodes to an equal extension" {
            // --8<-- [start:pkix-ext-build]
        /* (1)! */ val constraints = BasicConstraints(ca = true, pathLenConstraint = 2u)
        /* (2)! */ val der = constraints.asn1.toDer()

        /* (3)! */ val parsed = CertificateExtension.fromAsn1(der)
            // --8<-- [end:pkix-ext-build]
            parsed shouldBe constraints
        }
        "keeps its path length through encoding" {
            CertificateExtension.fromAsn1(BasicConstraints(ca = true, pathLenConstraint = 2u).asn1.toDer())
                .shouldBeInstanceOf<BasicConstraints>().pathLenConstraint shouldBe 2u
        }
        "is critical" {
            BasicConstraints(ca = true, pathLenConstraint = 2u).critical shouldBe true
        }
    }

    "A distinguished name parsed from an RFC 4514 string" - {
        "yields its string, its common name and its country" {
            // --8<-- [start:pkix-dn-rfc4514]
        /* (1)! */ val name = Name.fromString("CN=Example Issuing CA,O=Example PKI,C=AT")

        /* (2)! */ val rfc4514 = name.toRfc4514String()
        /* (3)! */ val commonName = name.commonNames.single().text
        /* (4)! */ val country = name.relativeDistinguishedNames.first().attrsAndValues.single()
            // --8<-- [end:pkix-dn-rfc4514]
            rfc4514 shouldBe "CN=Example Issuing CA,O=Example PKI,C=AT"
            commonName shouldBe "Example Issuing CA"
            country.shouldBeInstanceOf<Country>().text shouldBe "AT"
        }
        "equals the name built from the same attributes" {
            Name.fromString("CN=Example Issuing CA,O=Example PKI,C=AT") shouldBe Name(listOf(
                RelativeDistinguishedName(Country("AT")),
                RelativeDistinguishedName(Organization("Example PKI")),
                RelativeDistinguishedName(CommonName("Example Issuing CA")),
            ))
        }
    }

    "General names in a SubjectAlternativeName" - {
        "decode to their own types" {
            // --8<-- [start:pkix-generalnames]
        /* (1)! */ val names = listOf(
                DNSName("www.example.com"),
                RFC822Name("admin@example.com"),
                UriName("https://example.com/device"),
            /* (2)! */ IPAddressName.fromString("192.0.2.10"),
                IPAddressName.fromString("2001:db8::/32"),
            /* (3)! */ DirectoryName(Name.fromString("CN=Example Device,O=Example PKI")),
                RegisteredIDName(ObjectIdentifier("1.2.3.4")),
            )
        /* (4)! */ val subjectAlternativeName = SubjectAlternativeName(names)

        /* (5)! */ val decoded = CertificateExtension.fromAsn1(subjectAlternativeName.asn1.toDer())
                .shouldBeInstanceOf<SubjectAlternativeName>()
            // --8<-- [end:pkix-generalnames]
            decoded.generalNames.map { it::class } shouldBe names.map { it::class }
        }
        "keep the value of a DNS name" {
            decodedGeneralNames().filterIsInstance<DNSName>().single().value shouldBe "www.example.com"
        }
        "keep the value of an RFC 822 name" {
            decodedGeneralNames().filterIsInstance<RFC822Name>().single().value shouldBe "admin@example.com"
        }
        "keep the value of a registered ID" {
            decodedGeneralNames().filterIsInstance<RegisteredIDName>().single().value shouldBe ObjectIdentifier("1.2.3.4")
        }
    }

    "Names that mean the same" - {
        "are equal, whether built or decoded" {
            // --8<-- [start:pkix-san-equality]
        /* (1)! */ val built = SubjectAlternativeName(listOf(DNSName("www.example.com"), IPAddressName.fromString("192.0.2.10")))
        /* (2)! */ val decoded = CertificateExtension.fromAsn1(built.asn1.toDer())

        /* (3)! */ val equal = decoded == built
        /* (4)! */ val sameNames = decoded.shouldBeInstanceOf<SubjectAlternativeName>().generalNames == built.generalNames
            // --8<-- [end:pkix-san-equality]
            equal shouldBe true
            sameNames shouldBe true
        }
        "have equal hash codes, whether built or decoded" {
            val built = SubjectAlternativeName(listOf(DNSName("www.example.com"), IPAddressName.fromString("192.0.2.10")))
            CertificateExtension.fromAsn1(built.asn1.toDer()).hashCode() shouldBe built.hashCode()
        }
    }

    "Names that differ" - {
        "in their value are not equal" {
            DNSName("www.example.com") shouldNotBe DNSName("example.com")
        }
        "in their type are not equal" {
            DNSName("example.com") shouldNotBe RFC822Name("example.com")
        }
    }

    "An unknown extension" - {
        "is retained with its OID and criticality and encodes to the bytes it came from" {
            // --8<-- [start:pkix-unknown-retained]
        /* (1)! */ val der = "300d06042a0304630101ff04023000".hexToByteArray()

        /* (2)! */ val extension = CertificateExtension.fromAsn1(der)
        /* (3)! */ val oid = extension.oid
            val critical = extension.critical
        /* (4)! */ val reencoded = extension.asn1.toDer()
        /* (5)! */ reencoded shouldBe der
            // --8<-- [end:pkix-unknown-retained]
            oid shouldBe ObjectIdentifier("1.2.3.4.99")
            critical shouldBe true
            reencoded.toList() shouldBe der.toList()
        }
        "is kept as an unknown extension" {
            @OptIn(SignumInternals::class)
            CertificateExtension.fromAsn1("300d06042a0304630101ff04023000".hexToByteArray())
                .shouldBeInstanceOf<CertificateExtension.Unknown>()
        }
    }
}
