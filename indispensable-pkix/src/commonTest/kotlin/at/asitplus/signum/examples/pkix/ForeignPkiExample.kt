package at.asitplus.signum.examples.pkix

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.attributes.CommonName
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.BasicConstraints
import at.asitplus.signum.indispensable.pki.extn.KeyUsage
import at.asitplus.signum.indispensable.pki.extn.SubjectKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.UsageBit
import at.asitplus.signum.indispensable.pki.findExtension
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.toRfc2253String
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.io.encoding.Base64

/** E3: working with someone else's PKI. [foreignChainPem] is a chain issued by a third party. */
val ForeignPkiExample by testSuite {
    test("A foreign chain is read through typed extensions and names") {
        // --8<-- [start:pkix-foreign-parse]
        Signum.installPkix()

        val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
        val leaf = chain.first()
        val issuer = chain.last()
        // --8<-- [end:pkix-foreign-parse]
        chain shouldHaveSize 2
        leaf.tbsCertificate.issuerName shouldBe issuer.tbsCertificate.subjectName

        // --8<-- [start:pkix-foreign-typed]
        val keyUsage = leaf.findExtension<KeyUsage>()
        val authorityKey = leaf.findExtension<AuthorityKeyIdentifier>()
        val issuerIsCa = issuer.findExtension<BasicConstraints>()
        val issuerKeyId = issuer.findExtension<SubjectKeyIdentifier>()

        val subjectCommonName = leaf.tbsCertificate.subjectName.relativeDistinguishedNames
            .flatMap { it.attrsAndValues }
            .filterIsInstance<CommonName>()
            .single()
            .text
        val issuerName = leaf.tbsCertificate.issuerName.toRfc2253String()
        // --8<-- [end:pkix-foreign-typed]
        keyUsage?.keyUsage shouldBe setOf(UsageBit.DIGITAL_SIGNATURE, UsageBit.DECIPHER_ONLY)
        keyUsage?.critical shouldBe true
        authorityKey?.keyIdentifier?.toList() shouldBe listOf<Byte>(1, 2, 3, 4)
        issuerIsCa?.ca shouldBe true
        issuerIsCa?.pathLenConstraint shouldBe 10u
        issuerKeyId?.keyIdentifier?.toList() shouldBe authorityKey?.keyIdentifier?.toList()
        subjectCommonName shouldBe "*.google.com"
        issuerName shouldBe "CN=FakeCertificateAuthority,OU=Eng,O=Google,L=London,ST=London,C=GB"
    }

    test("An extension nobody knows stays readable and is not lost") {
        val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
        val leaf = chain.first()

        // --8<-- [start:pkix-foreign-unknown]
        @OptIn(SignumInternals::class)
        val unknown = leaf.tbsCertificate.extensions.filter { it is CertificateExtension.Unknown }

        val unknownOids = unknown.map { it.oid }
        val unknownIsCritical = unknown.single().critical
        // --8<-- [end:pkix-foreign-unknown]
        unknownOids shouldBe listOf(ObjectIdentifier("2.5.29.15.9.9.9.9"))
        unknownIsCritical shouldBe true
        leaf.criticalExtensionOids shouldContain ObjectIdentifier("2.5.29.15.9.9.9.9")
        leaf.tbsCertificate.extensions shouldHaveSize 3
    }

    test("Re-encoding a parsed chain yields the original bytes") {
        val originals = Regex("-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----")
            .findAll(foreignChainPem)
            .map { Base64.Mime.decode(it.groupValues[1]) }
            .toList()

        // --8<-- [start:pkix-foreign-reencode]
        val chain = Certificate.fromAsn1.list(foreignChainPem).toList()
        val reencoded = chain.map { it.asn1.toDer() }
        // --8<-- [end:pkix-foreign-reencode]
        originals shouldHaveSize 2
        reencoded.map { it.toList() } shouldBe originals.map { it.toList() }
    }

    test("A malformed extension body is kept as an unknown extension and re-encodes exactly") {
        // --8<-- [start:pkix-foreign-malformed]
        // certificatePolicies (2.5.29.32), marked critical, whose body is not a valid CertificatePolicies value
        val der = "300c0603551d200101ff04023001".hexToByteArray()

        val extension = CertificateExtension.fromAsn1(der)
        val reencoded = extension.asn1.toDer()
        // --8<-- [end:pkix-foreign-malformed]
        @OptIn(SignumInternals::class)
        extension.shouldBeInstanceOf<CertificateExtension.Unknown>()
        extension.oid shouldBe ObjectIdentifier("2.5.29.32")
        extension.critical shouldBe true
        reencoded.toList() shouldBe der.toList()
    }
}
