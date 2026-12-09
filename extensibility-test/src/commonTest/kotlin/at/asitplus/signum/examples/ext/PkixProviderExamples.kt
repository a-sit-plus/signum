package at.asitplus.signum.examples.ext

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1String
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.awesn1.encoding.parse
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueAsn1Provider
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueProvider
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.CertificateExtensionProvider
import at.asitplus.signum.indispensable.pki.GeneralName
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.OtherNameAsn1Provider
import at.asitplus.signum.indispensable.pki.installPkix
import at.asitplus.signum.indispensable.pki.x500.OtherName
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

// --8<-- [start:ext-pkix-extension]
data class RequestIdExtension(val requestId: String, override val critical: Boolean = false) : CertificateExtension {
    override val oid get() = OID
/* (1)! */ override val sourceRepresentation = SourceRepresentationStorage()

    companion object {
        val OID = ObjectIdentifier("1.3.6.1.4.1.55555.20.1")
    }
}

object RequestIdExtensionProvider : CertificateExtensionProvider {
    override fun decodeFromAsn1(asn1: X509CertificateExtension): CertificateExtension? {
    /* (2)! */ if (asn1.oid != RequestIdExtension.OID) return null
        val text = Asn1String.decodeFromTlv(Asn1Element.parse(asn1.value).asPrimitive())
        return RequestIdExtension(text.value, asn1.critical)
    }

    override fun encodeToAsn1(value: CertificateExtension): X509CertificateExtension? =
        (value as? RequestIdExtension)?.let {
            X509CertificateExtension(it.oid, it.critical, Asn1String.UTF8(it.requestId).encodeToTlv().derEncoded)
        }
}
// --8<-- [end:ext-pkix-extension]

// --8<-- [start:ext-pkix-attribute]
    data class BadgeNumber(val number: String) : AttributeTypeAndValue {
        override val oid get() = OID
        override val sourceRepresentation = SourceRepresentationStorage()

        companion object {
            val OID = ObjectIdentifier("1.3.6.1.4.1.55555.20.2")
        }
    }

/* (1)! */ object BadgeNumberProvider : AttributeTypeAndValueProvider, AttributeTypeAndValueAsn1Provider {
        // string form: BADGE=A-123
        override fun decodeATV(key: AttributeTypeAndValueProvider.Key, value: AttributeTypeAndValueProvider.Value) =
            when {
                value !is AttributeTypeAndValueProvider.StringValue -> null
                key is AttributeTypeAndValueProvider.StringAlias && key.str == "BADGE" -> BadgeNumber(value.str)
                key is AttributeTypeAndValueProvider.OID && key.oid == BadgeNumber.OID -> BadgeNumber(value.str)
                else -> null
            }

        override fun encodeATV(atv: AttributeTypeAndValue) = (atv as? BadgeNumber)?.let {
            AttributeTypeAndValueProvider.Key("BADGE") to AttributeTypeAndValueProvider.Value(it.number)
        }

        // ASN.1 form
        override fun decodeFromAsn1(value: X500AttributeTypeAndValue) =
            if (value.oid == BadgeNumber.OID) BadgeNumber(Asn1String.decodeFromTlv(value.value.asPrimitive()).value) else null

        override fun encodeToAsn1(value: AttributeTypeAndValue) = (value as? BadgeNumber)?.let {
            X500AttributeTypeAndValue(it.oid, Asn1String.Printable(it.number).encodeToTlv())
        }
    }
// --8<-- [end:ext-pkix-attribute]

// --8<-- [start:ext-pkix-othername]
data class PlateName(val plate: String) : OtherName {
    override val oid get() = OID
    override val sourceRepresentation = SourceRepresentationStorage()

    companion object {
        val OID = ObjectIdentifier("1.3.6.1.4.1.55555.20.3")
    }
}

object PlateNameProvider : OtherNameAsn1Provider {
    override fun decodeFromAsn1(value: X509GeneralName.Other): OtherName? {
        val generic = value.value as? X509GeneralName.Other.SemanticValue.Generic ?: return null
        if (generic.oid != PlateName.OID) return null
        return PlateName(Asn1String.decodeFromTlv(generic.value.asPrimitive()).value)
    }

    override fun encodeToAsn1(value: OtherName): X509GeneralName.Other? =
        (value as? PlateName)?.let {
            X509GeneralName.Other(
                X509GeneralName.Other.SemanticValue.Generic(it.oid, Asn1String.UTF8(it.plate).encodeToTlv())
            )
        }
}
// --8<-- [end:ext-pkix-othername]

private fun plateName(): GeneralName = PlateName("W-1234 AB")

// In each group, the first test registers the provider; the suite runs sequentially, so the tests after it see it.
val PkixProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "A registered custom certificate extension" - {
        "decodes from DER to the value it was encoded from" {
            Signum.installPkix()
            // --8<-- [start:ext-pkix-extension-register]
            ServiceLoader.register<CertificateExtensionProvider>(RequestIdExtensionProvider)
            // --8<-- [end:ext-pkix-extension-register]
            // --8<-- [start:ext-pkix-extension-use]
            val extension = RequestIdExtension("req-42")
            val der = extension.asn1.toDer()
        /* (1)! */ val decoded = CertificateExtension.fromAsn1(der)
            // --8<-- [end:ext-pkix-extension-use]
            decoded shouldBe extension
        }
        "keeps its DER source when decoded" {
            CertificateExtension.fromAsn1(RequestIdExtension("req-42").asn1.toDer()).sourceFormat shouldBe
                    X509CertificateExtension::class.simpleName
        }
        "has no source when constructed" {
            RequestIdExtension("req-42").sourceFormat shouldBe "<no source>"
        }
        "re-encodes to the DER it was decoded from" {
            val der = RequestIdExtension("req-42").asn1.toDer()
            CertificateExtension.fromAsn1(der).asn1.toDer().toList() shouldBe der.toList()
        }
    }

    "A registered custom X.500 attribute" - {
        "parses from a string and round-trips through DER" {
            Signum.installPkix()
            // --8<-- [start:ext-pkix-attribute-register]
            ServiceLoader.register<AttributeTypeAndValueProvider>(BadgeNumberProvider)
            ServiceLoader.register<AttributeTypeAndValueAsn1Provider>(BadgeNumberProvider)
            // --8<-- [end:ext-pkix-attribute-register]
            // --8<-- [start:ext-pkix-attribute-use]
        /* (1)! */ val name = Name.fromString("CN=Alice,BADGE=A-123")
        /* (2)! */ val reparsed = Name.fromAsn1(name.asn1.toDer())
            // --8<-- [end:ext-pkix-attribute-use]
            reparsed shouldBe name
        }
        "decodes into its own type from a string" {
            Name.fromString("CN=Alice,BADGE=A-123").relativeDistinguishedNames.flatMap { it.attrsAndValues }
                .contains(BadgeNumber("A-123")) shouldBe true
        }
        "encodes to its string alias" {
            Name.fromString("CN=Alice,BADGE=A-123").toRfc2253String() shouldBe "CN=Alice,BADGE=A-123"
        }
    }

    "A registered custom OtherName" - {
        "decodes from DER to the value it was encoded from" {
            Signum.installPkix()
            // --8<-- [start:ext-pkix-othername-register]
            ServiceLoader.register<OtherNameAsn1Provider>(PlateNameProvider)
            // --8<-- [end:ext-pkix-othername-register]
            // --8<-- [start:ext-pkix-othername-use]
            val name: GeneralName = PlateName("W-1234 AB")
            val der = name.asn1.toDer()
            val decoded = GeneralName.fromAsn1(der)
            // --8<-- [end:ext-pkix-othername-use]
            decoded shouldBe name
        }
        "keeps its DER source when decoded" {
            GeneralName.fromAsn1(plateName().asn1.toDer()).sourceFormat shouldNotBe "<no source>"
        }
        "has no source when constructed" {
            plateName().sourceFormat shouldBe "<no source>"
        }
        "re-encodes to the DER it was decoded from" {
            val der = plateName().asn1.toDer()
            GeneralName.fromAsn1(der).asn1.toDer().toList() shouldBe der.toList()
        }
    }
}
