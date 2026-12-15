@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private val FORGETFUL_OID = ObjectIdentifier("1.3.6.1.4.1.55555.30.1")
private val DRAFT_OID = ObjectIdentifier("1.3.6.1.4.1.55555.30.2")
private val FINAL_OID = ObjectIdentifier("1.3.6.1.4.1.55555.30.3")

/** An extension whose provider makes the two realistic mistakes: it drops `critical` and normalizes a draft OID. */
private data class SloppyExtension(override val oid: ObjectIdentifier, override val critical: Boolean = false) : CertificateExtension {
    override val sourceRepresentation = SourceRepresentationStorage()
}

private object SloppyExtensionProvider : CertificateExtensionProvider {
    override fun decodeFromAsn1(asn1: X509CertificateExtension): CertificateExtension? = when (asn1.oid) {
        FORGETFUL_OID -> SloppyExtension(FORGETFUL_OID) // forgets asn1.critical
        DRAFT_OID, FINAL_OID -> SloppyExtension(FINAL_OID, asn1.critical) // normalizes the OID
        else -> null
    }

    override fun encodeToAsn1(value: CertificateExtension): X509CertificateExtension? =
        (value as? SloppyExtension)?.let { X509CertificateExtension(DRAFT_OID, it.critical, byteArrayOf(0x05, 0x00)) }
}

val ExtensionProviderBindingTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "A provider result that does not match the wire" - {
        "falls through to Unknown when it drops critical" {
            Signum.installPkix()
            ServiceLoader.register<CertificateExtensionProvider>(SloppyExtensionProvider)
            val decoded = CertificateExtension.fromAsn1(X509CertificateExtension(FORGETFUL_OID, true, byteArrayOf(0x05, 0x00)))
            decoded.shouldBeInstanceOf<CertificateExtension.Unknown>()
            decoded.critical shouldBe true
        }
        "falls through to Unknown when it changes the OID" {
            val decoded = CertificateExtension.fromAsn1(X509CertificateExtension(DRAFT_OID, false, byteArrayOf(0x05, 0x00)))
            decoded.shouldBeInstanceOf<CertificateExtension.Unknown>()
            decoded.oid shouldBe DRAFT_OID
        }
        "is accepted when it keeps oid and critical" {
            CertificateExtension.fromAsn1(X509CertificateExtension(FINAL_OID, true, byteArrayOf(0x05, 0x00))) shouldBe
                SloppyExtension(FINAL_OID, true)
        }
    }

    "An encoding that changes the extension's OID is rejected" {
        shouldThrow<UnsupportedCryptoException> { SloppyExtension(FINAL_OID).asn1.toDer() }
    }
}
