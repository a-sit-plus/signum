@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.awesn1.crypto.pki.X509CertificateExtension
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.extn.AuthorityKeyIdentifier
import at.asitplus.signum.indispensable.pki.extn.CertificatePolicies
import at.asitplus.signum.indispensable.pki.extn.NameConstraints
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.comparables.shouldBeLessThan
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** Far above the bound, and long enough that converting and printing an unbounded integer takes seconds. */
private const val OCTETS = 8_000

/** DER TLV with a minimal length encoding (contents below 64 KiB). */
private fun der(tag: Int, content: ByteArray): ByteArray {
    val n = content.size
    val length = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }
    return byteArrayOf(tag.toByte()) + length + content
}

/** The content octets of a positive INTEGER with [octets] octets. */
private fun hugePositiveInteger(octets: Int) = ByteArray(octets) { 0x11 }

/** [unknownPart] picks the part that must have fallen back to unknown: the extension, or a qualifier inside it. */
private class IntegerCase(
    val description: String,
    val oid: ObjectIdentifier,
    val value: ByteArray,
    val unknownPart: (CertificateExtension) -> Any = { it },
)

private val cases = listOf(
    // AuthorityKeyIdentifier ::= SEQUENCE { authorityCertSerialNumber [2] IMPLICIT INTEGER }
    IntegerCase(
        "an AuthorityKeyIdentifier with an $OCTETS-octet authorityCertSerialNumber",
        AuthorityKeyIdentifier.oid,
        der(0x30, der(0x82, hugePositiveInteger(OCTETS))),
    ),
    // NameConstraints ::= SEQUENCE { permittedSubtrees [0] { GeneralSubtree { dNSName, maximum [1] IMPLICIT INTEGER } } }
    IntegerCase(
        "a NameConstraints subtree with an $OCTETS-octet maximum",
        NameConstraints.oid,
        der(0x30, der(0xA0, der(0x30, der(0x82, "example.com".encodeToByteArray()) + der(0x81, hugePositiveInteger(OCTETS))))),
    ),
    // CertificatePolicies ::= SEQUENCE { PolicyInformation { 1.2.3.4, { PolicyQualifierInfo { unotice,
    //     UserNotice { NoticeReference { UTF8String "Org", { INTEGER } } } } } } }
    IntegerCase(
        "a UserNotice with an $OCTETS-octet notice number",
        CertificatePolicies.oid,
        der(0x30, der(0x30, der(0x06, byteArrayOf(0x2a, 0x03, 0x04)) + der(0x30, der(0x30,
            der(0x06, byteArrayOf(0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02)) +
                der(0x30, der(0x30, der(0x0c, "Org".encodeToByteArray()) + der(0x30, der(0x02, hugePositiveInteger(OCTETS)))))
        )))),
        // a qualifier that does not decode stays unknown on its own, the policy around it decodes
        unknownPart = { (it as CertificatePolicies).certificatePolicies.single().policyQualifiers.single() },
    ),
)

private fun decode(case: IntegerCase) = CertificateExtension.fromAsn1(X509CertificateExtension(case.oid, false, case.value))

/** Integers in extensions that only identify or count something are bounded like the certificate serial number. */
val ExtensionIntegerBoundTest by matrixSuite {

    "Integers beyond the decoding bound for serial numbers fall back to unknown, like an oversized certificate serial" - {
        data("extension", cases, nameFn = { it.description }) test { case ->
            case.unknownPart(decode(case)).shouldBeInstanceOf<ServiceLoader.UnknownShim>()
        }
    }

    "Printing a decoded extension with huge integers stays fast" - {
        data("extension", cases, nameFn = { it.description }) test { case ->
            val extension = decode(case)
            var printed = ""
            measureTime { printed = extension.toString() } shouldBeLessThan 1.seconds
            check(printed.isNotEmpty())
        }
    }
}
