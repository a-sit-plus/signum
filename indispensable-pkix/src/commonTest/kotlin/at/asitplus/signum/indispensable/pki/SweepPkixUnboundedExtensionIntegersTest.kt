// Target: indispensable-pkix, src/commonTest/kotlin/at/asitplus/signum/indispensable/pki/SweepPkixUnboundedExtensionIntegersTest.kt
// (The second group is timing-based. If commonTest timing is too noisy on JS/Native, move it to jvmTest unchanged.)
@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.ObjectIdentifier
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

/**
 * TbsCertificate.fromAsn1 caps the serial number at 128 octets "before the bignum conversion"
 * (X509Representations.kt:502-510), but the same CertificateSerialNumber type in AuthorityKeyIdentifier
 * (PkixAsn1Provider.kt:38), the BaseDistance of GeneralSubtree (GeneralSubtreeX509.kt:16) and the noticeNumbers of a
 * UserNotice (PolicyQualifiersAsn1.kt:51) are converted to BigInteger unbounded. bignum's toString() is worse than
 * quadratic: an 8 KB authorityCertSerialNumber makes AuthorityKeyIdentifier.toString(), and so Certificate.toString(),
 * take ~10 s on the JVM, 32 KB several minutes.
 */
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

private class SweepPkixIntegerCase(val description: String, val oid: ObjectIdentifier, val value: ByteArray)

private val cases = listOf(
    // AuthorityKeyIdentifier ::= SEQUENCE { authorityCertSerialNumber [2] IMPLICIT INTEGER }
    SweepPkixIntegerCase(
        "an AuthorityKeyIdentifier with an $OCTETS-octet authorityCertSerialNumber",
        AuthorityKeyIdentifier.oid,
        der(0x30, der(0x82, hugePositiveInteger(OCTETS))),
    ),
    // NameConstraints ::= SEQUENCE { permittedSubtrees [0] { GeneralSubtree { dNSName, maximum [1] IMPLICIT INTEGER } } }
    SweepPkixIntegerCase(
        "a NameConstraints subtree with an $OCTETS-octet maximum",
        NameConstraints.oid,
        der(0x30, der(0xA0, der(0x30, der(0x82, "example.com".encodeToByteArray()) + der(0x81, hugePositiveInteger(OCTETS))))),
    ),
    // CertificatePolicies ::= SEQUENCE { PolicyInformation { 1.2.3.4, { PolicyQualifierInfo { unotice,
    //     UserNotice { NoticeReference { UTF8String "Org", { INTEGER } } } } } } }
    SweepPkixIntegerCase(
        "a UserNotice with an $OCTETS-octet notice number",
        CertificatePolicies.oid,
        der(0x30, der(0x30, der(0x06, byteArrayOf(0x2a, 0x03, 0x04)) + der(0x30, der(0x30,
            der(0x06, byteArrayOf(0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02)) +
                der(0x30, der(0x30, der(0x0c, "Org".encodeToByteArray()) + der(0x30, der(0x02, hugePositiveInteger(OCTETS)))))
        )))),
    ),
)

private fun decode(case: SweepPkixIntegerCase) = CertificateExtension.fromAsn1(X509CertificateExtension(case.oid, false, case.value))

val SweepPkixUnboundedExtensionIntegersTest by matrixSuite {

    "Integers beyond the decoding bound for serial numbers stay Unknown, like an oversized certificate serial" - {
        data("extension", cases, nameFn = { it.description }) test { case ->
            decode(case).shouldBeInstanceOf<CertificateExtension.Unknown>()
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
