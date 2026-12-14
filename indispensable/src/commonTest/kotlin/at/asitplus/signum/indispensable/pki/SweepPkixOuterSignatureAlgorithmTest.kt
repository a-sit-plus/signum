// Target: indispensable, src/commonTest/kotlin/at/asitplus/signum/indispensable/pki/SweepPkixOuterSignatureAlgorithmTest.kt
package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.pki.X509Certificate
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * RFC 5280 Section 4.1.1.2: Certificate.signatureAlgorithm "MUST contain the same algorithm identifier as the signature
 * field in the sequence tbsCertificate". Certificate.fromAsn1 (X509Representations.kt:562) compares the two only after
 * decoding both to SignatureAlgorithm, so encodings that decode alike pass: absent vs NULL parameters for ECDSA and
 * PKCS #1 RSA, and explicit vs default RSASSA-PSS parameters. The outer identifier is not signed, so anyone can change
 * it: the result is a second, byte-different certificate (new fingerprint) that decodes, equals the original and still
 * verifies. OpenSSL, BoringSSL and Go reject such a certificate.
 */
private val certificatePem = """
    -----BEGIN CERTIFICATE-----
    MIIBnDCCASOgAwIBAgICEmcwCgYIKoZIzj0EAwMwHjEcMBoGA1UEAwwTU2lnbnVt
    IERvY3MgRXhhbXBsZTAgFw0yNjEyMDcxMzM4MjhaGA8yMTI2MTExMzEzMzgyOFow
    HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTB2MBAGByqGSM49AgEGBSuB
    BAAiA2IABP3GHGKTu1ALadOgdT4yrMpTtI5sxpeTSoTC40ocOHNWxWw9FLsTYTKv
    iP4KUdCz9sIR896gwjaI+Viwbx225hHtMgCKgM02uDSkQhKmxFQHxi6637Vo31M3
    Inh5ZqQfIqMyMDAwHQYDVR0OBBYEFCHQjy+jP8cfRN7+F3f2y3miAy09MA8GA1Ud
    EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDZwAwZAIwDuQ2fIn6hwUrLAYSVsFwB0N+
    OCif6amcaYbkEk9SDgmYSRcqNzsrTTlfOCCuKVS/AjBodhf4DLjNgCKX9bKB6JsA
    U9M3j7ZfZucPGRpG8wLR4JhLDRRYSS2nMfG7/PbrxRA=
    -----END CERTIFICATE-----
""".trimIndent()

val SweepPkixOuterSignatureAlgorithmTest by matrixSuite {
    val original = Certificate.fromAsn1(certificatePem)
    val wire = Signum.Der.decodeFromByteArray(X509Certificate.serializer(), original.asn1.toDer())

    "The unmodified certificate decodes" {
        Certificate.fromAsn1(Signum.Der.encodeToByteArray(X509Certificate.serializer(), wire)) shouldBe original
    }

    "An outer signature algorithm that differs from the inner one in its encoding is rejected" {
        // ecdsa-with-SHA384 with NULL parameters outside, absent parameters inside the TBS certificate.
        val tampered = X509Certificate(
            tbsCertificate = wire.tbsCertificate,
            signatureAlgorithm = X509AlgorithmIdentifier(wire.signatureAlgorithm.oid, Asn1Null),
            signatureValue = wire.signatureValue,
        )
        shouldThrow<Asn1Exception> {
            Certificate.fromAsn1(Signum.Der.encodeToByteArray(X509Certificate.serializer(), tampered))
        }
    }
}
