package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.awesn1.Asn1OctetString
import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.crypto.pki.Pkcs10CsrAttribute
import at.asitplus.awesn1.ecdsaWithSHA256
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.digest.IndispensableDigestsAlgorithmProviderAsn1
import at.asitplus.signum.indispensable.digest.IndispensableHMACProvider
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.pki.AtvAsn1FallbackProvider
import at.asitplus.signum.indispensable.pki.AttributeAsn1Provider
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValue
import at.asitplus.signum.indispensable.pki.AttributeTypeAndValueProvider
import at.asitplus.signum.indispensable.pki.CsrAttribute
import at.asitplus.signum.indispensable.pki.ExtensionRequestCsrProvider
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.IndispensableAsn1PrivateKeyFormatsProvider
import at.asitplus.signum.indispensable.sign.IndispensableSignatureFormats
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe

/**
 * Built-in codecs return `null` only for input they do not recognise. Recognised input with a malformed payload throws,
 * so that a decoding error can never be mistaken for a value that "validly decoded as null".
 */
val MalformedDecodingContractTest by matrixSuite {
    val unknownOid = ObjectIdentifier("1.3.6.1.4.1.55555.1")
    val garbage = Asn1Integer(1).encodeToTlv()

    "Digest and HMAC identifiers with unexpected parameters throw" {
        val sha256 = WellKnownDigest.SHA256().oid
        IndispensableDigestsAlgorithmProviderAsn1.decodeFromAsn1(X509AlgorithmIdentifier(unknownOid, null)) shouldBe null
        shouldThrow<UnsupportedCryptoException> {
            IndispensableDigestsAlgorithmProviderAsn1.decodeFromAsn1(X509AlgorithmIdentifier(sha256, garbage))
        }
        val hmac = HMAC.byDigest(WellKnownDigest.SHA256()).oid
        IndispensableHMACProvider.decodeFromAsn1(X509AlgorithmIdentifier(unknownOid, null)) shouldBe null
        shouldThrow<UnsupportedCryptoException> {
            IndispensableHMACProvider.decodeFromAsn1(X509AlgorithmIdentifier(hmac, garbage))
        }
    }

    "Text attributes and attribute values with unreadable payloads throw" {
        AttributeAsn1Provider.decodeFromAsn1(unknownOid, garbage) shouldBe null
        shouldThrow<UnsupportedCryptoException> {
            AttributeAsn1Provider.decodeFromAsn1(AttributeTypeAndValue.OID.commonName, garbage)
        }.cause.shouldNotBeNull()
        shouldThrow<UnsupportedCryptoException> {
            AtvAsn1FallbackProvider.decodeATV(
                AttributeTypeAndValueProvider.OID(AttributeTypeAndValue.OID.commonName),
                AttributeTypeAndValueProvider.Value(byteArrayOf(0x0c, 0x05, 0x41)),
            )
        }
    }

    "A malformed ExtensionRequest attribute throws" {
        ExtensionRequestCsrProvider.decodeFromAsn1(Pkcs10CsrAttribute(unknownOid, setOf(garbage))) shouldBe null
        shouldThrow<UnsupportedCryptoException> {
            ExtensionRequestCsrProvider.decodeFromAsn1(Pkcs10CsrAttribute(CsrAttribute.EXTENSION_REQUEST_OID, setOf(garbage)))
        }
    }

    "A malformed ECDSA signature throws" {
        val malformed = X509SignatureValue(byteArrayOf(1, 2, 3))
        shouldThrow<UnsupportedCryptoException> {
            IndispensableSignatureFormats.parseSignature(EcdsaAlgorithm.withSHA256, malformed)
        }
        shouldThrow<UnsupportedCryptoException> {
            IndispensableSignatureFormats.parseSignature(X509AlgorithmIdentifier(KnownOIDs.ecdsaWithSHA256, null), malformed)
        }
    }

    "A malformed PKCS#8 key throws without exposing parser diagnostics" {
        val malformed = Pkcs8PrivateKeyInfo(X509AlgorithmIdentifier(RsaPrivateKey.oid, null), Asn1OctetString(byteArrayOf(1, 2, 3)))
        IndispensableAsn1PrivateKeyFormatsProvider.decodeFromAsn1(malformed.copy(privateKeyAlgorithm = X509AlgorithmIdentifier(unknownOid, null))) shouldBe null
        val failure = shouldThrow<UnsupportedCryptoException> { IndispensableAsn1PrivateKeyFormatsProvider.decodeFromAsn1(malformed) }
        failure.cause shouldBe null
        failure.suppressedExceptions shouldBe emptyList()
    }
}
