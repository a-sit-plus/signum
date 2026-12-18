package at.asitplus.signum.indispensable.pki

import at.asitplus.awesn1.crypto.pki.X509GeneralName
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.WithSourceRepresentation

/** An encoding-independent RFC 5280/C509 `GeneralName`. */
interface GeneralName : WithSourceRepresentation {
    @SignumInternals
    class Unknown internal constructor(
        source: X509GeneralName,
        lookupResult: () -> UnsupportedCryptoException,
    ) : GeneralName, ServiceLoader.UnknownShim(source, lookupResult)

    companion object
}

/**
 * Converts [GeneralName]s to and from ASN.1. Return `null` for unsupported values and throw when a
 * recognised payload is malformed.
 */
interface GeneralNameFormatProvider {
    fun decodeFromAsn1(generalName: X509GeneralName): GeneralName?
    fun encodeToAsn1(generalName: GeneralName): X509GeneralName?
}

@OptIn(SignumInternals::class)
internal fun decodeAsn1GeneralName(source: X509GeneralName): GeneralName =
    ServiceLoader.load<GeneralNameFormatProvider>()
        .getWithUnknown(source, GeneralName::Unknown, GeneralNameFormatProvider::decodeFromAsn1)
