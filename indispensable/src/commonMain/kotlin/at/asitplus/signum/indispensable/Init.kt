@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.IndispensableDigestsAlgorithmProviderAsn1
import at.asitplus.signum.indispensable.digest.IndispensableHMACProvider
import at.asitplus.signum.indispensable.mac.Asn1MACAlgorithmProvider
import at.asitplus.signum.indispensable.pki.*
import at.asitplus.signum.indispensable.sign.*

/** NEVER CALL THIS DIRECTLY -> use [Signum.installIndispensable] */
internal expect fun indispensablePlatformInit()
private val initialize by lazy {
    ServiceLoader.registerBuiltIn<Asn1DigestAlgorithmProvider>(IndispensableDigestsAlgorithmProviderAsn1)
    ServiceLoader.registerBuiltIn<Asn1MACAlgorithmProvider>(IndispensableHMACProvider)
    ServiceLoader.registerBuiltIn<Asn1SignatureAlgorithmProvider>(IndispensableAsn1SignatureAlgorithmProvider)
    ServiceLoader.registerBuiltIn<SignatureFormatProvider>(IndispensableSignatureFormats)
    ServiceLoader.registerBuiltIn<Asn1PublicKeyFormatProvider>(IndispensableAsn1PublicKeyFormatsProvider)
    ServiceLoader.registerBuiltIn<ECCurveProvider>(IndispensableAsn1PublicKeyFormatsProvider)
    ServiceLoader.registerBuiltIn<Asn1PrivateKeyFormatProvider>(IndispensableAsn1PrivateKeyFormatsProvider)
    ServiceLoader.registerBuiltIn<AttributeTypeAndValueProvider>(AtvAsn1FallbackProvider)
    ServiceLoader.registerBuiltIn<AttributeTypeAndValueProvider>(AtvOidFallbackProvider)
    ServiceLoader.registerBuiltIn<AttributeTypeAndValueProvider>(AtvWellKnownAliasesProvider)
    ServiceLoader.registerBuiltIn<AttributeTypeAndValueAsn1Provider>(AttributeAsn1Provider)
    ServiceLoader.registerBuiltIn<CsrAttributeAsn1Provider>(ExtensionRequestCsrProvider)

    indispensablePlatformInit()
}

/** Install this module's built-in providers once, before registering overrides. */
fun Signum.installIndispensable() {
    initialize
}
