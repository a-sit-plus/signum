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
    ServiceLoader.register(IndispensableDigestsAlgorithmProviderAsn1, Asn1DigestAlgorithmProvider::class)
    ServiceLoader.register(IndispensableHMACProvider, Asn1MACAlgorithmProvider::class)
    ServiceLoader.register(IndispensableAsn1SignatureAlgorithmProvider, Asn1SignatureAlgorithmProvider::class)
    ServiceLoader.register(IndispensableSignatureFormats, SignatureFormatProvider::class)
    ServiceLoader.register(IndispensableAsn1PublicKeyFormatsProvider, Asn1PublicKeyFormatProvider::class)
    ServiceLoader.register(IndispensableAsn1PublicKeyFormatsProvider, ECCurveProvider::class)
    ServiceLoader.register(IndispensableAsn1PrivateKeyFormatsProvider, Asn1PrivateKeyFormatProvider::class)
    ServiceLoader.register(AtvAsn1FallbackProvider, AttributeTypeAndValueProvider::class)
    ServiceLoader.register(AtvOidFallbackProvider, AttributeTypeAndValueProvider::class)
    ServiceLoader.register(AtvWellKnownAliasesProvider, AttributeTypeAndValueProvider::class)
    ServiceLoader.register(AttributeAsn1Provider, AttributeTypeAndValueAsn1Provider::class)
    ServiceLoader.register(ExtensionRequestCsrProvider, CsrAttributeAsn1Provider::class)

    indispensablePlatformInit()
}

/** Install this module's built-in providers once, before registering overrides. */
fun Signum.installIndispensable() {
    initialize
}
