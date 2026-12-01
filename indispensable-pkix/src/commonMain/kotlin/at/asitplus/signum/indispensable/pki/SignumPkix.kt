@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable.pki

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.pki.attributes.PkixAttributeTypeAndValueProvider

private val initializePkix by lazy {
    ServiceLoader.registerBuiltIn<PolicyQualifierAsn1Provider>(BuiltinPolicyQualifiers)
    ServiceLoader.registerBuiltIn<OtherNameAsn1Provider>(BuiltinOtherNames)
    ServiceLoader.registerBuiltIn<CertificateExtensionProvider>(PkixAsn1Provider)
    ServiceLoader.registerBuiltIn<GeneralNameFormatProvider>(PkixAsn1Provider)

    ServiceLoader.registerBuiltIn<AttributeTypeAndValueProvider>(PkixAttributeTypeAndValueProvider)
    ServiceLoader.registerBuiltIn<AttributeTypeAndValueAsn1Provider>(PkixAttributeTypeAndValueProvider)
}

/**
 * Install the PKIX representation and semantic attribute providers.
 * Custom providers register afterward. No contextual ASN.1 serializers are installed.
 */
fun Signum.installPkix() { initializePkix }

