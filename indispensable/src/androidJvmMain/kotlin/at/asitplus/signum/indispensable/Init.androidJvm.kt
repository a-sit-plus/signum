@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.ServiceLoader

internal actual fun indispensablePlatformInit() {
    ServiceLoader.registerBuiltIn<JcaMappingProvider>(FallbackToDERFormat)
    ServiceLoader.registerBuiltIn<JcaMappingProvider>(IndispensableJcaExtensionProvider)
}
