package at.asitplus.signum.indispensable

import at.asitplus.signum.ServiceLoader

internal actual fun indispensablePlatformInit() {
    ServiceLoader.register(FallbackToDERFormat, JcaMappingProvider::class)
    ServiceLoader.register(IndispensableJcaExtensionProvider, JcaMappingProvider::class)
}
