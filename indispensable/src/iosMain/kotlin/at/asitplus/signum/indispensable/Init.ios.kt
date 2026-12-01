@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.signum.ServiceLoader

actual fun indispensablePlatformInit() {
    ServiceLoader.registerBuiltIn<IosMappingProvider>(IndispensableIosExtensionProvider)
}
