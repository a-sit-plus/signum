@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.SupremeJKSOperationsProvider

internal actual fun supremePlatformInit2() {
    ServiceLoader.registerBuiltIn<JavaKeyStoreOperationsProvider>(SupremeJKSOperationsProvider)
}
