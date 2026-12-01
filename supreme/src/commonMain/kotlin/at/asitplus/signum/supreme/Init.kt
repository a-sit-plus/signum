@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.kdf.KDFOperationProvider
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.supreme.kdf.SupremeKDFProvider
import at.asitplus.signum.supreme.mac.SupremeHMACOperationsProvider
import at.asitplus.signum.supreme.sign.SupremeKotlinVerifierProvider

/** NEVER CALL THIS DIRECTLY -> use [Signum.installSupreme] */
internal expect fun supremePlatformInit()
private val initialize by lazy {
    Signum.installIndispensable()
    ServiceLoader.registerBuiltIn<SignatureVerifierProvider>(SupremeKotlinVerifierProvider)
    ServiceLoader.registerBuiltIn<KDFOperationProvider>(SupremeKDFProvider)
    ServiceLoader.registerBuiltIn<MessageAuthenticationCodeOperationProvider>(SupremeHMACOperationsProvider)
    supremePlatformInit()
}

/**
 * Installs Indispensable's and Supreme's built-in providers (signature verification, KDFs, HMAC, plus the platform-specific ones).
 * Installation happens once; further calls do nothing. Call it before registering overrides.
 */
fun Signum.installSupreme() {
    initialize
}
