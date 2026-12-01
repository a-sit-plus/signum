@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.supreme.hash.SupremeJVMDigestProvider
import at.asitplus.signum.supreme.sign.SupremeJVMInMemoryKeysProvider
import at.asitplus.signum.supreme.sign.SupremeJVMVerifierProvider


/** further delegation to jvm/android specifics */
internal expect fun supremePlatformInit2()
internal actual fun supremePlatformInit() {
    ServiceLoader.registerBuiltIn<DigestOperationProvider>(SupremeJVMDigestProvider)
    ServiceLoader.registerBuiltIn<InMemoryKeysProvider>(SupremeJVMInMemoryKeysProvider)
    ServiceLoader.registerBuiltIn<SignatureVerifierProvider>(SupremeJVMVerifierProvider)
    supremePlatformInit2()
}
