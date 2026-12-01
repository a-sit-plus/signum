@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.supreme

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.supreme.hash.SupremeIosDigestProvider
import at.asitplus.signum.supreme.os.IosKeychainOperationsProvider
import at.asitplus.signum.supreme.os.SupremeIosKeychainOperationsProvider
import at.asitplus.signum.supreme.sign.SupremeCCVerifierProvider
import at.asitplus.signum.supreme.sign.SupremeIosInMemoryKeysProvider

internal actual fun supremePlatformInit() {
    ServiceLoader.registerBuiltIn<DigestOperationProvider>(SupremeIosDigestProvider)
    ServiceLoader.registerBuiltIn<InMemoryKeysProvider>(SupremeIosInMemoryKeysProvider)
    ServiceLoader.registerBuiltIn<SignatureVerifierProvider>(SupremeCCVerifierProvider)
    ServiceLoader.registerBuiltIn<IosKeychainOperationsProvider>(SupremeIosKeychainOperationsProvider)
}
