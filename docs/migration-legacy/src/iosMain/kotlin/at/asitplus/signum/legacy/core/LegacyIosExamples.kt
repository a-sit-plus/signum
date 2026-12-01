package at.asitplus.signum.legacy.core

import at.asitplus.signum.supreme.os.IosKeychainProvider

internal suspend fun legacyIosKeyGeneration() {
    // --8<-- [start:legacy-keygen-ios]
    /* (1)! */ val signer = IosKeychainProvider.createSigningKey("migration-key") {
        /* (2)! */ ec { }
    }.getOrThrow()
    // --8<-- [end:legacy-keygen-ios]
    signer.publicKey
}
