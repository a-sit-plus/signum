package at.asitplus.signum.legacy.core

import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider

internal suspend fun legacyAndroidKeyGeneration() {
    // --8<-- [start:legacy-keygen-android]
    /* (1)! */ val signer = AndroidKeyStoreProvider.createSigningKey("migration-key") {
        /* (2)! */ ec { }
    }.getOrThrow()
    // --8<-- [end:legacy-keygen-android]
    signer.publicKey
}
