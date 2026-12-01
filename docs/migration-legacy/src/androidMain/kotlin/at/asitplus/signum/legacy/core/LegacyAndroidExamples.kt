package at.asitplus.signum.legacy.core

import at.asitplus.signum.supreme.dsl.PREFERRED
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import kotlin.time.Duration.Companion.seconds

internal suspend fun legacyAndroidKeyGeneration(alias: String) {
    // --8<-- [start:legacy-keygen-android]
    /* (1)! */ val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
        /* (2)! */ ec {
            /* (3)! */ purposes {
                signing = true
                keyAgreement = true
            }
        }
        /* (4)! */ hardware {
            backing = PREFERRED
            /* (5)! */ strongBox = PREFERRED
            /* (6)! */ protection {
                timeout = 30.seconds
                factors {
                    biometry = true
                    deviceLock = true
                }
            }
        }
    }.getOrThrow()
    // --8<-- [end:legacy-keygen-android]
    signer.publicKey
}
