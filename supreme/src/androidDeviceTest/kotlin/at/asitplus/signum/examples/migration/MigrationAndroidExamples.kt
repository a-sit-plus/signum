package at.asitplus.signum.examples.migration

import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.purposes
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import kotlin.time.Duration.Companion.seconds

/**
 * Migration-guide counterpart of the legacy Android key generation. It mirrors the module example
 * `supreme-keygen-android` (which is exercised on the managed device), without a built-in curve name.
 */
@Suppress("unused")
internal suspend fun migrationAndroidKeyGeneration(alias: String): AndroidKeystoreSigner {
    // --8<-- [start:migration-keygen-android]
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
    }
    // --8<-- [end:migration-keygen-android]
    return signer
}
