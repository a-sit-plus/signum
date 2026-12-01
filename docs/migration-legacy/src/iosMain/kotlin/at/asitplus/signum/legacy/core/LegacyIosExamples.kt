package at.asitplus.signum.legacy.core

import at.asitplus.signum.supreme.dsl.PREFERRED
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.os.IosSecureEnclaveConfiguration
import kotlin.time.Duration.Companion.seconds

internal suspend fun legacyIosKeyGeneration(alias: String) {
    // --8<-- [start:legacy-keygen-ios]
    /* (1)! */ val signer = IosKeychainProvider.createSigningKey(alias) {
        /* (2)! */ ec {
            /* (3)! */ purposes {
                signing = true
                keyAgreement = true
            }
        }
        /* (4)! */ hardware {
            backing = PREFERRED
            allowBackup = false
            /* (5)! */ availability = IosSecureEnclaveConfiguration.Availability.WHILE_UNLOCKED
            /* (6)! */ protection {
                timeout = 30.seconds
                factors {
                    biometry = true
                    deviceLock = true
                }
            }
        }
    }.getOrThrow()
    // --8<-- [end:legacy-keygen-ios]
    signer.publicKey
}
