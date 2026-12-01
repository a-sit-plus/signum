package at.asitplus.signum.examples.migration

import at.asitplus.signum.dsl.IosSecureEnclaveConfiguration
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.purposes
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.os.IosSigner
import kotlin.time.Duration.Companion.seconds

/**
 * Migration-guide counterpart of the legacy iOS key generation. It mirrors the module example
 * `supreme-keygen-ios` (which is exercised on the simulator), without a built-in curve name.
 */
@Suppress("unused")
internal suspend fun migrationIosKeyGeneration(alias: String): IosSigner {
    // --8<-- [start:migration-keygen-ios]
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
    }
    // --8<-- [end:migration-keygen-ios]
    return signer
}
