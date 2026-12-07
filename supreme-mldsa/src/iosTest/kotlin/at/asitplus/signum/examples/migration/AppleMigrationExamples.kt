package at.asitplus.signum.examples.migration

import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.unlockPrompt
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.PlatformSigningProvider
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldNotBe
import kotlin.random.Random

private fun uniqueAlias(prefix: String) =
    prefix + "-" + Random.nextBytes(8).joinToString("") { it.toUByte().toString(16).padStart(2, '0') }

private suspend fun createBiometricKeyAndSign(alias: String, document: ByteArray) {
    // --8<-- [start:migration-apple-biometric]
/* (1)! */ val signer = PlatformSigningProvider.createSigningKey(alias) {
    /* (2)! */ mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_87 }
        hardware {
        /* (3)! */ backing = REQUIRED
        /* (4)! */ protection {
                factors {
                    biometry = true
                    deviceLock = false
                }
            }
        }
    }

/* (5)! */ val signature = signer.sign(document) {
    /* (6)! */ unlockPrompt { message = "Sign the contract" }
    }.signature
    // --8<-- [end:migration-apple-biometric]
    signature shouldNotBe null
}

/** "From Apple Frameworks": a post-quantum Secure Enclave key that needs biometric authentication for every use. */
val AppleMigrationExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupremeMlDsa()

    // The simulator has no Secure Enclave, so it refuses to create the key. On an iPhone with iOS 26 and Face ID or
    // Touch ID, the snippet creates the key and shows the prompt, which needs a person to pass it.
    "A biometry-protected Secure Enclave ML-DSA key cannot be created on the simulator" {
        val alias = uniqueAlias("docs-apple-bio")
        try {
            shouldThrow<UnsupportedCryptoException> { createBiometricKeyAndSign(alias, "contract".encodeToByteArray()) }
        } finally {
            PlatformSigningProvider.deleteSigningKey(alias)
        }
    }
}
