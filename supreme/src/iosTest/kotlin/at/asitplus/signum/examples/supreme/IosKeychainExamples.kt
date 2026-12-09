package at.asitplus.signum.examples.supreme

import at.asitplus.signum.CryptoOperationFailed
import at.asitplus.signum.dsl.IosSecureEnclaveConfiguration
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.attestation
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.purposes
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.os.IosSigner
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.random.Random
import kotlin.time.Duration.Companion.seconds

private fun uniqueAlias(prefix: String) = prefix + "-" + Random.nextBytes(8).joinToString("") { it.toUByte().toString(16).padStart(2, '0') }

private suspend fun generateKeyWithProtection(alias: String): IosSigner {
    // --8<-- [start:supreme-keygen-ios]
/* (1)! */ val signer = IosKeychainProvider.createSigningKey(alias) {
    /* (2)! */ ec {
            // P-256, not P-384: the Secure Enclave officially supports no other curve, and this key prefers it.
            curve = ECCurve.SECP_256_R_1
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
    // --8<-- [end:supreme-keygen-ios]
    return signer
}

/** Runs [block] with a fresh alias, and deletes whatever key ends up under it. */
private suspend fun withAlias(prefix: String, block: suspend (alias: String) -> Unit) {
    val alias = uniqueAlias(prefix)
    try {
        block(alias)
    } finally {
        IosKeychainProvider.deleteSigningKey(alias)
    }
}

/** The key of the key generation example without user protection, which the simulator can create. */
private suspend fun generateKeyWithoutProtection(alias: String) = IosKeychainProvider.createSigningKey(alias) {
    ec {
        curve = ECCurve.SECP_256_R_1
        purposes { signing = true; keyAgreement = true }
    }
    hardware {
        backing = PREFERRED
        allowBackup = false
        availability = IosSecureEnclaveConfiguration.Availability.WHILE_UNLOCKED
    }
}

/** A P-384 key agreement key under [alias]. */
private suspend fun createEcdhKey(alias: String) {
    val _ = IosKeychainProvider.createSigningKey(alias) {
        ec { curve = ECCurve.SECP_384_R_1; purposes { keyAgreement = true } }
    }
}

val IosKeychainExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    // The simulator has no passcode, biometrics or Secure Enclave, so the Keychain refuses to create a key that is
    // protected by user authentication. On a device with a passcode this call succeeds.
    "A key protected by user authentication" - {
        "is refused on the simulator" {
            withAlias("docs-keygen") { alias ->
                shouldThrow<CryptoOperationFailed> { generateKeyWithProtection(alias) }
            }
        }
        "is not stored when refused" {
            withAlias("docs-keygen") { alias ->
                val _ = shouldThrow<CryptoOperationFailed> { generateKeyWithProtection(alias) }
                shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
            }
        }
    }

    // Everything else of the snippet works on the simulator: PREFERRED falls back to a software key.
    "A key without user protection" - {
        "is stored under its alias" {
            withAlias("docs-keygen") { alias -> generateKeyWithoutProtection(alias).alias shouldBe alias }
        }
        "has the configured curve" {
            withAlias("docs-keygen") { alias ->
                generateKeyWithoutProtection(alias).publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe
                    ECCurve.SECP_256_R_1
            }
        }
        "needs no authentication" {
            withAlias("docs-keygen") { alias -> generateKeyWithoutProtection(alias).needsAuthentication shouldBe false }
        }
        "has no attestation" {
            withAlias("docs-keygen") { alias -> generateKeyWithoutProtection(alias).attestation shouldBe null }
        }
    }

    "A stored key" - {
        "loads by its alias" {
            withAlias("docs-keyload") { alias ->
                val created = IosKeychainProvider.createSigningKey(alias)

                // --8<-- [start:supreme-keyload-ios]
            /* (1)! */ val signer = IosKeychainProvider.getSignerForKey(alias)
                // --8<-- [end:supreme-keyload-ios]
                signer.publicKey shouldBe created.publicKey
            }
        }
        "signs verifiably once loaded" {
            withAlias("docs-keyload") { alias ->
                val _ = IosKeychainProvider.createSigningKey(alias)
                val signer = IosKeychainProvider.getSignerForKey(alias)
                val data = "keychain".encodeToByteArray()
                val signature = signer.sign(data).signature
                EcdsaAlgorithm.withSHA256.verifierFor(signer.publicKey).verify(data, signature) shouldBe
                    SignatureVerifier.Success
            }
        }
        "is gone once deleted" {
            withAlias("docs-keyload") { alias ->
                val _ = IosKeychainProvider.createSigningKey(alias)

                // --8<-- [start:supreme-keydelete-ios]
            /* (1)! */ IosKeychainProvider.deleteSigningKey(alias)
                // --8<-- [end:supreme-keydelete-ios]
                shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
            }
        }
    }

    "Key agreement with a stored P-384 key" - {
        "agrees on the peer's shared secret" {
            withAlias("docs-ecdh") { alias ->
                createEcdhKey(alias)
                val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

                // --8<-- [start:supreme-ecdh-platform-ios]
            /* (1)! */ val signer = IosKeychainProvider.getSignerForKey(alias) as IosSigner.ECDSA
            /* (2)! */ val sharedSecret = signer.keyAgreement(peer.publicValue)
                // --8<-- [end:supreme-ecdh-platform-ios]
                sharedSecret.contentEquals(peer.keyAgreement(signer.publicValue)) shouldBe true
            }
        }
        "yields 48 bytes" {
            withAlias("docs-ecdh") { alias ->
                createEcdhKey(alias)
                val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
                val signer = IosKeychainProvider.getSignerForKey(alias) as IosSigner.ECDSA
                signer.keyAgreement(peer.publicValue).size shouldBe 48
            }
        }
    }

    "A key created with an attestation challenge has no attestation on the simulator" {
        withAlias("docs-attest") { alias ->
            val serverChallenge = Random.nextBytes(32)
            // --8<-- [start:supreme-attestation-ios]
            val signer = IosKeychainProvider.createSigningKey(alias) {
                hardware {
                /* (1)! */ backing = PREFERRED
                /* (2)! */ attestation {
                    /* (3)! */ challenge = serverChallenge
                    }
                }
            }
        /* (4)! */ val attestation = signer.attestation
            // --8<-- [end:supreme-attestation-ios]
            // the simulator has neither a Secure Enclave nor App Attest, so there is nothing to attest
            attestation shouldBe null
        }
    }
}
