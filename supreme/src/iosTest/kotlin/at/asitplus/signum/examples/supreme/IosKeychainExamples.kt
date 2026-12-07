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
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.os.IosSigner
import de.infix.testBalloon.framework.core.testSuite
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

val IosKeychainExamples by testSuite {

    test("supreme-keygen-ios") {
        val alias = uniqueAlias("docs-keygen")
        try {
            // The simulator has no passcode, biometrics or Secure Enclave, so the Keychain refuses to create a key that
            // is protected by user authentication. On a device with a passcode this call succeeds.
            shouldThrow<CryptoOperationFailed> { generateKeyWithProtection(alias) }
            shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }

            // everything else of the snippet works on the simulator: PREFERRED falls back to a software key
            val signer = IosKeychainProvider.createSigningKey(alias) {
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
            signer.alias shouldBe alias
            signer.publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_256_R_1
            signer.needsAuthentication shouldBe false
            signer.attestation shouldBe null
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-keyload-ios / supreme-keydelete-ios") {
        val alias = uniqueAlias("docs-keyload")
        try {
            val created = IosKeychainProvider.createSigningKey(alias)

            // --8<-- [start:supreme-keyload-ios]
        /* (1)! */ val signer = IosKeychainProvider.getSignerForKey(alias)
            // --8<-- [end:supreme-keyload-ios]
            signer.publicKey shouldBe created.publicKey
            val data = "keychain".encodeToByteArray()
            val signature = signer.sign(data).signature
            EcdsaAlgorithm.withSHA256.verifierFor(signer.publicKey).verify(data, signature)

            // --8<-- [start:supreme-keydelete-ios]
        /* (1)! */ IosKeychainProvider.deleteSigningKey(alias)
            // --8<-- [end:supreme-keydelete-ios]
            shouldThrow<NoSuchElementException> { IosKeychainProvider.getSignerForKey(alias) }
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-ecdh-platform-ios") {
        val alias = uniqueAlias("docs-ecdh")
        try {
            IosKeychainProvider.createSigningKey(alias) {
                ec { curve = ECCurve.SECP_384_R_1; purposes { keyAgreement = true } }
            }
            val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

            // --8<-- [start:supreme-ecdh-platform-ios]
        /* (1)! */ val signer = IosKeychainProvider.getSignerForKey(alias) as IosSigner.ECDSA
        /* (2)! */ val sharedSecret = signer.keyAgreement(peer.publicValue)
            // --8<-- [end:supreme-ecdh-platform-ios]
            sharedSecret.size shouldBe 48
            sharedSecret.contentEquals(peer.keyAgreement(signer.publicValue)) shouldBe true
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-attestation-ios") {
        val alias = uniqueAlias("docs-attest")
        val serverChallenge = Random.nextBytes(32)
        try {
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
        } finally {
            IosKeychainProvider.deleteSigningKey(alias)
        }
    }
}
