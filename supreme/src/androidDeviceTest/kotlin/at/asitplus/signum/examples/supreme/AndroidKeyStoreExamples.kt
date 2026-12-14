package at.asitplus.signum.examples.supreme

import at.asitplus.signum.indispensable.pki.CertificateChain
import android.app.KeyguardManager
import android.content.pm.PackageManager
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.attestation
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.purposes
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import at.asitplus.signum.supreme.os.isEmulator
import at.asitplus.signum.supreme.os.isStrongBoxBacked
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.InvalidAlgorithmParameterException
import kotlin.random.Random
import kotlin.time.Duration.Companion.seconds

private fun uniqueAlias(prefix: String) = prefix + "-" + Random.nextBytes(8).joinToString("") { "%02x".format(it) }

private suspend fun generateKeyWithProtection(alias: String): AndroidKeystoreSigner {
    // --8<-- [start:supreme-keygen-android]
/* (1)! */ val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
    /* (2)! */ ec {
            // P-256, not P-384: StrongBox supports no other curve, and this key prefers StrongBox.
            curve = ECCurve.SECP_256_R_1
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
    // --8<-- [end:supreme-keygen-android]
    return signer
}

/** Registers [name] as a disabled test whose name gives the [reason], so that reports list it as skipped. */
private fun MatrixSuiteScope.skipped(name: String, reason: String) =
    test("$name (skipped: $reason)", testConfig = TestConfig.disable()) {}

/** Runs [block] with a fresh alias, and deletes whatever key ends up under it. */
private suspend fun withAlias(prefix: String, block: suspend (alias: String) -> Unit) {
    val alias = uniqueAlias(prefix)
    try {
        block(alias)
    } finally {
        AndroidKeyStoreProvider.deleteSigningKey(alias)
    }
}

/** The key of the key generation example without user protection, which needs no secure lock screen. */
private suspend fun generateKeyWithoutProtection(alias: String) = AndroidKeyStoreProvider.createSigningKey(alias) {
    ec {
        curve = ECCurve.SECP_256_R_1
        purposes { signing = true; keyAgreement = true }
    }
    hardware {
        backing = PREFERRED
        strongBox = PREFERRED
    }
}

/** A P-384 key agreement key under [alias]. */
private suspend fun createEcdhKey(alias: String) {
    val _ = AndroidKeyStoreProvider.createSigningKey(alias) {
        ec { curve = ECCurve.SECP_384_R_1; purposes { keyAgreement = true } }
    }
}

private suspend fun createAttestedKey(alias: String) = AndroidKeyStoreProvider.createSigningKey(alias) {
    hardware { attestation { challenge = Random.nextBytes(32) } }
}

val AndroidKeyStoreExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val deviceSecure = context.getSystemService(KeyguardManager::class.java).isDeviceSecure
    val noLockScreen = "no secure lock screen"
    val lockScreen = "secure lock screen set"

    // On a device with a secure lock screen, the snippet creates the protected key. Without one (e.g. the pixelAVD
    // image, aosp-atd, which does not support lock screens), Android refuses to create keys that require user
    // authentication.
    "A key protected by user authentication" - {
        if (deviceSecure) {
            "has the configured curve" {
                withAlias("docs-keygen") { alias ->
                    generateKeyWithProtection(alias).publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe
                        ECCurve.SECP_256_R_1
                }
            }
            "may require user unlock" {
                withAlias("docs-keygen") { alias -> generateKeyWithProtection(alias).mayRequireUserUnlock shouldBe true }
            }
            skipped("is refused without a secure lock screen", lockScreen)
            skipped("is not stored when refused", lockScreen)
        } else {
            skipped("has the configured curve", noLockScreen)
            skipped("may require user unlock", noLockScreen)
            "is refused without a secure lock screen" {
                withAlias("docs-keygen") { alias ->
                    val failure = shouldThrow<UnsupportedCryptoException> { generateKeyWithProtection(alias) }
                    val diagnostic = failure.cause as? UnsupportedCryptoException ?: failure
                    diagnostic.suppressedExceptions.single().shouldBeInstanceOf<InvalidAlgorithmParameterException>()
                        .cause.shouldBeInstanceOf<IllegalStateException>().message!! shouldContain "Secure lock screen must be enabled"
                }
            }
            "is not stored when refused" {
                withAlias("docs-keygen") { alias ->
                    val _ = shouldThrow<UnsupportedCryptoException> { generateKeyWithProtection(alias) }
                    shouldThrow<NoSuchElementException> { AndroidKeyStoreProvider.getSignerForKey(alias) }
                }
            }
        }
    }

    // Everything else of the snippet works without a lock screen, too.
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
        "is StrongBox-backed exactly if the device has StrongBox" {
            withAlias("docs-keygen") { alias ->
                val signer = generateKeyWithoutProtection(alias)
                // PREFERRED selects StrongBox for a P-256 key exactly if the device has StrongBox.
                val hasStrongBox = !isEmulator && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
                signer.isStrongBoxBacked shouldBe (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) hasStrongBox else null)
            }
        }
        "never requires user unlock" {
            withAlias("docs-keygen") { alias -> generateKeyWithoutProtection(alias).mayRequireUserUnlock shouldBe false }
        }
        "has no attestation" {
            withAlias("docs-keygen") { alias -> generateKeyWithoutProtection(alias).attestation shouldBe null }
        }
    }

    "A stored key" - {
        "loads by its alias" {
            withAlias("docs-keyload") { alias ->
                val created = AndroidKeyStoreProvider.createSigningKey(alias)

                // --8<-- [start:supreme-keyload-android]
            /* (1)! */ val signer = AndroidKeyStoreProvider.getSignerForKey(alias)
                // --8<-- [end:supreme-keyload-android]
                signer.publicKey shouldBe created.publicKey
            }
        }
        "signs verifiably once loaded" {
            withAlias("docs-keyload") { alias ->
                val _ = AndroidKeyStoreProvider.createSigningKey(alias)
                val signer = AndroidKeyStoreProvider.getSignerForKey(alias)
                val data = "keystore".encodeToByteArray()
                val signature = signer.sign(data).signature
                EcdsaAlgorithm.withSHA256.verifierFor(signer.publicKey).verify(data, signature) shouldBe
                    SignatureVerifier.Success
            }
        }
        "is gone once deleted" {
            withAlias("docs-keyload") { alias ->
                val _ = AndroidKeyStoreProvider.createSigningKey(alias)

                // --8<-- [start:supreme-keydelete-android]
            /* (1)! */ AndroidKeyStoreProvider.deleteSigningKey(alias)
                // --8<-- [end:supreme-keydelete-android]
                shouldThrow<NoSuchElementException> { AndroidKeyStoreProvider.getSignerForKey(alias) }
            }
        }
    }

    "Key agreement with a stored P-384 key" - {
        "agrees on the peer's shared secret" {
            withAlias("docs-ecdh") { alias ->
                createEcdhKey(alias)
                val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

                // --8<-- [start:supreme-ecdh-platform-android]
            /* (1)! */ val signer = AndroidKeyStoreProvider.getSignerForKey(alias) as AndroidKeystoreSigner.ECDSA
            /* (2)! */ val sharedSecret = signer.keyAgreement(peer.publicValue)
                // --8<-- [end:supreme-ecdh-platform-android]
                sharedSecret.contentEquals(peer.keyAgreement(signer.publicValue)) shouldBe true
            }
        }
        "yields 48 bytes" {
            withAlias("docs-ecdh") { alias ->
                createEcdhKey(alias)
                val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)
                val signer = AndroidKeyStoreProvider.getSignerForKey(alias) as AndroidKeystoreSigner.ECDSA
                signer.keyAgreement(peer.publicValue).size shouldBe 48
            }
        }
    }

    "A key created with an attestation challenge" - {
        "carries an Android Keystore attestation" {
            withAlias("docs-attest") { alias ->
                val serverChallenge = Random.nextBytes(32)
                // --8<-- [start:supreme-attestation-android]
                val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                    hardware {
                    /* (1)! */ attestation {
                        /* (2)! */ challenge = serverChallenge
                        }
                    }
                }
            /* (3)! */ val attestation = signer.attestation
                // --8<-- [end:supreme-attestation-android]
                attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
            }
        }
        "has a non-empty attestation certificate chain" {
            withAlias("docs-attest") { alias ->
                createAttestedKey(alias).attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
                    .certificateChain.size shouldNotBe 0
            }
        }
        "certifies its public key in the chain's leaf" {
            withAlias("docs-attest") { alias ->
                val signer = createAttestedKey(alias)
                signer.attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
                    .certificateChain.let(::CertificateChain).leaf.publicKey shouldBe signer.publicKey
            }
        }
    }
}
