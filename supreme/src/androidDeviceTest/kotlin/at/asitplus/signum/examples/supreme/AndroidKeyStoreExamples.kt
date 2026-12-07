package at.asitplus.signum.examples.supreme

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
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import at.asitplus.signum.supreme.os.isEmulator
import at.asitplus.signum.supreme.os.isStrongBoxBacked
import de.infix.testBalloon.framework.core.testSuite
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

val AndroidKeyStoreExamples by testSuite {

    test("supreme-keygen-android") {
        val alias = uniqueAlias("docs-keygen")
        try {
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            if (context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
                // On a device with a secure lock screen, the snippet creates the protected key.
                val protectedSigner = generateKeyWithProtection(alias)
                protectedSigner.publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_256_R_1
                protectedSigner.mayRequireUserUnlock shouldBe true
                AndroidKeyStoreProvider.deleteSigningKey(alias)
            } else {
                // Without a secure lock screen (e.g. the pixelAVD image, aosp-atd, which does not support lock screens),
                // Android refuses to create keys that require user authentication.
                val failure = shouldThrow<UnsupportedCryptoException> { generateKeyWithProtection(alias) }
                val diagnostic = failure.cause as? UnsupportedCryptoException ?: failure
                diagnostic.suppressedExceptions.single().shouldBeInstanceOf<InvalidAlgorithmParameterException>()
                    .cause.shouldBeInstanceOf<IllegalStateException>().message!! shouldContain "Secure lock screen must be enabled"
                shouldThrow<NoSuchElementException> { AndroidKeyStoreProvider.getSignerForKey(alias) }
            }

            // Everything else of the snippet works without a lock screen, too.
            val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                ec {
                    curve = ECCurve.SECP_256_R_1
                    purposes { signing = true; keyAgreement = true }
                }
                hardware {
                    backing = PREFERRED
                    strongBox = PREFERRED
                }
            }
            signer.alias shouldBe alias
            signer.publicKey.shouldBeInstanceOf<EcdsaPublicKey>().curve shouldBe ECCurve.SECP_256_R_1
            // PREFERRED selects StrongBox for a P-256 key exactly if the device has StrongBox.
            val hasStrongBox = !isEmulator && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            signer.isStrongBoxBacked shouldBe (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) hasStrongBox else null)
            signer.mayRequireUserUnlock shouldBe false
            signer.attestation shouldBe null
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-keyload-android / supreme-keydelete-android") {
        val alias = uniqueAlias("docs-keyload")
        try {
            val created = AndroidKeyStoreProvider.createSigningKey(alias)

            // --8<-- [start:supreme-keyload-android]
        /* (1)! */ val signer = AndroidKeyStoreProvider.getSignerForKey(alias)
            // --8<-- [end:supreme-keyload-android]
            signer.publicKey shouldBe created.publicKey
            val data = "keystore".encodeToByteArray()
            val signature = signer.sign(data).signature
            EcdsaAlgorithm.withSHA256.verifierFor(signer.publicKey).verify(data, signature)

            // --8<-- [start:supreme-keydelete-android]
        /* (1)! */ AndroidKeyStoreProvider.deleteSigningKey(alias)
            // --8<-- [end:supreme-keydelete-android]
            shouldThrow<NoSuchElementException> { AndroidKeyStoreProvider.getSignerForKey(alias) }
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-ecdh-platform-android") {
        val alias = uniqueAlias("docs-ecdh")
        try {
            AndroidKeyStoreProvider.createSigningKey(alias) {
                ec { curve = ECCurve.SECP_384_R_1; purposes { keyAgreement = true } }
            }
            val peer = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_384_R_1)

            // --8<-- [start:supreme-ecdh-platform-android]
        /* (1)! */ val signer = AndroidKeyStoreProvider.getSignerForKey(alias) as AndroidKeystoreSigner.ECDSA
        /* (2)! */ val sharedSecret = signer.keyAgreement(peer.publicValue)
            // --8<-- [end:supreme-ecdh-platform-android]
            sharedSecret.size shouldBe 48
            sharedSecret.contentEquals(peer.keyAgreement(signer.publicValue)) shouldBe true
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }

    test("supreme-attestation-android") {
        val alias = uniqueAlias("docs-attest")
        val serverChallenge = Random.nextBytes(32)
        try {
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
            attestation.certificateChain.size shouldNotBe 0
            attestation.certificateChain.leaf.publicKey shouldBe signer.publicKey
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }
}
