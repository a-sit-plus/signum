package at.asitplus.signum.examples.migration

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.attestation
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.factors
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.protection
import at.asitplus.signum.dsl.unlockPrompt
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.InvalidAlgorithmParameterException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.random.Random

private fun uniqueAlias(prefix: String) = prefix + "-" + Random.nextBytes(8).joinToString("") { "%02x".format(it) }

/**
 * "From JCA", Android: an attested key that needs biometric authentication for every use.
 * Only key creation runs here: without an enrolled biometric (as on the pixelAVD image), Android refuses to create
 * the key, and no test can pass a biometric prompt. The signing parts compile, but are never called.
 */
private fun createJcaKey(alias: String, serverChallenge: ByteArray): Array<java.security.cert.Certificate> {
    // --8<-- [start:migration-jca-android-keygen-jca]
    /* (1)! */ val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp384r1"))
        .setDigests(KeyProperties.DIGEST_SHA384)
        /* (2)! */ .setAttestationChallenge(serverChallenge)
        /* (3)! */ .setUserAuthenticationRequired(true)
        .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        .build()
    /* (4)! */ val publicKey = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
        initialize(spec)
        generateKeyPair().public
    }
    /* (5)! */ val attestationChain = KeyStore.getInstance("AndroidKeyStore").run {
        load(null)
        getCertificateChain(alias)
    }
    // --8<-- [end:migration-jca-android-keygen-jca]
    attestationChain[0].publicKey shouldBe publicKey
    return attestationChain
}

@Suppress("unused") // needs an activity and an enrolled fingerprint or face, which no test has
private suspend fun signJca(activity: FragmentActivity, alias: String, document: ByteArray): ByteArray {
    // --8<-- [start:migration-jca-android-sign-jca]
    /* (1)! */ val privateKey = KeyStore.getInstance("AndroidKeyStore").run {
        load(null)
        getKey(alias, null)
    } as java.security.PrivateKey
    val signature = Signature.getInstance("SHA384withECDSA").apply { initSign(privateKey) }

    /* (2)! */ val unlocked = suspendCancellableCoroutine { continuation ->
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
                continuation.resume(result.cryptoObject!!.signature!!)

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) =
                continuation.resumeWithException(IllegalStateException("$errorCode: $errString"))
        }
        /* (3)! */ val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Sign the contract")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        /* (4)! */ BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
            .authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
    }

    /* (5)! */ return unlocked.run {
        update(document)
        sign()
    }
    // --8<-- [end:migration-jca-android-sign-jca]
}

private suspend fun createSignumKeyAndSign(alias: String, serverChallenge: ByteArray, document: ByteArray) {
    // --8<-- [start:migration-jca-android]
    /* (1)! */ val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
        ec {
            curve = ECCurve.SECP_384_R_1
            digests = setOf(Digest.SHA384)
        }
        hardware {
            /* (2)! */ attestation { challenge = serverChallenge }
            /* (3)! */ protection {
                factors {
                    biometry = true
                    deviceLock = false
                }
            }
        }
    }
    /* (4)! */ val attestation = signer.attestation

    /* (5)! */ val signature = signer.sign(document) {
        /* (6)! */ unlockPrompt { message = "Sign the contract" }
    }.signature
    // --8<-- [end:migration-jca-android]
    attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
    signature shouldNotBe null
}

val JcaAndroidMigrationExamples by testSuite {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val biometricEnrolled = BiometricManager.from(context)
        .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
    val noBiometric = "At least one biometric must be enrolled"
    val serverChallenge = Random.nextBytes(32)

    // Without an enrolled biometric (e.g. on pixelAVD's aosp-atd image), Android refuses to create a key that needs
    // biometric authentication for every use. With one, both sides create the key; signing still needs a person to
    // pass the biometric prompt.
    test("migration-jca-android-keygen-jca: creating a biometric key needs an enrolled biometric") {
        val alias = uniqueAlias("docs-jca-bio")
        try {
            if (biometricEnrolled) createJcaKey(alias, serverChallenge).size shouldNotBe 0
            else shouldThrow<InvalidAlgorithmParameterException> { createJcaKey(alias, serverChallenge) }
                .cause.shouldBeInstanceOf<IllegalStateException>().message!! shouldContain noBiometric
        } finally {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        }
    }

    test("migration-jca-android: creating a biometric key needs an enrolled biometric") {
        val alias = uniqueAlias("docs-signum-bio")
        try {
            if (biometricEnrolled) {
                val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                    ec {
                        curve = ECCurve.SECP_384_R_1
                        digests = setOf(Digest.SHA384)
                    }
                    hardware {
                        attestation { challenge = serverChallenge }
                        protection { factors { deviceLock = false } }
                    }
                }
                signer.mayRequireUserUnlock shouldBe true
                signer.attestation.shouldBeInstanceOf<AndroidKeystoreAttestation>()
            } else {
                val failure = shouldThrow<UnsupportedCryptoException> {
                    createSignumKeyAndSign(alias, serverChallenge, "contract".encodeToByteArray())
                }
                val diagnostic = failure.cause as? UnsupportedCryptoException ?: failure
                diagnostic.suppressedExceptions.single().shouldBeInstanceOf<InvalidAlgorithmParameterException>()
                    .cause.shouldBeInstanceOf<IllegalStateException>().message!! shouldContain noBiometric
            }
        } finally {
            AndroidKeyStoreProvider.deleteSigningKey(alias)
        }
    }
}
