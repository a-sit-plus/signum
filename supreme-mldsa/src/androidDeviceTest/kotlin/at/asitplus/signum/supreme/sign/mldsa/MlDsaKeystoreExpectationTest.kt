package at.asitplus.signum.supreme.sign.mldsa

import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DISCOURAGED
import at.asitplus.signum.dsl.FeaturePreference
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.REQUIRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.AndroidKeystoreSigner
import at.asitplus.signum.supreme.os.isInsideSecureHardware
import at.asitplus.signum.supreme.os.securityLevel
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.KeyFactory
import java.security.KeyStore
import java.security.Provider
import java.security.spec.X509EncodedKeySpec
import kotlin.random.Random
import java.security.Signature as JcaSignature

/** Instrumentation argument that turns Android Keystore ML-DSA from "skip if unsupported" into "must work". */
private const val EXPECT_KEYSTORE_ML_DSA = "signumExpectKeystoreMlDsa"

private val expectKeystoreMlDsa: Boolean
    get() = InstrumentationRegistry.getArguments().getString(EXPECT_KEYSTORE_ML_DSA) == "true"

private const val TAG = "MlDsaKeystore"

/**
 * Fails if [provider] is any Bouncy Castle: Supreme ML-DSA's own (never registered globally) or Android's internal,
 * repackaged copy (registered as "BC").
 *
 * This suite exists to prove that Android's *own* ML-DSA works: key generation and signing in Android Keystore, and
 * verification by the platform's JCA. If [platformVerify] were silently served by Bouncy Castle, the suite would pass on
 * a device whose platform ML-DSA is missing or broken, and Signum's SPKI encoding would not be tested against the
 * platform's decoder. This guards the test's own helper only; it constrains nothing in Supreme.
 */
private fun requireNotBouncyCastle(provider: Provider) {
    check(!provider.isBouncyCastle()) { "Expected a platform provider, got ${provider.name} (${provider.javaClass.name})" }
}

/**
 * Verifies [signature] with the platform's own JCA providers only: no Bouncy Castle and no Signum verifier.
 * The public key is encoded by Signum's pure-Kotlin SPKI encoder and decoded by the platform.
 */
private fun platformVerify(publicKey: MlDsaPublicKey, message: ByteArray, signature: MlDsaSignature): Boolean {
    val keyFactory = KeyFactory.getInstance("ML-DSA").also { requireNotBouncyCastle(it.provider) }
    val platformKey = keyFactory.generatePublic(X509EncodedKeySpec(publicKey.asn1.toDer()))
    return JcaSignature.getInstance(publicKey.parameterSet.jcaName).run {
        requireNotBouncyCastle(provider)
        initVerify(platformKey)
        update(message)
        verify(signature.rawBytes)
    }
}

/**
 * Creates a Keystore ML-DSA key with [backing], signs with it (fresh and re-loaded), and verifies with the platform JCA.
 * Returns whether the key is inside secure hardware. Deletes the key in all cases.
 */
private suspend fun keystoreRoundTrip(set: MlDsaParameterSet, backing: FeaturePreference, message: ByteArray): Boolean {
    val alias = "signum-mldsa-expect-${Random.nextLong().toULong().toString(16)}"
    try {
        val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
            mlDsa { parameterSet = set }
            hardware { this.backing = backing }
        }
        // Keygen and signing happen inside Android Keystore: no in-memory or Bouncy Castle signer is involved.
        signer.shouldBeInstanceOf<AndroidMlDsaSigner>()
        signer.signatureAlgorithm shouldBe MlDsaSignatureAlgorithm[set]
        val publicKey = signer.publicKey.shouldBeInstanceOf<MlDsaPublicKey>()
        publicKey.parameterSet shouldBe set
        Log.i(TAG, "${set.jcaName} backing=$backing securityLevel=${signer.securityLevel} secureHardware=${signer.isInsideSecureHardware}")

        val signature = signer.sign(message).signature.shouldBeInstanceOf<MlDsaSignature>()
        signature.rawBytes.size shouldBe set.signatureLength.bytes.toInt()
        platformVerify(publicKey, message, signature) shouldBe true
        platformVerify(publicKey, message + 1, signature) shouldBe false

        // The key certificate's public key, as the platform sees it, is the same key.
        val certificateKey = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCertificate(alias).publicKey
        certificateKey.encoded.contentEquals(publicKey.asn1.toDer()) shouldBe true

        val reloaded = AndroidKeyStoreProvider.getSignerForKey(alias).shouldBeInstanceOf<AndroidKeystoreSigner>()
        reloaded.publicKey shouldBe publicKey
        platformVerify(publicKey, message, reloaded.sign(message).signature as MlDsaSignature) shouldBe true
        return signer.isInsideSecureHardware
    } finally {
        catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
    }
}

/**
 * Android Keystore ML-DSA must work end to end on a device that is expected to support it (Android 17 with KeyMint 5,
 * e.g. Cuttlefish in CI). Runs only with the instrumentation argument `signumExpectKeystoreMlDsa=true`; elsewhere,
 * [MlDsaAndroidDeviceTest] skips Keystore tests on unsupported devices.
 *
 * Hardware backing is asserted only where it is requested: `DISCOURAGED` and `PREFERRED` keys may be software-backed,
 * and `REQUIRED` must produce a secure-hardware key if the device has one, and fail cleanly otherwise.
 */
val MlDsaKeystoreExpectationTest by matrixSuite {
    if (!expectKeystoreMlDsa) {
        // TestBalloon rejects empty suites; say why nothing runs.
        test("off: pass $EXPECT_KEYSTORE_ML_DSA=true to require Android Keystore ML-DSA") {}
        return@matrixSuite
    }
    Signum.installSupremeMlDsa()
    val message = "signum ml-dsa in android keystore".encodeToByteArray()

    test("the device runs Android 17 or later") {
        val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        Log.i(TAG, "sdk=${Build.VERSION.SDK_INT} fingerprint=${Build.FINGERPRINT} " +
                "keymint5=${packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500)}")
        (Build.VERSION.SDK_INT >= ANDROID_MLDSA_MIN_SDK) shouldBe true
    }

    data("Android Keystore reports support", MlDsaParameterSet.entries, nameFn = { it.jcaName }) test { set ->
        set.isSupportedByAndroidKeystore() shouldBe true
    }

    // Each test owns one Keystore key for its whole round trip (keygen, sign, platform verification, reload), so the
    // round trip stays one test.
    data(
        "keygen, sign, verify with backing",
        listOf(DISCOURAGED to "DISCOURAGED", PREFERRED to "PREFERRED (software fallback allowed)"),
        nameFn = { it.second },
    ) - { (backing, _) ->
        data(MlDsaParameterSet.entries, nameFn = { it.jcaName }) test { set ->
            val _ = keystoreRoundTrip(set, backing, message)
        }
    }

    data("backing REQUIRED: secure hardware or a clean failure", MlDsaParameterSet.entries, nameFn = { _, it -> it.jcaName }) test { set ->
        // A PREFERRED key lands in secure hardware exactly if the device has secure hardware for ML-DSA.
        val hardwareAvailable = keystoreRoundTrip(set, PREFERRED, message)
        if (hardwareAvailable) {
            keystoreRoundTrip(set, REQUIRED, message) shouldBe true
        } else {
            val alias = "signum-mldsa-required-${Random.nextLong().toULong().toString(16)}"
            shouldThrow<UnsupportedCryptoException> {
                AndroidKeyStoreProvider.createSigningKey(alias) {
                    mlDsa { parameterSet = set }
                    hardware { backing = REQUIRED }
                }
            }
            // The failed creation leaves nothing behind.
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.containsAlias(alias) shouldBe false
        }
    }
}
