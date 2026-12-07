package at.asitplus.signum.examples.mldsa

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.signum.supreme.os.AndroidKeyStoreProvider
import at.asitplus.signum.supreme.os.isInsideSecureHardware
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByAndroidKeystore
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/** Why this device cannot hold Android Keystore ML-DSA keys, or `null` if it can. */
private fun keystoreMlDsaUnsupportedReason(): String? {
    val packageManager = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
    return when {
        !MlDsaParameterSet.ML_DSA_65.isSupportedByAndroidKeystore() -> "Android Keystore ML-DSA needs API 37"
        !packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500) -> "needs KeyMint 5"
        else -> null
    }
}

/**
 * The ML-DSA page: an Android Keystore ML-DSA key. It needs API 37 and KeyMint 5, which the pixelAVD emulator lacks;
 * the Android 17 Cuttlefish device in CI has both and runs it.
 */
val MlDsaAndroidExamples by testSuite {
    Signum.installSupremeMlDsa()
    val document = "Sign me, quantumly!".encodeToByteArray()
    val unsupportedReason = keystoreMlDsaUnsupportedReason()

    if (unsupportedReason != null)
        test("mldsa-keystore-android (skipped: $unsupportedReason)", testConfig = TestConfig.disable()) {}
    else test("mldsa-keystore-android: a Keystore ML-DSA key signs verifiably") {
        val alias = "docs-mldsa-${Random.nextLong().toULong().toString(16)}"
        try {
            // --8<-- [start:mldsa-keystore-android]
        /* (1)! */ val signer = AndroidKeyStoreProvider.createSigningKey(alias) {
                mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
            /* (2)! */ hardware { backing = PREFERRED }
            }
        /* (3)! */ val inSecureHardware = signer.isInsideSecureHardware
            val signature = signer.sign(document).signature
            // --8<-- [end:mldsa-keystore-android]
            println("ML-DSA Keystore key inside secure hardware: $inSecureHardware")
            MlDsaSignatureAlgorithm.ML_DSA_65.verifierFor(signer.publicKey)
                .verify(document, signature) shouldBe SignatureVerifier.Success
            AndroidKeyStoreProvider.getSignerForKey(alias).publicKey shouldBe signer.publicKey
        } finally {
            catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
        }
    }
}
