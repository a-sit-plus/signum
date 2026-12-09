package at.asitplus.signum.examples.mldsa

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.PREFERRED
import at.asitplus.signum.dsl.hardware
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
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

private val document = "Sign me, quantumly!".encodeToByteArray()

/** Registers [name] as a disabled test whose name gives the [reason], so that reports list it as skipped. */
private fun MatrixSuiteScope.skipped(name: String, reason: String) =
    test("$name (skipped: $reason)", testConfig = TestConfig.disable()) {}

private fun newAlias() = "docs-mldsa-${Random.nextLong().toULong().toString(16)}"

/** Creates a Keystore ML-DSA-65 key preferring secure hardware, runs [block] with it, and deletes it. */
private suspend fun withKeystoreKey(block: suspend (alias: String, signer: Signer) -> Unit) {
    val alias = newAlias()
    try {
        block(alias, AndroidKeyStoreProvider.createSigningKey(alias) {
            mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
            hardware { backing = PREFERRED }
        })
    } finally {
        catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
    }
}

/**
 * The ML-DSA page: an Android Keystore ML-DSA key. It needs API 37 and KeyMint 5, which the pixelAVD emulator lacks;
 * the Android 17 Cuttlefish device in CI has both and runs it.
 */
val MlDsaAndroidExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupremeMlDsa()
    val unsupportedReason = keystoreMlDsaUnsupportedReason()

    "An Android Keystore ML-DSA-65 key" - {
        if (unsupportedReason != null) {
            skipped("signs verifiably", unsupportedReason)
            skipped("is found again by its alias", unsupportedReason)
        } else {
            "signs verifiably" {
                val alias = newAlias()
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
                } finally {
                    catchingUnwrapped { AndroidKeyStoreProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
                }
            }
            "is found again by its alias" {
                withKeystoreKey { alias, signer ->
                    AndroidKeyStoreProvider.getSignerForKey(alias).publicKey shouldBe signer.publicKey
                }
            }
        }
    }
}
