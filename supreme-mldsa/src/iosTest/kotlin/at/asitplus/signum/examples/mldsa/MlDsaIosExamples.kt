package at.asitplus.signum.examples.mldsa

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
import at.asitplus.signum.supreme.os.IosKeychainProvider
import at.asitplus.signum.supreme.sign.mldsa.IosMlDsaSigner
import at.asitplus.signum.supreme.sign.mldsa.isSupportedByCryptoKit
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlin.random.Random

private val document = "Sign me, quantumly!".encodeToByteArray()

/** Registers [name] as a disabled test whose name gives the [reason], so that reports list it as skipped. */
private fun MatrixSuiteScope.skipped(name: String, reason: String) =
    test("$name (skipped: $reason)", testConfig = TestConfig.disable()) {}

private fun newAlias() = "docs-mldsa-${Random.nextLong().toULong().toString(16)}"

/** Creates a Keychain ML-DSA-65 key preferring the Secure Enclave, runs [block] with it, and deletes it. */
private suspend fun withKeychainKey(block: suspend (alias: String, signer: IosMlDsaSigner) -> Unit) {
    val alias = newAlias()
    try {
        block(alias, IosKeychainProvider.createSigningKey(alias) {
            mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
            hardware { backing = PREFERRED }
        } as IosMlDsaSigner)
    } finally {
        catchingUnwrapped { IosKeychainProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
    }
}

/**
 * The ML-DSA page: an iOS Keychain ML-DSA key that prefers the Secure Enclave. The simulator has none, so there the
 * example creates a software key.
 */
val MlDsaIosExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupremeMlDsa()
    val supported = MlDsaParameterSet.ML_DSA_65.isSupportedByCryptoKit(secureEnclave = false)
    val reason = "CryptoKit ML-DSA needs iOS 26"

    "A Keychain ML-DSA-65 key" - {
        if (!supported) {
            skipped("signs verifiably", reason)
            skipped("lives in the Secure Enclave exactly where CryptoKit supports it there", reason)
            skipped("is found again by its alias", reason)
        } else {
            "signs verifiably" {
                val alias = newAlias()
                try {
                    // --8<-- [start:mldsa-keychain-ios]
                /* (1)! */ val signer = IosKeychainProvider.createSigningKey(alias) {
                        mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
                    /* (2)! */ hardware { backing = PREFERRED }
                    } as IosMlDsaSigner
                /* (3)! */ val inSecureEnclave = signer.isSecureEnclaveKey
                    val signature = signer.sign(document).signature
                    // --8<-- [end:mldsa-keychain-ios]
                    MlDsaSignatureAlgorithm.ML_DSA_65.verifierFor(signer.publicKey)
                        .verify(document, signature) shouldBe SignatureVerifier.Success
                } finally {
                    catchingUnwrapped { IosKeychainProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
                }
            }
            "lives in the Secure Enclave exactly where CryptoKit supports it there" {
                withKeychainKey { _, signer ->
                    signer.isSecureEnclaveKey shouldBe MlDsaParameterSet.ML_DSA_65.isSupportedByCryptoKit(secureEnclave = true)
                }
            }
            "is found again by its alias" {
                withKeychainKey { alias, signer ->
                    IosKeychainProvider.getSignerForKey(alias).publicKey shouldBe signer.publicKey
                }
            }
        }
    }
}
