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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlin.random.Random

/**
 * The ML-DSA page: an iOS Keychain ML-DSA key that prefers the Secure Enclave. The simulator has none, so there the
 * example creates a software key.
 */
val MlDsaIosExamples by testSuite {
    Signum.installSupremeMlDsa()
    val document = "Sign me, quantumly!".encodeToByteArray()

    if (!MlDsaParameterSet.ML_DSA_65.isSupportedByCryptoKit(secureEnclave = false))
        test("mldsa-keychain-ios (skipped: CryptoKit ML-DSA needs iOS 26)", testConfig = TestConfig.disable()) {}
    else test("mldsa-keychain-ios: a Keychain ML-DSA key signs verifiably") {
        val alias = "docs-mldsa-${Random.nextLong().toULong().toString(16)}"
        try {
            // --8<-- [start:mldsa-keychain-ios]
        /* (1)! */ val signer = IosKeychainProvider.createSigningKey(alias) {
                mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 }
            /* (2)! */ hardware { backing = PREFERRED }
            } as IosMlDsaSigner
        /* (3)! */ val inSecureEnclave = signer.isSecureEnclaveKey
            val signature = signer.sign(document).signature
            // --8<-- [end:mldsa-keychain-ios]
            inSecureEnclave shouldBe MlDsaParameterSet.ML_DSA_65.isSupportedByCryptoKit(secureEnclave = true)
            MlDsaSignatureAlgorithm.ML_DSA_65.verifierFor(signer.publicKey)
                .verify(document, signature) shouldBe SignatureVerifier.Success
            IosKeychainProvider.getSignerForKey(alias).publicKey shouldBe signer.publicKey
        } finally {
            catchingUnwrapped { IosKeychainProvider.deleteSigningKey(alias) }.getOrDefault(Unit)
        }
    }
}
