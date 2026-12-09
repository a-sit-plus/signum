@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package at.asitplus.signum.examples.core

import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.parseSecKeySignature
import at.asitplus.signum.indispensable.secKeyAlgorithm
import at.asitplus.signum.indispensable.secKeySignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.toSecKey
import at.asitplus.signum.internals.corecall
import at.asitplus.signum.internals.giveToCF
import at.asitplus.signum.internals.takeFromCF
import at.asitplus.signum.internals.toByteArray
import at.asitplus.signum.internals.toNSData
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.cinterop.memScoped
import platform.Foundation.NSData
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyVerifySignature

/** The example private key, decoded from PKCS#8. */
private fun signumPrivateKey() = PrivateKey.fromAsn1(CoreExampleFixtures.pkcs8PrivateKeyPem) as PrivateKey.WithPublicKey

val IosConversionExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "The example key pair as SecKeys" - {
        "converts back to the same private and public key" {
            val signumPrivateKey = signumPrivateKey()

            // --8<-- [start:core-ios-seckey]
        /* (1)! */ val secPrivateKey = signumPrivateKey.toSecKey().value
            val secPublicKey = signumPrivateKey.publicKey.toSecKey().value

        /* (2)! */ val restoredPrivateKey = secPrivateKey.toPrivateKey()
            val restoredPublicKey = secPublicKey.toPublicKey()
            // --8<-- [end:core-ios-seckey]
            restoredPublicKey shouldBe signumPrivateKey.publicKey
            restoredPrivateKey shouldBe signumPrivateKey
        }
        "converts back to a private key with the same public key" {
            val signumPrivateKey = signumPrivateKey()
            signumPrivateKey.toSecKey().value.toPrivateKey().publicKey shouldBe signumPrivateKey.publicKey
        }
    }

    "A signature of the Security framework converts back to its native bytes, which verify" {
        val signumPrivateKey = signumPrivateKey()
        val algorithm = EcdsaAlgorithm.withSHA384
        val message = "Hello, Security framework!".encodeToByteArray()

        // a signature produced by the Security framework itself
        val nativeSignature = memScoped {
            corecall {
                SecKeyCreateSignature(
                    signumPrivateKey.toSecKey().value, algorithm.secKeyAlgorithm,
                    message.toNSData().giveToCF(), error
                )
            }.takeFromCF<NSData>().toByteArray()
        }

        // --8<-- [start:core-ios-signature]
    /* (1)! */ val secKeyAlgorithm = algorithm.secKeyAlgorithm
    /* (2)! */ val signature = algorithm.parseSecKeySignature(nativeSignature)
    /* (3)! */ val backToNative = signature.secKeySignature
        // --8<-- [end:core-ios-signature]
        backToNative.toList() shouldBe nativeSignature.toList()
        memScoped {
            SecKeyVerifySignature(
                signumPrivateKey.publicKey.toSecKey().value, secKeyAlgorithm,
                message.toNSData().giveToCF(), backToNative.toNSData().giveToCF(), null
            ) shouldBe true
        }
    }
}
