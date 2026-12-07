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
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import kotlinx.cinterop.memScoped
import platform.Foundation.NSData
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyVerifySignature

private val pkcs8Pem = """
    -----BEGIN PRIVATE KEY-----
    MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbAdTcsqPZ8LGJRYH
    vqMKfEg4nYoCBgptgZrKzyH+D6ChRANCAARP5mvy+sX6R2vXOmMre59S/V93sNLS
    zxh/z83LcdvgjntLPbRlpulusOaoUHsCataF16M48ef34ufnWLjZsJ0Z
    -----END PRIVATE KEY-----
""".trimIndent()

val IosConversionExamples by testSuite {

    test("core-ios-seckey") {
        val signumPrivateKey = PrivateKey.fromAsn1(pkcs8Pem) as PrivateKey.WithPublicKey

        // --8<-- [start:core-ios-seckey]
        /* (1)! */ val secPrivateKey = signumPrivateKey.toSecKey().value
        val secPublicKey = signumPrivateKey.publicKey.toSecKey().value

        /* (2)! */ val restoredPrivateKey = secPrivateKey.toPrivateKey()
        val restoredPublicKey = secPublicKey.toPublicKey()
        // --8<-- [end:core-ios-seckey]
        restoredPublicKey shouldBe signumPrivateKey.publicKey
        restoredPrivateKey.publicKey shouldBe signumPrivateKey.publicKey
        restoredPrivateKey shouldBe signumPrivateKey
    }

    test("core-ios-signature") {
        val signumPrivateKey = PrivateKey.fromAsn1(pkcs8Pem) as PrivateKey.WithPublicKey
        val algorithm = EcdsaAlgorithm.withSHA256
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
