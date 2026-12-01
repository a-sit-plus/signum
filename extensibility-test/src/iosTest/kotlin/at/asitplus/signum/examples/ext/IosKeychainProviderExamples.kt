package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.IosSignerConfiguration
import at.asitplus.signum.dsl.IosSigningKeyConfiguration
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.IosKeyMetadata
import at.asitplus.signum.supreme.os.IosKeychainOperationsProvider
import at.asitplus.signum.supreme.os.IosSigner
import at.asitplus.signum.supreme.os.PlatformSigningProvider
import at.asitplus.signum.supreme.os.SupremeIosKeychainOperationsProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.uuid.Uuid

// --8<-- [start:ext-keystore-ios]
class RecordingKeychainProvider : IosKeychainOperationsProvider { /* (1)! */
    var keyRequests = 0
    val signers = mutableListOf<String>()

    override fun getOperationsBundle(config: IosSigningKeyConfiguration) =
        SupremeIosKeychainOperationsProvider.getOperationsBundle(config)?.also { keyRequests++ } /* (2)! */

    override fun makeIosSigner(
        alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration,
    ): IosSigner? =
        SupremeIosKeychainOperationsProvider.makeIosSigner(alias, publicKey, metadata, config)
            ?.also { signers += alias } /* (3)! */
}
// --8<-- [end:ext-keystore-ios]

val IosKeychainProviderExamples by testSuite {
    test("ext-keystore-ios: a Keychain operations provider sees key generation and signer creation") {
        Signum.installSupreme()
        val recorder = RecordingKeychainProvider()
        // --8<-- [start:ext-keystore-ios-register]
        ServiceLoader.register<IosKeychainOperationsProvider>(recorder)
        // --8<-- [end:ext-keystore-ios-register]
        val alias = "example-keychain-${Uuid.random()}"
        try {
            // --8<-- [start:ext-keystore-ios-use]
            val created = PlatformSigningProvider.createSigningKey(alias) { ec { } } /* (1)! */
            val loaded = PlatformSigningProvider.getSignerForKey(alias) /* (2)! */

            val data = byteArrayOf(1, 2, 3)
            val signature = loaded.sign(data).signature
            // --8<-- [end:ext-keystore-ios-use]
            created.shouldBeInstanceOf<IosSigner.ECDSA>()
            loaded.publicKey shouldBe created.publicKey
            recorder.keyRequests shouldBe 1
            recorder.signers shouldBe listOf(alias, alias)
            loaded.signatureAlgorithm.verifierFor(loaded.publicKey).verify(data, signature) shouldBe
                    SignatureVerifier.Success
        } finally {
            PlatformSigningProvider.deleteSigningKey(alias)
        }
    }
}
