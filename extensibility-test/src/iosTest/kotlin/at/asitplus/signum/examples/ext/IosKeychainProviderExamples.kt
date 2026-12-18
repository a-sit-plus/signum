package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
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
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.uuid.Uuid

// --8<-- [start:ext-keystore-ios]
/* (1)! */ class RecordingKeychainProvider : IosKeychainOperationsProvider {
        var keyRequests = 0
        val signers = mutableListOf<String>()

        override suspend fun getOperationsBundle(config: IosSigningKeyConfiguration) =
        /* (2)! */ SupremeIosKeychainOperationsProvider.getOperationsBundle(config)?.also { keyRequests++ }

        override suspend fun makeIosSigner(
            alias: String, publicKey: PublicKey, metadata: IosKeyMetadata, config: IosSignerConfiguration,
        ): IosSigner? =
            SupremeIosKeychainOperationsProvider.makeIosSigner(alias, publicKey, metadata, config)
            /* (3)! */ ?.also { signers += alias }
    }
// --8<-- [end:ext-keystore-ios]

/** Creates a P-384 Keychain key, loads it, runs [block] with its alias and both signers, and deletes it. */
private suspend fun withKeychainKey(block: suspend (alias: String, created: Signer, loaded: Signer) -> Unit) {
    val alias = "example-keychain-${Uuid.random()}"
    try {
        val created = PlatformSigningProvider.createSigningKey(alias) { ec { curve = ECCurve.SECP_384_R_1 } }
        block(alias, created, PlatformSigningProvider.getSignerForKey(alias))
    } finally {
        PlatformSigningProvider.deleteSigningKey(alias)
    }
}

// The first test registers the recorder; the suite runs sequentially, so the tests after it see the registration
// and compare the recorder before and after their own key.
val IosKeychainProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    val recorder = RecordingKeychainProvider()

    "A registered Keychain operations provider" - {
        "takes part in creating and loading keys that sign verifiably" {
            Signum.installSupreme()
            // --8<-- [start:ext-keystore-ios-register]
            ServiceLoader.register<IosKeychainOperationsProvider>(recorder)
            // --8<-- [end:ext-keystore-ios-register]
            val alias = "example-keychain-${Uuid.random()}"
            try {
                // --8<-- [start:ext-keystore-ios-use]
            /* (1)! */ val created = PlatformSigningProvider.createSigningKey(alias) { ec { curve = ECCurve.SECP_384_R_1 } }
            /* (2)! */ val loaded = PlatformSigningProvider.getSignerForKey(alias)

                val data = byteArrayOf(1, 2, 3)
                val signature = loaded.sign(data).signature
                // --8<-- [end:ext-keystore-ios-use]
                loaded.publicKey shouldBe created.publicKey
                loaded.signatureAlgorithm.verifierFor(loaded.publicKey).verify(data, signature) shouldBe
                        SignatureVerifier.Success
            } finally {
                PlatformSigningProvider.deleteSigningKey(alias)
            }
        }
        "sees one key generation per created key" {
            val before = recorder.keyRequests
            withKeychainKey { _, _, _ -> recorder.keyRequests - before shouldBe 1 }
        }
        "sees signer creation for both the created and the loaded key" {
            val before = recorder.signers.size
            withKeychainKey { alias, _, _ -> recorder.signers.drop(before) shouldBe listOf(alias, alias) }
        }
        "leaves the ECDSA signer to Supreme" {
            withKeychainKey { _, created, _ -> created.shouldBeInstanceOf<IosSigner.ECDSA>() }
        }
    }
}
