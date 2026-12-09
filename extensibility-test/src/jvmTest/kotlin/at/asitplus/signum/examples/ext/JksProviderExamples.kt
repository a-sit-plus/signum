package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.SupremeJKSOperationsProvider
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.withContext
import java.security.PrivateKey

// --8<-- [start:ext-keystore-jks]
/* (1)! */ class RecordingJksProvider : JavaKeyStoreOperationsProvider {
        val created = mutableListOf<SignatureAlgorithm>()
        val loaded = mutableListOf<String>()

    /* (2)! */ override suspend fun createKeyPair(config: JKSSigningKeyConfiguration) =
            SupremeJKSOperationsProvider.createKeyPair(config)?.also { (algorithm, _) -> created += algorithm }

        override suspend fun getJKSSigner(
            jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
        ): JKSSigner? =
            SupremeJKSOperationsProvider.getJKSSigner(jcaPrivateKey, alias, config, attestation)?.also { loaded += alias }
    }
// --8<-- [end:ext-keystore-jks]

private fun registerRecorder(recorder: JavaKeyStoreOperationsProvider) {
    // --8<-- [start:ext-keystore-jks-register]
    ServiceLoader.register<JavaKeyStoreOperationsProvider>(recorder)
    // --8<-- [end:ext-keystore-jks-register]
}

private val activeRecorder = ThreadLocal<RecordingJksProvider>()

/** What the key store example records: the recorder, the public key of the created key and the loaded signer. */
private class RecordedKeyUse(val recorder: RecordingJksProvider, val createdPublicKey: PublicKey, val loaded: JKSSigner)

/** Creates and loads key `example` in an ephemeral key store while a fresh [RecordingJksProvider] is active. */
private suspend fun recordedKeyUse(): RecordedKeyUse {
    val recorder = RecordingJksProvider()
    return withContext(activeRecorder.asContextElement(recorder)) {
        val keystore = JKSProvider.Ephemeral()
        val created = keystore.createSigningKey("example") { ec { curve = ECCurve.SECP_384_R_1 } }
        RecordedKeyUse(recorder, created.publicKey, keystore.getSignerForKey("example"))
    }
}

val JksProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    registerRecorder(object : JavaKeyStoreOperationsProvider {
        override suspend fun createKeyPair(config: JKSSigningKeyConfiguration) = activeRecorder.get()?.createKeyPair(config)

        override suspend fun getJKSSigner(
            jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
        ) = activeRecorder.get()?.getJKSSigner(jcaPrivateKey, alias, config, attestation)
    })

    "A recording Java key store operations provider" - {
        "loads a signer for the created key that signs verifiably" {
            val recorder = RecordingJksProvider()
            withContext(activeRecorder.asContextElement(recorder)) {
                // --8<-- [start:ext-keystore-jks-use]
                val keystore = JKSProvider.Ephemeral()
            /* (1)! */ val created = keystore.createSigningKey("example") { ec { curve = ECCurve.SECP_384_R_1 } }
            /* (2)! */ val loaded = keystore.getSignerForKey("example")

                val signature = loaded.sign("signed through a recorded provider".encodeToByteArray()).signature
                // --8<-- [end:ext-keystore-jks-use]
                loaded.publicKey shouldBe created.publicKey
                loaded.signatureAlgorithm.verifierFor(loaded.publicKey)
                    .verify("signed through a recorded provider".encodeToByteArray(), signature)
            }
        }
        "sees the key creation" {
            recordedKeyUse().recorder.created shouldBe listOf(EcdsaAlgorithm.withSHA384)
        }
        "sees signer creation for both the created and the loaded key" {
            recordedKeyUse().recorder.loaded shouldBe listOf("example", "example")
        }
        "loads the signer under its alias" {
            recordedKeyUse().loaded.alias shouldBe "example"
        }
        "loads the signer of the created key" {
            val use = recordedKeyUse()
            use.loaded.publicKey shouldBe use.createdPublicKey
        }
    }
}
