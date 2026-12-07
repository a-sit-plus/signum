package at.asitplus.signum.examples.supreme

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import java.nio.file.Files
import java.nio.file.Path
import kotlin.time.Duration.Companion.days

/** Runs [block] with the path of a key store file that does not exist yet, and deletes the file afterwards. */
private suspend fun withKeystorePath(block: suspend (Path) -> Unit) {
    val keystorePath = Files.createTempFile("signum-docs", ".p12").also { Files.delete(it) }
    try {
        block(keystorePath)
    } finally {
        Files.deleteIfExists(keystorePath)
    }
}

/** The file-backed provider of the init example. */
private fun fileBackedProvider(keystorePath: Path) = JKSProvider {
    file {
        file = keystorePath
        password = "keystore password".toCharArray()
    }
}

/** An in-memory provider holding the EC and the RSA key of the key generation example. */
private class ProviderWithKeys(val provider: JKSProvider, val ecSigner: Signer, val rsaSigner: Signer)

private suspend fun providerWithKeys(): ProviderWithKeys {
    val provider = JKSProvider.Ephemeral()
    val ecSigner = provider.createSigningKey("my-ec-key") {
        ec {
            curve = ECCurve.SECP_384_R_1
            digests = setOf(Digest.SHA384)
        }
        privateKeyPassword = "key password".toCharArray()
        certificateValidityPeriod = 90.days
    }
    val rsaSigner = provider.createSigningKey("my-rsa-key") {
        rsa {
            bits = 2048
            digests = setOf(Digest.SHA256)
            paddings = setOf(RsaAlgorithm.Padding.PSS)
        }
    }
    return ProviderWithKeys(provider, ecSigner, rsaSigner)
}

/** The EC key of [providerWithKeys], loaded with its private key password. */
private suspend fun ProviderWithKeys.loadEcKey() =
    provider.getSignerForKey("my-ec-key") { privateKeyPassword = "key password".toCharArray() }

val JksProviderExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "A JKSProvider" - {
        "creates keys under the given alias, file-backed or in memory" {
            withKeystorePath { keystorePath ->
                // --8<-- [start:supreme-init-jks]
            /* (1)! */ val fileBacked = JKSProvider {
                /* (2)! */ file {
                    /* (3)! */ file = keystorePath
                    /* (4)! */ password = "keystore password".toCharArray()
                    }
                }

            /* (5)! */ val inMemory = JKSProvider.Ephemeral()
                // --8<-- [end:supreme-init-jks]
                fileBacked.createSigningKey("persisted").alias shouldBe "persisted"
                inMemory.createSigningKey("ephemeral").alias shouldBe "ephemeral"
            }
        }
        "backed by a file writes the key store file with the first key" {
            withKeystorePath { keystorePath ->
                val _ = fileBackedProvider(keystorePath).createSigningKey("persisted")
                Files.exists(keystorePath) shouldBe true
            }
        }
        "in memory does not see the keys of a file-backed provider" {
            withKeystorePath { keystorePath ->
                val _ = fileBackedProvider(keystorePath).createSigningKey("persisted")
                val inMemory = JKSProvider.Ephemeral()
                val _ = inMemory.createSigningKey("ephemeral")
                shouldThrow<NoSuchElementException> { inMemory.getSignerForKey("persisted") }
            }
        }
    }

    "A JKS key" - {
        "gets the configured signature algorithm" {
            val provider = JKSProvider.Ephemeral()
            // --8<-- [start:supreme-keygen-jvm]
        /* (1)! */ val ecSigner = provider.createSigningKey("my-ec-key") {
            /* (2)! */ ec {
                    curve = ECCurve.SECP_384_R_1
                /* (3)! */ digests = setOf(Digest.SHA384)
                }
            /* (4)! */ privateKeyPassword = "key password".toCharArray()
            /* (5)! */ certificateValidityPeriod = 90.days
            }

            val rsaSigner = provider.createSigningKey("my-rsa-key") {
            /* (6)! */ rsa {
                    bits = 2048
                    digests = setOf(Digest.SHA256)
                    paddings = setOf(RsaAlgorithm.Padding.PSS)
                }
            }
            // --8<-- [end:supreme-keygen-jvm]
            ecSigner.signatureAlgorithm shouldBe EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)
            rsaSigner.signatureAlgorithm shouldBe RsaAlgorithm(RsaAlgorithm.Padding.PSS, Digest.SHA256)
        }

        "loads with its private key password" - {
            "as the key it was created as" {
                val keys = providerWithKeys()
                val provider = keys.provider
                val ecSigner = keys.ecSigner
                // --8<-- [start:supreme-keyload-jvm]
            /* (1)! */ val loaded = provider.getSignerForKey("my-ec-key") {
                /* (2)! */ privateKeyPassword = "key password".toCharArray()
                }
                // --8<-- [end:supreme-keyload-jvm]
                loaded.publicKey shouldBe ecSigner.publicKey
            }
            "with its signature algorithm" {
                providerWithKeys().loadEcKey().signatureAlgorithm shouldBe
                    EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)
            }
            "and signs verifiably" {
                val loaded = providerWithKeys().loadEcKey()
                val data = "persisted key".encodeToByteArray()
                loaded.makeVerifier().verify(data, loaded.sign(data).signature) shouldBe SignatureVerifier.Success
            }
        }

        "does not load with a wrong private key password" {
            val provider = providerWithKeys().provider
            shouldThrowAny { provider.getSignerForKey("my-ec-key") { privateKeyPassword = "wrong".toCharArray() } }
        }

        "once deleted" - {
            "is gone" {
                val provider = providerWithKeys().provider
                // --8<-- [start:supreme-keydelete-jvm]
            /* (1)! */ provider.deleteSigningKey("my-ec-key")
                // --8<-- [end:supreme-keydelete-jvm]
                shouldThrow<NoSuchElementException> { provider.getSignerForKey("my-ec-key") }
            }
            "leaves the other keys alone" {
                val keys = providerWithKeys()
                keys.provider.deleteSigningKey("my-ec-key")
                keys.provider.getSignerForKey("my-rsa-key").publicKey shouldBe keys.rsaSigner.publicKey
            }
        }
    }
}
