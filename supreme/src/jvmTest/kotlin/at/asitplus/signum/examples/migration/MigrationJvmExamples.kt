package at.asitplus.signum.examples.migration

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import kotlin.time.Duration.Companion.days

/**
 * Runs [block] with the path of an empty PKCS#12 key store on disk, as an application would already have one, and
 * deletes it afterwards.
 */
private suspend fun withKeystoreFile(block: suspend (Path) -> Unit) {
    val keystorePath = Files.createTempDirectory("signum-migration-jks").resolve("keys.p12")
    Files.newOutputStream(keystorePath).use {
        KeyStore.getInstance("PKCS12").apply { load(null) }.store(it, "keystore password".toCharArray())
    }
    try {
        block(keystorePath)
    } finally {
        val _ = Files.deleteIfExists(keystorePath)
        val _ = Files.deleteIfExists(keystorePath.parent)
    }
}

private fun keystoreAt(keystorePath: Path) = JKSProvider {
    file {
        file = keystorePath
        password = "keystore password".toCharArray()
    }
}

/** The keys of the key generation example: the EC and RSA keys as created, and the EC key as loaded again. */
private class MigratedKeys(val ecSigner: JKSSigner, val rsaSigner: JKSSigner, val loaded: JKSSigner)

private suspend fun migratedKeys(keystorePath: Path): MigratedKeys {
    val provider = keystoreAt(keystorePath)
    val ecSigner = provider.createSigningKey("my-ec-key") {
        ec { digests = setOf(Digest.SHA256) }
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
    val loaded = keystoreAt(keystorePath).getSignerForKey("my-ec-key") {
        privateKeyPassword = "key password".toCharArray()
    }
    return MigratedKeys(ecSigner, rsaSigner, loaded)
}

val MigrationJvmExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()

    "Verification wrapped in catching yields a successful KmmResult for a key that converts to JCA" {
        val signer = Signer.Ephemeral { ec { } }
        val key = signer.publicKey
        val algorithm = signer.signatureAlgorithm
        val data = "verify this".encodeToByteArray()
        val signature = signer.sign(data).signature

        // --8<-- [start:migration-kmmresult]
    /* (1)! */ val jcaKey = key.toJcaPublicKey()
    /* (2)! */ val verifier = algorithm.verifierFor(key)
    /* (3)! */ val result: KmmResult<SignatureVerifier.Success> = catching { verifier.verify(data, signature) }
        // --8<-- [end:migration-kmmresult]

        jcaKey.algorithm shouldBe "EC"
        result.getOrThrow() shouldBe SignatureVerifier.Success
    }

    "Keys created in an existing key store file" - {
        "include an RSA-PSS key, and the EC key loads again from the file" {
            withKeystoreFile { keystorePath ->
                // --8<-- [start:migration-keygen-jvm]
            /* (1)! */ val provider = JKSProvider {
                /* (2)! */ file {
                        file = keystorePath
                        password = "keystore password".toCharArray()
                    }
                }

            /* (3)! */ val ecSigner = provider.createSigningKey("my-ec-key") {
                /* (4)! */ ec {
                    /* (5)! */ digests = setOf(Digest.SHA256)
                    }
                /* (6)! */ privateKeyPassword = "key password".toCharArray()
                /* (7)! */ certificateValidityPeriod = 90.days
                }

                val rsaSigner = provider.createSigningKey("my-rsa-key") {
                /* (8)! */ rsa {
                        bits = 2048
                        digests = setOf(Digest.SHA256)
                        paddings = setOf(RsaAlgorithm.Padding.PSS)
                    }
                }

            /* (9)! */ val loaded = JKSProvider {
                    file {
                        file = keystorePath
                        password = "keystore password".toCharArray()
                    }
                }.getSignerForKey("my-ec-key") {
                    privateKeyPassword = "key password".toCharArray()
                }
                // --8<-- [end:migration-keygen-jvm]
                rsaSigner.signatureAlgorithm shouldBe RsaAlgorithm(RsaAlgorithm.Padding.PSS, Digest.SHA256)
                loaded.publicKey shouldBe ecSigner.publicKey
            }
        }
        "carry their aliases" {
            withKeystoreFile { keystorePath ->
                val keys = migratedKeys(keystorePath)
                keys.ecSigner.alias shouldBe "my-ec-key"
                keys.rsaSigner.alias shouldBe "my-rsa-key"
            }
        }
        "load again with their signature algorithm" {
            withKeystoreFile { keystorePath ->
                val keys = migratedKeys(keystorePath)
                keys.loaded.signatureAlgorithm shouldBe keys.ecSigner.signatureAlgorithm
            }
        }
    }
}
