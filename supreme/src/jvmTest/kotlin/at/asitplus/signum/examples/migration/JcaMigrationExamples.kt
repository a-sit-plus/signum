@file:OptIn(HazardousMaterials::class, SecretExposure::class)

package at.asitplus.signum.examples.migration

import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.Of
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.jvm
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.asymmetric.decryptorFor
import at.asitplus.signum.supreme.asymmetric.encryptorFor
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.KeyPair
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

/** A P-384 key pair from JCA. */
private fun jcaEcKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp384r1"))
}.generateKeyPair()

/** A JCA SHA384withECDSA signature over [message]. */
private fun KeyPair.jcaSign(message: ByteArray): ByteArray = Signature.getInstance("SHA384withECDSA").run {
    initSign(private)
    update(message)
    sign()
}

/** A JCA RSA-2048 key pair, and the same keys as Signum sees them. */
private class RsaKeys(val keyPair: KeyPair) {
    val publicKey = keyPair.public.toPublicKey() as RsaPublicKey
    val privateKey = keyPair.private.toPrivateKey() as RsaPrivateKey
}

private fun rsaKeys() = RsaKeys(KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair())

private val oaepSpec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

/** RSA-OAEP with SHA-256 through JCA and Bouncy Castle. */
private fun jcaOaep(mode: Int, key: java.security.Key, input: ByteArray): ByteArray =
    Cipher.getInstance("RSA/ECB/OAEPPadding", "BC").run {
        init(mode, key, oaepSpec)
        doFinal(input)
    }

/** "From JCA": every JCA snippet is paired with its Signum equivalent. */
val JcaMigrationExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    Signum.installSupreme()
    Security.addProvider(BouncyCastleProvider())
    val message = "Sign me!".encodeToByteArray()

    "A P-384 ECDSA signature" - {
        "made with JCA verifies" {
            // --8<-- [start:migration-jca-sign-jca]
        /* (1)! */ val keyPairGenerator = KeyPairGenerator.getInstance("EC")
        /* (2)! */ keyPairGenerator.initialize(ECGenParameterSpec("secp384r1"))
            val keyPair = keyPairGenerator.generateKeyPair()

        /* (3)! */ val signature = Signature.getInstance("SHA384withECDSA").run {
                initSign(keyPair.private)
                update(message)
                sign()
            }

        /* (4)! */ val valid = Signature.getInstance("SHA384withECDSA").run {
                initVerify(keyPair.public)
                update(message)
                verify(signature)
            }
            // --8<-- [end:migration-jca-sign-jca]
            valid shouldBe true
        }
        "made with Signum verifies" {
            // --8<-- [start:migration-jca-sign]
        /* (1)! */ val signer = Signer.Ephemeral {
            /* (2)! */ ec {
                    curve = ECCurve.SECP_384_R_1
                    digest = Digest.SHA384
                }
            }

        /* (3)! */ val signumSignature = signer.sign(message).signature

        /* (4)! */ val verifier = EcdsaAlgorithm.withSHA384.verifierFor(signer.publicKey)
            val result = verifier.verify(message, signumSignature)
            // --8<-- [end:migration-jca-sign]
            result shouldBe SignatureVerifier.Success
        }
    }

    "A P-384 ECDSA signature through Bouncy Castle" - {
        "made with JCA verifies" {
            // --8<-- [start:migration-jca-bc-jca]
        /* (1)! */ Security.addProvider(BouncyCastleProvider())

        /* (2)! */ val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
            keyPairGenerator.initialize(ECGenParameterSpec("secp384r1"))
            val keyPair = keyPairGenerator.generateKeyPair()
            val signature = Signature.getInstance("SHA384withECDSA", "BC").run {
                initSign(keyPair.private)
                update(message)
                sign()
            }

        /* (3)! */ val valid = Signature.getInstance("SHA384withECDSA", BouncyCastleProvider()).run {
                initVerify(keyPair.public)
                update(message)
                verify(signature)
            }
            // --8<-- [end:migration-jca-bc-jca]
            valid shouldBe true
        }
        "made with Signum verifies" {
            // --8<-- [start:migration-jca-bc]
        /* (1)! */ Security.addProvider(BouncyCastleProvider())

        /* (2)! */ val signer = Signer.Ephemeral {
                ec {
                    curve = ECCurve.SECP_384_R_1
                    digest = Digest.SHA384
                }
                jvm { provider = JCAProviderRef.Of("BC") }
            }
            val signumSignature = signer.sign(message).signature

        /* (3)! */ val verifier = EcdsaAlgorithm.withSHA384.verifierFor(signer.publicKey) {
                jvm { provider = JCAProviderRef.Of(BouncyCastleProvider()) }
            }
            val result = verifier.verify(message, signumSignature)
            // --8<-- [end:migration-jca-bc]
            result shouldBe SignatureVerifier.Success
        }
    }

    "JCA keys and signatures" - {
        "convert to Signum and back unchanged, and the private key signs for its public key" {
            val jcaKeyPair = jcaEcKeyPair()
            val jcaSignatureBytes = jcaKeyPair.jcaSign(message)

            // --8<-- [start:migration-jca-interop]
        /* (1)! */ val publicKey = jcaKeyPair.public.toPublicKey()
        /* (2)! */ val jcaPublicKey = publicKey.toJcaPublicKey()

        /* (3)! */ val signature = EcdsaAlgorithm.withSHA384.parseJCASignature(jcaSignatureBytes)
        /* (4)! */ val signatureBytes = signature.jcaSignatureBytes

        /* (5)! */ val signer = EcdsaAlgorithm.withSHA384.signerFor(jcaKeyPair.private.toPrivateKey())
            // --8<-- [end:migration-jca-interop]
            jcaPublicKey.encoded shouldBe jcaKeyPair.public.encoded
            signatureBytes shouldBe jcaSignatureBytes
            signer.publicKey shouldBe publicKey
        }
        "verify a JCA signature through Signum" {
            val jcaKeyPair = jcaEcKeyPair()
            val publicKey = jcaKeyPair.public.toPublicKey()
            val signature = EcdsaAlgorithm.withSHA384.parseJCASignature(jcaKeyPair.jcaSign(message))
            EcdsaAlgorithm.withSHA384.verifierFor(publicKey).verify(message, signature) shouldBe SignatureVerifier.Success
        }
    }

    "Signum computes the same SHA-256 digest and HMAC as JCA" {
        val macKey = "Jefe".encodeToByteArray()

        // --8<-- [start:migration-jca-digest-jca]
    /* (1)! */ val digest = MessageDigest.getInstance("SHA-256").digest(message)

    /* (2)! */ val tag = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(macKey, "HmacSHA256"))
            doFinal(message)
        }
        // --8<-- [end:migration-jca-digest-jca]

        // --8<-- [start:migration-jca-digest]
    /* (1)! */ val signumDigest = Digest.SHA256.digest(message)

    /* (2)! */ val signumTag = HMAC.SHA256.mac(macKey, message)
        // --8<-- [end:migration-jca-digest]
        signumDigest shouldBe digest
        signumTag shouldBe tag
    }

    "A secret sealed with AES-256-GCM and associated data" - {
        val secret = "Top secret".encodeToByteArray()
        val context = "Bound to this context".encodeToByteArray()

        "decrypts with JCA" {
            // --8<-- [start:migration-jca-aes-gcm-jca]
        /* (1)! */ val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

        /* (2)! */ val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
            val ciphertext = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            /* (3)! */ updateAAD(context)
                doFinal(secret)
            }

        /* (4)! */ val decrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                updateAAD(context)
                doFinal(ciphertext)
            }
            // --8<-- [end:migration-jca-aes-gcm-jca]
            decrypted shouldBe secret
        }
        "decrypts with Signum" {
            // --8<-- [start:migration-jca-aes-gcm]
        /* (1)! */ val signumKey = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()

        /* (2)! */ val sealedBox = signumKey.encrypt(
                secret,
            /* (3)! */ authenticatedData = context
            )

        /* (4)! */ val signumDecrypted = sealedBox.decrypt(signumKey, authenticatedData = context)
            // --8<-- [end:migration-jca-aes-gcm]
            signumDecrypted shouldBe secret
        }
    }

    "A secret encrypted with RSA-OAEP-SHA256" - {
        val secret = "Short secret".encodeToByteArray()

        "decrypts with JCA" {
            val keyPair = rsaKeys().keyPair

            // --8<-- [start:migration-jca-rsa-oaep-jca]
        /* (1)! */ val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)

        /* (2)! */ val encrypted = Cipher.getInstance("RSA/ECB/OAEPPadding", "BC").run {
                init(Cipher.ENCRYPT_MODE, keyPair.public, oaep)
                doFinal(secret)
            }

        /* (3)! */ val decrypted = Cipher.getInstance("RSA/ECB/OAEPPadding", "BC").run {
                init(Cipher.DECRYPT_MODE, keyPair.private, oaep)
                doFinal(encrypted)
            }
            // --8<-- [end:migration-jca-rsa-oaep-jca]
            decrypted shouldBe secret
        }
        "decrypts with Signum" {
            val keys = rsaKeys()
            val publicKey = keys.publicKey
            val privateKey = keys.privateKey

            // --8<-- [start:migration-jca-rsa-oaep]
        /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256

        /* (2)! */ val signumEncrypted = algorithm.encryptorFor(publicKey) { provider = "BC" }.encrypt(secret)

        /* (3)! */ val signumDecrypted = algorithm.decryptorFor(privateKey) { provider = "BC" }.decrypt(signumEncrypted)
            // --8<-- [end:migration-jca-rsa-oaep]
            signumDecrypted shouldBe secret
        }
        "by JCA decrypts with Signum" {
            val keys = rsaKeys()
            val encrypted = jcaOaep(Cipher.ENCRYPT_MODE, keys.keyPair.public, secret)
            AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256.decryptorFor(keys.privateKey) { provider = "BC" }
                .decrypt(encrypted) shouldBe secret
        }
        "by Signum decrypts with JCA" {
            val keys = rsaKeys()
            val signumEncrypted = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256
                .encryptorFor(keys.publicKey) { provider = "BC" }.encrypt(secret)
            jcaOaep(Cipher.DECRYPT_MODE, keys.keyPair.private, signumEncrypted) shouldBe secret
        }
    }
}
