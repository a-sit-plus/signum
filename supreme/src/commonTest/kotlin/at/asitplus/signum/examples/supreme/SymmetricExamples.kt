@file:OptIn(HazardousMaterials::class, SecretExposure::class)

package at.asitplus.signum.examples.supreme

import at.asitplus.awesn1.encoding.encodeTo4Bytes
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.authTag
import at.asitplus.signum.indispensable.symmetric.encryptionKey
import at.asitplus.signum.indispensable.symmetric.from
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.indispensable.symmetric.macKey
import at.asitplus.signum.indispensable.symmetric.nonce
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.indispensable.symmetric.sealedBox
import at.asitplus.signum.indispensable.symmetric.secretKey
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe

private val secret = "Top secret".encodeToByteArray()
private val context = "Bound to this context".encodeToByteArray()
private val otherContext = "Other context".encodeToByteArray()

val SymmetricExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "AES-256-GCM" - {
        "decrypts with the key and associated data it encrypted with" {
            // --8<-- [start:supreme-sym-gcm]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
        /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)

        /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (4)! */ decrypted shouldBe secret
            // --8<-- [end:supreme-sym-gcm]
        }
        "does not decrypt with other associated data" {
            val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
            val sealedBox = key.encrypt(secret, authenticatedData = context)
            shouldThrowAny { sealedBox.decrypt(key, authenticatedData = otherContext) }
        }
        "does not decrypt with another key" {
            val sealedBox = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey().encrypt(secret, authenticatedData = context)
            shouldThrowAny { sealedBox.decrypt(SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey(), context) }
        }
    }

    "ChaCha20-Poly1305" - {
        "decrypts with the key and associated data it encrypted with" {
            // --8<-- [start:supreme-sym-chacha]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.ChaCha20Poly1305.randomKey()
        /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)

        /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (4)! */ decrypted shouldBe secret
            // --8<-- [end:supreme-sym-chacha]
        }
        "uses a 12-byte nonce" {
            SymmetricEncryptionAlgorithm.ChaCha20Poly1305.randomKey()
                .encrypt(secret, authenticatedData = context).nonce.size shouldBe 12
        }
        "uses a 16-byte tag" {
            SymmetricEncryptionAlgorithm.ChaCha20Poly1305.randomKey()
                .encrypt(secret, authenticatedData = context).authTag.size shouldBe 16
        }
    }

    "AES-256-CBC with HMAC-SHA512" - {
        "decrypts with the key and associated data it encrypted with" {
            // --8<-- [start:supreme-sym-cbc-hmac]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.CBC.HMAC.SHA_512.randomKey()
        /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)

        /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (4)! */ decrypted shouldBe secret
            // --8<-- [end:supreme-sym-cbc-hmac]
        }
        "does not decrypt with other associated data" {
            val key = SymmetricEncryptionAlgorithm.AES_256.CBC.HMAC.SHA_512.randomKey()
            val sealedBox = key.encrypt(secret, authenticatedData = context)
            shouldThrowAny { sealedBox.decrypt(key, authenticatedData = otherContext) }
        }
    }

    "AES-192-CBC with HMAC-SHA512 over a custom MAC input" - {
        "decrypts with the key and associated data it encrypted with" {
            // --8<-- [start:supreme-sym-custom-cbc-hmac]
        /* (1)! */ val algorithm = SymmetricEncryptionAlgorithm.AES_192.CBC.HMAC.SHA_512
            /* (2)! */ .Custom(32.bytes) { ciphertext, iv, aad -> aad + iv + ciphertext + aad.size.encodeTo4Bytes() }

        /* (3)! */ val key = algorithm.randomKey(macKeyLength = 32.bytes)
        /* (4)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)

        /* (5)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (6)! */ decrypted shouldBe secret
            // --8<-- [end:supreme-sym-custom-cbc-hmac]
        }
        "does not decrypt with other associated data" {
            val algorithm = SymmetricEncryptionAlgorithm.AES_192.CBC.HMAC.SHA_512
                .Custom(32.bytes) { ciphertext, iv, aad -> aad + iv + ciphertext + aad.size.encodeTo4Bytes() }
            val key = algorithm.randomKey(macKeyLength = 32.bytes)
            val sealedBox = key.encrypt(secret, authenticatedData = context)
            shouldThrowAny { sealedBox.decrypt(key, authenticatedData = otherContext) }
        }
    }

    "An exported AES-256-GCM key" - {
        "imports as an equal key" {
            val original = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
            // --8<-- [start:supreme-sym-import-export]
        /* (1)! */ val exported: ByteArray = original.secretKey

        /* (2)! */ val imported = SymmetricEncryptionAlgorithm.AES_256.GCM.keyFrom(exported)
        /* (3)! */ imported shouldBe original
            // --8<-- [end:supreme-sym-import-export]
        }
        "imports as a key that decrypts what the original encrypted" {
            val original = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
            val sealedBox = original.encrypt(secret)
            val imported = SymmetricEncryptionAlgorithm.AES_256.GCM.keyFrom(original.secretKey)
            sealedBox.decrypt(imported) shouldBe secret
        }
    }

    "An AES-128-CBC-HMAC-SHA256 key imports from its exported encryption and MAC keys" {
        val algorithm = SymmetricEncryptionAlgorithm.AES_128.CBC.HMAC.SHA_256
        val macKey = algorithm.randomKey()
        algorithm.keyFrom(macKey.encryptionKey, macKey.macKey) shouldBe macKey
    }

    "A ChaCha20-Poly1305 sealed box reconstructed from nonce, ciphertext and tag" - {
        "decrypts" {
            val algorithm = SymmetricEncryptionAlgorithm.ChaCha20Poly1305
            val key = algorithm.randomKey()
            val original = key.encrypt(secret, authenticatedData = context)
            // received from elsewhere, for example as three separate fields
            val nonce = original.nonce
            val ciphertext = original.encryptedData
            val authTag = original.authTag
            // --8<-- [start:supreme-sym-sealedbox-reconstruct]
        /* (1)! */ val sealedBox = algorithm.sealedBox.withNonce(nonce).from(ciphertext, authTag)

        /* (2)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        /* (3)! */ decrypted shouldBe secret
            // --8<-- [end:supreme-sym-sealedbox-reconstruct]
        }
        "equals the original sealed box" {
            val algorithm = SymmetricEncryptionAlgorithm.ChaCha20Poly1305
            val original = algorithm.randomKey().encrypt(secret, authenticatedData = context)
            algorithm.sealedBox.withNonce(original.nonce).from(original.encryptedData, original.authTag) shouldBe original
        }
    }
}
