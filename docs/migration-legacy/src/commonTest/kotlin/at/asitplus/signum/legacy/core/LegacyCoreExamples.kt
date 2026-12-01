@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.legacy.core

import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.CryptoPrivateKey
import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.HMAC
import at.asitplus.signum.indispensable.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.SignatureAlgorithm
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.supreme.agree.keyAgreement
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.asymmetric.decryptorFor
import at.asitplus.signum.supreme.asymmetric.encryptorFor
import at.asitplus.signum.supreme.kdf.deriveKey
import at.asitplus.signum.supreme.mac.mac
import at.asitplus.signum.supreme.sign.EphemeralKey
import at.asitplus.signum.supreme.SignatureResult
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.sign.signerFor
import at.asitplus.signum.supreme.sign.verifierFor
import at.asitplus.signum.supreme.sign.verify
import at.asitplus.signum.supreme.hash.digest
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

class LegacyCoreExamples {
    @Test
    fun startupAndRenames() = runTest {
        // --8<-- [start:legacy-startup]
        /* (1)! */ val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        // --8<-- [end:legacy-startup]
        signer.publicKey

        // --8<-- [start:legacy-renames]
        /* (1)! */ val publicKey: CryptoPublicKey.EC =
            /* (2)! */ (Signer.Ephemeral { ec { } }.getOrThrow().publicKey as CryptoPublicKey.EC)
        /* (3)! */ val algorithm: SignatureAlgorithm = SignatureAlgorithm.ECDSAwithSHA256
        // --8<-- [end:legacy-renames]
        publicKey.curve shouldBe ECCurve.SECP_256_R_1
        algorithm
    }

    @Test
    fun ephemeralSignerAndSignature() = runTest {
        // --8<-- [start:legacy-ephemeral]
        /* (1)! */ val signer = Signer.Ephemeral {
            /* (2)! */ ec {
                /* (3)! */ curve = ECCurve.SECP_384_R_1
                /* (4)! */ digests = setOf(Digest.SHA384)
            }
        }.getOrThrow()
        // --8<-- [end:legacy-ephemeral]

        val data = "Sign me!".encodeToByteArray()
        // --8<-- [start:legacy-sign-verify]
        /* (1)! */ val result = signer.sign(data)
        /* (2)! */ val signature = when (result) {
            /* (3)! */ is SignatureResult.Success -> result.signature
            /* (4)! */ is SignatureResult.Failure -> throw result.problem
            /* (5)! */ is SignatureResult.Error -> throw result.exception
        }
        /* (6)! */ val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey).getOrThrow()
        /* (7)! */ verifier.verify(data, signature).getOrThrow()
        // --8<-- [end:legacy-sign-verify]
    }

    @Test
    fun privateKeySignersAndExport() = runTest {
        val original = Signer.Ephemeral { ec { } }.getOrThrow()
        val privateKey = original.exportPrivateKey().getOrThrow()
        // --8<-- [start:legacy-privkey-signer]
        /* (1)! */ val imported: CryptoPrivateKey.WithPublicKey<*> = privateKey
        /* (2)! */ val signer = SignatureAlgorithm.ECDSAwithSHA256.signerFor(imported).getOrThrow()
        // --8<-- [end:legacy-privkey-signer]
        signer.publicKey shouldBe original.publicKey

        // --8<-- [start:legacy-privkey-export]
        /* (1)! */ val exported = original.exportPrivateKey().getOrThrow()
        // --8<-- [end:legacy-privkey-export]
        exported shouldBe privateKey
    }

    @Test
    fun ephemeralKey() = runTest {
        // --8<-- [start:legacy-ephemeralkey]
        /* (1)! */ val key = EphemeralKey { ec { } }.getOrThrow()
        /* (2)! */ val sha256Signer = key.signer { ec { digest = Digest.SHA256 } }.getOrThrow()
        /* (3)! */ val sha384Signer = key.signer { ec { digest = Digest.SHA384 } }.getOrThrow()
        // --8<-- [end:legacy-ephemeralkey]
        sha256Signer.publicKey shouldBe sha384Signer.publicKey
    }

    @Test
    fun enumAlgorithms() = runTest {
        // --8<-- [start:legacy-algorithms]
        /* (1)! */ val digests = Digest.entries
        /* (2)! */ val curveName = when (ECCurve.SECP_256_R_1) {
            /* (3)! */ ECCurve.SECP_256_R_1 -> "P-256"
            /* (4)! */ ECCurve.SECP_384_R_1 -> "P-384"
            /* (5)! */ ECCurve.SECP_521_R_1 -> "P-521"
        }
        /* (6)! */ val algorithm = SignatureAlgorithm.ECDSA(Digest.SHA256, null)
        // --8<-- [end:legacy-algorithms]
        digests.size shouldBe 4
        curveName shouldBe "P-256"
        algorithm
    }

    @Test
    fun symmetricDigestMacAndKdf() = runTest {
        val message = "migration example".encodeToByteArray()
        // --8<-- [start:legacy-sym-gcm]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
        /* (2)! */ val box = key.encrypt(message).getOrThrow()
        /* (3)! */ val cleartext = box.decrypt(key).getOrThrow()
        // --8<-- [end:legacy-sym-gcm]
        cleartext shouldBe message

        // --8<-- [start:legacy-digest]
        /* (1)! */ val digest = Digest.SHA256.digest(message)
        // --8<-- [end:legacy-digest]
        digest.isNotEmpty() shouldBe true

        // --8<-- [start:legacy-hmac]
        /* (1)! */ val tag = HMAC.SHA256
            /* (2)! */ .mac("key".encodeToByteArray(), message).getOrThrow()
        // --8<-- [end:legacy-hmac]
        tag.isNotEmpty() shouldBe true

        // --8<-- [start:legacy-kdf-hkdf]
        /* (1)! */ val derivedKey = HKDF.SHA256(info = byteArrayOf())
            /* (2)! */ .deriveKey(salt = byteArrayOf(), ikm = message, derivedKeyLength = 32.bytes).getOrThrow()
        // --8<-- [end:legacy-kdf-hkdf]
        derivedKey.size shouldBe 32
    }

    @Test
    fun asymmetricEncryptionAndAgreement() = runTest {
        val message = "short secret".encodeToByteArray()
        val rsa = Signer.Ephemeral { rsa { bits = 2048 } }.getOrThrow()
        val publicKey = rsa.publicKey as CryptoPublicKey.RSA
        val privateKey = rsa.exportPrivateKey().getOrThrow()
        // --8<-- [start:legacy-rsa-enc]
        /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256
        /* (2)! */ val encrypted = algorithm.encryptorFor(publicKey).encrypt(message).getOrThrow()
        /* (3)! */ val decrypted = algorithm.decryptorFor(privateKey).decrypt(encrypted).getOrThrow()
        // --8<-- [end:legacy-rsa-enc]
        decrypted shouldBe message

        // --8<-- [start:legacy-ecdh-ephemeral]
        /* (1)! */ val alice = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1).getOrThrow()
        /* (2)! */ val bob = KeyAgreementPrivateValue.ECDH.Ephemeral(ECCurve.SECP_256_R_1).getOrThrow()
        /* (3)! */ val sharedSecret = alice.keyAgreement(bob.publicValue).getOrThrow()
        // --8<-- [end:legacy-ecdh-ephemeral]
        sharedSecret shouldBe bob.keyAgreement(alice.publicValue).getOrThrow()
    }
}
