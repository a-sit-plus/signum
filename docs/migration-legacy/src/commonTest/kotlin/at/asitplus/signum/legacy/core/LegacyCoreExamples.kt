@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class, ExperimentalStdlibApi::class)

package at.asitplus.signum.legacy.core

import at.asitplus.signum.indispensable.CryptoPrivateKey
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.CryptoSignature
import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.HMAC
import at.asitplus.signum.indispensable.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.RSAPadding
import at.asitplus.signum.indispensable.SignatureAlgorithm
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.supreme.SignatureResult
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.agree.keyAgreement
import at.asitplus.signum.supreme.asymmetric.decryptorFor
import at.asitplus.signum.supreme.asymmetric.encryptorFor
import at.asitplus.signum.supreme.hash.digest
import at.asitplus.signum.supreme.kdf.deriveKey
import at.asitplus.signum.supreme.mac.mac
import at.asitplus.signum.supreme.sign.EphemeralKey
import at.asitplus.signum.supreme.sign.Signer
import at.asitplus.signum.supreme.sign.Verifier
import at.asitplus.signum.supreme.sign.signerFor
import at.asitplus.signum.supreme.sign.verifierFor
import at.asitplus.signum.supreme.sign.verify
import at.asitplus.signum.supreme.signature
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

private const val EC_PRIVATE_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgbAdTcsqPZ8LGJRYH
vqMKfEg4nYoCBgptgZrKzyH+D6ChRANCAARP5mvy+sX6R2vXOmMre59S/V93sNLS
zxh/z83LcdvgjntLPbRlpulusOaoUHsCataF16M48ef34ufnWLjZsJ0Z
-----END PRIVATE KEY-----"""

class LegacyCoreExamples {
    @Test
    fun startup() = runTest {
        // --8<-- [start:legacy-startup]
        // Signum 3.x and Supreme 0.x needed no startup call.
        // --8<-- [end:legacy-startup]
        Signer.Ephemeral { ec { } }.getOrThrow().publicKey shouldNotBe null
    }

    @Test
    fun renames() = runTest {
        val data = "Sign me!".encodeToByteArray()
        // --8<-- [start:legacy-renames]
        /* (1)! */ val signer = Signer.Ephemeral { ec { } }.getOrThrow() as Signer.ECDSA
        /* (2)! */ val publicKey: CryptoPublicKey.EC = signer.publicKey
        /* (3)! */ val privateKey: CryptoPrivateKey.EC.WithPublicKey = signer.exportPrivateKey().getOrThrow()
        /* (4)! */ val algorithm: SignatureAlgorithm.ECDSA = SignatureAlgorithm.ECDSAwithSHA256
        /* (5)! */ val signature = signer.sign(data).signature as CryptoSignature.EC
        /* (6)! */ val verifier: Verifier = algorithm.verifierFor(publicKey).getOrThrow()
        // --8<-- [end:legacy-renames]
        privateKey.publicKey shouldBe publicKey
        verifier.verify(data, signature).getOrThrow() shouldBe Verifier.Success
    }

    @Test
    fun ephemeralSigners() = runTest {
        // --8<-- [start:legacy-ephemeral]
        /* (1)! */ val ecSigner = Signer.Ephemeral {
            /* (2)! */ ec {
                /* (3)! */ digests = setOf(Digest.SHA384)
            }
        }.getOrThrow()

        /* (4)! */ val rsaSigner = Signer.Ephemeral {
            /* (5)! */ rsa {
                /* (6)! */ bits = 2048
                digests = setOf(Digest.SHA256)
                /* (7)! */ paddings = setOf(RSAPadding.PSS)
            }
        }.getOrThrow()
        // --8<-- [end:legacy-ephemeral]
        (ecSigner.signatureAlgorithm as SignatureAlgorithm.ECDSA).digest shouldBe Digest.SHA384
        rsaSigner.signatureAlgorithm shouldBe SignatureAlgorithm.RSA(Digest.SHA256, RSAPadding.PSS)
    }

    @Test
    fun signAndVerify() = runTest {
        val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        val data = "Sign me!".encodeToByteArray()
        // --8<-- [start:legacy-sign-verify]
        /* (1)! */ val signature = when (val result = signer.sign(data)) {
            /* (2)! */ is SignatureResult.Success -> result.signature
            /* (3)! */ is SignatureResult.Failure -> throw result.problem
            /* (4)! */ is SignatureResult.Error -> throw result.exception
        }
        /* (5)! */ val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey).getOrThrow()
        /* (6)! */ verifier.verify(data, signature).getOrThrow()
        // --8<-- [end:legacy-sign-verify]
        verifier.verify("Sign me?".encodeToByteArray(), signature).isSuccess shouldBe false
    }

    @Test
    fun privateKeySigner() = runTest {
        val pem = EC_PRIVATE_KEY_PEM
        // --8<-- [start:legacy-privkey-signer]
        /* (1)! */ val privateKey = CryptoPrivateKey.decodeFromPem(pem).getOrThrow() as CryptoPrivateKey.WithPublicKey<*>
        /* (2)! */ val signer = SignatureAlgorithm.ECDSAwithSHA256.signerFor(privateKey).getOrThrow()
        // --8<-- [end:legacy-privkey-signer]
        signer.publicKey shouldBe privateKey.publicKey
    }

    @Test
    fun privateKeyExport() = runTest {
        // --8<-- [start:legacy-privkey-export]
        /* (1)! */ val signer = Signer.Ephemeral { ec { } }.getOrThrow()
        /* (2)! */ val privateKey = signer.exportPrivateKey().getOrThrow()

        /* (3)! */ val sha512Signer = SignatureAlgorithm.ECDSAwithSHA512.signerFor(privateKey).getOrThrow()
        // --8<-- [end:legacy-privkey-export]
        sha512Signer.publicKey shouldBe signer.publicKey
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
        val digest: Digest = Digest.SHA256
        val publicKey = Signer.Ephemeral { ec { } }.getOrThrow().publicKey as CryptoPublicKey.EC
        // --8<-- [start:legacy-algorithms]
        /* (1)! */ val digests = Digest.entries
        /* (2)! */ val label = when (digest) {
            Digest.SHA1 -> "SHA-1"
            Digest.SHA256 -> "SHA-256"
            Digest.SHA384 -> "SHA-384"
            Digest.SHA512 -> "SHA-512"
        }
        /* (3)! */ val algorithm = SignatureAlgorithm.ECDSA(Digest.SHA256, publicKey.curve)
        // --8<-- [end:legacy-algorithms]
        digests.size shouldBe 4
        label shouldBe "SHA-256"
        algorithm.requiredCurve shouldBe ECCurve.SECP_256_R_1
    }

    @Test
    fun symmetricEncryption() = runTest {
        val secret = "Top secret".encodeToByteArray()
        val context = "Bound to this context".encodeToByteArray()
        // --8<-- [start:legacy-sym-gcm]
        /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
        /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context).getOrThrow()
        /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context).getOrThrow()
        // --8<-- [end:legacy-sym-gcm]
        decrypted shouldBe secret
    }

    @Test
    fun digest() = runTest {
        // --8<-- [start:legacy-digest]
        /* (1)! */ val digest = Digest.SHA256.digest("abc".encodeToByteArray())
        // --8<-- [end:legacy-digest]
        digest.toHexString() shouldBe "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }

    @Test
    fun hmac() = runTest {
        // --8<-- [start:legacy-hmac]
        /* (1)! */ val key = "Jefe".encodeToByteArray()
        /* (2)! */ val message = "what do ya want for nothing?".encodeToByteArray()
        /* (3)! */ val tag = HMAC.SHA256.mac(key, message).getOrThrow()
        // --8<-- [end:legacy-hmac]
        tag.toHexString() shouldBe "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    }

    @Test
    fun hkdf() = runTest {
        val inputKeyMaterial = ByteArray(22) { 0x0b }
        val salt = "000102030405060708090a0b0c".hexToByteArray()
        val context = "f0f1f2f3f4f5f6f7f8f9".hexToByteArray()
        // --8<-- [start:legacy-kdf-hkdf]
        /* (1)! */ val derivedKey = HKDF.SHA256(info = context)
            /* (2)! */ .deriveKey(salt = salt, ikm = inputKeyMaterial, derivedKeyLength = 42.bytes).getOrThrow()
        // --8<-- [end:legacy-kdf-hkdf]
        derivedKey.toHexString() shouldBe
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    }

    @Test
    fun asymmetricEncryption() = runTest {
        val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }.getOrThrow()
        val publicKey = rsaSigner.publicKey as CryptoPublicKey.RSA
        val privateKey = rsaSigner.exportPrivateKey().getOrThrow() as CryptoPrivateKey.RSA
        val message = "Short secret".encodeToByteArray()
        // --8<-- [start:legacy-rsa-enc]
        /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256
        /* (2)! */ val encrypted = algorithm.encryptorFor(publicKey).encrypt(message).getOrThrow()
        /* (3)! */ val decrypted = algorithm.decryptorFor(privateKey).decrypt(encrypted).getOrThrow()
        // --8<-- [end:legacy-rsa-enc]
        decrypted shouldBe message
    }

    @Test
    fun keyAgreement() = runTest {
        // --8<-- [start:legacy-ecdh-ephemeral]
        /* (1)! */ val alice = KeyAgreementPrivateValue.ECDH.Ephemeral().getOrThrow()
        val bob = KeyAgreementPrivateValue.ECDH.Ephemeral().getOrThrow()
        /* (2)! */ val secretAtAlice = alice.keyAgreement(bob.publicValue).getOrThrow()
        /* (3)! */ val secretAtBob = bob.keyAgreement(alice.publicValue).getOrThrow()
        // --8<-- [end:legacy-ecdh-ephemeral]
        secretAtAlice shouldBe secretAtBob
    }
}
