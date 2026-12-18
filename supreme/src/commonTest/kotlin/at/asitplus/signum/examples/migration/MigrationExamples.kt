@file:OptIn(SecretExposure::class, ExperimentalStdlibApi::class)

package at.asitplus.signum.examples.migration

import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.ExportableECDSASigner
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPrivateKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.asymmetric.decryptorFor
import at.asitplus.signum.supreme.asymmetric.encryptorFor
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

val MigrationExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "Installing Supreme at startup makes signing available" {
        // --8<-- [start:migration-startup]
        Signum.installSupreme()
        // --8<-- [end:migration-startup]
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val data = "Sign me!".encodeToByteArray()
        signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
    }

    "The renamed ECDSA types sign and verify with an exported key pair" {
        val data = "Sign me!".encodeToByteArray()
        // --8<-- [start:migration-renames]
    /* (1)! */ val signer = Signer.Ephemeral { ec { } } as ExportableECDSASigner
    /* (2)! */ val publicKey: EcdsaPublicKey = signer.publicKey
    /* (3)! */ val privateKey: EcdsaPrivateKey.WithPublicKey = signer.exportPrivateKey()
    /* (4)! */ val algorithm: EcdsaAlgorithm = EcdsaAlgorithm.withSHA384
    /* (5)! */ val signature = signer.sign(data).signature as EcdsaSignature
    /* (6)! */ val verifier: SignatureVerifier = algorithm.verifierFor(publicKey)
        // --8<-- [end:migration-renames]
        privateKey.publicKey shouldBe publicKey
        verifier.verify(data, signature) shouldBe SignatureVerifier.Success
    }

    "Ephemeral EC and RSA signers use the configured digest and padding" {
        // --8<-- [start:migration-ephemeral]
    /* (1)! */ val ecSigner = Signer.Ephemeral {
        /* (2)! */ ec {
            /* (3)! */ digest = Digest.SHA384
            }
        }

    /* (4)! */ val rsaSigner = Signer.Ephemeral {
        /* (5)! */ rsa {
            /* (6)! */ bits = 2048
                digest = Digest.SHA256
            /* (7)! */ padding = RsaAlgorithm.Padding.PSS
            }
        }
        // --8<-- [end:migration-ephemeral]
        (ecSigner.signatureAlgorithm as EcdsaAlgorithm).digest shouldBe Digest.SHA384
        (rsaSigner.signatureAlgorithm as RsaAlgorithm).parameters shouldBe
                RsaAlgorithm.Parameters(RsaAlgorithm.Padding.PSS, Digest.SHA256)
    }

    "A signature from a sign result verifies and fails over a tampered message" {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val data = "Sign me!".encodeToByteArray()
        // --8<-- [start:migration-sign-verify]
    /* (1)! */ val signature = when (val result = signer.sign(data)) {
        /* (2)! */ is SignatureResult.Success -> result.signature
        /* (3)! */ is SignatureResult.Failure -> throw result.problem
        }
    /* (4)! */ val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
    /* (5)! */ verifier.verify(data, signature)
        // --8<-- [end:migration-sign-verify]
        catchingUnwrapped { verifier.verify("Sign me?".encodeToByteArray(), signature) }.isFailure shouldBe true
    }

    "An exported private key yields a SHA-512 signer with the same public key" {
        // --8<-- [start:migration-privkey-export]
    /* (1)! */ val signer = Signer.Ephemeral { ec { } }
    /* (2)! */ val privateKey = signer.exportPrivateKey()

    /* (3)! */ val sha512Signer = EcdsaAlgorithm.withSHA512.signerFor(privateKey)
        // --8<-- [end:migration-privkey-export]
        sha512Signer.publicKey shouldBe signer.publicKey
    }

    "Ephemeral EC signers with different digests" - {
        "use their configured digests" {
            // --8<-- [start:migration-ephemeralkey]
        /* (1)! */ val sha256Signer = Signer.Ephemeral { ec { digest = Digest.SHA256 } }
        /* (2)! */ val sha384Signer = Signer.Ephemeral { ec { digest = Digest.SHA384 } }
            // --8<-- [end:migration-ephemeralkey]
            sha256Signer.signatureAlgorithm.equalsCryptographically(EcdsaAlgorithm.withSHA256) shouldBe true
            sha384Signer.signatureAlgorithm.equalsCryptographically(EcdsaAlgorithm.withSHA384) shouldBe true
        }
        "have different keys" {
            val sha256Signer = Signer.Ephemeral { ec { digest = Digest.SHA256 } }
            val sha384Signer = Signer.Ephemeral { ec { digest = Digest.SHA384 } }
            (sha256Signer.publicKey == sha384Signer.publicKey) shouldBe false
        }
    }

    "Well-known digests list four entries and match exhaustively, and an ECDSA algorithm takes the key's curve" {
        val digest: WellKnownDigest = Digest.SHA256
        val publicKey = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }.publicKey as EcdsaPublicKey
        // --8<-- [start:migration-algorithms]
    /* (1)! */ val digests = WellKnownDigest.entries
    /* (2)! */ val label = when (digest) {
            is WellKnownDigest.SHA1 -> "SHA-1"
            is WellKnownDigest.SHA256 -> "SHA-256"
            is WellKnownDigest.SHA384 -> "SHA-384"
            is WellKnownDigest.SHA512 -> "SHA-512"
        }
    /* (3)! */ val algorithm = EcdsaAlgorithm(Digest.SHA256, publicKey.curve)
        // --8<-- [end:migration-algorithms]
        digests.size shouldBe 4
        label shouldBe "SHA-256"
        (algorithm.requiredCurve === publicKey.curve) shouldBe true
    }

    "AES-256-GCM decrypts what it encrypted" {
        val secret = "Top secret".encodeToByteArray()
        val context = "Bound to this context".encodeToByteArray()
        // --8<-- [start:migration-sym-gcm]
    /* (1)! */ val key = SymmetricEncryptionAlgorithm.AES_256.GCM.randomKey()
    /* (2)! */ val sealedBox = key.encrypt(secret, authenticatedData = context)
    /* (3)! */ val decrypted = sealedBox.decrypt(key, authenticatedData = context)
        // --8<-- [end:migration-sym-gcm]
        decrypted shouldBe secret
    }

    "SHA-256 of \"abc\" matches the FIPS 180-2 example" {
        // --8<-- [start:migration-digest]
    /* (1)! */ val digest = Digest.SHA256.digest("abc".encodeToByteArray())
        // --8<-- [end:migration-digest]
        digest.toHexString() shouldBe "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }

    "HMAC-SHA256 matches RFC 4231 test case 2" {
        // --8<-- [start:migration-hmac]
    /* (1)! */ val key = "Jefe".encodeToByteArray()
    /* (2)! */ val message = "what do ya want for nothing?".encodeToByteArray()
    /* (3)! */ val tag = HMAC.SHA256.mac(key, message)
        // --8<-- [end:migration-hmac]
        tag.toHexString() shouldBe "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    }

    "HKDF-SHA256 matches RFC 5869 test case 1" {
        val inputKeyMaterial = ByteArray(22) { 0x0b }
        val salt = "000102030405060708090a0b0c".hexToByteArray()
        val context = "f0f1f2f3f4f5f6f7f8f9".hexToByteArray()
        // --8<-- [start:migration-kdf-hkdf]
    /* (1)! */ val derivedKey = HKDF.SHA256(info = context)
        /* (2)! */ .deriveKey(salt = salt, ikm = inputKeyMaterial, derivedKeyLength = 42.bytes)
        // --8<-- [end:migration-kdf-hkdf]
        derivedKey.toHexString() shouldBe
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    }

    "RSA-OAEP with SHA-256 decrypts what it encrypted" {
        val rsaSigner = Signer.Ephemeral { rsa { bits = 2048 } }
        val publicKey = rsaSigner.publicKey as RsaPublicKey
        val privateKey = rsaSigner.exportPrivateKey() as RsaPrivateKey
        val message = "Short secret".encodeToByteArray()
        // --8<-- [start:migration-rsa-enc]
    /* (1)! */ val algorithm = AsymmetricEncryptionAlgorithm.RSA.OAEP.SHA256
    /* (2)! */ val encrypted = algorithm.encryptorFor(publicKey).encrypt(message)
    /* (3)! */ val decrypted = algorithm.decryptorFor(privateKey).decrypt(encrypted)
        // --8<-- [end:migration-rsa-enc]
        decrypted shouldBe message
    }

    "ECDH yields the same secret on both sides" {
        // --8<-- [start:migration-ecdh-ephemeral]
    /* (1)! */ val alice = KeyAgreementPrivateValue.ECDH.Ephemeral()
        val bob = KeyAgreementPrivateValue.ECDH.Ephemeral()
    /* (2)! */ val secretAtAlice = alice.keyAgreement(bob.publicValue)
    /* (3)! */ val secretAtBob = bob.keyAgreement(alice.publicValue)
        // --8<-- [end:migration-ecdh-ephemeral]
        secretAtAlice shouldBe secretAtBob
    }
}
