package at.asitplus.signum.examples.supreme

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private const val EC_PRIVATE_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCZu+DlkIELtNV3rfUE
M7KC/ier1RZFYFqxEnlabyfQ0+vhLadOR5+rEMExfoH/qGqhZANiAAT9xhxik7tQ
C2nToHU+MqzKU7SObMaXk0qEwuNKHDhzVsVsPRS7E2Eyr4j+ClHQs/bCEfPeoMI2
iPlYsG8dtuYR7TIAioDNNrg0pEISpsRUB8Yuut+1aN9TNyJ4eWakHyI=
-----END PRIVATE KEY-----"""

/** A signer for the P-384 key in [EC_PRIVATE_KEY_PEM], with SHA-384. */
private suspend fun importedSigner(): Signer =
    EcdsaAlgorithm.withSHA384.signerFor(PrivateKey.fromAsn1(EC_PRIVATE_KEY_PEM) as PrivateKey.WithPublicKey)

private suspend fun p384Signer() = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }

@OptIn(SecretExposure::class)
val SignerExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "Ephemeral EC and RSA signers use the configured algorithm parameters" {
        // --8<-- [start:supreme-ephemeral]
    /* (1)! */ val ecSigner = Signer.Ephemeral {
        /* (2)! */ ec {
            /* (3)! */ curve = ECCurve.SECP_384_R_1
            /* (4)! */ digest = Digest.SHA384
            }
        }

    /* (5)! */ val rsaSigner = Signer.Ephemeral {
        /* (6)! */ rsa {
            /* (7)! */ bits = 2048
                digest = Digest.SHA256
            /* (8)! */ padding = RsaAlgorithm.Padding.PSS
            }
        }
        // --8<-- [end:supreme-ephemeral]
        ecSigner.signatureAlgorithm shouldBe EcdsaAlgorithm(Digest.SHA384, ECCurve.SECP_384_R_1)
        rsaSigner.signatureAlgorithm.shouldBeInstanceOf<RsaAlgorithm>()
            .parameters shouldBe RsaAlgorithm.Parameters(RsaAlgorithm.Padding.PSS, Digest.SHA256)
    }

    "A signer for an imported PEM private key" - {
        "has the key's public key" {
            val pem = EC_PRIVATE_KEY_PEM
            // --8<-- [start:supreme-privkey-signer]
        /* (1)! */ val privateKey = PrivateKey.fromAsn1(pem) as PrivateKey.WithPublicKey
        /* (2)! */ val signer = EcdsaAlgorithm.withSHA384.signerFor(privateKey)
            // --8<-- [end:supreme-privkey-signer]
            signer.publicKey shouldBe privateKey.publicKey
        }
        "creates signatures that verify" {
            val signer = importedSigner()
            val data = "key import".encodeToByteArray()
            val signature = (signer.sign(data) as SignatureResult.Success<*>).signature
            signer.makeVerifier().verify(data, signature) shouldBe SignatureVerifier.Success
        }
    }

    "An exported ephemeral private key" - {
        "yields a SHA-512 signer with the same public key" {
            // --8<-- [start:supreme-privkey-export]
        /* (1)! */ val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } }
        /* (2)! */ val privateKey = signer.exportPrivateKey()

        /* (3)! */ val sha512Signer = EcdsaAlgorithm.withSHA512.signerFor(privateKey)
        /* (4)! */ sha512Signer.publicKey shouldBe signer.publicKey
            // --8<-- [end:supreme-privkey-export]
        }
        "carries the public key of its signer" {
            val signer = p384Signer()
            signer.exportPrivateKey().publicKey shouldBe signer.publicKey
        }
        "yields a signer with ECDSA-SHA512" {
            EcdsaAlgorithm.withSHA512.signerFor(p384Signer().exportPrivateKey()).signatureAlgorithm shouldBe
                EcdsaAlgorithm.withSHA512
        }
    }

    "A signature from a sign result" - {
        "verifies with the signer's public key, while a tampered message is rejected" {
            val signer = p384Signer()
            val message = "Sign me!".encodeToByteArray()
            // --8<-- [start:supreme-sign]
        /* (1)! */ val signature = when (val result = signer.sign(message)) {
            /* (2)! */ is SignatureResult.Success -> result.signature
            /* (3)! */ is SignatureResult.Failure -> throw result.problem
            }
            // --8<-- [end:supreme-sign]

            // --8<-- [start:supreme-verify]
        /* (1)! */ val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)

        /* (2)! */ val success = verifier.verify(message, signature)

        /* (3)! */ val tamperedMessageRejected = try {
            /* (4)! */ verifier.verify("Sign me?".encodeToByteArray(), signature)
            /* (5)! */ false
            } /* (6)! */ catch (_: InvalidSignature) {
                true
            }
            // --8<-- [end:supreme-verify]
            success shouldBe SignatureVerifier.Success
            tamperedMessageRejected shouldBe true
        }
        "fails verification over a tampered message with InvalidSignature" {
            val signer = p384Signer()
            val signature = signer.sign("Sign me!".encodeToByteArray()).signature
            shouldThrow<InvalidSignature> {
                signer.signatureAlgorithm.verifierFor(signer.publicKey).verify("Sign me?".encodeToByteArray(), signature)
            }
        }
    }
}
