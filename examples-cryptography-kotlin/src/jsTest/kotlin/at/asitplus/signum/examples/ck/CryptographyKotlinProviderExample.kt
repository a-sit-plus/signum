package at.asitplus.signum.examples.ck

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.DSL
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifier
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import dev.whyoleg.cryptography.algorithms.SHA384
import dev.whyoleg.cryptography.algorithms.SHA512
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

// --8<-- [start:ck-config-dsl]
/* (1)! */ class CkEcdsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() {
    /* (2)! */ var curve: ECCurve = ECCurve.SECP_384_R_1
    }

/* (3)! */ val EphemeralSignerConfiguration.ec get() = _algSpecific.defaultOption("CK_ECDSA", ::CkEcdsaConfiguration)
// --8<-- [end:ck-config-dsl]

// --8<-- [start:ck-signer]
/* (1)! */ private class CkSigner(
        override val publicKey: EcdsaPublicKey,
        override val signatureAlgorithm: EcdsaAlgorithm,
    /* (2)! */ private val loadKey: suspend () -> ECDSA.PrivateKey,
    ) : Signer.WithExportableKey {
    /* (3)! */ override val mayRequireUserUnlock = false
    /* (4)! */ private var key: ECDSA.PrivateKey? = null
    /* (5)! */ private suspend fun key() = key ?: loadKey().also { key = it }

    /* (6)! */ override suspend fun sign(data: SignatureInput) = SignatureResult.make {
        /* (7)! */ val raw = key().signatureGenerator(signatureAlgorithm.digest.toCk(), ECDSA.SignatureFormat.RAW)
                .generateSignature(data.bytes())
        /* (8)! */ EcdsaSignature.fromP1363Bytes(publicKey.curve, raw)
        }

    /* (9)! */ @SecretExposure
        override suspend fun exportPrivateKey() =
        /* (10)! */ PrivateKey.fromAsn1(key().encodeToByteArray(EC.PrivateKey.Format.DER)) as PrivateKey.WithPublicKey
    }
// --8<-- [end:ck-signer]

// --8<-- [start:ck-helpers]
/* (1)! */ private fun ECCurve.toCk() = when (this) {
        ECCurve.SECP_256_R_1 -> EC.Curve.P256
        ECCurve.SECP_384_R_1 -> EC.Curve.P384
        ECCurve.SECP_521_R_1 -> EC.Curve.P521
    /* (2)! */ else -> null
    }

/* (3)! */ private fun Digest?.toCk(): CryptographyAlgorithmId<dev.whyoleg.cryptography.algorithms.Digest>? = when (this) {
        Digest.SHA256 -> SHA256
        Digest.SHA384 -> SHA384
        Digest.SHA512 -> SHA512
    /* (4)! */ else -> null
    }

/* (5)! */ private fun SignatureInput.bytes(): ByteArray {
    /* (6)! */ require(format == null) { "Pre-hashed input is not supported by this provider" }
    /* (7)! */ return data.fold(ByteArray(0)) { acc, chunk -> acc + chunk }
    }
// --8<-- [end:ck-helpers]

// --8<-- [start:ck-provider]
/* (1)! */ object CryptographyKotlinProvider : SignatureVerifierProvider, InMemoryKeysProvider {
    /* (2)! */ private val ecdsa get() = CryptographyProvider.Default.get(ECDSA)

        override suspend fun verifierFor(
            algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
        ): SignatureVerifier? {
        /* (3)! */ if (algorithm !is EcdsaAlgorithm) return null
        /* (4)! */ require(key is EcdsaPublicKey) { "ECDSA needs an EC public key, got ${key::class.simpleName}" }
        /* (5)! */ val curve = key.curve.toCk() ?: return null
            val digest = algorithm.digest.toCk() ?: return null
        /* (6)! */ return object : SignatureVerifier {
                override val signatureAlgorithm = algorithm
                override val publicKey = key
                override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
                /* (7)! */ val raw = when (sig) {
                        is EcdsaSignature.DefiniteLength -> sig.p1363Bytes
                        is EcdsaSignature.IndefiniteLength -> sig.withCurve(key.curve).p1363Bytes
                        else -> throw IllegalArgumentException("Not an ECDSA signature: ${sig::class.simpleName}")
                    }
                /* (8)! */ val ckKey = ecdsa.publicKeyDecoder(curve)
                        .decodeFromByteArray(EC.PublicKey.Format.RAW, key.toAnsiX963Encoded(useCompressed = false))
                /* (9)! */ val valid = ckKey.signatureVerifier(digest, ECDSA.SignatureFormat.RAW)
                        .tryVerifySignature(data.bytes(), raw)
                /* (10)! */ if (!valid) throw InvalidSignature("ECDSA signature does not verify")
                    return SignatureVerifier.Success
                }
            }
        }

        override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        /* (11)! */ val ec = DSL.options(config.ec) ?: return null
            val curve = ec.curve.toCk() ?: return null
        /* (12)! */ val pair = ecdsa.keyPairGenerator(curve).generateKey()
        /* (13)! */ val publicKey = PublicKey.fromAsn1(pair.publicKey.encodeToByteArray(EC.PublicKey.Format.DER)) as EcdsaPublicKey
        /* (14)! */ return CkSigner(publicKey, EcdsaAlgorithm(ec.curve.nativeDigest)) { pair.privateKey }
        }

    /* (15)! */ @OptIn(SecretExposure::class)
        override suspend fun createSignerForKey(
            algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
        ): Signer.WithExportableKey? {
            if (algorithm !is EcdsaAlgorithm) return null
            require(privateKey is EcdsaPrivateKey.WithPublicKey) { "ECDSA needs an EC private key" }
            val curve = privateKey.publicKey.curve.toCk() ?: return null
        /* (16)! */ if (algorithm.digest.toCk() == null) return null
        /* (17)! */ val der = privateKey.asn1.toDer()
        /* (18)! */ return CkSigner(privateKey.publicKey, algorithm) {
            /* (19)! */ ecdsa.privateKeyDecoder(curve).decodeFromByteArray(EC.PrivateKey.Format.DER, der)
            }
        }
    }

    private val cryptographyKotlin by lazy {
    /* (20)! */ Signum.installIndispensable()
    /* (21)! */ ServiceLoader.register<SignatureVerifierProvider>(CryptographyKotlinProvider)
        ServiceLoader.register<InMemoryKeysProvider>(CryptographyKotlinProvider)
    }

/* (22)! */ fun Signum.installCK() { cryptographyKotlin }
// --8<-- [end:ck-provider]

// Self-signed P-384 / ecdsa-with-SHA384 certificate (CN=Signum Docs Example), the fixture of the core examples.
private val certPem = """
    -----BEGIN CERTIFICATE-----
    MIIBnDCCASOgAwIBAgICEmcwCgYIKoZIzj0EAwMwHjEcMBoGA1UEAwwTU2lnbnVt
    IERvY3MgRXhhbXBsZTAgFw0yNjEyMDcxMzM4MjhaGA8yMTI2MTExMzEzMzgyOFow
    HjEcMBoGA1UEAwwTU2lnbnVtIERvY3MgRXhhbXBsZTB2MBAGByqGSM49AgEGBSuB
    BAAiA2IABP3GHGKTu1ALadOgdT4yrMpTtI5sxpeTSoTC40ocOHNWxWw9FLsTYTKv
    iP4KUdCz9sIR896gwjaI+Viwbx225hHtMgCKgM02uDSkQhKmxFQHxi6637Vo31M3
    Inh5ZqQfIqMyMDAwHQYDVR0OBBYEFCHQjy+jP8cfRN7+F3f2y3miAy09MA8GA1Ud
    EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwMDZwAwZAIwDuQ2fIn6hwUrLAYSVsFwB0N+
    OCif6amcaYbkEk9SDgmYSRcqNzsrTTlfOCCuKVS/AjBodhf4DLjNgCKX9bKB6JsA
    U9M3j7ZfZucPGRpG8wLR4JhLDRRYSS2nMfG7/PbrxRA=
    -----END CERTIFICATE-----
""".trimIndent()

/** A signer for the private key of an ephemeral signer, created as in the existing-key example. */
@OptIn(SecretExposure::class)
private suspend fun signerForExportedKey(original: Signer.WithExportableKey): Signer =
    (EcdsaAlgorithm.withSHA384 as SignatureAlgorithm).signerFor(original.exportPrivateKey())

@OptIn(SecretExposure::class)
val CryptographyKotlinProviderExample by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {

    "Registering the provider" - {
        "makes Signum serve an unconfigured ephemeral signer from cryptography-kotlin" {
            // --8<-- [start:ck-register]
        /* (1)! */ Signum.installCK()
            // --8<-- [end:ck-register]
            // an ephemeral signer without any configuration is served by the new provider (P-384, SHA-384 defaults)
            Signer.Ephemeral()::class.simpleName shouldBe "CkSigner"
        }
        "gives ephemeral signers an exportable key" {
            Signum.installCK()
            Signer.Ephemeral().shouldBeInstanceOf<Signer.WithExportableKey>()
        }
    }

    "An ephemeral signer" - {
        "signs what its verifier accepts, and nothing else" {
            Signum.installCK()
            // --8<-- [start:ck-ephemeral]
        /* (1)! */ val data = "Signum on the web".encodeToByteArray()

        /* (2)! */ val signer = Signer.Ephemeral()
        /* (3)! */ val signature = signer.sign(data).signature

        /* (4)! */ val verifier = signer.makeVerifier()
        /* (5)! */ verifier.verify(data, signature)

        /* (6)! */ shouldThrow<InvalidSignature> {
                verifier.verify("tampered".encodeToByteArray(), signature)
            }
            // --8<-- [end:ck-ephemeral]
            verifier.verify(data, signature) shouldBe SignatureVerifier.Success
        }
        "produces ECDSA signatures" {
            Signum.installCK()
            Signer.Ephemeral().sign("Signum on the web".encodeToByteArray()).signature.shouldBeInstanceOf<EcdsaSignature>()
        }
    }

    "A signer configured with the provider's ec block" - {
        "uses the configured curve" {
            Signum.installCK()
            // --8<-- [start:ck-curve-block]
        /* (1)! */ val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_521_R_1 } }
            // --8<-- [end:ck-curve-block]
            (signer.publicKey as EcdsaPublicKey).curve shouldBe ECCurve.SECP_521_R_1
        }
        "uses the curve's native digest" {
            Signum.installCK()
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_521_R_1 } }
            (signer.signatureAlgorithm as EcdsaAlgorithm).digest shouldBe Digest.SHA512
        }
        "signs verifiably" {
            Signum.installCK()
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_521_R_1 } }
            val data = "P-521 on the web".encodeToByteArray()
            signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
        }
    }

    "An exported private key belongs to the signer's public key" {
        Signum.installCK()
        val original = Signer.Ephemeral()
        // --8<-- [start:ck-export]
    /* (1)! */ val privateKey = original.exportPrivateKey()
        // --8<-- [end:ck-export]
        privateKey.publicKey shouldBe original.publicKey
    }

    "A signer for an existing key" - {
        "signs what the original key's verifier accepts" {
            Signum.installCK()
            val original = Signer.Ephemeral()
            val privateKey = original.exportPrivateKey()

            // --8<-- [start:ck-existing-key]
        /* (1)! */ val signer = (EcdsaAlgorithm.withSHA384 as SignatureAlgorithm).signerFor(privateKey)

        /* (2)! */ val data = "imported key".encodeToByteArray()
        /* (3)! */ val signature = signer.sign(data).signature
            // --8<-- [end:ck-existing-key]
            original.makeVerifier().verify(data, signature) shouldBe SignatureVerifier.Success
        }
        "has the original public key" {
            Signum.installCK()
            val original = Signer.Ephemeral()
            signerForExportedKey(original).publicKey shouldBe original.publicKey
        }
        "is served by cryptography-kotlin" {
            Signum.installCK()
            signerForExportedKey(Signer.Ephemeral())::class.simpleName shouldBe "CkSigner"
        }
        "makes signatures that do not verify other data" {
            Signum.installCK()
            val original = Signer.Ephemeral()
            val signature = signerForExportedKey(original).sign("imported key".encodeToByteArray()).signature
            shouldThrow<InvalidSignature> { original.makeVerifier().verify("other".encodeToByteArray(), signature) }
        }
    }

    "An X.509 certificate" - {
        "verifies its signature through cryptography-kotlin" {
            Signum.installCK()
            // --8<-- [start:ck-x509-verify]
        /* (1)! */ val certificate = Certificate.fromAsn1(certPem)
        /* (2)! */ certificate.verifier().verify(certificate.tbsCertificate, certificate.signature)
            // --8<-- [end:ck-x509-verify]
            certificate.verifier().verify(certificate.tbsCertificate, certificate.signature) shouldBe SignatureVerifier.Success
        }
        "does not verify a signature over other data" {
            Signum.installCK()
            val certificate = Certificate.fromAsn1(certPem)
            shouldThrow<InvalidSignature> {
                certificate.verifier().verify("not the TBS certificate".encodeToByteArray(), certificate.signature)
            }
        }
    }
}
