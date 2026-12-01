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
import de.infix.testBalloon.framework.core.testSuite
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
class CkEcdsaConfiguration : EphemeralSignerConfiguration.AlgorithmSpecific() { /* (1)! */
    var curve: ECCurve = ECCurve.SECP_256_R_1
}

val EphemeralSignerConfiguration.ec get() = _algSpecific.defaultOption("CK_ECDSA", ::CkEcdsaConfiguration) /* (2)! */
// --8<-- [end:ck-config-dsl]

// --8<-- [start:ck-signer]
private class CkSigner(
    override val publicKey: EcdsaPublicKey,
    override val signatureAlgorithm: EcdsaAlgorithm,
    private val loadKey: suspend () -> ECDSA.PrivateKey, /* (1)! */
) : Signer.WithExportableKey {
    override val mayRequireUserUnlock = false
    private var key: ECDSA.PrivateKey? = null
    private suspend fun key() = key ?: loadKey().also { key = it }

    override suspend fun sign(data: SignatureInput) = SignatureResult.make { /* (2)! */
        val raw = key().signatureGenerator(signatureAlgorithm.digest.toCk(), ECDSA.SignatureFormat.RAW)
            .generateSignature(data.bytes())
        EcdsaSignature.fromP1363Bytes(publicKey.curve, raw)
    }

    @SecretExposure
    override suspend fun exportPrivateKey() = /* (3)! */
        PrivateKey.fromAsn1(key().encodeToByteArray(EC.PrivateKey.Format.DER)) as PrivateKey.WithPublicKey
}
// --8<-- [end:ck-signer]

// --8<-- [start:ck-helpers]
private fun ECCurve.toCk() = when (this) {
    ECCurve.SECP_256_R_1 -> EC.Curve.P256
    ECCurve.SECP_384_R_1 -> EC.Curve.P384
    ECCurve.SECP_521_R_1 -> EC.Curve.P521
    else -> null
}

private fun Digest?.toCk(): CryptographyAlgorithmId<dev.whyoleg.cryptography.algorithms.Digest>? = when (this) {
    Digest.SHA256 -> SHA256
    Digest.SHA384 -> SHA384
    Digest.SHA512 -> SHA512
    else -> null /* (1)! */
}

private fun SignatureInput.bytes(): ByteArray {
    require(format == null) { "Pre-hashed input is not supported by this provider" }
    return data.fold(ByteArray(0)) { acc, chunk -> acc + chunk }
}
// --8<-- [end:ck-helpers]

// --8<-- [start:ck-provider]
object CryptographyKotlinProvider : SignatureVerifierProvider, InMemoryKeysProvider { /* (1)! */
    private val ecdsa get() = CryptographyProvider.Default.get(ECDSA)

    fun install() {
        Signum.installIndispensable() /* (2)! */
        ServiceLoader.register<SignatureVerifierProvider>(this)
        ServiceLoader.register<InMemoryKeysProvider>(this)
    }

    override fun verifierFor(
        algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
    ): SignatureVerifier? {
        if (algorithm !is EcdsaAlgorithm) return null /* (3)! */
        require(key is EcdsaPublicKey) { "ECDSA needs an EC public key, got ${key::class.simpleName}" }
        val curve = key.curve.toCk() ?: return null
        val digest = algorithm.digest.toCk() ?: return null
        return object : SignatureVerifier {
            override val signatureAlgorithm = algorithm
            override val publicKey = key
            override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
                val raw = when (sig) {
                    is EcdsaSignature.DefiniteLength -> sig.p1363Bytes
                    is EcdsaSignature.IndefiniteLength -> sig.withCurve(key.curve).p1363Bytes
                    else -> throw IllegalArgumentException("Not an ECDSA signature: ${sig::class.simpleName}")
                }
                val ckKey = ecdsa.publicKeyDecoder(curve) /* (4)! */
                    .decodeFromByteArray(EC.PublicKey.Format.RAW, key.toAnsiX963Encoded(useCompressed = false))
                val valid = ckKey.signatureVerifier(digest, ECDSA.SignatureFormat.RAW)
                    .tryVerifySignature(data.bytes(), raw)
                if (!valid) throw InvalidSignature("ECDSA signature does not verify") /* (5)! */
                return SignatureVerifier.Success
            }
        }
    }

    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        val ec = DSL.options(config.ec) ?: return null /* (6)! */
        val curve = ec.curve.toCk() ?: return null
        val pair = ecdsa.keyPairGenerator(curve).generateKey()
        val publicKey = PublicKey.fromAsn1(pair.publicKey.encodeToByteArray(EC.PublicKey.Format.DER)) as EcdsaPublicKey
        return CkSigner(publicKey, EcdsaAlgorithm(ec.curve.nativeDigest)) { pair.privateKey }
    }

    @OptIn(SecretExposure::class)
    override fun createSignerForKey( /* (7)! */
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ): Signer.WithExportableKey? {
        if (algorithm !is EcdsaAlgorithm) return null
        require(privateKey is EcdsaPrivateKey.WithPublicKey) { "ECDSA needs an EC private key" }
        val curve = privateKey.publicKey.curve.toCk() ?: return null
        algorithm.digest.toCk() ?: return null
        val der = privateKey.asn1.toDer()
        return CkSigner(privateKey.publicKey, algorithm) {
            ecdsa.privateKeyDecoder(curve).decodeFromByteArray(EC.PrivateKey.Format.DER, der) /* (8)! */
        }
    }
}
// --8<-- [end:ck-provider]

// Self-signed P-256 / ecdsa-with-SHA256 certificate (CN=foo), taken from indispensable's PemTest.
private val certPem = """
    -----BEGIN CERTIFICATE-----
    MIIBGzCBwqADAgECAhRNToTfnnyTUnaag1qQmgGR+b3WhjAKBggqhkjOPQQDAjAO
    MQwwCgYDVQQDDANmb28wHhcNMjQwOTE2MDczMDUzWhcNMjUwOTE2MDczMDUzWjAO
    MQwwCgYDVQQDDANmb28wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASnuk0LMIGG
    YF2uoFYQhu/K6j4B9fJSBAWtxIUIUbzPUhu0OdDHJ9KkRFxwdk9NAW1PfJp/K7oK
    4J+lV0nW7Ms5MAoGCCqGSM49BAMCA0gAMEUCIQDTFPR4YuQWSFB42aC0EQLIzPVS
    dezRKC3czsyJJ5ofHAIgFFejWT9Fzphb+Mfx51bDRlJo9sd27a3RS7bj5euMliI=
    -----END CERTIFICATE-----
""".trimIndent()

@OptIn(SecretExposure::class)
val CryptographyKotlinProviderExample by testSuite {

    test("ck-register: registration makes Signum dispatch to cryptography-kotlin") {
        // --8<-- [start:ck-register]
        CryptographyKotlinProvider.install()
        // --8<-- [end:ck-register]
        // an ephemeral signer without any configuration is served by the new provider (P-256, SHA-256 defaults)
        val signer = Signer.Ephemeral()
        signer.shouldBeInstanceOf<Signer.WithExportableKey>()
        signer::class.simpleName shouldBe "CkSigner"
    }

    test("ck-ephemeral: ephemeral sign and verify, tampering rejected") {
        CryptographyKotlinProvider.install()
        // --8<-- [start:ck-ephemeral]
        val data = "Signum on the web".encodeToByteArray()

        val signer = Signer.Ephemeral() /* (1)! */
        val signature = signer.sign(data).signature

        val verifier = signer.makeVerifier() /* (2)! */
        verifier.verify(data, signature)

        shouldThrow<InvalidSignature> { /* (3)! */
            verifier.verify("tampered".encodeToByteArray(), signature)
        }
        // --8<-- [end:ck-ephemeral]
        signature.shouldBeInstanceOf<EcdsaSignature>()
        signer::class.simpleName shouldBe "CkSigner"
        verifier.verify(data, signature) shouldBe SignatureVerifier.Success
    }

    test("ck-curve-block: the provider's own ec { } block selects the curve") {
        CryptographyKotlinProvider.install()
        // --8<-- [start:ck-curve-block]
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } } /* (1)! */
        // --8<-- [end:ck-curve-block]
        (signer.publicKey as EcdsaPublicKey).curve shouldBe ECCurve.SECP_384_R_1
        (signer.signatureAlgorithm as EcdsaAlgorithm).digest shouldBe Digest.SHA384
        val data = "P-384 on the web".encodeToByteArray()
        signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
    }

    test("ck-existing-key: sync factory, async import on first sign; ck-export: private key export") {
        CryptographyKotlinProvider.install()
        val original = Signer.Ephemeral()
        // --8<-- [start:ck-export]
        val privateKey = original.exportPrivateKey() /* (1)! */
        // --8<-- [end:ck-export]
        privateKey.publicKey shouldBe original.publicKey

        // --8<-- [start:ck-existing-key]
        val signer = (EcdsaAlgorithm.withSHA256 as SignatureAlgorithm).signerFor(privateKey) /* (1)! */

        val data = "imported key".encodeToByteArray()
        val signature = signer.sign(data).signature /* (2)! */
        // --8<-- [end:ck-existing-key]
        signer.publicKey shouldBe original.publicKey
        signer::class.simpleName shouldBe "CkSigner"
        original.makeVerifier().verify(data, signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> { original.makeVerifier().verify("other".encodeToByteArray(), signature) }
    }

    test("ck-x509-verify: Signum verifies an X.509 certificate signature through cryptography-kotlin") {
        CryptographyKotlinProvider.install()
        // --8<-- [start:ck-x509-verify]
        val certificate = Certificate.fromAsn1(certPem)
        certificate.verifier().verify(certificate.tbsCertificate, certificate.signature) /* (1)! */
        // --8<-- [end:ck-x509-verify]
        certificate.verifier().verify(certificate.tbsCertificate, certificate.signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> {
            certificate.verifier().verify("not the TBS certificate".encodeToByteArray(), certificate.signature)
        }
    }
}
