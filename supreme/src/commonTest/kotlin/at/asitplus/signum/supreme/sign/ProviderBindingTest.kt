package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * Providers that answer for a different key, or return a digest of the wrong length. Each misbehaves only for one
 * sentinel input, so registering them does not disturb other suites.
 */
@OptIn(SecretExposure::class)
val ProviderBindingTest by matrixSuite {

    "A verifier for another key counts as a provider failure, so the next provider answers" {
        val requested = Signer.Ephemeral { ec { } }.publicKey
        val other = Signer.Ephemeral { ec { } }.publicKey
        ServiceLoader.register<SignatureVerifierProvider>(object : SignatureVerifierProvider {
            override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration) =
                if (key !== requested) null else object : SignatureVerifier {
                    override val signatureAlgorithm = algorithm
                    override val publicKey = other
                    override suspend fun verify(data: SignatureInput, sig: Signature) = SignatureVerifier.Success
                }
        })
        EcdsaAlgorithm.withSHA256.verifierFor(requested).publicKey shouldBe requested
    }

    "A signer for another key counts as a provider failure, so the next provider answers" {
        val requested = Signer.Ephemeral { ec { } }.exportPrivateKey() as EcdsaPrivateKey.WithPublicKey
        val impostor = Signer.Ephemeral { ec { } }
        ServiceLoader.register<InMemoryKeysProvider>(object : InMemoryKeysProvider {
            override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration) = null
            override suspend fun createSignerForKey(
                algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration,
            ) = if (privateKey !== requested) null else impostor
        })
        EcdsaAlgorithm.withSHA256.signerFor(requested).publicKey shouldBe requested.publicKey
    }

    "A digest of the wrong length fails instead of being returned" {
        ServiceLoader.register<DigestOperationProvider>(object : DigestOperationProvider {
            override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>) =
                if (digest !== ShortDigest) null else ByteArray(3)
        })
        shouldThrow<IllegalStateException> { ShortDigest.digest(byteArrayOf(1, 2, 3)) }
    }

}

/** A digest only the provider of this suite claims; it promises 256 bits. */
private object ShortDigest : Digest {
    override val name = "ProviderBindingTest digest"
    override val inputBlockSize = 512.bit
    override val outputLength = 256.bit
    override val sourceRepresentation = SourceRepresentationStorage()
}
