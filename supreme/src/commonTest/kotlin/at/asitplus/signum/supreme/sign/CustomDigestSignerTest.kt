package at.asitplus.signum.supreme.sign

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.int
import kotlin.random.Random

/** A digest that no platform knows: the first [length] bytes of SHA-512 over the prefixed data. */
private data class ThirdPartyDigest(val length: Int) : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name get() = "CustomDigestSignerTest-$length"
    override val inputBlockSize = 1024.bit
    override val outputLength: BitLength get() = length.bytes
}

private object ThirdPartyDigestProvider : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        if (digest !is ThirdPartyDigest) return null
        return Digest.SHA512.digest(sequenceOf(digest.name.encodeToByteArray()) + data).copyOf(digest.length)
    }
}

private suspend fun Signer.signatureCoversDigestOf(message: ByteArray, digest: Digest, input: SignatureInput): Boolean =
    referenceEcdsaVerify(
        publicKey.shouldBeInstanceOf<EcdsaPublicKey>(),
        digest.digest(message),
        sign(input).signature.shouldBeInstanceOf<EcdsaSignature>(),
    )

/**
 * Digests are extensible, so ECDSA signers have to take them from the digest providers. The platforms only know the
 * built-in ones. Signatures are checked with the reference verifier, which shares no code with the signers.
 */
@OptIn(SecretExposure::class)
val CustomDigestSignerTest by matrixSuite {
    ServiceLoader.register<DigestOperationProvider>(ThirdPartyDigestProvider)

    "With a digest only a provider knows" - {
        listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1).asData(nameFn = { it.name }) - { curve ->
            // shorter than, as long as, and longer than the order of the smaller curves
            listOf(28, 32, 48, 64).map(::ThirdPartyDigest).asData(nameFn = { "${it.length} bytes" }) - { digest ->
                suspend fun ephemeral() = Signer.Ephemeral { ec { this.curve = curve; this.digest = digest } }
                suspend fun inMemory() = EcdsaAlgorithm(digest, curve)
                    .signerFor(ephemeral().exportPrivateKey() as EcdsaPrivateKey.WithPublicKey)

                "an ephemeral signer signs the provider's digest" {
                    val message = Random.nextBytes(100)
                    ephemeral().signatureCoversDigestOf(message, digest, SignatureInput(message)) shouldBe true
                }
                "an in-memory signer signs the provider's digest" {
                    val message = Random.nextBytes(100)
                    inMemory().signatureCoversDigestOf(message, digest, SignatureInput(message)) shouldBe true
                }
                "a signer takes pre-hashed input" {
                    val message = Random.nextBytes(100)
                    val input = SignatureInput(message).convertTo(digest)
                    ephemeral().signatureCoversDigestOf(message, digest, input) shouldBe true
                }
                "Supreme's verifier accepts the signature" {
                    val message = Random.nextBytes(100)
                    val signer = ephemeral()
                    val signature = signer.sign(message).signature
                    EcdsaAlgorithm(digest, curve).verifierFor(signer.publicKey)
                        .verify(message, signature) shouldBe SignatureVerifier.Success
                }
                "Supreme's verifier rejects the signature for another message" {
                    val signer = ephemeral()
                    val signature = signer.sign(Random.nextBytes(100)).signature
                    shouldThrow<InvalidSignature> {
                        EcdsaAlgorithm(digest, curve).verifierFor(signer.publicKey).verify(Random.nextBytes(101), signature)
                    }
                }
            }
        }
        property("messages of any length are signed", Arb.byteArray(Arb.int(0..1000), Arb.byte()), iterations = 50) test { message ->
            val digest = ThirdPartyDigest(32)
            Signer.Ephemeral { ec { this.digest = digest } }
                .signatureCoversDigestOf(message, digest, SignatureInput(message)) shouldBe true
        }
        RsaAlgorithm.Padding.entries.asData(nameFn = { "no ephemeral RSA signer is created with $it padding" }) test { padding ->
            shouldThrow<UnsupportedCryptoException> {
                Signer.Ephemeral { rsa { this.digest = ThirdPartyDigest(32); this.padding = padding; bits = 2048 } }
            }
        }
    }
}
