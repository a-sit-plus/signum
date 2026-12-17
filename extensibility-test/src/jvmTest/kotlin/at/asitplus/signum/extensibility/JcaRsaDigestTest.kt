package at.asitplus.signum.extensibility

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import java.security.Signature as JcaSignature

private object JcaSha3 : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name = "SHA3-384"
    override val inputBlockSize = 832.bit
    override val outputLength = 384.bit
}

/** Names the JDK's own SHA-3 signatures, which Supreme does not map. */
private object JcaSha3Mapping : JcaMappingProvider {
    override fun getJCASignatureInstance(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JcaSignature? {
        val parameters = (algorithm as? RsaAlgorithm)?.parameters
        if (parameters !is RsaAlgorithm.Parameters.Pkcs1Padded || parameters.digest != JcaSha3) return null
        return JcaSignature.getInstance("SHA3-384withRSA")
    }
}

/** RSA padding depends on the digest, and the JCA does the padding. So RSA supports every digest the JCA can be asked for. */
val JcaRsaDigestTest by matrixSuite {
    Signum.installSupreme()
    ServiceLoader.register<JcaMappingProvider>(JcaSha3Mapping)

    "An RSA signature with a digest that a JcaMappingProvider maps" - {
        val message = "SHA-3 in RSA padding".encodeToByteArray()
        suspend fun signer() =
            Signer.Ephemeral { rsa { bits = 2048; digest = JcaSha3; padding = RsaAlgorithm.Padding.PKCS1 } }

        "verifies with Supreme" {
            val signer = signer()
            signer.signatureAlgorithm.verifierFor(signer.publicKey)
                .verify(message, signer.sign(message).signature) shouldBe SignatureVerifier.Success
        }
        "is rejected for another message" {
            val signer = signer()
            val signature = signer.sign(message).signature
            shouldThrow<InvalidSignature> {
                signer.signatureAlgorithm.verifierFor(signer.publicKey).verify(message + 0, signature)
            }
        }
    }
}
