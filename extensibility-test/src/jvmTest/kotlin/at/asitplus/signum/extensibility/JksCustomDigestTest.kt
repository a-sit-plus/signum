package at.asitplus.signum.extensibility

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import java.security.MessageDigest

private object Sha3 : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name = "SHA3-256"
    override val inputBlockSize = 1088.bit
    override val outputLength = 256.bit
    val identifier = X509AlgorithmIdentifier(ObjectIdentifier("2.16.840.1.101.3.4.2.8"), null)
    val ecdsaIdentifier = X509AlgorithmIdentifier(ObjectIdentifier("2.16.840.1.101.3.4.3.10"), null)
}

private object Sha3Provider : Asn1DigestAlgorithmProvider, DigestOperationProvider {
    override fun encodeToAsn1(value: Digest) = Sha3.identifier.takeIf { value == Sha3 }
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        Sha3.takeIf { algorithmIdentifier == Sha3.identifier }
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        if (digest != Sha3) return null
        return MessageDigest.getInstance("SHA3-256").run { data.forEach { update(it) }; digest() }
    }
}

private object EcdsaWithSha3Provider : Asn1SignatureAlgorithmProvider {
    override fun encodeToAsn1(value: SignatureAlgorithm) =
        Sha3.ecdsaIdentifier.takeIf { (value as? EcdsaAlgorithm)?.digest == Sha3 }
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier) =
        EcdsaAlgorithm(Sha3).takeIf { algorithmIdentifier == Sha3.ecdsaIdentifier }
}

/**
 * A Java key store keeps a self-signed certificate with every key. It records the digests of the key and is signed with
 * one of them, so a custom digest needs the ASN.1 providers of both the digest and the signature algorithm, too.
 */
val JksCustomDigestTest by matrixSuite {
    ServiceLoader.register<Asn1DigestAlgorithmProvider>(Sha3Provider)
    ServiceLoader.register<DigestOperationProvider>(Sha3Provider)
    ServiceLoader.register<Asn1SignatureAlgorithmProvider>(EcdsaWithSha3Provider)

    "A JKS key with a custom digest" - {
        "signs with it, also after the key was loaded again" {
            val store = JKSProvider.Ephemeral()
            val _ = store.createSigningKey("sha3") { ec { digests = setOf(Sha3) } }
            val signer = store.getSignerForKey("sha3")
            val message = "SHA-3 in a key store".encodeToByteArray()
            (signer.signatureAlgorithm as EcdsaAlgorithm).digest shouldBe Sha3
            signer.signatureAlgorithm.verifierFor(signer.publicKey)
                .verify(message, signer.sign(message).signature) shouldBe SignatureVerifier.Success
        }
    }
}
