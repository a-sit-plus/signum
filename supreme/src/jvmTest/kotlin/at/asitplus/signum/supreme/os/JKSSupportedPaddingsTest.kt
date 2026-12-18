package at.asitplus.signum.supreme.os

import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.interfaces.RSAPrivateKey
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

private const val ALIAS = "key"

private suspend fun rsaKey(paddings: Set<Padding>? = null, signerPadding: Padding? = null) =
    JKSProvider.Ephemeral().let { provider ->
        val signer = provider.createSigningKey(ALIAS) {
            rsa { bits = 2048; if (paddings != null) this.paddings = paddings }
            if (signerPadding != null) signer { rsa { padding = signerPadding } }
        }
        Pair(provider, signer)
    }

/** A JKS provider holding an RSA key under [ALIAS] whose PKCS#1-signed certificate has the given [extensions]. */
private suspend fun foreignKey(extensions: List<CertificateExtension> = emptyList()): JKSProvider {
    val keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    val name = Name(listOf(RelativeDistinguishedName(X500AttributeTypeAndValue.CommonName(ALIAS))))
    val certificate = RsaAlgorithm.withSHA256andPKCS1Padding.signerFor((keyPair.private as RSAPrivateKey).toPrivateKey()).sign(
        TbsCertificate(
            serialNumber = BigInteger(4711),
            signatureAlgorithm = RsaAlgorithm.withSHA256andPKCS1Padding,
            issuerName = name,
            subjectName = name,
            validFrom = Clock.System.now(),
            validUntil = Clock.System.now() + 1.days,
            publicKey = keyPair.public.toPublicKey(),
            extensions = extensions,
        )
    )
    val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
    store.setKeyEntry(ALIAS, keyPair.private, null, arrayOf(certificate.toJcaCertificate()))
    return JKSProvider { withBackingObject { this.store = store } }
}

val JKSSupportedPaddingsTest by matrixSuite {

    "The supported-paddings extension" - {
        val extension = JKSSupportedPaddings(setOf(Padding.PSS, Padding.PKCS1)).toCertificateExtension()
        "has arc 2 below the supported-digests extension as its OID" {
            extension.oid.toString() shouldBe "2.25.201878901983668175945668297974220676658.2"
        }
        "encodes as a SEQUENCE OF OBJECT IDENTIFIER" {
            // SEQUENCE { id-RSASSA-PSS, rsaEncryption }
            extension.asn1.toRepresentation().value.toHexString() shouldBe
                    "3016" + "0609" + "2a864886f70d01010a" + "0609" + "2a864886f70d010101"
        }
        "is non-critical" {
            extension.critical shouldBe false
        }
    }

    data(Padding.entries, nameFn = { "An RSA key created for $it only" }) - { padding ->
        val algorithm = RsaAlgorithm(padding, Digest.SHA256)
        val other = Padding.entries.single { it != padding }

        "records the padding in its certificate" {
            rsaKey(setOf(padding)).second.attestation.certificate.jksSupportedPaddings()!! shouldContainExactly setOf(padding)
        }
        "gets a signer for it at creation" {
            rsaKey(setOf(padding)).second.signatureAlgorithm shouldBe algorithm
        }
        "gets a signer for it when loaded again" {
            val signer = rsaKey(setOf(padding)).first.getSignerForKey(ALIAS)
            signer.signatureAlgorithm shouldBe algorithm
            val data = Random.nextBytes(64)
            signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
        }
        "rejects the other padding" {
            shouldThrow<UnsupportedCryptoException> {
                rsaKey(setOf(padding)).first.getSignerForKey(ALIAS) { rsa { this.padding = other } }
            }.message shouldContain "does not support padding"
        }
    }

    "An RSA key created with the default paddings" - {
        "records only PSS" {
            rsaKey().second.attestation.certificate.jksSupportedPaddings()!! shouldContainExactly setOf(Padding.PSS)
        }
    }

    "An RSA key created for both paddings" - {
        val both = Padding.entries.toSet()
        "needs a padding in the signer configuration" {
            shouldThrow<UnsupportedCryptoException> { rsaKey(both, signerPadding = Padding.PSS).first.getSignerForKey(ALIAS) }
                .message shouldContain "supports multiple paddings"
        }
        "is neither created nor published without a signer padding" {
            val provider = JKSProvider.Ephemeral()
            shouldThrow<UnsupportedCryptoException> {
                provider.createSigningKey(ALIAS) { rsa { bits = 2048; paddings = both } }
            }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(ALIAS) }
        }
        data(Padding.entries, nameFn = { "signs with $it when configured" }) test { padding ->
            rsaKey(both, signerPadding = Padding.PSS).first.getSignerForKey(ALIAS) { rsa { this.padding = padding } }
                .signatureAlgorithm shouldBe RsaAlgorithm(padding, Digest.SHA256)
        }
    }

    "An RSA key whose certificate lacks the extension" - {
        "records no paddings" {
            foreignKey().getSignerForKey(ALIAS).attestation.certificate.jksSupportedPaddings().shouldBeNull()
        }
        "keeps signing with PSS by default, however its certificate is signed" {
            foreignKey().getSignerForKey(ALIAS).signatureAlgorithm shouldBe RsaAlgorithm(Padding.PSS, Digest.SHA256)
        }
        data(Padding.entries, nameFn = { "keeps signing with a configured $it" }) test { padding ->
            foreignKey().getSignerForKey(ALIAS) { rsa { this.padding = padding } }.signatureAlgorithm shouldBe
                    RsaAlgorithm(padding, Digest.SHA256)
        }
    }
}
