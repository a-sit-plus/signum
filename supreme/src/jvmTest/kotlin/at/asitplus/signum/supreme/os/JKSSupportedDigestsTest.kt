package at.asitplus.signum.supreme.os

import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.pki.Name
import at.asitplus.signum.indispensable.pki.RelativeDistinguishedName
import at.asitplus.signum.indispensable.pki.TbsCertificate
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

private const val ALIAS = "key"

private suspend fun ecKey(curve: ECCurve, digests: Set<Digest?>? = null, signerDigest: Digest? = null) =
    JKSProvider.Ephemeral().let { provider ->
        val signer = provider.createSigningKey(ALIAS) {
            ec { this.curve = curve; if (digests != null) this.digests = digests }
            if (signerDigest != null) signer { ec { digest = signerDigest } }
        }
        Pair(provider, signer)
    }

/** A JKS provider holding a P-384 key under [ALIAS] whose self-signed certificate has no extensions. */
private suspend fun keyWithoutExtension(): Pair<JKSProvider, Certificate> {
    val keyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
    val name = Name(listOf(RelativeDistinguishedName(X500AttributeTypeAndValue.CommonName(ALIAS))))
    val certificate = EcdsaAlgorithm.withSHA384.signerFor((keyPair.private as ECPrivateKey).toPrivateKey()).sign(
        TbsCertificate(
            serialNumber = BigInteger(4711),
            signatureAlgorithm = EcdsaAlgorithm.withSHA384,
            issuerName = name,
            subjectName = name,
            validFrom = Clock.System.now(),
            validUntil = Clock.System.now() + 1.days,
            publicKey = keyPair.public.toPublicKey(),
        )
    )
    val store = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
    store.setKeyEntry(ALIAS, keyPair.private, null, arrayOf(certificate.toJcaCertificate()))
    return Pair(JKSProvider { withBackingObject { this.store = store } }, certificate)
}

val JKSSupportedDigestsTest by matrixSuite {

    "The supported-digests extension OID" - {
        "is the 2.25 OID of the UUID 97e07655-d25f-468a-a8f1-1c25c90d5e32" {
            JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID.toString() shouldBe
                    "2.25.201878901983668175945668297974220676658"
        }
        "has the raw-input marker as its arc 1" {
            JKSProvider.RAW_INPUT_DIGEST_OID.toString() shouldBe
                    "2.25.201878901983668175945668297974220676658.1"
        }
    }

    "The supported-digests extension" - {
        val digests = setOf(Digest.SHA256, Digest.SHA384, null)
        val extension = JKSSupportedDigests(digests).toCertificateExtension()
        "encodes as a SEQUENCE OF AlgorithmIdentifier" {
            // SEQUENCE { AlgorithmIdentifier SHA-256, AlgorithmIdentifier SHA-384, AlgorithmIdentifier raw input },
            // each without parameters
            extension.asn1.toRepresentation().value.toHexString() shouldBe
                    "3033" +
                    "300b" + "0609" + "608648016503040201" +
                    "300b" + "0609" + "608648016503040202" +
                    "3017" + "0615" + JKSProvider.RAW_INPUT_DIGEST_OID.bytes.toHexString()
        }
        "is non-critical" {
            extension.critical shouldBe false
        }
        "is unknown to every certificate extension provider" {
            @OptIn(SignumInternals::class)
            extension.shouldBeInstanceOf<CertificateExtension.Unknown>()
        }
        "decodes to the same digests, in order" {
            JKSSupportedDigests.fromCertificateExtension(extension).digests.toList() shouldBe digests.toList()
        }
    }

    data(listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1), nameFn = { "An EC key on $it created with the default digests" }) - { curve ->
        "records only the curve's native digest in its certificate" {
            val (_, created) = ecKey(curve)
            Certificate.fromAsn1(created.attestation.certificate).jksSupportedDigests()!! shouldContainExactly setOf(curve.nativeDigest)
        }
        "records the digests in a non-critical extension" {
            val (_, created) = ecKey(curve)
            Certificate.fromAsn1(created.attestation.certificate).tbsCertificate.extensions
                .single { it.oid == JKSProvider.SUPPORTED_DIGESTS_EXTENSION_OID }.critical shouldBe false
        }
        "gets a signer for the native digest at creation" {
            val (_, created) = ecKey(curve)
            created.signatureAlgorithm shouldBe EcdsaAlgorithm(curve.nativeDigest, curve)
        }
        "gets a signer for the native digest when loaded again" {
            val (provider, _) = ecKey(curve)
            provider.getSignerForKey(ALIAS).signatureAlgorithm shouldBe EcdsaAlgorithm(curve.nativeDigest, curve)
        }
        "rejects a digest it does not support" {
            val (provider, _) = ecKey(curve)
            val other = Digest.SHA256.takeUnless { it == curve.nativeDigest } ?: Digest.SHA512
            shouldThrow<UnsupportedCryptoException> {
                provider.getSignerForKey(ALIAS) { ec { digest = other } }
            }.message shouldContain "does not support digest"
        }
    }

    "An EC key on P-384 that supports SHA-256 and SHA-384" - {
        val curve = ECCurve.SECP_384_R_1
        val digests = setOf(Digest.SHA256, Digest.SHA384)

        "records both digests" {
            val (_, created) = ecKey(curve, digests, signerDigest = Digest.SHA384)
            Certificate.fromAsn1(created.attestation.certificate).jksSupportedDigests()!! shouldContainExactly digests
        }
        "needs a digest in the signer configuration" {
            val (provider, _) = ecKey(curve, digests, signerDigest = Digest.SHA384)
            shouldThrow<UnsupportedCryptoException> { provider.getSignerForKey(ALIAS) }
                .message shouldContain "supports multiple digests"
        }
        "is neither created nor published without a signer digest" {
            val provider = JKSProvider.Ephemeral()
            shouldThrow<UnsupportedCryptoException> {
                provider.createSigningKey(ALIAS) { ec { this.curve = curve; this.digests = digests } }
            }
            shouldThrow<NoSuchElementException> { provider.getSignerForKey(ALIAS) }
        }
        data(digests.toList(), nameFn = { "signs with $it when configured" }) test { digest ->
            val (provider, _) = ecKey(curve, digests, signerDigest = Digest.SHA384)
            val signer = provider.getSignerForKey(ALIAS) { ec { this.digest = digest } }
            signer.signatureAlgorithm shouldBe EcdsaAlgorithm(digest, curve)
            val data = Random.nextBytes(64)
            signer.makeVerifier().verify(data, signer.sign(data).signature) shouldBe SignatureVerifier.Success
        }
        "rejects SHA-512" {
            val (provider, _) = ecKey(curve, digests, signerDigest = Digest.SHA384)
            shouldThrow<UnsupportedCryptoException> {
                provider.getSignerForKey(ALIAS) { ec { digest = Digest.SHA512 } }
            }
        }
    }

    "An EC key on P-256 that supports SHA-256 and raw input" - {
        val curve = ECCurve.SECP_256_R_1
        val digests = setOf(Digest.SHA256, null)

        "records raw input as null" {
            val (_, created) = ecKey(curve, digests, signerDigest = Digest.SHA256)
            Certificate.fromAsn1(created.attestation.certificate).jksSupportedDigests()!! shouldContainExactly digests
        }
        "gets a raw-input signer when configured with a null digest" {
            val (provider, _) = ecKey(curve, digests, signerDigest = Digest.SHA256)
            provider.getSignerForKey(ALIAS) { ec { digest = null } }.signatureAlgorithm shouldBe
                    EcdsaAlgorithm(null, curve)
        }
    }

    "An RSA key created with the default digests" - {
        "records only SHA-256, and its signer uses PSS with SHA-256 when loaded again" {
            val provider = JKSProvider.Ephemeral()
            val created = provider.createSigningKey(ALIAS) { rsa { bits = 2048 } }
            Certificate.fromAsn1(created.attestation.certificate).jksSupportedDigests()!! shouldContainExactly setOf(Digest.SHA256)
            provider.getSignerForKey(ALIAS).signatureAlgorithm shouldBe
                    RsaAlgorithm(RsaAlgorithm.Padding.PSS, Digest.SHA256)
        }
    }

    "A P-384 key whose certificate lacks the extension" - {
        "records no digests" {
            keyWithoutExtension().second.jksSupportedDigests().shouldBeNull()
        }
        "keeps signing with SHA-256 by default" {
            keyWithoutExtension().first.getSignerForKey(ALIAS).signatureAlgorithm shouldBe
                    EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1)
        }
        data(listOf(Digest.SHA384, Digest.SHA512), nameFn = { "keeps signing with a configured $it" }) test { digest ->
            keyWithoutExtension().first.getSignerForKey(ALIAS) { ec { this.digest = digest } }
                .signatureAlgorithm shouldBe EcdsaAlgorithm(digest, ECCurve.SECP_384_R_1)
        }
    }
}
