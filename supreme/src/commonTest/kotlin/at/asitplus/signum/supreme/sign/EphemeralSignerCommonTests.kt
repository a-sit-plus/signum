package at.asitplus.signum.supreme.sign

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.builtInCurves
import at.asitplus.awesn1.*
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.InsecureRandom
import at.asitplus.testballoon.matrix.matrixSuite
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

/** An ephemeral signer for [suite], or `null` if the platform does not support the configuration. */
private suspend fun ephemeralSigner(suite: SignatureTestSuite): Signer.WithExportableKey? = try {
    Signer.Ephemeral { suite.configure(this) }
} catch (_: UnsupportedOperationException) {
    null
}

/**
 * An ephemeral signer for [suite] and its signature of [data] (chunked, see [chunkedInput]), or `null` if the platform
 * does not support the configuration.
 */
private suspend fun signerAndSignature(suite: SignatureTestSuite, data: ByteArray): Pair<Signer.WithExportableKey, Signature>? =
    ephemeralSigner(suite)?.let { signer ->
        try {
            signer to signer.sign(chunkedInput(suite, signer, data)).signature
        } catch (_: UnsupportedOperationException) {
            null
        }
    }

/** [data] split into three chunks, one of them empty; pre-hashed if [suite] asks for it. */
private suspend fun chunkedInput(suite: SignatureTestSuite, signer: Signer, data: ByteArray): SignatureInput {
    val delimiter = Random.nextInt(1, data.size - 1)
    val input = SignatureInput(sequenceOf(data.copyOfRange(0, delimiter), byteArrayOf(), data.copyOfRange(delimiter, data.size)))
    return if (suite.isPreHashed) input.convertTo(signer.signatureAlgorithm.preHashedSignatureFormat) else input
}

@OptIn(SecretExposure::class)
val EphemeralSignerCommonTests by matrixSuite {
    signatureSuites("Functional", TestSuites.ALL, SignerTarget.EPHEMERAL) { suite ->
        val data = Random.Default.nextBytes(64)
        // Key generation (RSA in particular) is expensive: the tests of one suite share the signer and a signature.
        val fixture = Shared { signerAndSignature(suite, data) }

        "uses the configured algorithm" {
            val (signer, _) = fixture.get() ?: return@invoke
            suite.checkAlgorithm(signer.signatureAlgorithm)
        }

        "signs chunked input with the expected signature type" {
            val (_, signature) = fixture.get() ?: return@invoke
            suite.checkSignature(signature)
        }

        "signatures verify" {
            val (signer, signature) = fixture.get() ?: return@invoke
            shouldNotThrowAny { signer.makeVerifier().verify(data, signature) }
        }

        "the exported private key signs verifiably" {
            val (signer, _) = fixture.get() ?: return@invoke
            val restored = signer.signatureAlgorithm.signerFor(signer.exportPrivateKey())
            restored.publicKey shouldBe signer.publicKey
            shouldNotThrowAny { signer.makeVerifier().verify(data, restored.sign(data).signature) }
        }

        "signatures verify with a re-decoded public key" {
            val (signer, signature) = fixture.get() ?: return@invoke
            val publicKey = PublicKey.fromAsn1(signer.publicKey.asn1.toDer())
            signer.signatureAlgorithm.verifierFor(publicKey).verify(data, signature) shouldBe SignatureVerifier.Success
        }

        "a different message fails verification" {
            val (signer, signature) = fixture.get() ?: return@invoke
            shouldThrow<InvalidSignature> { signer.makeVerifier().verify(data.copyOf(data.size - 1), signature) }
        }

        "a tampered signature fails verification" {
            val (signer, signature) = fixture.get() ?: return@invoke
            shouldThrow<InvalidSignature> { signer.makeVerifier().verify(data, suite.tamper(signature)) }
        }

        "a mismatching algorithm has no verifier for the public key" {
            val (signer, _) = fixture.get() ?: return@invoke
            shouldThrow<UnsupportedCryptoException> { suite.mismatchingAlgorithm.verifierFor(signer.publicKey) }
        }

        "a mismatching algorithm has no signer for the private key" {
            val (signer, _) = fixture.get() ?: return@invoke
            shouldThrow<UnsupportedCryptoException> { suite.mismatchingAlgorithm.signerFor(signer.exportPrivateKey()) }
        }
    }

    signatureSuites(
        "Pre-hashed input is rejected where the algorithm needs the message",
        TestSuites.ALL.filterNot { it.supportsPreHashing },
        SignerTarget.EPHEMERAL,
    ) { suite ->
        val message = Random.Default.nextBytes(64)
        val fixture = Shared {
            val signer = Signer.Ephemeral { suite.configure(this) }
            signer to signer.sign(message).signature
        }
        "by the signer" {
            val (signer, _) = fixture.get()
            val preHashed = SignatureInput(message).convertTo(Digest.SHA512)
            shouldThrow<IllegalArgumentException> { signer.sign(preHashed).signature }
        }
        "by the verifier" {
            val (signer, signature) = fixture.get()
            val preHashed = SignatureInput(message).convertTo(Digest.SHA512)
            shouldThrow<IllegalArgumentException> { signer.makeVerifier().verify(preHashed, signature) }
        }
    }

    "Configuration" - {
        "ECDSA" - {
            "No digest specified (defaults to native)" {
                val curve = Random.of(builtInCurves)
                val signer = Signer.Ephemeral { ec { this.curve = curve } }
                signer.signatureAlgorithm.shouldBeInstanceOf<EcdsaAlgorithm>().digest shouldBe curve.nativeDigest

                shouldNotThrowAny { signer.exportPrivateKey().let { signer.signatureAlgorithm.signerFor(it) } }
            }
            "Null digest should work if explicitly specified" {
                val signer = Signer.Ephemeral { ec { digest = null } }
                signer.signatureAlgorithm.shouldBeInstanceOf<EcdsaAlgorithm>().digest shouldBe null

                shouldNotThrowAny { signer.exportPrivateKey().let { signer.signatureAlgorithm.signerFor(it) } }
            }
        }
        "RSA" - {
            "No digest specified" - {
                "signs with SHA-256 and PSS" {
                    Signer.Ephemeral { rsa {} }.signatureAlgorithm shouldBe
                            RsaAlgorithm(RsaAlgorithm.Padding.PSS, Digest.SHA256)
                }
                "exports a key that imports into a signer" {
                    val signer = Signer.Ephemeral { rsa {} }
                    shouldNotThrowAny { signer.exportPrivateKey().let { signer.signatureAlgorithm.signerFor(it) } }
                }
            }
        }

    }

    signatureSuites("Cert signing", TestSuites.ALL, SignerTarget.EPHEMERAL) { suite ->
        val reason = suite.certificateSkipReason
        if (reason != null) test("skipped: $reason", testConfig = TestConfig.disable()) {}
        else "signed certificates and CSRs verify" {
            val (signer, _) = signerAndSignature(suite, Random.Default.nextBytes(64)) ?: return@invoke
            checkCertificateSigning(signer)
        }
    }
}

private suspend fun checkCertificateSigning(signer: Signer) {
    val name = Name.fromString("CN=Signum signer")
    val csr = signer.sign(TbsCertificationRequest(
        subjectName = name,
        publicKey = signer.publicKey,
        attributes = listOf(CsrAttribute(KnownOIDs.id_sMIME, Asn1String.UTF8("foo").encodeToTlv())),
    ))
    val parsedCsr = CertificationRequest.fromAsn1(csr.asn1.toDer())
    val csrVerifier = parsedCsr.signatureAlgorithm.verifierFor(parsedCsr.tbsCsr.publicKey)
    csrVerifier.verify(parsedCsr.tbsCsr.asn1.toDer(), parsedCsr.signature) shouldBe SignatureVerifier.Success

    val start = Clock.System.now()
    val cert = signer.sign(TbsCertificate(
        serialNumber = InsecureRandom.nextPositiveBigInteger(10),
        signatureAlgorithm = signer.signatureAlgorithm,
        issuerName = name,
        subjectName = name,
        validFrom = start,
        validUntil = start + 356.days,
        publicKey = signer.publicKey,
        extensions = listOf(CertificateExtension(KnownOIDs.pkcs_12_OID, true, Asn1OctetString(byteArrayOf()))),
    ))
    val parsedCert = Certificate.fromAsn1(cert.asn1.toDer())
    parsedCert.publicKey shouldBe signer.publicKey
    parsedCert.verifier().verify(parsedCert) shouldBe SignatureVerifier.Success
}
