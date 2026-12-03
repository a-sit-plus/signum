package at.asitplus.signum.supreme.sign

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.builtInCurves
import at.asitplus.awesn1.*
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.pki.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.supreme.InsecureRandom
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeIn
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding as RSAPadding

interface SignatureTestSuite {
    val isPreHashed: Boolean
    fun configure(it: SigningKeyConfiguration)
    fun configure(it: SignerConfiguration)
}

data class ECDSATestSuite(val curve: ECCurve, val digest: WellKnownDigest, override val isPreHashed: Boolean) :
    SignatureTestSuite {
    override fun toString() = "ECDSA/$curve/$digest${if (isPreHashed) "/pre" else ""}"
    override fun configure(it: SigningKeyConfiguration) {
        it.ec {
            this.curve = this@ECDSATestSuite.curve
            this.digests = setOf(this@ECDSATestSuite.digest)
        }
        if (it is PlatformSigningKeyConfigurationBase<*>) {
            it.signer { this@ECDSATestSuite.configure(this@signer) }
        }
    }

    override fun configure(it: SignerConfiguration) {
        it.ec {
            this.digest = this@ECDSATestSuite.digest
        }
    }
}

data class RSATestSuite(
    val padding: RSAPadding,
    val digest: WellKnownDigest,
    val keySize: Int,
    override val isPreHashed: Boolean
) : SignatureTestSuite {
    override fun toString() = "RSA/$digest/$padding/${keySize}bit${if (isPreHashed) "/pre" else ""}"
    override fun configure(it: SigningKeyConfiguration) {
        it.rsa {
            this.digests = setOf(this@RSATestSuite.digest)
            this.paddings = setOf(this@RSATestSuite.padding)
            this.bits = this@RSATestSuite.keySize
        }
        if (it is PlatformSigningKeyConfigurationBase<*>) {
            it.signer { this@RSATestSuite.configure(this@signer) }
        }
    }

    override fun configure(it: SignerConfiguration) {
        it.rsa {
            this.digest = this@RSATestSuite.digest
            this.padding = this@RSATestSuite.padding
        }
    }
}

data class MlDsaTestSuite(val parameterSet: MlDsaParameterSet) : SignatureTestSuite {
    override fun toString() = parameterSet.jcaName
    override val isPreHashed = false
    override fun configure(it: SigningKeyConfiguration) {
        require(it is PlatformSigningKeyConfigurationBase<*>)
        it.mlDsa { parameterSet = this@MlDsaTestSuite.parameterSet }
    }

    override fun configure(it: SignerConfiguration) {}
}

object TestSuites {
    val ALL get() = ECDSA + RSA + ML_DSA
    val ML_DSA get() = MlDsaParameterSet.entries.asSequence().map(::MlDsaTestSuite)
    val ECDSA
        get() = sequence {
            builtInCurves.forEach { curve ->
                WellKnownDigest.entries.forEach { digest ->
                    yield(ECDSATestSuite(curve, digest, false))
                    yield(ECDSATestSuite(curve, digest, true))
                }
            }
        }
    val RSA
        get() = sequence {
            RSAPadding.entries.forEach { padding ->
                WellKnownDigest.entries.forEach { digest ->
                    when {
                        digest == Digest.SHA512 && padding == RSAPadding.PSS
                            -> listOf(2048, 3072, 4096)

                        digest == Digest.SHA384 || digest == Digest.SHA512 || padding == RSAPadding.PSS
                            -> listOf(1024, 2048, 3072, 4096)

                        else
                            -> listOf(512, 1024, 2048, 3072, 4096)
                    }.forEach { keySize ->
                        yield(RSATestSuite(padding, digest, keySize, false))
                        yield(RSATestSuite(padding, digest, keySize, true))
                    }
                }
            }
        }
}

@OptIn(SecretExposure::class)
val EphemeralSignerCommonTests by matrixSuite {
    "Functional" - {
        "RSA" - {
            data(TestSuites.RSA) test { (padding, digest, keySize, preHashed) ->
                val data = Random.Default.nextBytes(64)
                val signer: Signer
                val signature = try {
                    signer = Signer.Ephemeral {
                        rsa {
                            this.digest = digest; this.padding = padding; bits = keySize
                        }
                    }
                    val delimiter = Random.nextInt(1, data.size-1)
                    val data1 = data.copyOfRange(0, delimiter)
                    val data2 = data.copyOfRange(delimiter, data.size)
                    signer.sign(SignatureInput(sequenceOf(data1, byteArrayOf(), data2)).let {
                        if (preHashed) it.convertTo(digest) else it
                    }).signature
                } catch (_: UnsupportedOperationException) {
                    return@test
                }
                signer.signatureAlgorithm.shouldBeInstanceOf<RsaAlgorithm>().let {
                    it.parameters shouldBe RsaAlgorithm.Parameters(padding, digest)
                }

                val secondSig = signer.exportPrivateKey()
                    .let { signer.signatureAlgorithm.signerFor(it) }
                    .sign(data).signature

                val verifier = signer.makeVerifier()
                shouldNotThrowAny { verifier.verify(data, signature) }
                shouldNotThrowAny { verifier.verify(data, secondSig) }
            }
        }
        "ECDSA" - {
            data(TestSuites.ECDSA) test { (crv, digest, preHashed) ->
                val data = Random.Default.nextBytes(64)
                val signer =
                    Signer.Ephemeral { ec { curve = crv; this.digest = digest } }
                signer.signatureAlgorithm.shouldBeInstanceOf<EcdsaAlgorithm>().let {
                    it.digest shouldBe digest
                    it.requiredCurve shouldBeIn setOf(null, crv)
                }
                val delimiter = Random.nextInt(1, data.size-1)
                val data1 = data.copyOfRange(0, delimiter)
                val data2 = data.copyOfRange(delimiter, data.size)
                val signature = signer.sign(SignatureInput(sequenceOf(data1, byteArrayOf(), data2)).let {
                    if (preHashed) it.convertTo(digest) else it
                }).signature


                val secondSig = signer.exportPrivateKey()
                    .let { signer.signatureAlgorithm.signerFor(it) }
                    .sign(data).signature

                val verifier = signer.makeVerifier()
                shouldNotThrowAny { verifier.verify(data, signature) }
                shouldNotThrowAny { verifier.verify(data, secondSig) }
            }
        }
        "ML-DSA" - {
            data(TestSuites.ML_DSA) test { (set) ->
                withMlDsaTestSigner(set) { signer, restoreSigner ->
                    val algorithm = MlDsaSignatureAlgorithm[set]
                    signer.signatureAlgorithm shouldBe algorithm

                    val chunks = sequenceOf(byteArrayOf(1, 2), byteArrayOf(), byteArrayOf(3, 4))
                    val message = byteArrayOf(1, 2, 3, 4)
                    val signature = signer.sign(SignatureInput(chunks)).signature.shouldBeInstanceOf<MlDsaSignature>()
                    signature.rawBytes.size shouldBe set.signatureSize
                    signer.makeVerifier().verify(message, signature) shouldBe SignatureVerifier.Success

                    val reused = restoreSigner()
                    reused.publicKey shouldBe signer.publicKey
                    val reusedSignature = reused.sign(message).signature

                    val publicKey = PublicKey.fromAsn1(signer.publicKey.asn1.toDer())
                    val verifier = algorithm.verifierFor(publicKey)
                    verifier.verify(chunks, reusedSignature) shouldBe SignatureVerifier.Success
                    shouldThrow<InvalidSignature> { verifier.verify(byteArrayOf(1, 2, 3), signature) }
                    val tampered = signature.rawBytes.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
                    shouldThrow<InvalidSignature> { verifier.verify(message, MlDsaSignature(tampered)) }
                    shouldThrow<InvalidSignature> { verifier.verify(message, MlDsaSignature(tampered.copyOf(1))) }
                    val other = MlDsaParameterSet.entries.first { it != set }
                    shouldThrow<UnsupportedCryptoException> { MlDsaSignatureAlgorithm[other].verifierFor(publicKey) }

                    val preHashed = SignatureInput(message).convertTo(Digest.SHA512)
                    shouldThrow<IllegalArgumentException> { signer.sign(preHashed).signature }
                    shouldThrow<IllegalArgumentException> { verifier.verify(preHashed, signature) }
                }
            }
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
            "No digest specified" {
                val signer = Signer.Ephemeral { rsa {} }
                signer.signatureAlgorithm.shouldBeInstanceOf<RsaAlgorithm>()

                shouldNotThrowAny { signer.exportPrivateKey().let { signer.signatureAlgorithm.signerFor(it) } }
            }
        }

    }

    "Cert signing" - {
        "RSA" - {
            data(TestSuites.RSA) test { (padding, digest, keySize, preHashed) ->
                val data = Random.Default.nextBytes(64)
                val signer: Signer

                try {
                    signer = Signer.Ephemeral {
                        rsa {
                            this.digest = digest; this.padding = padding; bits = keySize
                        }
                    }
                    signer.sign(SignatureInput(data).let {
                        if (preHashed) it.convertTo(digest) else it
                    }).signature
                } catch (_: UnsupportedOperationException) {
                    return@test
                }

                if (digest == Digest.SHA1 && padding == RSAPadding.PSS) return@test
                checkCertificateSigning(signer)
            }
        }

        "ECDSA" - {
            data(TestSuites.ECDSA.filter { it.digest != Digest.SHA1 }) test { (crv, digest, _) ->
                val signer =
                    Signer.Ephemeral { ec { curve = crv; this.digest = digest } }
                signer.signatureAlgorithm.shouldBeInstanceOf<EcdsaAlgorithm>().let {
                    it.digest shouldBe digest
                    it.requiredCurve shouldBeIn setOf(null, crv)
                }
                checkCertificateSigning(signer)
            }
        }
        "ML-DSA" - {
            data(TestSuites.ML_DSA) test { (set) ->
                withMlDsaTestSigner(set) { signer, _ -> checkCertificateSigning(signer) }
            }
        }
    }
}


internal expect suspend fun withMlDsaTestSigner(
    set: MlDsaParameterSet,
    block: suspend (Signer, suspend () -> Signer) -> Unit,
)

@OptIn(SecretExposure::class)
internal suspend fun withEphemeralMlDsaTestSigner(
    set: MlDsaParameterSet,
    block: suspend (Signer, suspend () -> Signer) -> Unit,
) {
    val signer = Signer.Ephemeral { mlDsa { parameterSet = set } }
    block(signer) {
        val privateKey = signer.exportPrivateKey()
        val other = MlDsaParameterSet.entries.first { it != set }
        shouldThrow<UnsupportedCryptoException> { MlDsaSignatureAlgorithm[other].signerFor(privateKey) }
        signer.signatureAlgorithm.signerFor(privateKey)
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
