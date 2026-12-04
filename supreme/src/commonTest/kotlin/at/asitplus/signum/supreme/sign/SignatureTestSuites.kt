package at.asitplus.signum.supreme.sign

import at.asitplus.signum.builtInCurves
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.PlatformSigningKeyConfigurationBase
import at.asitplus.signum.dsl.SignerConfiguration
import at.asitplus.signum.dsl.SigningKeyConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.dsl.signer
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.azString
import at.asitplus.signum.supreme.os.SigningProviderI
import at.asitplus.testballoon.matrix.MatrixSuiteScope
import com.ionspin.kotlin.bignum.integer.BigInteger
import de.infix.testBalloon.framework.core.TestConfig
import de.infix.testBalloon.framework.core.disable
import io.kotest.matchers.collections.shouldBeIn
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.random.Random
import at.asitplus.signum.indispensable.sign.RsaAlgorithm.Padding as RSAPadding

/** Where a test obtains its signers; a [SignatureTestSuite] may be unsupported by some of them. */
enum class SignerTarget {
    /** `Signer.Ephemeral` and `signerFor` (in-memory keys). */
    EPHEMERAL,

    /** `JKSProvider` (JVM). */
    JKS,

    /** `AndroidKeyStoreProvider`. */
    ANDROID_KEYSTORE,

    /** `IosKeychainProvider`. */
    IOS_KEYCHAIN,
}

/**
 * One signature configuration under test, carrying everything the shared signer tests need to know about it, so that
 * each behaviour has one test body for all algorithms.
 */
interface SignatureTestSuite {
    /** Whether the test signs pre-hashed input. */
    val isPreHashed: Boolean

    /** Whether the algorithm accepts pre-hashed input at all (pure ML-DSA requires the message). */
    val supportsPreHashing: Boolean

    /** A signature algorithm that must reject this suite's keys, for "wrong key" tests. */
    val mismatchingAlgorithm: SignatureAlgorithm

    /** Why certificates are not signed with this suite in the tests, or `null` if they are. */
    val certificateSkipReason: String? get() = null

    /** Configures a key for a signing provider (JKS, Android Keystore, iOS Keychain). */
    fun configure(it: SigningKeyConfiguration)

    /** Configures a signer for a provider key. */
    fun configure(it: SignerConfiguration)

    /** Configures an ephemeral signer. */
    fun configure(it: EphemeralSignerConfiguration)

    /** Asserts that [algorithm] is the one this suite configures. */
    fun checkAlgorithm(algorithm: SignatureAlgorithm)

    /** Asserts the type (and, where it is fixed, the size) of [signature]. */
    fun checkSignature(signature: Signature)

    /** Parses a signature from its X.509 signature value (the JCA's signature bytes). */
    fun fromRawSignatureValue(bytes: ByteArray): Signature

    /** Returns a copy of [signature] with one bit flipped, which must not verify. */
    fun tamper(signature: Signature): Signature

    /** Why [target] cannot run this suite on this platform, or `null` if it can. */
    fun unsupportedReason(target: SignerTarget): String? = null
}

private fun ByteArray.withLastBitFlipped() = copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }

data class ECDSATestSuite(val curve: ECCurve, val digest: WellKnownDigest, override val isPreHashed: Boolean) :
    SignatureTestSuite {
    override fun toString() = "ECDSA/$curve/$digest${if (isPreHashed) "/pre" else ""}"
    override val supportsPreHashing get() = true
    override val mismatchingAlgorithm: SignatureAlgorithm get() = RsaAlgorithm.withSHA256andPSSPadding
    override val certificateSkipReason get() = if (digest == Digest.SHA1) "SHA-1 certificate signatures are not tested" else null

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

    override fun configure(it: EphemeralSignerConfiguration) {
        it.ec { curve = this@ECDSATestSuite.curve; digest = this@ECDSATestSuite.digest }
    }

    override fun checkAlgorithm(algorithm: SignatureAlgorithm) {
        algorithm.shouldBeInstanceOf<EcdsaAlgorithm>().let {
            it.digest shouldBe digest
            it.requiredCurve shouldBeIn setOf(null, curve)
        }
    }

    override fun checkSignature(signature: Signature) {
        signature.shouldBeInstanceOf<EcdsaSignature>()
    }

    override fun fromRawSignatureValue(bytes: ByteArray): Signature = EcdsaSignature.fromRawSignatureValue(bytes)

    override fun tamper(signature: Signature): Signature = when (val sig = signature.shouldBeInstanceOf<EcdsaSignature>()) {
        is EcdsaSignature.DefiniteLength -> EcdsaSignature.DefiniteLength(sig.scalarByteLength, sig.r xor BigInteger.ONE, sig.s)
        is EcdsaSignature.IndefiniteLength -> EcdsaSignature.fromRS(sig.r xor BigInteger.ONE, sig.s)
    }
}

data class RSATestSuite(
    val padding: RSAPadding,
    val digest: WellKnownDigest,
    val keySize: Int,
    override val isPreHashed: Boolean
) : SignatureTestSuite {
    override fun toString() = "RSA/$digest/$padding/${keySize}bit${if (isPreHashed) "/pre" else ""}"
    override val supportsPreHashing get() = true
    override val mismatchingAlgorithm: SignatureAlgorithm get() = EcdsaAlgorithm.withSHA256
    override val certificateSkipReason
        get() = if (digest == Digest.SHA1 && padding == RSAPadding.PSS) "SHA-1 PSS certificate signatures are not tested" else null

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

    override fun configure(it: EphemeralSignerConfiguration) {
        it.rsa { digest = this@RSATestSuite.digest; padding = this@RSATestSuite.padding; bits = keySize }
    }

    override fun checkAlgorithm(algorithm: SignatureAlgorithm) {
        algorithm.shouldBeInstanceOf<RsaAlgorithm>().parameters shouldBe RsaAlgorithm.Parameters(padding, digest)
    }

    override fun checkSignature(signature: Signature) {
        signature.shouldBeInstanceOf<RsaSignature>()
    }

    override fun fromRawSignatureValue(bytes: ByteArray): Signature = RsaSignature.fromRawSignatureValue(bytes)

    override fun tamper(signature: Signature): Signature =
        RsaSignature(signature.shouldBeInstanceOf<RsaSignature>().rawBytes.withLastBitFlipped())
}

data class MlDsaTestSuite(val parameterSet: MlDsaParameterSet) : SignatureTestSuite {
    override fun toString() = parameterSet.jcaName
    override val isPreHashed get() = false
    override val supportsPreHashing get() = false
    override val mismatchingAlgorithm: SignatureAlgorithm
        get() = MlDsaSignatureAlgorithm[MlDsaParameterSet.entries.first { it != parameterSet }]

    override fun configure(it: SigningKeyConfiguration) {
        require(it is PlatformSigningKeyConfigurationBase<*>) { "ML-DSA keys are configured for signing providers only" }
        it.mlDsa { parameterSet = this@MlDsaTestSuite.parameterSet }
    }

    override fun configure(it: SignerConfiguration) {}

    override fun configure(it: EphemeralSignerConfiguration) {
        it.mlDsa { parameterSet = this@MlDsaTestSuite.parameterSet }
    }

    override fun checkAlgorithm(algorithm: SignatureAlgorithm) {
        algorithm shouldBe MlDsaSignatureAlgorithm[parameterSet]
    }

    override fun checkSignature(signature: Signature) {
        signature.shouldBeInstanceOf<MlDsaSignature>().rawBytes.size shouldBe parameterSet.signatureLength.bytes.toInt()
    }

    override fun fromRawSignatureValue(bytes: ByteArray): Signature = MlDsaSignature(bytes)

    override fun tamper(signature: Signature): Signature =
        MlDsaSignature(signature.shouldBeInstanceOf<MlDsaSignature>().rawBytes.withLastBitFlipped())

    override fun unsupportedReason(target: SignerTarget) = mlDsaUnsupportedReason(parameterSet, target)
}

/**
 * Why [target] cannot use [set] on this platform and device, or `null` if it can. Implemented per target in
 * `MlDsaTestSigner.kt`, the only ML-DSA-specific test code in Supreme.
 */
internal expect fun mlDsaUnsupportedReason(set: MlDsaParameterSet, target: SignerTarget): String?

object TestSuites {
    val ALL get() = ECDSA + RSA + ML_DSA
    val ML_DSA get() = MlDsaParameterSet.entries.asSequence().map(::MlDsaTestSuite)

    /**
     * One suite per algorithm family, matching the defaults of `ec { }` and `rsa { }` (P-256 with SHA-256; RSA-PSS with
     * SHA-512 and 3072 bits), plus every ML-DSA parameter set. For tests where the algorithm details do not matter.
     */
    val REPRESENTATIVE
        get() = sequenceOf(
            ECDSATestSuite(ECCurve.SECP_256_R_1, Digest.SHA256, false),
            RSATestSuite(RSAPadding.PSS, Digest.SHA512, 3072, false),
        ) + ML_DSA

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

/**
 * A data layer over [suites]: [body] builds the tests of each suite that [target] supports. Each suite that [target]
 * does not support gets one disabled test named with the reason, so that reports list it as skipped.
 */
fun MatrixSuiteScope.signatureSuites(
    name: String,
    suites: Sequence<SignatureTestSuite>,
    target: SignerTarget,
    body: MatrixSuiteScope.(SignatureTestSuite) -> Unit,
) {
    val (supported, unsupported) = suites.toList().partition { it.unsupportedReason(target) == null }
    if (supported.isNotEmpty()) data(name, supported, nameFn = { it.toString() }) - body
    if (unsupported.isNotEmpty()) data("$name (unsupported here)", unsupported, nameFn = { it.toString() }) - { suite ->
        test("skipped: ${suite.unsupportedReason(target)}", testConfig = TestConfig.disable()) {}
    }
}

/**
 * A value created by [create] on first use and shared by the tests of one suite, which may run concurrently.
 * Shares expensive setup (such as RSA key generation) between tests that each check one behaviour.
 */
class Shared<T>(private val create: suspend () -> T) {
    private class Holder<T>(val value: T)

    private val mutex = Mutex()
    private var holder: Holder<T>? = null

    suspend fun get(): T = mutex.withLock { (holder ?: Holder(create()).also { holder = it }).value }
}

/**
 * Creates a key for [suite] under a fresh alias, checks its algorithm and signatures, re-loads the signer (configured
 * for [suite], as not every provider stores the signer configuration), checks that it signs verifiably with the same
 * public key, and deletes the key.
 */
suspend fun <S : SignerConfiguration, K : PlatformSigningKeyConfigurationBase<*>> SigningProviderI<*, S, K>.checkKeyRoundTrip(
    suite: SignatureTestSuite,
) {
    val alias = Random.azString(32)
    try {
        val signer = createSigningKey(alias) { suite.configure(this) }
        suite.checkAlgorithm(signer.signatureAlgorithm)
        val data = Random.nextBytes(64)
        val signature = signer.sign(data).signature
        suite.checkSignature(signature)
        signer.makeVerifier().verify(data, signature) shouldBe SignatureVerifier.Success

        val reloaded = getSignerForKey(alias) { suite.configure(this) }
        reloaded.publicKey shouldBe signer.publicKey
        signer.makeVerifier().verify(data, reloaded.sign(data).signature) shouldBe SignatureVerifier.Success
    } finally {
        deleteSigningKey(alias)
    }
}
