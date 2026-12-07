package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import kotlin.io.encoding.Base64
import kotlin.random.Random

/*
 * Types of the cross-target ML-DSA fixtures. The data (`mlDsaFixtures` in `MlDsaFixtureData.kt`) is generated on the JVM
 * by the `generateMlDsaFixtures` task (src/jvmFixtureGen) and compiled into every target's tests.
 */

/** The messages the fixture signatures refer to. */
internal enum class MlDsaFixtureMessage(create: () -> ByteArray) {
    EMPTY({ byteArrayOf() }),
    SHORT({ mlDsaFixtureShortMessage }),

    /** [SHORT] with one more byte. */
    ALTERED({ mlDsaFixtureAlteredMessage }),

    /** 1 MiB, generated from a seed rather than stored (the generator uses the same definition). */
    LARGE({ Random(MLDSA_FIXTURE_LARGE_MESSAGE_SEED).nextBytes(MLDSA_FIXTURE_LARGE_MESSAGE_SIZE) });

    val bytes: ByteArray by lazy(create)
}

/** What verifying a fixture signature with the fixture key must yield. */
internal enum class MlDsaFixtureOutcome {
    /** The signature verifies. */
    VALID,

    /** The signature is well-formed but does not verify (`InvalidSignature`). */
    INVALID,

    /** The signature has the wrong length for the parameter set: rejected when parsed, and by verifiers. */
    REJECTED,
}

internal class MlDsaSignatureFixture(
    val name: String,
    val message: MlDsaFixtureMessage,
    signatureBase64: String,
    val outcome: MlDsaFixtureOutcome,
) {
    val signature: ByteArray = Base64.decode(signatureBase64)
}

/** One key of [parameterSet] with its encodings and signatures. */
internal class MlDsaKeyFixture(
    val parameterSet: MlDsaParameterSet,
    pkcs8: String,
    spki: String,
    spkiWithNullParameters: String,
    /** The public key as `did:key`. */
    val didKey: String,
    val signatures: List<MlDsaSignatureFixture>,
) {
    /** PKCS#8 private key in the RFC 9881 `both` form (seed and expanded key), without the public key. */
    val pkcs8: ByteArray = Base64.decode(pkcs8)

    /** SubjectPublicKeyInfo with absent algorithm parameters (RFC 9881). */
    val spki: ByteArray = Base64.decode(spki)

    /** SubjectPublicKeyInfo of the same key with ASN.1 `NULL` algorithm parameters. */
    val spkiWithNullParameters: ByteArray = Base64.decode(spkiWithNullParameters)
}
