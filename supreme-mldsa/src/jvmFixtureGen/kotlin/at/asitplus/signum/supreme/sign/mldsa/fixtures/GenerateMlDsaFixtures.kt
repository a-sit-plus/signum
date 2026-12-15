@file:OptIn(at.asitplus.signum.indispensable.SecretExposure::class)

package at.asitplus.signum.supreme.sign.mldsa.fixtures

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import kotlinx.coroutines.runBlocking
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlin.random.Random
import java.security.Signature as JcaSignature

/*
 * Generates the cross-target ML-DSA fixtures (`MlDsaFixtureData.kt`) that supreme-mldsa's commonTest checks on every
 * target. Run by the `generateMlDsaFixtures` task; the only argument is the output directory.
 *
 * Keys come from fixed seeds and signatures are deterministic (FIPS 204 deterministic variant), so the output only
 * changes when the generator or its inputs do. Bouncy Castle's low-level API produces everything; Supreme (on the JVM)
 * and Bouncy Castle's JCA provider independently check every value before it is written.
 */

/** The message definitions shared with `MlDsaFixtures.kt` (written into the generated file). */
private val shortMessage = "Signum ML-DSA cross-target fixture".encodeToByteArray()
private val alteredMessage = shortMessage + '!'.code.toByte()
private const val LARGE_MESSAGE_SEED = 0x51_6E_75_4D
private const val LARGE_MESSAGE_SIZE = 1 shl 20

/** Must match `MlDsaFixtureMessage.LARGE` in commonTest. */
private fun largeMessage() = Random(LARGE_MESSAGE_SEED).nextBytes(LARGE_MESSAGE_SIZE)

private val bc = BouncyCastleProvider()

private val MlDsaParameterSet.bcParameters
    get() = when (this) {
        MlDsaParameterSet.ML_DSA_65 -> MLDSAParameters.ml_dsa_65
        MlDsaParameterSet.ML_DSA_87 -> MLDSAParameters.ml_dsa_87
    }

private fun MlDsaParameterSet.other() = MlDsaParameterSet.entries.first { it != this }

private fun fixedSeed(label: String, set: MlDsaParameterSet): ByteArray =
    MessageDigest.getInstance("SHA-256").digest("signum ml-dsa fixture $label ${set.jcaName}".encodeToByteArray())

private class GeneratedKey(val set: MlDsaParameterSet, seed: ByteArray) {
    val bcKey = MLDSAPrivateKeyParameters(set.bcParameters, seed)
    val publicKey = MlDsaPublicKey(set, bcKey.publicKey)
    val privateKey = MlDsaPrivateKey.WithPublicKey(
        set, bcKey.seed, bcKey.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY).encoded, publicKey,
    )

    /** FIPS 204 deterministic ML-DSA (no randomness passed to the signer), pure, empty context. */
    fun sign(message: ByteArray): ByteArray = MLDSASigner().run {
        init(true, bcKey)
        update(message, 0, message.size)
        generateSignature()
    }
}

private fun crossCheck(condition: Boolean, message: () -> String) {
    if (!condition) throw IllegalStateException("ML-DSA fixture cross-check failed: ${message()}")
}

private enum class Outcome { VALID, INVALID, REJECTED }

private class SignatureCase(val name: String, val message: String, val signature: ByteArray, val outcome: Outcome)

private fun bcVerify(publicKey: MlDsaPublicKey, message: ByteArray, signature: ByteArray): Boolean {
    val key = KeyFactory.getInstance("ML-DSA", bc).generatePublic(X509EncodedKeySpec(publicKey.asn1.toDer()))
    return JcaSignature.getInstance(publicKey.parameterSet.jcaName, bc).run {
        initVerify(key); update(message); verify(signature)
    }
}

/** Independent base58btc for the did:key cross-check. */
private fun base58btc(bytes: ByteArray): String {
    val alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    var value = BigInteger(1, bytes)
    val out = StringBuilder()
    val radix = BigInteger.valueOf(58)
    while (value.signum() > 0) {
        val (quotient, remainder) = value.divideAndRemainder(radix)
        out.append(alphabet[remainder.toInt()])
        value = quotient
    }
    bytes.takeWhile { it == 0.toByte() }.forEach { _ -> out.append('1') }
    return out.reverse().toString()
}

private fun unsignedVarint(value: Int): ByteArray {
    val out = mutableListOf<Byte>()
    var v = value
    while (v >= 0x80) {
        out.add(((v and 0x7F) or 0x80).toByte()); v = v ushr 7
    }
    out.add(v.toByte())
    return out.toByteArray()
}

private val MlDsaParameterSet.multicodec
    get() = when (this) {
        MlDsaParameterSet.ML_DSA_65 -> 0x1211
        MlDsaParameterSet.ML_DSA_87 -> 0x1212
    }

private fun ByteArray.base64() = Base64.getEncoder().encodeToString(this)

private fun generate(set: MlDsaParameterSet): String = runBlocking {
    val key = GeneratedKey(set, fixedSeed("key", set))
    val otherKey = GeneratedKey(set, fixedSeed("other key", set))
    val otherSetKey = GeneratedKey(set.other(), fixedSeed("key", set.other()))
    val large = largeMessage()
    val messages = mapOf("EMPTY" to byteArrayOf(), "SHORT" to shortMessage, "ALTERED" to alteredMessage, "LARGE" to large)

    // Deterministic signing yields stable output.
    crossCheck(key.sign(shortMessage).contentEquals(key.sign(shortMessage))) { "BC signing is not deterministic" }

    val shortSignature = key.sign(shortMessage)
    val cases = listOf(
        SignatureCase("empty message", "EMPTY", key.sign(byteArrayOf()), Outcome.VALID),
        SignatureCase("short message", "SHORT", shortSignature, Outcome.VALID),
        SignatureCase("1 MiB message", "LARGE", key.sign(large), Outcome.VALID),
        SignatureCase(
            "tampered signature", "SHORT",
            shortSignature.copyOf().also { it[it.size / 2] = (it[it.size / 2].toInt() xor 0x10).toByte() },
            Outcome.INVALID,
        ),
        SignatureCase("signature of another message", "ALTERED", shortSignature, Outcome.INVALID),
        SignatureCase("signature from another key", "SHORT", otherKey.sign(shortMessage), Outcome.INVALID),
        SignatureCase("signature of the other parameter set", "SHORT", otherSetKey.sign(shortMessage), Outcome.REJECTED),
        SignatureCase("truncated signature", "SHORT", shortSignature.copyOf(shortSignature.size - 1), Outcome.REJECTED),
        SignatureCase("over-long signature", "SHORT", shortSignature + 0, Outcome.REJECTED),
    )

    // Cross-checks: Bouncy Castle's JCA and Supreme agree with the expected outcomes.
    val algorithm = MlDsaSignatureAlgorithm[set]
    val verifier = algorithm.verifierFor(key.publicKey)
    cases.forEach { case ->
        val message = messages.getValue(case.message)
        val bcValid = bcVerify(key.publicKey, message, case.signature)
        crossCheck(bcValid == (case.outcome == Outcome.VALID)) { "${set.jcaName} ${case.name}: Bouncy Castle says $bcValid" }
        val supremeValid = try {
            verifier.verify(message, MlDsaSignature(case.signature)) == SignatureVerifier.Success
        } catch (_: InvalidSignature) {
            false
        }
        crossCheck(supremeValid == (case.outcome == Outcome.VALID)) { "${set.jcaName} ${case.name}: Supreme says $supremeValid" }
        crossCheck((case.signature.size == set.signatureLength.bytes.toInt()) == (case.outcome != Outcome.REJECTED)) {
            "${set.jcaName} ${case.name}: length does not match the expected outcome"
        }
    }

    val pkcs8 = key.privateKey.asn1.toDer()
    val spki = key.publicKey.asn1.toDer()
    val spkiWithNull = Signum.Der.encodeToByteArray(
        SubjectPublicKeyInfo.serializer(),
        SubjectPublicKeyInfo(X509AlgorithmIdentifier(set.oid, Asn1Null), Asn1BitString(key.publicKey.rawBytes)),
    )
    val did = key.publicKey.didEncoded

    // Bouncy Castle decodes Signum's encodings to the same key.
    val bcPrivate = KeyFactory.getInstance("ML-DSA", bc).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    val bcPublic = KeyFactory.getInstance("ML-DSA", bc).generatePublic(X509EncodedKeySpec(spki))
    crossCheck(bcPublic.encoded.contentEquals(spki)) { "${set.jcaName}: Bouncy Castle re-encodes the SPKI differently" }
    crossCheck(bcPrivate.encoded.contentEquals(pkcs8)) { "${set.jcaName}: Bouncy Castle re-encodes the PKCS#8 key differently" }
    // Supreme derives the same public key from the PKCS#8 key, and its signatures verify with Bouncy Castle.
    val decoded = PrivateKey.fromAsn1(pkcs8) as MlDsaPrivateKey.WithoutPublicKey
    crossCheck(decoded.withPublicKey().publicKey == key.publicKey) { "${set.jcaName}: Supreme derives another public key" }
    val supremeSignature = (algorithm.signerFor(decoded.withPublicKey()).sign(shortMessage).signature as MlDsaSignature).rawBytes
    crossCheck(bcVerify(key.publicKey, shortMessage, supremeSignature)) { "${set.jcaName}: Bouncy Castle rejects Supreme's signature" }
    crossCheck(PublicKey.fromAsn1(spkiWithNull) == key.publicKey) { "${set.jcaName}: NULL parameters decode differently" }
    // did:key built independently from the multicodec table.
    val expectedDid = "did:key:z" + base58btc(unsignedVarint(set.multicodec) + key.publicKey.rawBytes)
    crossCheck(did == expectedDid) { "${set.jcaName}: did:key differs from the independent encoding" }

    buildString {
        appendLine("    MlDsaKeyFixture(")
        appendLine("        parameterSet = MlDsaParameterSet.${set.name},")
        appendLine("        pkcs8 = \"${pkcs8.base64()}\",")
        appendLine("        spki = \"${spki.base64()}\",")
        appendLine("        spkiWithNullParameters = \"${spkiWithNull.base64()}\",")
        appendLine("        didKey = \"$did\",")
        appendLine("        signatures = listOf(")
        cases.forEach {
            appendLine("            MlDsaSignatureFixture(\"${it.name}\", MlDsaFixtureMessage.${it.message}, \"${it.signature.base64()}\", MlDsaFixtureOutcome.${it.outcome}),")
        }
        appendLine("        ),")
        appendLine("    ),")
    }
}

fun main(args: Array<String>) {
    val outputDir = File(args.single())
    Signum.installSupremeMlDsa()
    val file = outputDir.resolve("at/asitplus/signum/supreme/sign/mldsa/MlDsaFixtureData.kt")
    file.parentFile.mkdirs()
    file.writeText(buildString {
        appendLine("// Generated by :supreme-mldsa:generateMlDsaFixtures (src/jvmFixtureGen). Do not edit.")
        appendLine("package at.asitplus.signum.supreme.sign.mldsa")
        appendLine()
        appendLine("import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet")
        appendLine()
        appendLine("internal val mlDsaFixtureShortMessage: ByteArray = \"${shortMessage.decodeToString()}\".encodeToByteArray()")
        appendLine("internal val mlDsaFixtureAlteredMessage: ByteArray = \"${alteredMessage.decodeToString()}\".encodeToByteArray()")
        appendLine("internal const val MLDSA_FIXTURE_LARGE_MESSAGE_SEED: Int = $LARGE_MESSAGE_SEED")
        appendLine("internal const val MLDSA_FIXTURE_LARGE_MESSAGE_SIZE: Int = $LARGE_MESSAGE_SIZE")
        appendLine()
        appendLine("internal val mlDsaFixtures: List<MlDsaKeyFixture> = listOf(")
        MlDsaParameterSet.entries.forEach { append(generate(it)) }
        appendLine(")")
    })
}
