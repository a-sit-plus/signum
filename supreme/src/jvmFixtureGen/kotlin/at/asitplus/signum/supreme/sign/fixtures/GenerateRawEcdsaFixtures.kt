package at.asitplus.signum.supreme.sign.fixtures

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.File
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import kotlin.random.Random
import java.security.Signature as JcaSignature

/*
 * Generates the cross-target raw ECDSA fixtures (`RawEcdsaFixtureData.kt`) that Supreme's commonTest checks on every
 * target. Run by the `generateRawEcdsaFixtures` task; the only argument is the output directory.
 *
 * Raw ECDSA ("NONEwithECDSA", or Supreme's digest-less ECDSA) signs its input as the digest, without hashing it.
 * Bouncy Castle's low-level `ECDSASigner` is the ground truth: it signs every input raw, with keys from fixed seeds and
 * deterministic nonces (RFC 6979), so the output only changes when the generator does. Supreme is deliberately not on
 * this compilation's classpath. Before a value is written, two further implementations check it: Bouncy Castle's JCA
 * provider and the JDK's own SunEC provider must both accept the signature as NONEwithECDSA, and both must reject it as
 * a signature over the hashed input.
 */

/** A curve as the generated code names it, with its native digest. */
private class FixtureCurve(val kotlinName: String, val bcName: String, val jcaName: String, val hashName: String, val nativeLength: Int)

private val curves = listOf(
    FixtureCurve("SECP_256_R_1", "P-256", "secp256r1", "SHA256", 32),
    FixtureCurve("SECP_384_R_1", "P-384", "secp384r1", "SHA384", 48),
    FixtureCurve("SECP_521_R_1", "P-521", "secp521r1", "SHA512", 64),
)

/** The raw inputs signed on each curve, named by what they probe ("full length" is the native digest length). */
private fun inputs(curve: FixtureCurve): List<Pair<String, ByteArray>> {
    val random = Random(curve.bcName.hashCode())
    val n = curve.nativeLength
    return listOf(
        "1 byte" to random.nextBytes(1),
        "20 bytes" to random.nextBytes(20),
        "half length" to random.nextBytes(n / 2),
        "full length" to random.nextBytes(n),
        "full length, leading zeros" to (ByteArray(3) + random.nextBytes(n - 3)),
        "full length, all ones" to ByteArray(n) { -1 },
    )
}

private val bc = BouncyCastleProvider()

private fun crossCheck(condition: Boolean, message: () -> String) {
    if (!condition) throw IllegalStateException("Raw ECDSA fixture cross-check failed: ${message()}")
}

private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

private fun derSignature(r: BigInteger, s: BigInteger) = DERSequence(arrayOf(ASN1Integer(r), ASN1Integer(s))).encoded

private fun jcaVerify(provider: String?, algorithm: String, curve: FixtureCurve, q: ECPublicKeyParameters, data: ByteArray, der: ByteArray): Boolean {
    val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec(curve.jcaName)) }
        .getParameterSpec(ECParameterSpec::class.java)
    val point = q.q.normalize()
    val spec = ECPublicKeySpec(ECPoint(point.affineXCoord.toBigInteger(), point.affineYCoord.toBigInteger()), params)
    val key = (if (provider == null) KeyFactory.getInstance("EC", bc) else KeyFactory.getInstance("EC", provider)).generatePublic(spec)
    val verifier = if (provider == null) JcaSignature.getInstance(algorithm, bc) else JcaSignature.getInstance(algorithm, provider)
    return verifier.run { initVerify(key); update(data); verify(der) }
}

private fun generate(curve: FixtureCurve): String {
    val x9 = ECNamedCurveTable.getByName(curve.bcName)
    val domain = ECDomainParameters(x9)
    val seed = MessageDigest.getInstance("SHA-512").digest("signum raw ecdsa fixture ${curve.bcName}".encodeToByteArray())
    val d = BigInteger(1, seed).mod(domain.n.subtract(BigInteger.ONE)).add(BigInteger.ONE)
    val privateKey = ECPrivateKeyParameters(d, domain)
    val publicKey = ECPublicKeyParameters(domain.g.multiply(d).normalize(), domain)

    return buildString {
        appendLine("    RawEcdsaKeyFixture(")
        appendLine("        curve = ECCurve.${curve.kotlinName},")
        appendLine("        publicKey = \"${publicKey.q.getEncoded(false).hex()}\",")
        appendLine("        signatures = listOf(")
        inputs(curve).forEach { (name, input) ->
            val (r, s) = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).run {
                init(true, privateKey)
                generateSignature(input)
            }.let { it[0] to it[1] }
            val again = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).run { init(true, privateKey); generateSignature(input) }
            crossCheck(again[0] == r && again[1] == s) { "${curve.bcName} $name: Bouncy Castle signing is not deterministic" }

            val der = derSignature(r, s)
            crossCheck(ECDSASigner().run { init(false, publicKey); verifySignature(input, r, s) }) {
                "${curve.bcName} $name: Bouncy Castle rejects its own signature"
            }
            listOf(null to "Bouncy Castle JCA", "SunEC" to "SunEC").forEach { (provider, label) ->
                crossCheck(jcaVerify(provider, "NONEwithECDSA", curve, publicKey, input, der)) {
                    "${curve.bcName} $name: $label rejects the raw signature"
                }
                crossCheck(!jcaVerify(provider, "${curve.hashName}withECDSA", curve, publicKey, input, der)) {
                    "${curve.bcName} $name: $label accepts the raw signature over the hashed input"
                }
            }
            appendLine("            RawEcdsaSignatureFixture(\"$name\", input = \"${input.hex()}\", r = \"${r.toString(16)}\", s = \"${s.toString(16)}\"),")
        }
        appendLine("        ),")
        appendLine("    ),")
    }
}

fun main(args: Array<String>) {
    val outputDir = File(args.single())
    val file = outputDir.resolve("at/asitplus/signum/supreme/sign/RawEcdsaFixtureData.kt")
    file.parentFile.mkdirs()
    file.writeText(buildString {
        appendLine("// Generated by :supreme:generateRawEcdsaFixtures (src/jvmFixtureGen). Do not edit.")
        appendLine("package at.asitplus.signum.supreme.sign")
        appendLine()
        appendLine("import at.asitplus.signum.indispensable.ECCurve")
        appendLine()
        appendLine("/** Raw ECDSA signatures by Bouncy Castle, cross-checked by its JCA provider and SunEC, one key per curve. */")
        appendLine("internal val rawEcdsaFixtures: List<RawEcdsaKeyFixture> = listOf(")
        curves.forEach { append(generate(it)) }
        appendLine(")")
    })
}
