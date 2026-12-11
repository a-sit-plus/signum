package at.asitplus.signum.indispensable.josef

import at.asitplus.awesn1.Asn1Integer
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sourceFormat
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.toBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.property.Arb
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.constant
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import kotlinx.serialization.SerializationException
import kotlin.random.Random

/** A signer that produces a fixed signature: enough for signer selection, no key material involved. */
internal class FixedSigner(
    override val signatureAlgorithm: SignatureAlgorithm,
    override val publicKey: PublicKey,
    private val signature: Signature,
) : Signer {
    override val mayRequireUserUnlock get() = false
    override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.Success(signature)
}

internal fun ecKey(curve: PrimeFieldWeierstrassCurve) = EcdsaPrivateKey.WithPublicKey(1.toBigInteger(), curve).publicKey

/** A key with the given curve's built-in coordinates, but on [curve] (which may be an external curve). */
internal fun ecKeyOn(curve: PrimeFieldWeierstrassCurve, coordinatesFrom: PrimeFieldWeierstrassCurve) =
    ecKey(coordinatesFrom).let { EcdsaPublicKey.fromUncompressed(curve, it.xBytes, it.yBytes) }

internal fun rsaKey(bits: Int) = RsaPublicKey(
    Asn1Integer.fromUnsignedByteArray(ByteArray(bits / 8) { -1 }),
    Asn1Integer.fromUnsignedByteArray(byteArrayOf(1, 0, 1)),
)

internal fun ecSigner(algorithm: EcdsaAlgorithm, key: EcdsaPublicKey) =
    FixedSigner(algorithm, key, EcdsaSignature.fromP1363Bytes(ByteArray(2 * key.curve.scalarLength.bytes.toInt()) { 1 }))

internal fun rsaSigner(algorithm: RsaAlgorithm, bits: Int) =
    FixedSigner(algorithm, rsaKey(bits), RsaSignature(ByteArray(bits / 8) { 1 }))

private class BuiltIn(val algorithm: JwsAlgorithm.Signature, val length: Int)

private val builtIns = listOf(
    BuiltIn(JwsAlgorithm.Signature.ES256, 64),
    BuiltIn(JwsAlgorithm.Signature.ES384, 96),
    BuiltIn(JwsAlgorithm.Signature.ES512, 132),
    BuiltIn(JwsAlgorithm.Signature.PS256, 256),
    BuiltIn(JwsAlgorithm.Signature.PS384, 256),
    BuiltIn(JwsAlgorithm.Signature.PS512, 256),
    BuiltIn(JwsAlgorithm.Signature.RS256, 256),
    BuiltIn(JwsAlgorithm.Signature.RS384, 256),
    BuiltIn(JwsAlgorithm.Signature.RS512, 256),
    BuiltIn(JwsAlgorithm.Signature.NON_JWS_SHA1_WITH_RSA, 256),
)

private fun constructed(algorithm: JwsAlgorithm.Signature, bytes: ByteArray): Signature = when (algorithm) {
    is JwsAlgorithm.Signature.EC -> EcdsaSignature.fromP1363Bytes(algorithm.ecCurve, bytes)
    else -> RsaSignature(bytes)
}

/** A DER-encoded ECDSA signature with 32-byte r and s, i.e. 70 bytes: even, but not the P1363 length. */
private val derEs256 = byteArrayOf(0x30, 68, 0x02, 32) + ByteArray(32) { 0x11 } + byteArrayOf(0x02, 32) + ByteArray(32) { 0x22 }

private val p256 get() = ECCurve.SECP_256_R_1
private val p384 get() = ECCurve.SECP_384_R_1

private class SelectionCase(
    val name: String,
    val header: JwsAlgorithm,
    val signer: () -> Signer,
    val selected: Boolean,
)

private val selectionCases = listOf(
    SelectionCase("ES256 selects a curveless SHA-256 signer on P-256", JwsAlgorithm.Signature.ES256,
        { ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256)) }, true),
    SelectionCase("ES256 selects a P-256-bound SHA-256 signer", JwsAlgorithm.Signature.ES256,
        { ecSigner(EcdsaAlgorithm(Digest.SHA256, p256), ecKey(p256)) }, true),
    SelectionCase("ES256 rejects a curveless SHA-256 signer on P-384", JwsAlgorithm.Signature.ES256,
        { ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p384)) }, false),
    SelectionCase("ES384 rejects a curveless SHA-256 signer on P-384", JwsAlgorithm.Signature.ES384,
        { ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p384)) }, false),
    SelectionCase("ES384 selects a curveless SHA-384 signer on P-384", JwsAlgorithm.Signature.ES384,
        { ecSigner(EcdsaAlgorithm(Digest.SHA384), ecKey(p384)) }, true),
    SelectionCase("RS256 rejects a PS256 signer", JwsAlgorithm.Signature.RS256,
        { rsaSigner(RsaAlgorithm.withSHA256andPSSPadding, 2048) }, false),
    SelectionCase("RS512 rejects a key below its minimum size", JwsAlgorithm.Signature.RS512,
        { rsaSigner(RsaAlgorithm.withSHA512andPKCS1Padding, 512) }, false),
    SelectionCase("RS512 selects a key meeting its minimum size", JwsAlgorithm.Signature.RS512,
        { rsaSigner(RsaAlgorithm.withSHA512andPKCS1Padding, 1024) }, true),
    SelectionCase("an unregistered signature algorithm selects no signer",
        JwsAlgorithm.Signature("FOO", EcdsaAlgorithm(Digest.SHA256)),
        { ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256)) }, false),
    SelectionCase("a MAC algorithm selects no signer", JwsAlgorithm.MAC.HS256,
        { ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256)) }, false),
)

private val unmappable = listOf(
    "curveless ECDSA with SHA-1" to EcdsaAlgorithm(Digest.SHA1),
    "ECDSA without digest" to EcdsaAlgorithm(null),
    "ECDSA with SHA-256 on P-384" to EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1),
    "non-default RSA-PSS" to RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA256, saltLength = 0u)),
)

val JwsSignatureProviderTest by matrixSuite {

    "built-in signature values" - {
        data(builtIns, nameFn = { it.algorithm.identifier }) - { case ->
            val bytes = Random.nextBytes(case.length)
            val decoded = JwsRaw.getSignature(case.algorithm, bytes)
            val reference = constructed(case.algorithm, bytes)

            "decode to the scheme's signature type" {
                when (case.algorithm) {
                    is JwsAlgorithm.Signature.EC -> decoded.shouldBeInstanceOf<EcdsaSignature.DefiniteLength>()
                    else -> decoded.shouldBeInstanceOf<RsaSignature>()
                }
            }
            "retain their JwsSignatureValue source" {
                decoded.sourceFormat shouldBe "JwsSignatureValue"
            }
            "re-encode to the received bytes" {
                decoded.joseBytes shouldBe bytes
            }
            "equal a constructed signature, ignoring the source" {
                decoded shouldBe reference
            }
            "compute X.509 fresh and keep their JWS source" {
                decoded.asn1.toRepresentation() shouldBe reference.asn1.toRepresentation()
                decoded.sourceFormat shouldBe "JwsSignatureValue"
            }
            "constructed have no source" {
                constructed(case.algorithm, bytes).sourceFormat shouldBe "<no source>"
            }
            "constructed encode to the same bytes" {
                constructed(case.algorithm, bytes).joseBytes shouldBe bytes
            }
        }
    }

    "ECDSA signature values" - {
        data(builtIns.filter { it.algorithm is JwsAlgorithm.Signature.EC }, nameFn = { it.algorithm.identifier }) - { case ->
            property(
                "of any other length are rejected at decode",
                Arb.byteArray(Arb.int(0..2 * case.length).filter { it != case.length }, Arb.byte()),
                iterations = 200,
            ) test { bytes ->
                shouldThrow<SerializationException> { JwsRaw.getSignature(case.algorithm, bytes) }
            }
        }
        "in DER form are rejected at decode for ES256" {
            shouldThrow<SerializationException> { JwsRaw.getSignature(JwsAlgorithm.Signature.ES256, derEs256) }
        }
        "of indefinite length cannot be encoded" {
            shouldThrow<UnsupportedCryptoException> { EcdsaSignature.fromRS(BigInteger.ONE, BigInteger.TWO).joseBytes }
        }
    }

    "RSA signature values" - {
        data(
            listOf("short" to Random.nextBytes(255), "zero-prefixed" to byteArrayOf(0) + Random.nextBytes(256)),
            nameFn = { it.first },
        ) - { (_, bytes) ->
            val decoded = JwsRaw.getSignature(JwsAlgorithm.Signature.RS256, bytes)
            "decode as given" {
                (decoded as RsaSignature).rawBytes shouldBe bytes
            }
            "re-encode to the received bytes" {
                decoded.joseBytes shouldBe bytes
            }
        }
    }

    "a MAC algorithm has no signature value" {
        shouldThrow<SerializationException> { JwsRaw.getSignature(JwsAlgorithm.MAC.HS256, ByteArray(32)) }
    }

    "unknown identifiers" - {
        "are rejected by the JWS algorithm serializer" {
            shouldThrow<SerializationException> {
                joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"FOO\"")
            }
        }
        "decode as UNKNOWN through the JWA serializer" {
            joseCompliantSerializer.decodeFromString(JwaSerializer, "\"FOO\"")
                .shouldBeInstanceOf<JsonWebAlgorithm.UNKNOWN>().identifier shouldBe "FOO"
        }
        "decode to values equal to each other" {
            joseCompliantSerializer.decodeFromString(JwaSerializer, "\"FOO\"") shouldBe
                    joseCompliantSerializer.decodeFromString(JwaSerializer, "\"FOO\"")
        }
        "decode to values that differ for different identifiers" {
            joseCompliantSerializer.decodeFromString(JwaSerializer, "\"FOO\"") shouldNotBe
                    joseCompliantSerializer.decodeFromString(JwaSerializer, "\"BAR\"")
        }
    }

    "toJwsAlgorithm" - {
        data(
            listOf(
                Digest.SHA256 to JwsAlgorithm.Signature.ES256,
                Digest.SHA384 to JwsAlgorithm.Signature.ES384,
                Digest.SHA512 to JwsAlgorithm.Signature.ES512,
            ),
            nameFn = { "maps curveless ECDSA with ${it.first} to ${it.second.identifier}" },
        ) test { (digest, expected) ->
            EcdsaAlgorithm(digest).toJwsAlgorithm() shouldBeSameInstanceAs expected
        }
        data(builtIns, nameFn = { "maps the algorithm of ${it.algorithm.identifier} to it" }) test { case ->
            case.algorithm.algorithm.toJwsAlgorithm() shouldBeSameInstanceAs case.algorithm
        }
        data(unmappable, nameFn = { "rejects ${it.first}" }) test { (_, algorithm) ->
            shouldThrow<UnsupportedCryptoException> { algorithm.toJwsAlgorithm() }
        }
    }

    "the built-in provider" - {
        data(builtIns, nameFn = { "claims the algorithm of ${it.algorithm.identifier} as ${it.algorithm.identifier}" }) test { case ->
            IndispensableJwsSignatureAlgorithms.encodeToJws(case.algorithm.algorithm) shouldBeSameInstanceAs case.algorithm
        }
        data(unmappable, nameFn = { "declines ${it.first}" }) test { (_, algorithm) ->
            IndispensableJwsSignatureAlgorithms.encodeToJws(algorithm).shouldBeNull()
        }
    }

    "signer selection" - {
        data(selectionCases, nameFn = { it.name }) test { case ->
            val jwsSigner = JwsSigner(listOf(case.signer()))
            val header = SigningHeader(case.header)
            if (case.selected) {
                jwsSigner.signCompact(header, SigningPayload("alice")).header.algorithm shouldBeSameInstanceAs case.header
            } else {
                shouldThrow<IllegalArgumentException> { jwsSigner.signCompact(header, SigningPayload("alice")) }
            }
        }
    }
}
