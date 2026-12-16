@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.sign.SupremeKotlinVerifierProvider
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.CborLabel

@Serializable
internal data class SignatureHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm? = null,
) : CoseHeader

/** Decodes the identifiers of [values] to them and parses nothing itself. */
internal class ListingProvider(private val values: List<CoseAlgorithm.Signature>) : CoseSignatureAlgorithmProvider {
    constructor(vararg values: CoseAlgorithm.Signature) : this(values.toList())

    override fun decodeFromCose(value: Int): CoseAlgorithm.Signature? = values.firstOrNull { it.coseValue == value }
    override fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue): Signature? = null
}

/**
 * Decodes the identifiers of [listed] to them and claims what [claim] returns; parses nothing itself. The vararg form
 * decodes values and claims each value's algorithm, like a provider whose signers should emit them.
 */
internal class ClaimingProvider(
    private val listed: List<CoseAlgorithm.Signature>,
    private val claim: (SignatureAlgorithm) -> CoseAlgorithm.Signature?,
) : CoseSignatureAlgorithmProvider {
    constructor(vararg values: CoseAlgorithm.Signature) :
            this(values.toList(), { a -> values.firstOrNull { it.algorithm == a } })

    override fun decodeFromCose(value: Int): CoseAlgorithm.Signature? = listed.firstOrNull { it.coseValue == value }
    override fun encodeToCose(value: SignatureAlgorithm): CoseAlgorithm.Signature? = claim(value)
    override fun parseCoseSignature(signatureAlgorithm: SignatureAlgorithm, signature: CoseSignatureValue): Signature? = null
}

/** A signer that reports [algorithm] (and optionally [key]) but signs with [delegate]. */
internal class RebadgedSigner(
    private val delegate: Signer,
    private val algorithm: SignatureAlgorithm = delegate.signatureAlgorithm,
    private val key: at.asitplus.signum.indispensable.PublicKey = delegate.publicKey,
) : Signer by delegate {
    var calls = 0
    override val signatureAlgorithm get() = algorithm
    override val publicKey get() = key
    override suspend fun sign(data: SignatureInput): SignatureResult<*> { calls++; return delegate.sign(data) }
}

internal fun decodeAlgorithm(identifier: Int): CoseAlgorithm =
    coseCompliantSerializer.decodeFromByteArray(
        CoseAlgorithmSerializer, coseCompliantSerializer.encodeToByteArray(Int.serializer(), identifier)
    )

internal fun roundTrip(algorithm: CoseAlgorithm): CoseAlgorithm =
    coseCompliantSerializer.decodeFromByteArray(
        CoseAlgorithmSerializer, coseCompliantSerializer.encodeToByteArray(CoseAlgorithmSerializer, algorithm)
    )

/** Signs with [signers] for [algorithm]; `true` if a signer was selected, `false` if selection rejected all. */
private suspend fun selects(algorithm: CoseAlgorithm, vararg signers: Signer): Boolean = try {
    val _ = CoseSigner(signers.toList()).sign1(SignatureHeader(algorithm), byteArrayOf(1, 2, 3))
    true
} catch (_: IllegalArgumentException) {
    false
}

private class SelectionCase(
    val name: String,
    val algorithm: CoseAlgorithm.Signature,
    val expected: Boolean,
    val signer: suspend () -> Signer,
)

/** An ephemeral EC signer on [curve] with SHA-256; curveless unless [boundTo] is given. */
private suspend fun ecSigner(curve: ECCurve, boundTo: ECCurve? = null) = RebadgedSigner(
    Signer.Ephemeral { ec { this.curve = curve; digest = Digest.SHA256 } },
    EcdsaAlgorithm(Digest.SHA256, boundTo),
)

private val selectionCases = listOf(
    SelectionCase("ES256 accepts a curveless P-256 signer", CoseAlgorithm.Signature.ES256, true) {
        ecSigner(ECCurve.SECP_256_R_1)
    },
    SelectionCase("ES256 accepts a curveless signer on P-384", CoseAlgorithm.Signature.ES256, true) {
        ecSigner(ECCurve.SECP_384_R_1)
    },
    SelectionCase("ES256 accepts a P-256-bound signer", CoseAlgorithm.Signature.ES256, true) {
        ecSigner(ECCurve.SECP_256_R_1, ECCurve.SECP_256_R_1)
    },
    SelectionCase("ES256 accepts a P-384-bound SHA-256 signer", CoseAlgorithm.Signature.ES256, true) {
        ecSigner(ECCurve.SECP_384_R_1, ECCurve.SECP_384_R_1)
    },
    SelectionCase("ESP256 accepts a curveless P-256 signer", CoseAlgorithm.Signature.ESP256, true) {
        ecSigner(ECCurve.SECP_256_R_1)
    },
    SelectionCase("ESP256 accepts a P-256-bound signer", CoseAlgorithm.Signature.ESP256, true) {
        ecSigner(ECCurve.SECP_256_R_1, ECCurve.SECP_256_R_1)
    },
    SelectionCase("ESP256 rejects a curveless signer on P-384", CoseAlgorithm.Signature.ESP256, false) {
        ecSigner(ECCurve.SECP_384_R_1)
    },
    SelectionCase("ES256 rejects a signer bound to a curve other than its key's", CoseAlgorithm.Signature.ES256, false) {
        ecSigner(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1)
    },
    SelectionCase("ES384 rejects a SHA-256 signer", CoseAlgorithm.Signature.ES384, false) {
        ecSigner(ECCurve.SECP_384_R_1)
    },
    SelectionCase("RS256 accepts a 2048-bit PKCS#1 signer", CoseAlgorithm.Signature.RS256, true) {
        Signer.Ephemeral { rsa { bits = 2048; digest = Digest.SHA256; padding = RsaAlgorithm.Padding.PKCS1 } }
    },
    SelectionCase("PS256 rejects a PKCS#1 signer", CoseAlgorithm.Signature.PS256, false) {
        Signer.Ephemeral { rsa { bits = 2048; digest = Digest.SHA256; padding = RsaAlgorithm.Padding.PKCS1 } }
    },
    SelectionCase("PS512 rejects a key below the minimum size", CoseAlgorithm.Signature.PS512, false) {
        RebadgedSigner(
            Signer.Ephemeral { rsa { bits = 1024; digest = Digest.SHA256; padding = RsaAlgorithm.Padding.PSS } },
            RsaAlgorithm.withSHA512andPSSPadding,
        )
    },
    SelectionCase("ES256 rejects an RSA signer", CoseAlgorithm.Signature.ES256, false) {
        Signer.Ephemeral { rsa { bits = 2048 } }
    },
)

/**
 * Signature algorithms that no COSE algorithm is cryptographically equal to, from josef's `JwsSignatureProviderTest`.
 * Josef's "ECDSA with SHA-256 on P-384" is missing on purpose: COSE's generic ES256 admits any curve.
 */
private val unmappableSignerAlgorithms = listOf<Pair<String, SignatureAlgorithm>>(
    "curveless ECDSA with SHA-1" to EcdsaAlgorithm(Digest.SHA1),
    "P-256-bound ECDSA with SHA-1" to EcdsaAlgorithm(Digest.SHA1, ECCurve.SECP_256_R_1),
    "ECDSA without digest" to EcdsaAlgorithm(null),
    "non-default RSA-PSS" to RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA256, saltLength = 0u)),
)

/** Signs until the DER form of the signature has an even length, as a P1363 form would. */
private suspend fun evenLengthDer(signer: Signer, data: ByteArray): ByteArray {
    while (true) {
        val der = (signer.sign(data).signature as EcdsaSignature).asn1.toRepresentation().rawBytes
        if (der.size % 2 == 0) return der
    }
}

private enum class VerifierKind(val description: String) {
    DEFAULT("the default verifier"),
    KOTLIN("the Kotlin verifier"),
}

/** The default verifier and the Kotlin verifier for [algorithm] and [signer]'s key. */
private suspend fun allVerifiers(algorithm: EcdsaAlgorithm, signer: Signer): Map<VerifierKind, SignatureVerifier> {
    lateinit var config: VerifierConfiguration
    val default = algorithm.verifierFor(signer.publicKey) { config = this }
    val kotlin = SupremeKotlinVerifierProvider.verifierFor(algorithm, signer.publicKey, config)!!
    return mapOf(VerifierKind.DEFAULT to default, VerifierKind.KOTLIN to kotlin)
}

private val curvelessCases = listOf(
    Triple(CoseAlgorithm.Signature.ES256, ECCurve.SECP_256_R_1, Digest.SHA256),
    Triple(CoseAlgorithm.Signature.ES384, ECCurve.SECP_384_R_1, Digest.SHA384),
    Triple(CoseAlgorithm.Signature.ES512, ECCurve.SECP_521_R_1, Digest.SHA512),
)

/** Created once on first use, so that tests sharing an expensive key do not generate it in the suite body. */
private class Shared<T>(private val create: suspend () -> T) {
    private class Holder<T>(val value: T)

    private val mutex = Mutex()
    private var holder: Holder<T>? = null

    suspend fun get(): T = mutex.withLock { (holder ?: Holder(create()).also { holder = it }).value }
}

val CoseSignatureProviderJvmTest by matrixSuite {
    Signum.installSupreme()

    "signer selection" - {
        data(selectionCases, nameFn = { it.name }) test { case ->
            selects(case.algorithm, case.signer()) shouldBe case.expected
        }

        "ESP256 selects the P-256 signer among a P-256 and a P-384 signer" {
            val p256 = ecSigner(ECCurve.SECP_256_R_1)
            val p384 = ecSigner(ECCurve.SECP_384_R_1)
            selects(CoseAlgorithm.Signature.ESP256, p384, p256) shouldBe true
            p256.calls shouldBe 1
            p384.calls shouldBe 0
        }

        "ES256 is ambiguous between a P-256 and a P-384 signer" {
            selects(CoseAlgorithm.Signature.ES256, ecSigner(ECCurve.SECP_384_R_1), ecSigner(ECCurve.SECP_256_R_1)) shouldBe false
        }

        "an unregistered signature algorithm is rejected before signing" {
            val signer = RebadgedSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } })
            val unregistered = CoseAlgorithm.Signature(-65000, EcdsaAlgorithm.withSHA256)
            selects(unregistered, signer) shouldBe false
            signer.calls shouldBe 0
        }

    }

    // As JwsSigner does, CoseSigner checks the algorithm of every signer at construction, not when a header selects it.
    "a signer whose algorithm has no COSE identifier" - {
        data(unmappableSignerAlgorithms, nameFn = { it.first }) - { (_, algorithm) ->
            "has no COSE algorithm" {
                shouldThrow<UnsupportedCryptoException> { algorithm.toCoseAlgorithm() }
            }
            "is rejected at construction among mappable signers" {
                val real = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
                shouldThrow<UnsupportedCryptoException> { CoseSigner(listOf(real, RebadgedSigner(real, algorithm))) }
            }
            "is rejected at construction on its own" {
                val real = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } }
                shouldThrow<UnsupportedCryptoException> { CoseSigner(RebadgedSigner(real, algorithm)) }
            }
        }
    }

    "a CoseSigner without signers is rejected at construction" {
        shouldThrow<IllegalArgumentException> { CoseSigner(emptyList()) }
    }

    "curveless COSE ECDSA signatures not of the key's curve are rejected by every verifier" - {
        data(curvelessCases, nameFn = { it.first.toString() }) - { (algorithm, curve, digest) ->
            val data = byteArrayOf(1, 2, 3)
            val fixture = Shared {
                val signer = Signer.Ephemeral { ec { this.curve = curve; this.digest = digest } }
                signer to allVerifiers(algorithm.algorithm as EcdsaAlgorithm, signer)
            }

            data(VerifierKind.entries, nameFn = { it.description }) - { kind ->
                "the exact P1363 signature verifies" {
                    val (signer, verifiers) = fixture.get()
                    val decoded = COSE.getSignature(algorithm, signer.sign(data).signature.coseBytes)
                    verifiers.getValue(kind).verify(data, decoded) shouldBe SignatureVerifier.Success
                }
                "an even-length DER signature decodes but does not verify" {
                    val (signer, verifiers) = fixture.get()
                    val decoded = COSE.getSignature(algorithm, evenLengthDer(signer, data))
                    shouldThrow<InvalidSignature> { verifiers.getValue(kind).verify(data, decoded) }
                }
                "a zero-padded P1363 signature decodes but does not verify" {
                    val (signer, verifiers) = fixture.get()
                    val signature = signer.sign(data).signature as EcdsaSignature
                    val padded =
                        EcdsaSignature.DefiniteLength(curve.scalarLength.bytes + 1u, signature.r, signature.s).p1363Bytes
                    val decoded = COSE.getSignature(algorithm, padded)
                    shouldThrow<InvalidSignature> { verifiers.getValue(kind).verify(data, decoded) }
                }
            }
        }
    }

    "RSA signatures not of the modulus length are rejected" - {
        val data = byteArrayOf(1, 2, 3)
        val fixture = Shared {
            val signer = Signer.Ephemeral { rsa { bits = 2048; digest = Digest.SHA256; padding = RsaAlgorithm.Padding.PKCS1 } }
            signer.makeVerifier() to signer.sign(data).signature.coseBytes
        }
        data(
            listOf<Pair<String, (ByteArray) -> ByteArray>>(
                "zero-prefixed" to { byteArrayOf(0) + it },
                "short" to { it.copyOfRange(1, it.size) },
            ),
            nameFn = { it.first },
        ) test { (_, malform) ->
            val (verifier, bytes) = fixture.get()
            val malformed = malform(bytes)
            val decoded = COSE.getSignature(CoseAlgorithm.Signature.RS256, malformed)
            (decoded as RsaSignature).rawBytes shouldBe malformed
            shouldThrow<InvalidSignature> { verifier.verify(data, decoded) }
        }
    }
}

/** Scenarios that register providers globally; each runs with fresh library globals. */
val CoseSignatureProviderIsolationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    fun scenario(name: String, vararg arguments: String) =
        isolatedScenario(CoseSignatureProviderScenarios::class.java, name, *arguments)

    "an ES256 shadow of -7" - {
        "wins in decoding" { scenario("shadowEs256WinsDecoding") }
        "wins in toCoseAlgorithm" { scenario("shadowEs256WinsMapping") }
        "survives an encoding round trip" { scenario("shadowEs256RoundTrips") }
        "leaves the built-in constant registered" { scenario("shadowEs256KeepsConstantRegistered") }
        "leaves the built-in constant usable for signing, decoding to the shadow" {
            scenario("shadowEs256ConstantStillSigns")
        }
        "is kept in the header when signing with it" { scenario("shadowEs256SignsWithShadow") }
    }
    "an ES256 shadow of -7 registered before the first COSE lookup is shadowed by the built-ins" - {
        "in decoding" { scenario("shadowBeforeFirstTouchDecoding") }
        "in toCoseAlgorithm" { scenario("shadowBeforeFirstTouchMapping") }
        "but stays registered" { scenario("shadowBeforeFirstTouchRegistered") }
    }
    "an RS256 shadow of -257" - {
        "is returned by toCoseAlgorithm" { scenario("shadowRs256Mapping") }
        "wins in decoding" { scenario("shadowRs256Decoding") }
        "is accepted by toCoseKey" { scenario("shadowRs256CoseKey") }
        "survives a COSE key round trip" { scenario("shadowRs256CoseKeyRoundTrip") }
        "leaves toCoseKey rejecting an ECDSA algorithm for an RSA key" { scenario("shadowRs256CoseKeyRejectsEs256") }
    }
    "signature values claiming identifiers of families that are not provider-based" - {
        listOf("-16", "5").asData(nameFn = { "identifier $it" }) - { identifier ->
            "decode to their own family" { scenario("reservedDecodesToFamily", identifier) }
            "are not registered signature algorithms" { scenario("reservedNotRegistered", identifier) }
            "are unreachable by toCoseAlgorithm" { scenario("reservedUnmapped", identifier) }
            "are unreachable by toCoseAlgorithm even when claimed" { scenario("reservedClaimUnmapped", identifier) }
        }
    }
    "a provider reusing built-in algorithms under other identifiers" - {
        listOf("beforeFirstTouch", "afterInstall").asData(nameFn = { "registered $it" }) - { order ->
            "keeps the mapping of the built-in algorithms" { scenario("reuseKeepsMapping", order) }
            "decodes its own identifiers" { scenario("reuseDecodesOwnIdentifiers", order) }
        }
    }
    "encoding resolves the newest provider claiming an algorithm, as decoding does" - {
        "a provider claiming curveless ECDSA with SHA-256 under its own identifier" - {
            "takes over curveless ECDSA with SHA-256" { scenario("claimedCurvelessTakesOver") }
            "leaves P-256-bound ECDSA, which it does not claim, on ESP256" { scenario("claimedCurvelessLeavesBound") }
            "emits an identifier that decodes to its value" { scenario("claimedCurvelessRoundTrips") }
            "is overridden by the built-ins when registered before the first COSE lookup" {
                scenario("claimedCurvelessBeforeFirstTouch")
            }
        }
        "of two providers claiming an algorithm, the newer one wins" { scenario("newestClaimWins") }
        "a provider failing to claim lets an older one claim" { scenario("failingClaimFallsThrough") }
        "an algorithm that is only decoded has no COSE algorithm" { scenario("decodedOnlyIsNotEmitted") }
        "a claim of an identifier that no provider decodes is rejected" { scenario("undecodedClaimRejected") }
        "a claim whose identifier decodes to another algorithm fails rather than falling through" {
            scenario("incompatibleClaimRejected")
        }
    }
    "an ESP256 shadow of -9 on another curve" - {
        "wins in decoding" { scenario("espShadowDecoding") }
        "makes a P-256-bound algorithm unmappable" { scenario("espShadowRejectsBoundAlgorithm") }
        "leaves curveless SHA-256 on ES256" { scenario("espShadowKeepsCurvelessMapping") }
    }
    "an ES256 shadow bound to an external P-256 shadow curve" - {
        "is returned for a curveless SHA-256 signer" { scenario("externalShadowMapping") }
        "selects a signer whose key is on the shadow curve" { scenario("externalShadowSelectsSigner") }
        "is kept in the header when signing with it" { scenario("externalShadowSignsWithShadow") }
    }
    // A fully-specified identifier: the provider claims the curve-bound algorithm, and no provider claims it curveless.
    "a provider claiming only P-256-bound ECDSA with SHA-1 under its own identifier" - {
        "lets a CoseSigner accept a signer of that algorithm" { scenario("boundOnlyClaimAcceptsSigner") }
        "selects that signer for its identifier" { scenario("boundOnlyClaimSelectsSigner") }
    }
}

internal object CoseSignatureProviderScenarios {
    private val p256Signer get() = runBlocking { Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA256 } } }

    private fun register(vararg values: CoseAlgorithm.Signature): List<CoseAlgorithm.Signature> {
        Signum.installCosef()
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(ListingProvider(*values))
        return values.toList()
    }

    private fun es256Shadow(): CoseAlgorithm.Signature {
        Signum.installSupreme()
        return register(CoseAlgorithm.Signature(-7, EcdsaAlgorithm(Digest.SHA256))).single()
    }

    @JvmStatic fun shadowEs256WinsDecoding() {
        val shadow = es256Shadow()
        decodeAlgorithm(-7) shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowEs256WinsMapping() {
        val shadow = es256Shadow()
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowEs256RoundTrips() {
        val shadow = es256Shadow()
        roundTrip(shadow) shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowEs256KeepsConstantRegistered() {
        val _ = es256Shadow()
        isRegisteredCoseSignatureAlgorithm(CoseAlgorithm.Signature.ES256) shouldBe true
    }

    @JvmStatic fun shadowEs256ConstantStillSigns(): Unit = runBlocking {
        val shadow = es256Shadow()
        val signer = p256Signer
        val signed = CoseSigner(signer).sign1(SignatureHeader(CoseAlgorithm.Signature.ES256), byteArrayOf(1))
        val received = CoseSign1<SignatureHeader, ByteArray>(signed.encodeToByteArray())
        received.header.algorithm shouldBeSameInstanceAs shadow
        signer.makeVerifier().verify(received.signatureInput(), received.signature) shouldBe SignatureVerifier.Success
    }

    @JvmStatic fun shadowEs256SignsWithShadow(): Unit = runBlocking {
        val shadow = es256Shadow()
        CoseSigner(p256Signer).sign1(SignatureHeader(shadow), byteArrayOf(1)).header.algorithm shouldBeSameInstanceAs shadow
    }

    private fun shadowBeforeFirstTouch(): CoseAlgorithm.Signature {
        val shadow = CoseAlgorithm.Signature(-7, EcdsaAlgorithm(Digest.SHA256))
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(ListingProvider(shadow))
        return shadow
    }

    // documented outcome: the lazily installed built-ins are registered later, so they take precedence
    @JvmStatic fun shadowBeforeFirstTouchDecoding() {
        val _ = shadowBeforeFirstTouch()
        decodeAlgorithm(-7) shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
    }

    @JvmStatic fun shadowBeforeFirstTouchMapping() {
        val _ = shadowBeforeFirstTouch()
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
    }

    @JvmStatic fun shadowBeforeFirstTouchRegistered() {
        val shadow = shadowBeforeFirstTouch()
        isRegisteredCoseSignatureAlgorithm(shadow) shouldBe true
    }

    private fun rs256Shadow(): CoseAlgorithm.Signature {
        Signum.installSupreme()
        return register(CoseAlgorithm.Signature(-257, RsaAlgorithm(RsaAlgorithm.Parameters.Pkcs1Padded(Digest.SHA256))))
            .single()
    }

    private val rsaKey get() = runBlocking { Signer.Ephemeral { rsa { bits = 2048 } }.publicKey }

    @JvmStatic fun shadowRs256Mapping() {
        val shadow = rs256Shadow()
        RsaAlgorithm.withSHA256andPKCS1Padding.toCoseAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowRs256Decoding() {
        val shadow = rs256Shadow()
        decodeAlgorithm(-257) shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowRs256CoseKey() {
        val shadow = rs256Shadow()
        rsaKey.toCoseKey(shadow).algorithm shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowRs256CoseKeyRoundTrip() {
        val shadow = rs256Shadow()
        val decoded = coseCompliantSerializer.decodeFromByteArray(
            CoseKeySerializer, coseCompliantSerializer.encodeToByteArray(CoseKeySerializer, rsaKey.toCoseKey(shadow))
        )
        decoded.algorithm shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowRs256CoseKeyRejectsEs256() {
        val _ = rs256Shadow()
        val key = rsaKey
        shouldThrow<IllegalArgumentException> { key.toCoseKey(CoseAlgorithm.Signature.ES256) }
    }

    /** Registers signature values claiming the hash identifier -16 and the MAC identifier 5; returns the one for [identifier]. */
    private fun reservedClaim(identifier: String): CoseAlgorithm.Signature {
        val claims = register(
            CoseAlgorithm.Signature(-16, EcdsaAlgorithm(Digest.SHA1)),
            CoseAlgorithm.Signature(5, RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA1))),
        )
        return claims.single { it.coseValue == identifier.toInt() }
    }

    @JvmStatic fun reservedDecodesToFamily(identifier: String) {
        val claim = reservedClaim(identifier)
        val expected: CoseAlgorithm = when (claim.coseValue) {
            -16 -> CoseAlgorithm.Hash.SHA256
            else -> CoseAlgorithm.MAC.HS256
        }
        decodeAlgorithm(claim.coseValue) shouldBeSameInstanceAs expected
    }

    @JvmStatic fun reservedNotRegistered(identifier: String) {
        val claim = reservedClaim(identifier)
        isRegisteredCoseSignatureAlgorithm(claim) shouldBe false
    }

    @JvmStatic fun reservedUnmapped(identifier: String) {
        val claim = reservedClaim(identifier)
        shouldThrow<UnsupportedCryptoException> { claim.algorithm.toCoseAlgorithm() }
    }

    @JvmStatic fun reservedClaimUnmapped(identifier: String) {
        val claims = claim(
            CoseAlgorithm.Signature(-16, EcdsaAlgorithm(Digest.SHA1)),
            CoseAlgorithm.Signature(5, RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA1))),
        )
        val claimed = claims.single { it.coseValue == identifier.toInt() }
        shouldThrow<UnsupportedCryptoException> { claimed.algorithm.toCoseAlgorithm() }
    }

    private fun claim(vararg values: CoseAlgorithm.Signature): List<CoseAlgorithm.Signature> {
        Signum.installCosef()
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(ClaimingProvider(*values))
        return values.toList()
    }

    private fun claimDirectly(claim: (SignatureAlgorithm) -> CoseAlgorithm.Signature?) {
        Signum.installCosef()
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(ClaimingProvider(emptyList(), claim))
    }

    /** ECDSA with SHA-1 and no required curve: no built-in identifier. */
    private val ecdsaSha1 get() = EcdsaAlgorithm(Digest.SHA1)

    /** P-256-bound ECDSA with SHA-1: no built-in identifier, neither curve-bound nor curveless. */
    private val boundEcdsaSha1 get() = EcdsaAlgorithm(Digest.SHA1, ECCurve.SECP_256_R_1)

    private fun claimBoundOnly(): CoseAlgorithm.Signature {
        Signum.installSupreme()
        return claim(CoseAlgorithm.Signature(-65013, boundEcdsaSha1)).single()
    }

    private val boundSha1Signer
        get() = runBlocking {
            RebadgedSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1; digest = Digest.SHA1 } }, boundEcdsaSha1)
        }

    @JvmStatic fun boundOnlyClaimAcceptsSigner() {
        val _ = claimBoundOnly()
        shouldNotThrowAny { CoseSigner(boundSha1Signer) }
    }

    @JvmStatic fun boundOnlyClaimSelectsSigner(): Unit = runBlocking {
        val claimed = claimBoundOnly()
        CoseSigner(boundSha1Signer).sign1(SignatureHeader(claimed), byteArrayOf(1)).header.algorithm shouldBeSameInstanceAs claimed
    }

    private fun curvelessClaim() = CoseAlgorithm.Signature(-65010, EcdsaAlgorithm.withSHA256)

    @JvmStatic fun claimedCurvelessTakesOver() {
        val claimed = claim(curvelessClaim()).single()
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs claimed
    }

    @JvmStatic fun claimedCurvelessLeavesBound() {
        val _ = claim(curvelessClaim())
        EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1).toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ESP256
    }

    @JvmStatic fun claimedCurvelessRoundTrips() {
        val claimed = claim(curvelessClaim()).single()
        roundTrip(EcdsaAlgorithm.withSHA256.toCoseAlgorithm()) shouldBeSameInstanceAs claimed
    }

    // documented outcome: the lazily installed built-ins are registered later, so they take precedence
    @JvmStatic fun claimedCurvelessBeforeFirstTouch() {
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(ClaimingProvider(curvelessClaim()))
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
    }

    @JvmStatic fun newestClaimWins() {
        val _ = claim(CoseAlgorithm.Signature(-65011, ecdsaSha1))
        val newer = claim(CoseAlgorithm.Signature(-65012, ecdsaSha1)).single()
        ecdsaSha1.toCoseAlgorithm() shouldBeSameInstanceAs newer
    }

    @JvmStatic fun failingClaimFallsThrough() {
        val older = claim(CoseAlgorithm.Signature(-65011, ecdsaSha1)).single()
        claimDirectly { throw IllegalStateException("unavailable") }
        ecdsaSha1.toCoseAlgorithm() shouldBeSameInstanceAs older
    }

    @JvmStatic fun decodedOnlyIsNotEmitted() {
        val _ = register(CoseAlgorithm.Signature(-65011, ecdsaSha1))
        shouldThrow<UnsupportedCryptoException> { ecdsaSha1.toCoseAlgorithm() }
    }

    @JvmStatic fun undecodedClaimRejected() {
        val undecoded = CoseAlgorithm.Signature(-65011, ecdsaSha1)
        claimDirectly { a -> undecoded.takeIf { a == ecdsaSha1 } }
        shouldThrow<UnsupportedCryptoException> { ecdsaSha1.toCoseAlgorithm() }
    }

    @JvmStatic fun incompatibleClaimRejected() {
        val _ = claim(CoseAlgorithm.Signature(-65011, ecdsaSha1))
        claimDirectly { a -> CoseAlgorithm.Signature.RS256.takeIf { a == ecdsaSha1 } }
        shouldThrow<UnsupportedCryptoException> { ecdsaSha1.toCoseAlgorithm() }
    }

    private fun registerReuse(order: String) {
        when (order) {
            "beforeFirstTouch" -> {}
            "afterInstall" -> Signum.installCosef()
            else -> error("unknown order $order")
        }
        ServiceLoader.register<CoseSignatureAlgorithmProvider>(
            ListingProvider(
                CoseAlgorithm.Signature(-65001, EcdsaAlgorithm.withSHA256),
                CoseAlgorithm.Signature(-65002, RsaAlgorithm.withSHA256andPKCS1Padding),
                CoseAlgorithm.Signature(-65003, EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1)),
            )
        )
    }

    @JvmStatic fun reuseKeepsMapping(order: String) {
        registerReuse(order)
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
        EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1).toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ESP256
        RsaAlgorithm.withSHA256andPKCS1Padding.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.RS256
    }

    @JvmStatic fun reuseDecodesOwnIdentifiers(order: String) {
        registerReuse(order)
        decodeAlgorithm(-65001).identifier shouldBe CoseIdentifier.Numeric(-65001)
    }

    private fun espShadow() =
        register(CoseAlgorithm.Signature(-9, EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_384_R_1))).single()

    @JvmStatic fun espShadowDecoding() {
        val shadow = espShadow()
        decodeAlgorithm(-9) shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun espShadowRejectsBoundAlgorithm() {
        val _ = espShadow()
        shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1).toCoseAlgorithm() }
    }

    @JvmStatic fun espShadowKeepsCurvelessMapping() {
        val _ = espShadow()
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs CoseAlgorithm.Signature.ES256
    }

    private val shadowCurve: PrimeFieldWeierstrassCurve by lazy {
        object : PrimeFieldWeierstrassCurve by ECCurve.SECP_256_R_1 {
            override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.7")
        }
    }

    private fun externalShadow(): CoseAlgorithm.Signature {
        Signum.installSupreme()
        return register(CoseAlgorithm.Signature(-7, EcdsaAlgorithm(Digest.SHA256, shadowCurve))).single()
    }

    /** A signer on the built-in P-256 and one whose key is on [shadowCurve], both curveless SHA-256. */
    private fun externalShadowSigners(): Pair<RebadgedSigner, RebadgedSigner> {
        val real = p256Signer
        val realKey = real.publicKey as EcdsaPublicKey
        val onShadow = RebadgedSigner(
            real, EcdsaAlgorithm.withSHA256, EcdsaPublicKey.fromUncompressed(shadowCurve, realKey.xBytes, realKey.yBytes)
        )
        return RebadgedSigner(p256Signer, EcdsaAlgorithm.withSHA256) to onShadow
    }

    @JvmStatic fun externalShadowMapping() {
        val shadow = externalShadow()
        EcdsaAlgorithm.withSHA256.toCoseAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun externalShadowSelectsSigner(): Unit = runBlocking {
        val shadow = externalShadow()
        val (onBuiltIn, onShadow) = externalShadowSigners()
        val _ = CoseSigner(listOf(onBuiltIn, onShadow)).sign1(SignatureHeader(shadow), byteArrayOf(1))
        onShadow.calls shouldBe 1
        onBuiltIn.calls shouldBe 0
    }

    @JvmStatic fun externalShadowSignsWithShadow(): Unit = runBlocking {
        val shadow = externalShadow()
        val (onBuiltIn, onShadow) = externalShadowSigners()
        val signed = CoseSigner(listOf(onBuiltIn, onShadow)).sign1(SignatureHeader(shadow), byteArrayOf(1))
        signed.header.algorithm shouldBeSameInstanceAs shadow
    }
}
