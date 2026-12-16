package at.asitplus.signum.indispensable.josef

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrimeFieldWeierstrassCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignatureFormatProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.Asn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.coroutines.runBlocking

/**
 * Provider registration is global, so every scenario that registers a provider runs with fresh library globals
 * (see [isolatedScenario]).
 */
val JwsSignatureProviderIsolationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    fun scenario(name: String, vararg arguments: String) =
        isolatedScenario(JwsSignatureProviderScenarios::class.java, name, *arguments)

    "an ES256 shadow on P-256 (option A)" - {
        "wins in decoding" { scenario("shadowWinsDecoding") }
        "wins in toJwsAlgorithm for curveless and P-256-bound ECDSA" { scenario("shadowWinsMapping") }
        "leaves the built-in constant decodable by the built-in provider" { scenario("shadowKeepsConstantRegistered") }
        "leaves the built-in constant usable for signing, decoding to the shadow" { scenario("constantStillSigns") }
    }
    "identifiers of families that are not provider-based" - {
        listOf("HS256", "A256KW", "ECDH-ES").asData(nameFn = { it }) - { identifier ->
            "are never decoded as signature algorithms" { scenario("nonProviderizedExcluded", identifier) }
            "decode to their own family" { scenario("nonProviderizedDecodeToFamily", identifier) }
            "are unreachable by toJwsAlgorithm" { scenario("nonProviderizedUnmapped", identifier) }
            "are unreachable by toJwsAlgorithm even when claimed" { scenario("nonProviderizedClaimUnmapped", identifier) }
        }
    }
    "an external identifier decodes through decodeFromJws" { scenario("externalIdentifierDecodes") }
    "a curve-bound ES256K provider leaves curveless P-256 signers on ES256" { scenario("es256kKeepsMapping") }
    "a P-256-bound ESP256 provider" - {
        "leaves curveless and P-256-bound signers on ES256" { scenario("esp256KeepsMapping") }
        "admits a curveless P-256 signer for an ESP256 header" { scenario("esp256HeaderSelectsCurvelessSigner") }
        "lets an ES256 header select a P-256-bound signer" { scenario("es256HeaderSelectsBoundSigner") }
    }
    "a provider reusing built-in algorithms under other identifiers does not change their mapping" - {
        listOf("beforeFirstTouch", "afterInstall").asData(nameFn = { "registered $it" }) test { order ->
            scenario("aliasProviderKeepsMapping", order)
        }
    }
    "an ES256 shadow bound to an external P-256 shadow curve" - {
        "is returned for a curveless SHA-256 signer" { scenario("externalShadowMapping") }
        "selects a signer whose key is on the shadow curve" { scenario("externalShadowSelectsSigner") }
        "makes a P-256-bound algorithm unmappable" { scenario("externalShadowRejectsBoundAlgorithm") }
        "makes a P-256-bound signer fail at JwsSigner construction" { scenario("externalShadowRejectsBoundSigner") }
        "a header with the built-in ES256 constant" - {
            "selects no curveless P-256 signer, whose JWS would not verify" {
                scenario("externalShadowConstantRejectsP256Signer")
            }
            "selects a signer on the shadow curve, as decoding the emitted header yields the shadow" {
                scenario("externalShadowConstantSelectsShadowSigner")
            }
        }
    }
    "an RS256 shadow" - {
        "is returned by toJwsAlgorithm" { scenario("rs256ShadowMapping") }
        "is what decoding the emitted header yields" { scenario("rs256ShadowRoundTrip") }
    }
    "encoding resolves the newest provider claiming an algorithm, as decoding does" - {
        "a provider claiming P-256-bound ECDSA as ESP256" - {
            "takes over P-256-bound ECDSA" { scenario("claimedEsp256TakesOverBound") }
            "leaves curveless ECDSA, which it does not claim, on ES256" { scenario("claimedEsp256LeavesCurveless") }
            "emits a header that decodes to its value" { scenario("claimedEsp256RoundTrips") }
            "is overridden by the built-ins when registered before the first JOSE lookup" {
                scenario("claimedEsp256BeforeFirstTouch")
            }
        }
        "of two providers claiming an algorithm, the newer one wins" { scenario("newestClaimWins") }
        "a provider failing to claim lets an older one claim" { scenario("failingClaimFallsThrough") }
        "an algorithm that is only decoded has no JWS algorithm" { scenario("listedOnlyIsNotEmitted") }
        "a claim of an identifier that no provider decodes is rejected" { scenario("unlistedClaimRejected") }
        "a claim whose identifier decodes to another algorithm fails rather than falling through" {
            scenario("incompatibleClaimRejected")
        }
    }
    "a provider declining a signature value lets the built-in decode it" { scenario("decliningProviderFallsThrough") }
    "a provider failing to decode does not hide the built-ins" { scenario("failingProviderSkipped") }
    "one object implements the JWS and core ASN.1 signature format interfaces" { scenario("multiFormatObject") }
}

/** An external curve with P-256's parameters, but a distinct identity. */
private object ShadowP256 : PrimeFieldWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val name = "SHADOW_P_256"
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.9.1")
}

/** A stand-in for secp256k1: distinct identity, P-256's parameters. */
private object FakeK1 : PrimeFieldWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val name = "FAKE_K1"
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.9.2")
}

/**
 * Decodes the identifiers of [listed] and claims what [claim] returns; parses and encodes no signature values. The
 * vararg form decodes values and claims each value's algorithm, like a provider whose signers should emit them.
 */
private class Claiming(
    private val listed: List<JwsAlgorithm.Signature>,
    private val claim: (SignatureAlgorithm) -> JwsAlgorithm.Signature?,
) : JwsSignatureAlgorithmProvider {
    constructor(vararg values: JwsAlgorithm.Signature) : this(values.toList(), { a -> values.firstOrNull { it.algorithm == a } })

    override fun decodeFromJws(identifier: String) = listed.firstOrNull { it.identifier == identifier }
    override fun encodeToJws(value: SignatureAlgorithm) = claim(value)
    override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) = null
}

/**
 * Decodes the identifiers of [values]; claims, parses and encodes nothing (the built-in provider handles their
 * signature values).
 */
private class Listing(vararg values: JwsAlgorithm.Signature) : JwsSignatureAlgorithmProvider {
    private val values = values.toList()
    override fun decodeFromJws(identifier: String) = values.firstOrNull { it.identifier == identifier }
    override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) = null
}

private val payload = SigningPayload("alice")

internal object JwsSignatureProviderScenarios {
    private val ES256 get() = JwsAlgorithm.Signature.ES256
    private val p256 get() = ECCurve.SECP_256_R_1

    private fun register(vararg values: JwsAlgorithm.Signature): List<JwsAlgorithm.Signature> {
        Signum.installJosef()
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(Listing(*values))
        return values.toList()
    }

    private fun decode(identifier: String) =
        joseCompliantSerializer.decodeFromString(JwsAlgorithmSerializer, "\"$identifier\"")

    private fun p256Shadow() = register(JwsAlgorithm.Signature("ES256", EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1))).single()

    @JvmStatic fun shadowWinsDecoding() {
        val shadow = p256Shadow()
        decode("ES256") shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowWinsMapping() {
        val shadow = p256Shadow()
        EcdsaAlgorithm(Digest.SHA256).toJwsAlgorithm() shouldBeSameInstanceAs shadow
        EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun shadowKeepsConstantRegistered() {
        val shadow = p256Shadow()
        IndispensableJwsSignatureAlgorithms.decodeFromJws("ES256") shouldBeSameInstanceAs ES256
        decode("ES256") shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun constantStillSigns() = runBlocking {
        val shadow = p256Shadow()
        val signed = JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256))))
            .signCompact(SigningHeader(ES256), payload)
        signed.header.algorithm shouldBeSameInstanceAs ES256
        val decoded = JwsCompact<SigningHeader, SigningPayload>(signed.toString())
        decoded.header.algorithm shouldBeSameInstanceAs shadow
        decoded.signature shouldBe signed.signature
    }

    private fun nonProviderized(identifier: String) =
        register(JwsAlgorithm.Signature(identifier, EcdsaAlgorithm(Digest.SHA1, ECCurve.SECP_384_R_1))).single()

    @JvmStatic fun nonProviderizedExcluded(identifier: String) {
        val _ = nonProviderized(identifier)
        val decoded = joseCompliantSerializer.decodeFromString(JwaSerializer, "\"$identifier\"")
        (decoded is JwsAlgorithm.Signature) shouldBe false
    }

    @JvmStatic fun nonProviderizedDecodeToFamily(identifier: String) {
        val _ = nonProviderized(identifier)
        val viaJwk = joseCompliantSerializer.decodeFromString(
            JsonWebKey.serializer(), """{"kty":"oct","alg":"$identifier","k":"AAAA"}"""
        ).algorithm
        when (identifier) {
            "HS256" -> {
                decode(identifier) shouldBeSameInstanceAs JwsAlgorithm.MAC.HS256
                viaJwk shouldBeSameInstanceAs JwsAlgorithm.MAC.HS256
            }
            "A256KW" -> viaJwk shouldBeSameInstanceAs JweAlgorithm.A256KW
            "ECDH-ES" -> viaJwk shouldBeSameInstanceAs JweAlgorithm.ECDH_ES
            else -> error("Unexpected identifier $identifier")
        }
    }

    @JvmStatic fun nonProviderizedUnmapped(identifier: String) {
        val value = nonProviderized(identifier)
        shouldThrow<UnsupportedCryptoException> { value.algorithm.toJwsAlgorithm() }
    }

    @JvmStatic fun nonProviderizedClaimUnmapped(identifier: String) {
        val value = claim(JwsAlgorithm.Signature(identifier, EcdsaAlgorithm(Digest.SHA1, ECCurve.SECP_384_R_1))).single()
        shouldThrow<UnsupportedCryptoException> { value.algorithm.toJwsAlgorithm() }
    }

    private fun claim(vararg values: JwsAlgorithm.Signature): List<JwsAlgorithm.Signature> {
        Signum.installJosef()
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(Claiming(*values))
        return values.toList()
    }

    private fun claimDirectly(claim: (SignatureAlgorithm) -> JwsAlgorithm.Signature?) {
        Signum.installJosef()
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(Claiming(emptyList(), claim))
    }

    /** ECDSA with SHA-256 bound to [FakeK1]: no built-in identifier. */
    private val k1Bound get() = EcdsaAlgorithm(Digest.SHA256, FakeK1)

    private fun esp256Value() = JwsAlgorithm.Signature("ESP256", EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1))

    @JvmStatic fun claimedEsp256TakesOverBound() {
        val esp256 = claim(esp256Value()).single()
        EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm() shouldBeSameInstanceAs esp256
    }

    @JvmStatic fun claimedEsp256LeavesCurveless() {
        val _ = claim(esp256Value())
        EcdsaAlgorithm(Digest.SHA256).toJwsAlgorithm() shouldBeSameInstanceAs ES256
    }

    @JvmStatic fun claimedEsp256RoundTrips() {
        val esp256 = claim(esp256Value()).single()
        val emitted = EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm()
        val json = joseCompliantSerializer.encodeToString(SigningHeader.serializer(), SigningHeader(emitted))
        joseCompliantSerializer.decodeFromString(SigningHeader.serializer(), json).algorithm shouldBeSameInstanceAs esp256
    }

    // documented outcome: the lazily installed built-ins are registered later, so they take precedence
    @JvmStatic fun claimedEsp256BeforeFirstTouch() {
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(Claiming(esp256Value()))
        EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm() shouldBeSameInstanceAs ES256
    }

    @JvmStatic fun newestClaimWins() {
        val _ = claim(JwsAlgorithm.Signature("XK1-OLDER", k1Bound))
        val newer = claim(JwsAlgorithm.Signature("XK1-NEWER", k1Bound)).single()
        k1Bound.toJwsAlgorithm() shouldBeSameInstanceAs newer
    }

    @JvmStatic fun failingClaimFallsThrough() {
        val older = claim(JwsAlgorithm.Signature("XK1", k1Bound)).single()
        claimDirectly { throw IllegalStateException("unavailable") }
        k1Bound.toJwsAlgorithm() shouldBeSameInstanceAs older
    }

    @JvmStatic fun listedOnlyIsNotEmitted() {
        val _ = register(JwsAlgorithm.Signature("XK1", k1Bound))
        shouldThrow<UnsupportedCryptoException> { k1Bound.toJwsAlgorithm() }
    }

    @JvmStatic fun unlistedClaimRejected() {
        val unlisted = JwsAlgorithm.Signature("XK1", k1Bound)
        claimDirectly { a -> unlisted.takeIf { a == k1Bound } }
        shouldThrow<UnsupportedCryptoException> { k1Bound.toJwsAlgorithm() }
    }

    @JvmStatic fun incompatibleClaimRejected() {
        val _ = claim(JwsAlgorithm.Signature("XK1", k1Bound))
        claimDirectly { a -> JwsAlgorithm.Signature.RS256.takeIf { a == k1Bound } }
        shouldThrow<UnsupportedCryptoException> { k1Bound.toJwsAlgorithm() }
    }

    @JvmStatic fun externalIdentifierDecodes() {
        val value = register(JwsAlgorithm.Signature("XK1", k1Bound)).single()
        decode("XK1") shouldBeSameInstanceAs value
        joseCompliantSerializer.decodeFromString(JwaSerializer, "\"XK1\"") shouldBeSameInstanceAs value
    }

    @JvmStatic fun es256kKeepsMapping() {
        val _ = register(JwsAlgorithm.Signature("ES256K", EcdsaAlgorithm(Digest.SHA256, FakeK1)))
        EcdsaAlgorithm(Digest.SHA256).toJwsAlgorithm() shouldBeSameInstanceAs ES256
    }

    private fun esp256() = register(JwsAlgorithm.Signature("ESP256", EcdsaAlgorithm(Digest.SHA256, ECCurve.SECP_256_R_1))).single()

    @JvmStatic fun esp256KeepsMapping() {
        val _ = esp256()
        EcdsaAlgorithm(Digest.SHA256).toJwsAlgorithm() shouldBeSameInstanceAs ES256
        EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm() shouldBeSameInstanceAs ES256
    }

    @JvmStatic fun esp256HeaderSelectsCurvelessSigner() = runBlocking {
        val esp256 = esp256()
        JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256))))
            .signCompact(SigningHeader(esp256), payload).header.algorithm shouldBeSameInstanceAs esp256
    }

    @JvmStatic fun es256HeaderSelectsBoundSigner() = runBlocking {
        val _ = esp256()
        JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256, p256), ecKey(p256))))
            .signCompact(SigningHeader(ES256), payload).header.algorithm shouldBeSameInstanceAs ES256
    }

    @JvmStatic fun aliasProviderKeepsMapping(order: String) {
        val aliases = arrayOf(
            JwsAlgorithm.Signature("XES256", EcdsaAlgorithm.withSHA256),
            JwsAlgorithm.Signature("XRS256", RsaAlgorithm.withSHA256andPKCS1Padding),
        )
        when (order) {
            "beforeFirstTouch" -> ServiceLoader.register<JwsSignatureAlgorithmProvider>(Listing(*aliases))
            "afterInstall" -> { val _ = register(*aliases) }
            else -> error("Unexpected order $order")
        }
        EcdsaAlgorithm.withSHA256.toJwsAlgorithm() shouldBeSameInstanceAs ES256
        RsaAlgorithm.withSHA256andPKCS1Padding.toJwsAlgorithm() shouldBeSameInstanceAs JwsAlgorithm.Signature.RS256
    }

    private fun externalShadow() = register(JwsAlgorithm.Signature("ES256", EcdsaAlgorithm(Digest.SHA256, ShadowP256))).single()

    @JvmStatic fun externalShadowMapping() {
        val shadow = externalShadow()
        EcdsaAlgorithm(Digest.SHA256).toJwsAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun externalShadowSelectsSigner() = runBlocking {
        val shadow = externalShadow()
        val signer = ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKeyOn(ShadowP256, p256))
        val jwsSigner = JwsSigner(listOf(signer))
        jwsSigner.signCompact(SigningHeader(shadow), payload).header.algorithm shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun externalShadowConstantRejectsP256Signer() = runBlocking {
        val _ = externalShadow()
        val jwsSigner = JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKey(p256))))
        shouldThrow<IllegalArgumentException> { jwsSigner.signCompact(SigningHeader(ES256), payload) }
    }

    @JvmStatic fun externalShadowConstantSelectsShadowSigner() = runBlocking {
        val shadow = externalShadow()
        val jwsSigner = JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256), ecKeyOn(ShadowP256, p256))))
        val signed = jwsSigner.signCompact(SigningHeader(ES256), payload)
        JwsCompact<SigningHeader, SigningPayload>(signed.toString()).header.algorithm shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun externalShadowRejectsBoundAlgorithm() {
        val _ = externalShadow()
        shouldThrow<UnsupportedCryptoException> { EcdsaAlgorithm(Digest.SHA256, p256).toJwsAlgorithm() }
    }

    @JvmStatic fun externalShadowRejectsBoundSigner() {
        val _ = externalShadow()
        shouldThrow<UnsupportedCryptoException> {
            JwsSigner(listOf(ecSigner(EcdsaAlgorithm(Digest.SHA256, p256), ecKey(p256))))
        }
    }

    private fun rs256Shadow() =
        register(JwsAlgorithm.Signature("RS256", RsaAlgorithm.withSHA256andPKCS1Padding)).single()

    @JvmStatic fun rs256ShadowMapping() {
        val shadow = rs256Shadow()
        RsaAlgorithm.withSHA256andPKCS1Padding.toJwsAlgorithm() shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun rs256ShadowRoundTrip() {
        val shadow = rs256Shadow()
        val emitted = RsaAlgorithm.withSHA256andPKCS1Padding.toJwsAlgorithm()
        val json = joseCompliantSerializer.encodeToString(SigningHeader.serializer(), SigningHeader(emitted))
        joseCompliantSerializer.decodeFromString(SigningHeader.serializer(), json).algorithm shouldBeSameInstanceAs shadow
    }

    @JvmStatic fun decliningProviderFallsThrough() {
        val _ = register(JwsAlgorithm.Signature("XES256", EcdsaAlgorithm.withSHA256))
        val bytes = ByteArray(64) { 7 }
        JwsRaw.getSignature(ES256, bytes).joseBytes shouldBe bytes
    }

    @JvmStatic fun failingProviderSkipped() {
        Signum.installJosef()
        ServiceLoader.register<JwsSignatureAlgorithmProvider>(object : JwsSignatureAlgorithmProvider {
            override fun decodeFromJws(identifier: String): JwsAlgorithm.Signature = throw IllegalStateException("unavailable")
            override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue) = null
        })
        decode("ES256") shouldBeSameInstanceAs ES256
        RsaAlgorithm.withSHA256andPSSPadding.toJwsAlgorithm() shouldBeSameInstanceAs JwsAlgorithm.Signature.PS256
    }

    @JvmStatic fun multiFormatObject() {
        val provider: Any = MultiFormat
        (provider is JwsSignatureAlgorithmProvider) shouldBe true
        (provider is Asn1SignatureAlgorithmProvider) shouldBe true
        (provider is SignatureFormatProvider) shouldBe true
        MultiFormat.decodeFromJws("ES256") shouldBe null
    }
}

/**
 * Members of the format interfaces do not clash (the `encodeTo…` overloads differ in their parameter types), so one
 * object can implement all of them.
 */
private object MultiFormat : JwsSignatureAlgorithmProvider, Asn1SignatureAlgorithmProvider, SignatureFormatProvider {
    override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue): Signature? = null
    override fun encodeToJws(value: Signature): JwsSignatureValue? = null
    override fun encodeToJws(value: SignatureAlgorithm): JwsAlgorithm.Signature? = null
    override fun encodeToAsn1(value: SignatureAlgorithm): X509AlgorithmIdentifier? = null
    override fun encodeToAsn1(value: Signature): X509SignatureValue? = null
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): SignatureAlgorithm? = null
    override fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature? = null
    override fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature? = null
}
