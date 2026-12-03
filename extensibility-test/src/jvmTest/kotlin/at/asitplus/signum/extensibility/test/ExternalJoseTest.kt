package at.asitplus.signum.extensibility.test

import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Transient
import java.security.MessageDigest
import java.util.Base64

/*
 * A third-party scheme with its own JWS algorithm and JWK key type, using public API only.
 * It is a toy: anybody holding the public key can sign.
 */

private object ToyScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

/** A scheme nobody maps to JWS. */
private object UnmappedScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

private class ToyPublicKey(val bytes: ByteArray) : PublicKey {
    init {
        require(bytes.size == SIZE) { "Toy public keys are $SIZE bytes long" }
    }

    override val sourceRepresentation = SourceRepresentationStorage()
    override val additionalProperties = mutableMapOf<String, String>()
    override val didCodec = UVarInt(0xa0a2u)
    override val didKeyBytes get() = bytes
    override fun equals(other: Any?) = other is ToyPublicKey && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()

    companion object {
        const val SIZE = 8
    }
}

private class ToySignature(val bytes: ByteArray) : Signature {
    init {
        require(bytes.size == ToyPublicKey.SIZE) { "Toy signatures are ${ToyPublicKey.SIZE} bytes long" }
    }

    override val sourceRepresentation = SourceRepresentationStorage()
    override val joseBytes get() = bytes
    override fun equals(other: Any?) = other is ToySignature && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()
    override fun toString() = "ToySignature(${bytes.toList()})"
}

private fun toySignature(key: ToyPublicKey, data: SignatureInput): ToySignature {
    val result = key.bytes.copyOf()
    data.data.forEach { chunk ->
        chunk.forEach { byte ->
            val mixed = (result[0] * 31 + byte).toByte()
            result.copyInto(result, 0, 1)
            result[result.lastIndex] = mixed
        }
    }
    return ToySignature(result)
}

private class ToySigner(override val publicKey: ToyPublicKey) : Signer {
    override val signatureAlgorithm get() = ToyScheme
    override suspend fun sign(data: SignatureInput) = SignatureResult.make { toySignature(publicKey, data) }
}

private class ToyVerifier(override val publicKey: ToyPublicKey) : SignatureVerifier {
    override val signatureAlgorithm get() = ToyScheme
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        if (sig != toySignature(publicKey, data)) throw InvalidSignature("Toy signature does not verify")
        return SignatureVerifier.Success
    }
}

private object ToyJwsAlgorithm : JwsAlgorithm.Signature.Custom("X-TOY", ToyScheme)

private val toyKeyType = JwkType("X-TOY-KEY")

/** Contributed without a subclass, for an ECDSA parameter set JWS has no built-in identifier for. */
private val ecdsaSha1 = JwsAlgorithm.Signature.Custom("X-ES1", EcdsaAlgorithm(Digest.SHA1, null))

private object ImpostorScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

/** Claim built-in identifiers, which must have no effect. */
private val impostors = listOf("ES256", "HS256", "A256KW")
    .map { JwsAlgorithm.Signature.Custom(it, ImpostorScheme) }

private object ToyJoseProvider : JwsAlgorithmProvider, JwkFormatProvider, SignatureVerifierProvider {

    fun install() {
        Signum.installSupreme()
        ServiceLoader.register<JwsAlgorithmProvider>(this)
        ServiceLoader.register<JwkFormatProvider>(this)
        ServiceLoader.register<SignatureVerifierProvider>(this)
    }

    override val jwsAlgorithms get() = listOf(ToyJwsAlgorithm, ecdsaSha1) + impostors

    override fun parseJwsSignature(algorithm: JwsAlgorithm.Signature.Custom, signatureBytes: ByteArray): Signature? =
        if (algorithm == ToyJwsAlgorithm) ToySignature(signatureBytes) else null

    override val keyTypes get() = listOf(toyKeyType)

    override fun toJsonWebKey(key: PublicKey): JsonWebKey? =
        (key as? ToyPublicKey)?.let { JsonWebKey(type = toyKeyType, algorithm = ToyJwsAlgorithm, pub = it.bytes) }

    private fun JsonWebKey.isToy() = type == toyKeyType && algorithm == ToyJwsAlgorithm

    override fun toPublicKey(jwk: JsonWebKey): PublicKey? =
        if (jwk.isToy()) ToyPublicKey(requireNotNull(jwk.pub) { "Missing pub" }) else null

    override fun toMinimalJsonWebKey(jwk: JsonWebKey): JsonWebKey? =
        if (jwk.isToy()) JsonWebKey(type = jwk.type, algorithm = jwk.algorithm, pub = jwk.pub) else null

    override fun verifierFor(
        algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
    ): SignatureVerifier? =
        if (algorithm == ToyScheme) ToyVerifier(requireNotNull(key as? ToyPublicKey) { "Not a toy key" }) else null
}

@Serializable
private data class ToyHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    @SerialName("kid") override val keyId: String? = null,
    @SerialName("jwk") override val jsonWebKey: JsonWebKey? = null,
) : JwsHeader {
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChain? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

private val toyKey = ToyPublicKey(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
private val otherToyKey = ToyPublicKey(byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1))

private fun base64Url(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

private suspend fun verify(key: PublicKey, algorithm: JwsAlgorithm, input: ByteArray, signature: Signature) {
    (algorithm as JwsAlgorithm.Signature).verifierFor(key).verify(input, signature) shouldBe SignatureVerifier.Success
}

val ExternalJoseTest by testSuite {
    ToyJoseProvider.install()

    test("a contributed algorithm and key type are known") {
        JwsAlgorithm.entries shouldContain ToyJwsAlgorithm
        JwsAlgorithm.Signature.entries shouldContain ToyJwsAlgorithm
        JsonWebAlgorithm.entries shouldContain ToyJwsAlgorithm
        JwkType.entries shouldContain toyKeyType
    }

    test("alg is serialized and deserialized by identifier") {
        val json = joseCompliantSerializer.encodeToString(JwsAlgorithm.serializer(), ToyJwsAlgorithm)
        json shouldBe "\"X-TOY\""
        joseCompliantSerializer.decodeFromString(JwsAlgorithm.serializer(), json) shouldBeSameInstanceAs ToyJwsAlgorithm
        joseCompliantSerializer.decodeFromString(JwsAlgorithm.Signature.serializer(), json) shouldBeSameInstanceAs
                ToyJwsAlgorithm
        joseCompliantSerializer.decodeFromString(JsonWebAlgorithm.serializer(), "\"X-TOY\"") shouldBeSameInstanceAs
                ToyJwsAlgorithm
    }

    test("signature algorithms are mapped to JWS algorithms") {
        ToyScheme.toJwsAlgorithm() shouldBe ToyJwsAlgorithm
        ToyJwsAlgorithm.toJwsAlgorithm() shouldBe ToyJwsAlgorithm
        EcdsaAlgorithm(Digest.SHA1, null).toJwsAlgorithm() shouldBe ecdsaSha1
        shouldThrow<UnsupportedCryptoException> { UnmappedScheme.toJwsAlgorithm() }
        ToyJwsAlgorithm.digest shouldBe null
        ecdsaSha1.digest shouldBe Digest.SHA1
    }

    test("a built-in identifier cannot be taken over") {
        for ((identifier, builtIn) in listOf(
            "ES256" to JwsAlgorithm.Signature.ES256,
            "HS256" to JwsAlgorithm.MAC.HS256,
            "A256KW" to JweAlgorithm.A256KW,
        )) {
            JsonWebAlgorithm.entries.single { it.identifier == identifier } shouldBeSameInstanceAs builtIn
            joseCompliantSerializer.decodeFromString(JsonWebAlgorithm.serializer(), "\"$identifier\"") shouldBeSameInstanceAs
                    builtIn
        }
        shouldThrow<UnsupportedCryptoException> { ImpostorScheme.toJwsAlgorithm() }
    }

    test("compact and flattened JWS are signed and verified") {
        val signer = JwsSigner(listOf(ToySigner(toyKey)))
        val header = ToyHeader(ToyJwsAlgorithm, jsonWebKey = toyKey.toJsonWebKey())

        val compact = signer.signCompact(header, "payload")
        val parsedCompact = JwsCompact<ToyHeader, String>(compact.toString())
        parsedCompact.header shouldBe header
        parsedCompact.payload shouldBe "payload"
        parsedCompact.signature.shouldBeInstanceOf<ToySignature>() shouldBe compact.signature
        val embeddedKey = requireNotNull(parsedCompact.header.jsonWebKey).toPublicKey()
        verify(embeddedKey, parsedCompact.header.algorithm, parsedCompact.signatureInput, parsedCompact.signature)
        shouldThrow<InvalidSignature> {
            verify(otherToyKey, ToyJwsAlgorithm, parsedCompact.signatureInput, parsedCompact.signature)
        }

        val flattened = signer.signFlattened(header, "payload", unprotectedHeaderMembers = setOf("jwk"))
        val parsedFlattened = joseCompliantSerializer
            .decodeFromString(
                JwsFlattened.Raw.serializer(),
                joseCompliantSerializer.encodeToString(JwsFlattened.Raw.serializer(), flattened.raw),
            )
            .typed<ToyHeader, String>()
        verify(toyKey, parsedFlattened.header.algorithm, parsedFlattened.signatureInput, parsedFlattened.signature)

        shouldThrow<IllegalArgumentException> {
            signer.signCompact(ToyHeader(ToyJwsAlgorithm, jsonWebKey = otherToyKey.toJsonWebKey()), "payload")
        }
    }

    test("general JWS mixes contributed and built-in algorithms") {
        val ecSigner = Signer.Ephemeral { ec {} }
        val signer = JwsSigner(listOf(ToySigner(toyKey), ecSigner))
        val general = signer.signGeneral(
            "payload",
            listOf(
                JwsHeaderWrapped(ToyHeader(ToyJwsAlgorithm)),
                JwsHeaderWrapped(ToyHeader(JwsAlgorithm.Signature.ES256)),
            ),
        )

        val parsed = joseCompliantSerializer
            .decodeFromString(
                JwsGeneral.Raw.serializer(),
                joseCompliantSerializer.encodeToString(JwsGeneral.Raw.serializer(), general.raw),
            )
            .typed<ToyHeader, String>()
        parsed.headers.map { it.algorithm } shouldBe listOf(ToyJwsAlgorithm, JwsAlgorithm.Signature.ES256)
        listOf(toyKey, ecSigner.publicKey).forEachIndexed { index, key ->
            verify(key, parsed.headers[index].algorithm, parsed.signatureInputs[index], parsed.signatures[index])
        }
    }

    test("signature bytes nobody can parse are rejected") {
        fun compact(algorithm: String, signature: ByteArray) =
            "${base64Url("""{"alg":"$algorithm"}""".encodeToByteArray())}.${base64Url("\"\"".encodeToByteArray())}." +
                    base64Url(signature)

        // malformed for the provider
        shouldThrow<SerializationException> { JwsCompact<ToyHeader, String>(compact("X-TOY", byteArrayOf(1))) }
        // contributed identifier, but no provider parses its signatures
        shouldThrow<SerializationException> { JwsCompact<ToyHeader, String>(compact("X-ES1", ByteArray(40))) }
    }

    test("keys round-trip through JWK") {
        val jwk = toyKey.toJsonWebKey(keyId = "toy-1")
        jwk.type shouldBe toyKeyType
        jwk.keyId shouldBe "toy-1"

        val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), jwk)
        json shouldBe """{"alg":"X-TOY","kid":"toy-1","kty":"X-TOY-KEY","pub":"AQIDBAUGBwg"}"""
        val parsed = joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json)
        parsed shouldBe jwk
        parsed.hashCode() shouldBe jwk.hashCode()

        val restored = parsed.toPublicKey()
        restored shouldBe toyKey
        restored.jwkId shouldBe "toy-1"
        restored.toJsonWebKey() shouldBe jwk
        (parsed == otherToyKey.toJsonWebKey(keyId = "toy-1")) shouldBe false
    }

    test("the thumbprint covers the members the provider requires") {
        // RFC 7638: SHA-256 over the required members only, in lexicographic order
        val canonical = """{"alg":"X-TOY","kty":"X-TOY-KEY","pub":"AQIDBAUGBwg"}"""
        val expected = "urn:ietf:params:oauth:jwk-thumbprint:sha256:" +
                base64Url(MessageDigest.getInstance("SHA-256").digest(canonical.encodeToByteArray()))
        val jwk = toyKey.toJsonWebKey(keyId = "toy-1").copy(publicKeyUse = "sig")
        jwk.jwkThumbprint shouldBe expected
        jwk.toMinimalJsonWebKey().keyId shouldBe null
    }

    test("JWKs the provider does not accept are rejected") {
        val jwk = toyKey.toJsonWebKey()
        shouldThrow<UnsupportedCryptoException> { jwk.copy(pub = byteArrayOf(1)).toPublicKey() }
        shouldThrow<UnsupportedCryptoException> { jwk.copy(algorithm = null).toPublicKey() }
        shouldThrow<UnsupportedCryptoException> { jwk.copy(algorithm = null).toMinimalJsonWebKey() }
        shouldThrow<IllegalArgumentException> { jwk.copy(type = null).toPublicKey() }
        // unknown key types are not retained
        joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), """{"kty":"X-NOBODY"}""").type shouldBe null
    }
}
