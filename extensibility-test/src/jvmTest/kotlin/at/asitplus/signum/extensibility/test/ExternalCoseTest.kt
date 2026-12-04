package at.asitplus.signum.extensibility.test

import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

/*
 * A third-party scheme with its own COSE algorithm and COSE key type, using public API only.
 * It is a toy: anybody holding the public key can sign.
 */

private object CoseToyScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

/** A scheme nobody maps to COSE. */
private object CoseUnmappedScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

private class CoseToyPublicKey(val bytes: ByteArray) : PublicKey {
    init {
        require(bytes.size == SIZE) { "Toy public keys are $SIZE bytes long" }
    }

    override val sourceRepresentation = SourceRepresentationStorage()
    override val additionalProperties = mutableMapOf<String, String>()
    override val didCodec = UVarInt(0xa0a3u)
    override val didKeyBytes get() = bytes
    override fun equals(other: Any?) = other is CoseToyPublicKey && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()

    companion object {
        const val SIZE = 8
    }
}

private class CoseToySignature(val bytes: ByteArray) : Signature {
    init {
        require(bytes.size == CoseToyPublicKey.SIZE) { "Toy signatures are ${CoseToyPublicKey.SIZE} bytes long" }
    }

    override val sourceRepresentation = SourceRepresentationStorage()
    override val coseBytes get() = bytes
    override fun equals(other: Any?) = other is CoseToySignature && bytes.contentEquals(other.bytes)
    override fun hashCode() = bytes.contentHashCode()
    override fun toString() = "CoseToySignature(${bytes.toList()})"
}

private fun coseToySignature(key: CoseToyPublicKey, data: SignatureInput): CoseToySignature {
    val result = key.bytes.copyOf()
    data.data.forEach { chunk ->
        chunk.forEach { byte ->
            val mixed = (result[0] * 31 + byte).toByte()
            result.copyInto(result, 0, 1)
            result[result.lastIndex] = mixed
        }
    }
    return CoseToySignature(result)
}

private class CoseToySigner(override val publicKey: CoseToyPublicKey) : Signer {
    override val signatureAlgorithm get() = CoseToyScheme
    override suspend fun sign(data: SignatureInput) = SignatureResult.make { coseToySignature(publicKey, data) }
}

private class CoseToyVerifier(override val publicKey: CoseToyPublicKey) : SignatureVerifier {
    override val signatureAlgorithm get() = CoseToyScheme
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        if (sig != coseToySignature(publicKey, data)) throw InvalidSignature("Toy signature does not verify")
        return SignatureVerifier.Success
    }
}

/** Values below -65536 are reserved for private use by the IANA "COSE Algorithms" registry. */
private object ToyCoseAlgorithm : CoseAlgorithm.Signature.Custom(-70000, CoseToyScheme)

/** The "AKP" key type of RFC 9964, which Signum does not build in. */
private val akpKeyType = CoseKeyType(7)

/** Contributed without a subclass, for parameter sets COSE has no built-in value for. */
private val coseEcdsaSha1 = CoseAlgorithm.Signature.Custom(-70001, EcdsaAlgorithm(Digest.SHA1, null))
private val coseRsaPssSha1 =
    CoseAlgorithm.Signature.Custom(-70002, RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA1)))

private object CoseImpostorScheme : SignatureAlgorithm {
    override val sourceRepresentation get() = SourceRepresentationStorage()
}

/** Claim built-in values of every kind of COSE algorithm, which must have no effect. */
private val builtInsByValue: List<CoseAlgorithm> = listOf(
    CoseAlgorithm.Signature.ES256,
    CoseAlgorithm.MAC.HS256,
    CoseAlgorithm.SymmetricEncryption.A128GCM,
    CoseAlgorithm.Hash.SHA256,
    CoseAlgorithm.HPKE_0,
    CoseAlgorithm.HPKE_0_KE,
)
private val coseImpostors = builtInsByValue.map { CoseAlgorithm.Signature.Custom(it.coseValue, CoseImpostorScheme) }

private object ToyCoseProvider : CoseAlgorithmProvider, CoseKeyFormatProvider, SignatureVerifierProvider {

    fun install() {
        Signum.installSupreme()
        ServiceLoader.register<CoseAlgorithmProvider>(this)
        ServiceLoader.register<CoseKeyFormatProvider>(this)
        ServiceLoader.register<SignatureVerifierProvider>(this)
    }

    override val coseAlgorithms get() = listOf(ToyCoseAlgorithm, coseEcdsaSha1, coseRsaPssSha1) + coseImpostors

    override fun parseCoseSignature(algorithm: CoseAlgorithm.Signature.Custom, signatureBytes: ByteArray): Signature? =
        if (algorithm == ToyCoseAlgorithm) CoseToySignature(signatureBytes) else null

    override val keyTypes get() = listOf(akpKeyType)

    override fun toCoseKey(key: PublicKey, algorithm: CoseAlgorithm.Signature?): CoseKey? {
        if (key !is CoseToyPublicKey) return null
        require(algorithm == null || algorithm == ToyCoseAlgorithm) { "Algorithm and Key Type mismatch" }
        return CoseKey(akpKeyType, algorithm = ToyCoseAlgorithm, keyParams = CoseKeyParams.AkpParams(pub = key.bytes))
    }

    override fun toPublicKey(coseKey: CoseKey): PublicKey? {
        if (coseKey.type != akpKeyType || coseKey.algorithm != ToyCoseAlgorithm) return null
        val params = coseKey.keyParams as? CoseKeyParams.AkpParams
        return CoseToyPublicKey(requireNotNull(params?.pub) { "Missing pub" })
    }

    override fun verifierFor(
        algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration
    ): SignatureVerifier? =
        if (algorithm == CoseToyScheme)
            CoseToyVerifier(requireNotNull(key as? CoseToyPublicKey) { "Not a toy key" })
        else null
}

private val coseToyKey = CoseToyPublicKey(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))
private val otherCoseToyKey = CoseToyPublicKey(byteArrayOf(8, 7, 6, 5, 4, 3, 2, 1))

private fun encodeKey(key: CoseKey) = coseCompliantSerializer.encodeToByteArray(CoseKey.serializer(), key)
private fun decodeKey(bytes: ByteArray) = coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), bytes)
private fun decodeKey(hex: String) = decodeKey(hex.hexToByteArray())

val ExternalCoseTest by testSuite {
    ToyCoseProvider.install()

    test("a contributed algorithm and key type are known") {
        CoseAlgorithm.entries shouldContain ToyCoseAlgorithm
        CoseAlgorithm.DataIntegrity.entries shouldContain ToyCoseAlgorithm
        CoseAlgorithm.Signature.entries shouldContain ToyCoseAlgorithm
        CoseKeyType.entries shouldContain akpKeyType
    }

    test("alg is serialized and deserialized by value") {
        val bytes = coseCompliantSerializer.encodeToByteArray(CoseAlgorithm.serializer(), ToyCoseAlgorithm)
        bytes.toHexString() shouldBe "3a0001116f" // -70000
        coseCompliantSerializer.decodeFromByteArray(CoseAlgorithm.serializer(), bytes) shouldBeSameInstanceAs
                ToyCoseAlgorithm

        val header = CoseHeader(algorithm = ToyCoseAlgorithm)
        val encodedHeader = coseCompliantSerializer.encodeToByteArray(header)
        coseCompliantSerializer.decodeFromByteArray<CoseHeader>(encodedHeader) shouldBe header
    }

    test("signature algorithms are mapped to COSE algorithms") {
        CoseToyScheme.toCoseAlgorithm() shouldBe ToyCoseAlgorithm
        ToyCoseAlgorithm.toCoseAlgorithm() shouldBe ToyCoseAlgorithm
        EcdsaAlgorithm(Digest.SHA1, null).toCoseAlgorithm() shouldBe coseEcdsaSha1
        RsaAlgorithm(RsaAlgorithm.Parameters.PssPadded(Digest.SHA1)).toCoseAlgorithm() shouldBe coseRsaPssSha1
        shouldThrow<UnsupportedCryptoException> { CoseUnmappedScheme.toCoseAlgorithm() }
    }

    test("a built-in value cannot be taken over") {
        for (builtIn in builtInsByValue) {
            CoseAlgorithm.entries.single { it.coseValue == builtIn.coseValue } shouldBeSameInstanceAs builtIn
            val bytes = coseCompliantSerializer.encodeToByteArray(CoseAlgorithm.serializer(), builtIn)
            coseCompliantSerializer.decodeFromByteArray(CoseAlgorithm.serializer(), bytes) shouldBeSameInstanceAs builtIn
        }
        shouldThrow<UnsupportedCryptoException> { CoseImpostorScheme.toCoseAlgorithm() }
    }

    test("COSE_Sign1 is signed and verified") {
        val payload = "payload".encodeToByteArray()
        val signer = CoseToySigner(coseToyKey)
        val header = CoseHeader(algorithm = signer.signatureAlgorithm.toCoseAlgorithm())
        val input = CoseSigned.prepare(header, payload = payload, payloadSerializer = ByteArraySerializer())
        val signature = signer.sign(coseCompliantSerializer.encodeToByteArray(input)).signature
        val signed = CoseSigned.create(header, null, payload, signature, ByteArraySerializer())

        val received = CoseSigned.deserialize(ByteArraySerializer(), signed.serialize(ByteArraySerializer()))
        received shouldBe signed
        received.signature.shouldBeInstanceOf<CoseToySignature>() shouldBe signature
        val algorithm = received.protectedHeader.algorithm.shouldBeInstanceOf<CoseAlgorithm.Signature>()
        algorithm shouldBeSameInstanceAs ToyCoseAlgorithm
        algorithm.algorithm.verifierFor(coseToyKey)
            .verify(received.prepareCoseSignatureInput(), received.signature) shouldBe SignatureVerifier.Success
        shouldThrow<InvalidSignature> {
            algorithm.algorithm.verifierFor(otherCoseToyKey)
                .verify(received.prepareCoseSignatureInput(), received.signature)
        }
        shouldThrow<InvalidSignature> {
            algorithm.algorithm.verifierFor(coseToyKey)
                .verify(received.prepareCoseSignatureInput(externalAad = byteArrayOf(1)), received.signature)
        }
    }

    test("the signature is parsed by the provider if only the unprotected header names the algorithm") {
        val signature = CoseToySignature(coseToyKey.bytes)
        val signed = CoseSigned.create(
            CoseHeader(), CoseHeader(algorithm = ToyCoseAlgorithm), byteArrayOf(), signature, ByteArraySerializer()
        )
        CoseSigned.deserialize(ByteArraySerializer(), signed.serialize(ByteArraySerializer())).signature shouldBe signature
    }

    test("signature bytes nobody can parse are rejected") {
        for (algorithm in listOf(
            ToyCoseAlgorithm, // malformed for the provider
            coseEcdsaSha1, // contributed value, but no provider parses its signatures
        )) {
            val bytes = CoseSigned.create(
                CoseHeader(algorithm = algorithm), null, byteArrayOf(), RsaSignature(byteArrayOf(1)), ByteArraySerializer()
            ).serialize(ByteArraySerializer())
            shouldThrow<SerializationException> { CoseSigned.deserialize(ByteArraySerializer(), bytes) }
        }
    }

    test("keys round-trip through COSE_Key") {
        val key = coseToyKey.toCoseKey(keyId = "toy-1".encodeToByteArray())
        key.type shouldBe akpKeyType
        key.algorithm shouldBe ToyCoseAlgorithm
        coseToyKey.toCoseKey(ToyCoseAlgorithm, "toy-1".encodeToByteArray()) shouldBe key

        // {1 (kty): 7, 2 (kid): 'toy-1', 3 (alg): -70000, -1 (pub): h'0102030405060708'}
        val bytes = encodeKey(key)
        bytes.toHexString() shouldBe "a401070245746f792d31033a0001116f20480102030405060708"
        val parsed = decodeKey(bytes)
        parsed shouldBe key
        parsed.hashCode() shouldBe key.hashCode()

        val restored = parsed.toPublicKey()
        restored shouldBe coseToyKey
        restored.coseKid?.decodeToString() shouldBe "toy-1"
        restored.toCoseKey() shouldBe key
        (parsed == otherCoseToyKey.toCoseKey(keyId = "toy-1".encodeToByteArray())) shouldBe false
    }

    test("AKP keys are decoded regardless of the order of their members") {
        // {-1: pub, 3: alg, -2: priv, 1: kty}
        val parsed = decodeKey("a42048010203040506070803" + "3a0001116f" + "214101" + "0107")
        parsed.type shouldBe akpKeyType
        parsed.keyParams shouldBe CoseKeyParams.AkpParams(coseToyKey.bytes, byteArrayOf(1))
        decodeKey(encodeKey(parsed)) shouldBe parsed
    }

    test("keys the provider does not accept are rejected") {
        val key = coseToyKey.toCoseKey()
        shouldThrow<UnsupportedCryptoException> { coseToyKey.toCoseKey(CoseAlgorithm.Signature.ES256) }
        shouldThrow<UnsupportedCryptoException> {
            key.copy(keyParams = CoseKeyParams.AkpParams(byteArrayOf(1))).toPublicKey()
        }
        shouldThrow<UnsupportedCryptoException> { key.copy(algorithm = null).toPublicKey() }
        shouldThrow<IllegalArgumentException> { requireNotNull(key.keyParams).toPublicKey() }
        shouldThrow<IllegalArgumentException> { decodeKey("a1011863") } // unknown kty 99
        shouldThrow<SerializationException> { decodeKey("a20107224100") } // AKP has no -3 parameter
        shouldThrow<SerializationException> { decodeKey("a201072001") } // pub is no byte string
    }

    test("RSA keys accept contributed RSA algorithms") {
        val publicKey = Signer.Ephemeral { rsa {} }.publicKey
        val key = publicKey.toCoseKey(coseRsaPssSha1)
        key.type shouldBe CoseKeyType.RSA
        decodeKey(encodeKey(key)) shouldBe key
        shouldThrow<IllegalArgumentException> { publicKey.toCoseKey(ToyCoseAlgorithm) }
    }
}
