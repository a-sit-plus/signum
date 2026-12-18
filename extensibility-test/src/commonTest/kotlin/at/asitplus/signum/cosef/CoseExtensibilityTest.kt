@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.cosef

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.*
import kotlinx.serialization.cbor.*
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Instant

@Serializable
private data class NestedValue(val scope: String, val version: Int)

@Serializable
private data class Claims(
    @CborLabel(1) override val issuer: String,
    @CborLabel(6) @Serializable(with = InstantLongSerializer::class) override val issuedAt: Instant,
) : CwtClaims

/** One effective header for both buckets; `route` and `kid` are placed in the unprotected bucket. */
@Serializable
private data class Header(
    @CborLabel(1) override val algorithm: CoseAlgorithm,
    @CborLabel(-65537) val required: NestedValue,
    @SerialName("application") val application: String,
    @CborLabel(33) @Serializable(with = X5ChainSerializer::class) override val certificateChain: List<ByteArray>? = null,
    @CborLabel(2) @Serializable(with = CriticalHeadersSerializer::class) override val crit: List<CoseIdentifier>? = null,
    @CborLabel(15) override val cwtClaims: Claims? = null,
    @SerialName("route") val route: String? = null,
    @CborLabel(4) @ByteString override val keyId: ByteArray? = null,
) : CoseHeader

private val UNPROTECTED = setOf<CoseIdentifier>(CoseIdentifier.Text("route"), CoseIdentifier.Numeric(4))

@Serializable
private data class Body(@CborLabel(16) override val type: CoseContentType) : CoseHeader

@Serializable
private data class Payload(val name: String)

@Serializable
private data class NestedMessages(val sign: CoseSign1<Header, Payload>, val mac: CoseMac0<Header, Payload>)

@Serializable
@CborArray
private data class ReceivedEnvelope(
    @ByteString val protected: ByteArray,
    val unprotected: Header,
    @ByteString val payload: ByteArray?,
    @ByteString val authentication: ByteArray,
)

private fun headers(algorithm: CoseAlgorithm, route: String? = null, kid: ByteArray? = null) =
    Header(algorithm, NestedValue("wallet", 1), "vck", listOf(byteArrayOf(1, 2)), cwtClaims = Claims("issuer", Instant.fromEpochSeconds(42)), route = route, keyId = kid)

private class CountingSigner(private val delegate: Signer) : Signer by delegate {
    var calls = 0
    override suspend fun sign(data: SignatureInput): SignatureResult<*> { calls++; return delegate.sign(data) }
}

private class CountingPayloadSerializer : KSerializer<Payload> by Payload.serializer() {
    var calls = 0
    override fun serialize(encoder: Encoder, value: Payload) { calls++; Payload.serializer().serialize(encoder, value) }
}

val CoseExtensibilityTest by matrixSuite {
    Signum.installSupreme()

    "External required header models sign, decode, verify, and compose" {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val aad = byteArrayOf(7, 8)
        val sign = CoseSigner(signer).sign1(headers(CoseAlgorithm.Signature.ES256, route = "peer"), Payload("alice"), UNPROTECTED, externalAad = aad)
        val bytes = sign.encodeToByteArray()
        val raw = CoseSign1.Raw(bytes)
        val decoded = raw.typed<Header, Payload>()
        decoded.header.required shouldBe NestedValue("wallet", 1)
        decoded.header.certificateChain!!.single() shouldBe byteArrayOf(1, 2)
        decoded.header.cwtClaims shouldBe Claims("issuer", Instant.fromEpochSeconds(42))
        decoded.header.route shouldBe "peer"
        decoded.unprotectedLabels shouldBe setOf(CoseIdentifier.Text("route"))
        decoded.payload shouldBe Payload("alice")
        signer.makeVerifier().verify(decoded.signatureInput(aad), decoded.signature) shouldBe SignatureVerifier.Success
        shouldThrowAny { signer.makeVerifier().verify(decoded.signatureInput(), decoded.signature) }
        decoded.encodeToByteArray() shouldBe bytes
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe bytes

        val key = ByteArray(32) { it.toByte() }
        val mac = CoseMacCreator(CoseAlgorithm.MAC.HS256, key).mac0(headers(CoseAlgorithm.MAC.HS256, route = "peer"), Payload("alice"), UNPROTECTED, externalAad = aad)
        val nested = coseCompliantSerializer.encodeToByteArray(NestedMessages(sign, mac))
        val roundtrip = coseCompliantSerializer.decodeFromByteArray(NestedMessages.serializer(), nested)
        CoseAlgorithm.MAC.HS256.mac(key, roundtrip.mac.macInput(aad)) shouldBe roundtrip.mac.tag
        roundtrip.sign.header.route shouldBe "peer"
        coseCompliantSerializer.encodeToByteArray(roundtrip) shouldBe nested
    }

    "Attached empty and detached payloads authenticate the same bytes but retain different envelopes" {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val coseSigner = CoseSigner(signer)
        val attached = coseSigner.sign1(headers(CoseAlgorithm.Signature.ES256), byteArrayOf())
        val detached = coseSigner.sign1(headers(CoseAlgorithm.Signature.ES256), byteArrayOf(), detached = true)
        val decoded = CoseSign1<Header, ByteArray>(detached.encodeToByteArray())
        attached.isDetached shouldBe false
        decoded.isDetached shouldBe true
        decoded.payload shouldBe null
        detached.detachedPayload shouldBe byteArrayOf()
        decoded.detachedPayload shouldBe null
        shouldThrowAny { decoded.signatureInput() }
        attached.signatureInput() shouldBe decoded.signatureInput(detachedPayload = byteArrayOf())
        signer.makeVerifier().verify(decoded.signatureInput(detachedPayload = byteArrayOf()), decoded.signature) shouldBe SignatureVerifier.Success
        val key = ByteArray(32)
        val mac = CoseMacCreator(CoseAlgorithm.MAC.HS256, key).mac0(headers(CoseAlgorithm.MAC.HS256), byteArrayOf(), detached = true)
        val decodedMac = CoseMac0<Header, ByteArray>(mac.encodeToByteArray())
        decodedMac.isDetached shouldBe true
        shouldThrowAny { decodedMac.macInput() }
        CoseAlgorithm.MAC.HS256.mac(key, decodedMac.macInput(detachedPayload = byteArrayOf())) shouldBe decodedMac.tag
        val serializer = CountingPayloadSerializer()
        val typedDetached = coseSigner.sign1(headers(CoseAlgorithm.Signature.ES256), Payload("external"), serializer, Header.serializer(), detached = true)
        serializer.calls shouldBe 1
        val received = CoseSign1<Header, Payload>(typedDetached.encodeToByteArray())
        signer.makeVerifier().verify(received.signatureInput(detachedPayload = typedDetached.detachedPayload), received.signature) shouldBe SignatureVerifier.Success
    }

    "Both empty protected representations retain real signature and MAC validity" {
        val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val payload = byteArrayOf(1, 2, 3)
        val key = ByteArray(32)
        for (protected in listOf(byteArrayOf(), byteArrayOf(0xA0.toByte()))) {
            val input = COSE.sign1StructureInput(protected, payload = payload)
            val signature = signer.sign(input).signature
            val encoded = coseCompliantSerializer.encodeToByteArray(ReceivedEnvelope(protected, headers(CoseAlgorithm.Signature.ES256), payload, signature.coseBytes))
            val decoded = CoseSign1<Header, ByteArray>(encoded)
            signer.makeVerifier().verify(decoded.signatureInput(), decoded.signature) shouldBe SignatureVerifier.Success
            decoded.encodeToByteArray() shouldBe encoded
            coseCompliantSerializer.encodeToByteArray(decoded) shouldBe encoded

            val mac = CoseAlgorithm.MAC.HS256.mac(key, COSE.mac0StructureInput(protected, payload = payload))
            val macEncoded = coseCompliantSerializer.encodeToByteArray(ReceivedEnvelope(protected, headers(CoseAlgorithm.MAC.HS256), payload, mac))
            val macDecoded = CoseMac0<Header, ByteArray>(macEncoded)
            CoseAlgorithm.MAC.HS256.mac(key, macDecoded.macInput()) shouldBe macDecoded.tag
            macDecoded.encodeToByteArray() shouldBe macEncoded
        }
    }

    "Mismatches, conflicts, and unprocessed critical parameters fail before signing" {
        val signer = CountingSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })
        val signing = CoseSigner(signer)
        shouldThrowAny { signing.sign1(headers(CoseAlgorithm.Signature.RS256), Payload("x")) }
        val wrongCurve = CountingSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_384_R_1 } })
        shouldThrowAny { CoseSigner(wrongCurve).sign1(headers(CoseAlgorithm.Signature.ESP256), Payload("x")) }
        wrongCurve.calls shouldBe 0
        val critical = headers(CoseAlgorithm.Signature.ES256).copy(crit = listOf(CoseIdentifier.Numeric(-65537)))
        shouldThrowAny { signing.sign1(critical, Payload("x")) }
        // a critical parameter must not be placed in the unprotected bucket, and crit itself must stay protected
        shouldThrowAny { signing.sign1(critical, Payload("x"), setOf(CoseIdentifier.Numeric(-65537)), processCritical = { true }) }
        shouldThrowAny { signing.sign1(critical, Payload("x"), setOf(CoseIdentifier.Numeric(2)), processCritical = { true }) }
        signer.publicKey.coseKid = byteArrayOf(1)
        shouldThrowAny { signing.sign1(headers(CoseAlgorithm.Signature.ES256, route = "peer", kid = byteArrayOf(2)), Payload("x"), UNPROTECTED) }
        signer.calls shouldBe 0
        signing.sign1(critical, Payload("x"), processCritical = { it == CoseIdentifier.Numeric(-65537) })
        signer.calls shouldBe 1
        shouldThrowAny { CoseMacCreator(CoseAlgorithm.MAC.HS256, ByteArray(32)).mac0(headers(CoseAlgorithm.MAC.HS512), Payload("x")) }
    }

    "Multiple EC and RSA signatures share one payload serialization and preserve order" {
        val signers = listOf(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }, Signer.Ephemeral { rsa { bits = 2048; digest = Digest.SHA256; padding = RsaAlgorithm.Padding.PSS } })
        val parameters = listOf(CoseAlgorithm.Signature.ES256, CoseAlgorithm.Signature.PS256)
            .map { CoseHeaderWrapped(headers(it, route = "peer"), UNPROTECTED) }
        val serializer = CountingPayloadSerializer()
        val signed = CoseSigner(signers).sign(CoseHeaderWrapped(Body(CoseContentType.MediaType("application/test"))), Payload("alice"), parameters, serializer)
        serializer.calls shouldBe 1
        val bytes = signed.encodeToByteArray()
        val decoded = CoseSign.Raw(bytes).typed<Body, Header, Payload>()
        for (index in signers.indices) {
            signers[index].makeVerifier().verify(decoded.signatureInput(index), decoded.signatures[index]) shouldBe SignatureVerifier.Success
            decoded.raw.signatures[index].plainProtectedHeader shouldBe signed.raw.signatures[index].plainProtectedHeader
            decoded.signerHeaders[index].route shouldBe "peer"
        }
        decoded.encodeToByteArray() shouldBe bytes
        coseCompliantSerializer.encodeToByteArray(decoded) shouldBe bytes
        // Every signature covers the body's protected bytes; only one covers each signer's protected bytes.
        decoded.raw.plainProtectedHeader[decoded.raw.plainProtectedHeader.lastIndex] = 'X'.code.toByte()
        for (index in signers.indices) {
            shouldThrowAny { signers[index].makeVerifier().verify(decoded.signatureInput(index), decoded.signatures[index]) }
        }
        val signerTampered = CoseSign.Raw(bytes).typed<Body, Header, Payload>()
        signerTampered.raw.signatures[0].plainProtectedHeader[2] = 0x27
        shouldThrowAny { signers[0].makeVerifier().verify(signerTampered.signatureInput(0), signerTampered.signatures[0]) }
        signers[1].makeVerifier().verify(signerTampered.signatureInput(1), signerTampered.signatures[1]) shouldBe SignatureVerifier.Success
        val single = CoseSigner(signers[0]).sign(CoseHeaderWrapped(Body(CoseContentType.MediaType("application/test"))), Payload("alice"), parameters.take(1))
        val sign1 = CoseSigner(signers[0]).sign1(headers(CoseAlgorithm.Signature.ES256, route = "peer"), Payload("alice"), UNPROTECTED)
        single.signatureInput(0).contentEquals(sign1.signatureInput()) shouldBe false
    }

    "All multi-signature parameters are checked before the first signer runs" {
        val signer = CountingSigner(Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } })
        val parameters = listOf(CoseAlgorithm.Signature.ES256, CoseAlgorithm.Signature.RS256).map { CoseHeaderWrapped(headers(it)) }
        shouldThrowAny { CoseSigner(signer).sign(CoseHeaderWrapped(EmptyCoseHeader), Payload("alice"), parameters) }
        signer.calls shouldBe 0
    }

    "Signer failures and cancellation propagate" {
        val original = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        val failure = CancellationException("cancel signing")
        val cancelling = object : Signer by original { override suspend fun sign(data: SignatureInput): SignatureResult<*> = throw failure }
        shouldThrow<CancellationException> { CoseSigner(cancelling).sign1(headers(CoseAlgorithm.Signature.ES256), Payload("x")) } shouldBe failure
    }
}
