package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.*
import kotlinx.serialization.KSerializer
import kotlinx.serialization.serializer

/**
 * Signs `COSE_Sign1` and `COSE_Sign` messages with existing _Signum_ [Signer]s, mirroring `JwsSigner` of
 * _Indispensable Josef_.
 *
 * The algorithm (and key ID, if any) of a header selects one of the [signers]. A supplied key ID is compared to the
 * key's `coseKid` when available. Every header and key pair is checked before signing, and the payload is serialized
 * once. Typed payloads are encoded as a byte string tagged with 24; a `ByteArray` payload is used as is, and a
 * `CborRaw` payload verbatim.
 * Critical parameters require an explicit `processCritical` callback that accepts every one of them.
 * Signer exceptions and cancellation propagate without wrapping.
 */
class CoseSigner(signers: List<Signer>) {
    private val signers = signers.toList()
    constructor(signer: Signer) : this(listOf(signer))
    init { require(this.signers.isNotEmpty()) { "At least one signer is required" } }

    /**
     * Signs a `COSE_Sign1` whose buckets are given by [header].
     *
     * @param detached leaves the payload out of the message; the created view holds its bytes in `detachedPayload`
     * @param processCritical must accept every label listed in `crit`
     */
    suspend fun <H : CoseHeader, P> sign1(
        header: CoseHeaderWrapped<H>,
        payload: P,
        payloadSerializer: KSerializer<P>,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign1<H, P> {
        processCritical(header.header, processCritical)
        val signer = selectSigner(listOf(header.header))
        val bytes = encodePayload(payload, payloadSerializer)
        val signature = signer.sign(COSE.sign1StructureInput(header.plainProtectedHeader, externalAad, bytes)).signature
        val raw = CoseSign1.Raw(header.plainProtectedHeader, header.unprotectedHeader, if (detached) null else bytes, signature.coseBytes.copyOf())
        return CoseSign1(raw, payload, header, if (detached) bytes else null)
    }

    /** Signs a `COSE_Sign1` while [P] is still reified at the call site. See the non-reified overload. */
    suspend inline fun <H : CoseHeader, reified P> sign1(
        header: CoseHeaderWrapped<H>,
        payload: P,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign1<H, P> = sign1(header, payload, coseCompliantSerializer.serializersModule.serializer<P>(), externalAad, detached, processCritical)

    /**
     * Signs a `COSE_Sign1`. Parameters of [header] whose label is in [unprotectedLabels] go into the unprotected
     * bucket, all others into the protected one.
     */
    suspend fun <H : CoseHeader, P> sign1(
        header: H,
        payload: P,
        payloadSerializer: KSerializer<P>,
        headerSerializer: KSerializer<H>,
        unprotectedLabels: Set<CoseHeaderLabel> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign1<H, P> = sign1(CoseHeaderWrapped(header, headerSerializer, unprotectedLabels), payload, payloadSerializer, externalAad, detached, processCritical)

    /** Signs a `COSE_Sign1` while [H] and [P] are still reified at the call site. See the non-reified overload. */
    suspend inline fun <reified H : CoseHeader, reified P> sign1(
        header: H,
        payload: P,
        unprotectedLabels: Set<CoseHeaderLabel> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign1<H, P> = sign1(
        header, payload,
        coseCompliantSerializer.serializersModule.serializer<P>(),
        coseCompliantSerializer.serializersModule.serializer<H>(),
        unprotectedLabels, externalAad, detached, processCritical,
    )

    /**
     * Signs a `COSE_Sign` with body header [header] and one signature per entry of [signatures]. All signatures are
     * checked before the first signer runs, and body and signature buckets must not share parameters.
     */
    suspend fun <H : CoseHeader, S : CoseHeader, P> sign(
        header: CoseHeaderWrapped<H>,
        payload: P,
        signatures: List<CoseHeaderWrapped<S>>,
        payloadSerializer: KSerializer<P>,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign<H, S, P> {
        val parameters = signatures.toList()
        require(parameters.isNotEmpty()) { "COSE_Sign requires at least one signature" }
        processCritical(header.header, processCritical)
        val selected = parameters.map {
            requireDisjoint(header, it)
            processCritical(it.header, processCritical)
            selectSigner(listOf(it.header, header.header))
        }
        val bytes = encodePayload(payload, payloadSerializer)
        val signed = parameters.zip(selected).map { (signerHeader, signer) ->
            val signature = signer.sign(COSE.signStructureInput(header.plainProtectedHeader, signerHeader.plainProtectedHeader, externalAad, bytes)).signature
            CoseSign.SignatureRaw(signerHeader.plainProtectedHeader, signerHeader.unprotectedHeader, signature.coseBytes.copyOf())
        }
        val raw = CoseSign.Raw(header.plainProtectedHeader, header.unprotectedHeader, if (detached) null else bytes, signed)
        return CoseSign(raw, payload, header, parameters, if (detached) bytes else null)
    }

    /** Signs a `COSE_Sign` while [P] is still reified at the call site. See the non-reified overload. */
    suspend inline fun <H : CoseHeader, S : CoseHeader, reified P> sign(
        header: CoseHeaderWrapped<H>,
        payload: P,
        signatures: List<CoseHeaderWrapped<S>>,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseHeaderLabel) -> Boolean = { false },
    ): CoseSign<H, S, P> = sign(header, payload, signatures, coseCompliantSerializer.serializersModule.serializer<P>(), externalAad, detached, processCritical)

    private fun selectSigner(headers: List<CoseHeader>): Signer {
        val algorithm = headers.firstNotNullOfOrNull { it.algorithm } as? CoseAlgorithm.Signature
            ?: throw IllegalArgumentException("An explicit signature algorithm is required")
        val kid = headers.firstNotNullOfOrNull { it.kid }
        val compatible = signers.filter { matches(algorithm, it) }
        val exact = if (kid == null) emptyList() else compatible.filter { kid.contentEquals(it.publicKey.coseKid) }
        val candidates = when {
            exact.isNotEmpty() -> exact
            compatible.size == 1 && (kid == null || compatible.single().publicKey.coseKid == null) -> compatible
            kid == null -> compatible
            else -> emptyList()
        }
        require(candidates.size == 1) { "Expected one signer matching the COSE algorithm, curve, and key ID" }
        return candidates.single()
    }

    private fun matches(algorithm: CoseAlgorithm.Signature, signer: Signer): Boolean {
        val expected = algorithm.algorithm
        val actual = signer.signatureAlgorithm
        return if (expected is EcdsaAlgorithm && actual is EcdsaAlgorithm) {
            val curve = (signer.publicKey as? EcdsaPublicKey)?.curve ?: return false
            actual.digest == expected.digest && (expected.requiredCurve == null || expected.requiredCurve == curve) &&
                    (actual.requiredCurve == null || actual.requiredCurve == curve)
        } else expected is RsaAlgorithm && expected == actual && (signer.publicKey as? RsaPublicKey)?.let {
            it.bits.number >= expected.minimumKeySize.toUInt() * 8u
        } == true
    }
}
