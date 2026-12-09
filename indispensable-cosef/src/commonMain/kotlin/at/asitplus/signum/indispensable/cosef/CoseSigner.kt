package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.sign.*
import kotlinx.serialization.KSerializer
import kotlinx.serialization.serializer

/**
 * Signs `COSE_Sign1` and `COSE_Sign` messages with existing _Signum_ [Signer]s, mirroring `JwsSigner` of
 * _Indispensable Josef_.
 *
 * The algorithm (and key ID, if any) of a header selects one of the [signers]. The algorithm must be one of
 * [CoseAlgorithm.Signature.entries] (so that the result can be decoded again) and cryptographically equal to the
 * signer's algorithm; for ECDSA, both must admit the key's curve, and for RSA the key must have the minimum size.
 * A supplied key ID is compared to the key's `coseKid` when available. Every header and key pair is checked before signing, and the payload is serialized
 * once. Typed payloads are encoded as a byte string tagged with 24; a `ByteArray` payload is used as is, and a
 * `CborRaw` payload verbatim.
 * The `processCritical` callback must accept every label listed in the encoded protected `crit` parameters.
 * Signer exceptions and cancellation propagate without wrapping.
 *
 * Like `JwsSigner`, the constructor checks that the algorithm of every signer has a COSE identifier, so that a signer
 * no header could ever select fails early: some algorithm of [CoseAlgorithm.Signature.entries] must be
 * cryptographically equal to it. This is wider than [SignatureAlgorithm.toCoseAlgorithm], because COSE's generic
 * ECDSA algorithms admit any curve: an ECDSA signer with SHA-256 on P-384 has no COSE algorithm of its own, but ES256
 * selects it.
 *
 * @throws IllegalArgumentException if [signers] is empty
 * @throws UnsupportedCryptoException if no COSE signature algorithm is cryptographically equal to the algorithm of a
 * signer
 */
class CoseSigner(signers: List<Signer>) {
    private val signers = signers.toList()

    /** A [CoseSigner] with the single [signer]. */
    constructor(signer: Signer) : this(listOf(signer))

    init {
        require(this.signers.isNotEmpty()) { "At least one signer is required" }
        for (signer in this.signers) {
            if (CoseAlgorithm.Signature.entries.none { it.algorithm.equalsCryptographically(signer.signatureAlgorithm) })
                throw UnsupportedCryptoException("No COSE signature algorithm for ${signer.signatureAlgorithm}")
        }
    }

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
        processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseSign1<H, P> {
        header.processCritical(processCritical)
        val signer = selectSigner(listOf(header.header))
        val bytes = encodePayload(payload, payloadSerializer)
        val signature = signer.sign(COSE.sign1StructureInput(header.plainProtectedHeader, externalAad, bytes)).signature
        val raw = CoseSign1.Raw(header.plainProtectedHeader, header.unprotectedHeader, if (detached) null else bytes, signature.coseBytes)
        return CoseSign1(raw, payload, header, if (detached) bytes else null)
    }

    /** Signs a `COSE_Sign1` while [P] is still reified at the call site. See the non-reified overload. */
    suspend inline fun <H : CoseHeader, reified P> sign1(
        header: CoseHeaderWrapped<H>,
        payload: P,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseIdentifier) -> Boolean = { false },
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
        unprotectedLabels: Set<CoseIdentifier> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseSign1<H, P> = sign1(CoseHeaderWrapped(header, headerSerializer, unprotectedLabels), payload, payloadSerializer, externalAad, detached, processCritical)

    /** Signs a `COSE_Sign1` while [H] and [P] are still reified at the call site. See the non-reified overload. */
    suspend inline fun <reified H : CoseHeader, reified P> sign1(
        header: H,
        payload: P,
        unprotectedLabels: Set<CoseIdentifier> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseSign1<H, P> = sign1(
        header, payload,
        coseCompliantSerializer.serializersModule.serializer<P>(),
        coseCompliantSerializer.serializersModule.serializer<H>(),
        unprotectedLabels, externalAad, detached, processCritical,
    )

    /**
     * Signs a `COSE_Sign` with body header [header] and one signature per entry of [signatures]. All signatures are
     * checked before the first signer runs.
     */
    suspend fun <H : CoseHeader, S : CoseHeader, P> sign(
        header: CoseHeaderWrapped<H>,
        payload: P,
        signatures: List<CoseHeaderWrapped<S>>,
        payloadSerializer: KSerializer<P>,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseSign<H, S, P> {
        val parameters = signatures.toList()
        require(parameters.isNotEmpty()) { "COSE_Sign requires at least one signature" }
        header.processCritical(processCritical)
        val selected = parameters.map {
            it.processCritical(processCritical)
            selectSigner(listOf(it.header, header.header))
        }
        val bytes = encodePayload(payload, payloadSerializer)
        val signed = parameters.zip(selected).map { (signerHeader, signer) ->
            val signature = signer.sign(COSE.signStructureInput(header.plainProtectedHeader, signerHeader.plainProtectedHeader, externalAad, bytes)).signature
            CoseSign.SignatureRaw(signerHeader.plainProtectedHeader, signerHeader.unprotectedHeader, signature.coseBytes)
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
        noinline processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseSign<H, S, P> = sign(header, payload, signatures, coseCompliantSerializer.serializersModule.serializer<P>(), externalAad, detached, processCritical)

    private fun selectSigner(headers: List<CoseHeader>): Signer {
        val algorithm = headers.firstNotNullOfOrNull { it.algorithm } as? CoseAlgorithm.Signature
            ?: throw IllegalArgumentException("An explicit signature algorithm is required")
        val kid = headers.firstNotNullOfOrNull { it.keyId }
        val known = CoseAlgorithm.Signature.entries.any { it === algorithm }
        val compatible = if (known) signers.filter { it.isCompatibleWith(algorithm.algorithm) } else emptyList()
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
}
