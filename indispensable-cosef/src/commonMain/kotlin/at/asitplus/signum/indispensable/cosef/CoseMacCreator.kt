package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.mac.mac
import kotlinx.serialization.KSerializer
import kotlinx.serialization.serializer

/**
 * Creates `COSE_Mac0` messages with the MAC [algorithm] and a copy of [key], mirroring [CoseSigner].
 *
 * The header's algorithm must be [algorithm], and a key ID in the header must match [keyId] when it is set.
 * The `processCritical` callback must accept every label listed in the encoded protected `crit` parameter.
 */
class CoseMacCreator(val algorithm: CoseAlgorithm.MAC, key: ByteArray, keyId: ByteArray? = null) {
    private val key = key.copyOf()
    private val keyId = keyId?.copyOf()
    init {
        val minimumBytes = when (algorithm) {
            CoseAlgorithm.MAC.HS256, CoseAlgorithm.MAC.HS256_64 -> 32
            CoseAlgorithm.MAC.HS384 -> 48
            CoseAlgorithm.MAC.HS512 -> 64
            CoseAlgorithm.MAC.UNOFFICIAL_HS1 -> 20
            else -> throw UnsupportedCryptoException("Unsupported COSE MAC algorithm $algorithm")
        }
        require(this.key.size >= minimumBytes) { "MAC key must contain at least $minimumBytes bytes" }
    }

    /**
     * Creates a `COSE_Mac0` whose buckets are given by [header].
     *
     * @param detached leaves the payload out of the message; the created view holds its bytes in `detachedPayload`
     * @param processCritical must accept every label listed in `crit`
     */
    suspend fun <H : CoseHeader, P> mac0(
        header: CoseHeaderWrapped<H>,
        payload: P,
        payloadSerializer: KSerializer<P>,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseMac0<H, P> {
        require(header.header.algorithm == algorithm) { "MAC algorithm does not match the headers" }
        val headerKeyId = header.header.keyId
        require(keyId == null || headerKeyId == null || keyId.contentEquals(headerKeyId)) { "MAC key ID does not match the headers" }
        header.processCritical(processCritical)
        val bytes = encodePayload(payload, payloadSerializer)
        val tag = algorithm.mac(key, COSE.mac0StructureInput(header.plainProtectedHeader, externalAad, bytes))
        val raw = CoseMac0.Raw(header.plainProtectedHeader, header.unprotectedHeader, if (detached) null else bytes, tag.copyOf())
        return CoseMac0(raw, payload, header, if (detached) bytes else null)
    }

    /** Creates a `COSE_Mac0` while [P] is still reified at the call site. See the non-reified overload. */
    suspend inline fun <H : CoseHeader, reified P> mac0(
        header: CoseHeaderWrapped<H>,
        payload: P,
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseMac0<H, P> = mac0(header, payload, coseCompliantSerializer.serializersModule.serializer<P>(), externalAad, detached, processCritical)

    /**
     * Creates a `COSE_Mac0`. Parameters of [header] whose label is in [unprotectedLabels] go into the unprotected
     * bucket, all others into the protected one.
     */
    suspend fun <H : CoseHeader, P> mac0(
        header: H,
        payload: P,
        payloadSerializer: KSerializer<P>,
        headerSerializer: KSerializer<H>,
        unprotectedLabels: Set<CoseIdentifier> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseMac0<H, P> = mac0(CoseHeaderWrapped(header, headerSerializer, unprotectedLabels), payload, payloadSerializer, externalAad, detached, processCritical)

    /** Creates a `COSE_Mac0` while [H] and [P] are still reified at the call site. See the non-reified overload. */
    suspend inline fun <reified H : CoseHeader, reified P> mac0(
        header: H,
        payload: P,
        unprotectedLabels: Set<CoseIdentifier> = emptySet(),
        externalAad: ByteArray = byteArrayOf(),
        detached: Boolean = false,
        noinline processCritical: (CoseIdentifier) -> Boolean = { false },
    ): CoseMac0<H, P> = mac0(
        header, payload,
        coseCompliantSerializer.serializersModule.serializer<P>(),
        coseCompliantSerializer.serializersModule.serializer<H>(),
        unprotectedLabels, externalAad, detached, processCritical,
    )
}
