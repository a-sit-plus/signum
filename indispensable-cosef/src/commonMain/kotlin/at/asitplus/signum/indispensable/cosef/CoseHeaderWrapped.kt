package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.Cbor
import kotlinx.serialization.serializer

/**
 * An effective COSE [header], i.e. the parameters of the protected and the unprotected bucket combined into one model,
 * together with the placement of its parameters: [unprotectedLabels] lists those in the unprotected bucket, all others
 * are protected.
 *
 * This mirrors `JwsHeaderWrapped` of _Indispensable Josef_. Create it from a header model and the labels to leave
 * unprotected, or let a typed view ([CoseSign1], [CoseMac0], [CoseSign]) decode it from received buckets.
 *
 * Both buckets are checked against [RFC 9052, Section 3](https://www.rfc-editor.org/rfc/rfc9052.html#section-3) over
 * **all** of their labels, including those the header model does not declare: no label occurs twice in a bucket or in
 * both buckets, `crit` is protected, non-empty, free of duplicates and refers to parameters present in the protected
 * bucket, and `IV` and `Partial IV` are mutually exclusive.
 */
class CoseHeaderWrapped<out H : CoseHeader> private constructor(
    val header: H,
    /** Labels of the parameters in the unprotected bucket, including those [header] does not model. */
    val unprotectedLabels: Set<CoseHeaderLabel>,
    /** Labels of the parameters in the protected bucket, including those [header] does not model. */
    val protectedLabels: Set<CoseHeaderLabel>,
    private val wireCriticalLabels: List<CoseHeaderLabel>,
    internal val plainProtectedHeader: ByteArray,
    internal val unprotectedHeader: CborRaw,
) {

    internal fun processCritical(process: (CoseHeaderLabel) -> Boolean) {
        wireCriticalLabels.forEach { require(process(it)) { "Unprocessed critical parameter $it" } }
    }

    override fun equals(other: Any?): Boolean =
        other is CoseHeaderWrapped<*> && header == other.header && unprotectedLabels == other.unprotectedLabels &&
                protectedLabels == other.protectedLabels

    override fun hashCode(): Int = 31 * (31 * header.hashCode() + unprotectedLabels.hashCode()) + protectedLabels.hashCode()

    override fun toString(): String = "CoseHeaderWrapped(header=$header, unprotectedLabels=$unprotectedLabels)"

    companion object {
        /**
         * Splits [header] into a protected and an unprotected bucket: parameters whose label is in [unprotectedLabels]
         * go into the unprotected bucket, all others into the protected one. An empty protected bucket is encoded as a
         * zero-length byte string.
         *
         * @throws IllegalArgumentException if the buckets violate RFC 9052, or [serializer] does not reproduce the
         * algorithm identifier, key ID or critical parameters of [header]
         */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        operator fun <H : CoseHeader> invoke(
            header: H,
            serializer: KSerializer<H>,
            unprotectedLabels: Set<CoseHeaderLabel> = emptySet(),
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> {
            val encoded = CborRaw.deserialize(serialFormat.encodeToByteArray(serializer, header)).requireHeaderMap()
            val (unprotected, protected) = encoded.labelledEntries().partition { it.label in unprotectedLabels }
            val protectedBytes = if (protected.isEmpty()) byteArrayOf() else protected.toMapBytes()
            val wrapped = fromParts(serializer, protectedBytes, CborRaw.deserialize(unprotected.toMapBytes()), serialFormat)
            // Algorithms are compared by identifier: a provider may shadow a built-in identifier, in which case the
            // header decodes to the shadow, while the identifier on the wire is unchanged.
            require(wrapped.header.algorithm?.coseValue == header.algorithm?.coseValue &&
                    wrapped.header.kid.contentEquals(header.kid) &&
                    wrapped.header.criticalHeaders == header.criticalHeaders) { "Header serializer changed authentication parameters" }
            return wrapped
        }

        /** Splits [header] into buckets while [H] is still reified at the call site. See the non-reified overload. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline operator fun <reified H : CoseHeader> invoke(
            header: H,
            unprotectedLabels: Set<CoseHeaderLabel> = emptySet(),
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> = invoke(header, serialFormat.serializersModule.serializer<H>(), unprotectedLabels, serialFormat)

        /**
         * Checks the received buckets and decodes their union as [H]. [protectedHeader] is the content of the protected
         * header byte string (zero-length or an encoded map), [unprotectedHeader] the unprotected header map.
         *
         * @throws IllegalArgumentException if the buckets violate RFC 9052
         * @throws SerializationException if a bucket is malformed or the union does not decode as [H]
         */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        fun <H : CoseHeader> fromParts(
            serializer: KSerializer<H>,
            protectedHeader: ByteArray,
            unprotectedHeader: CborRaw,
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> {
            val protected = if (protectedHeader.isEmpty()) emptyList()
            else CborRaw.deserialize(protectedHeader).requireHeaderMap().labelledEntries()
            val unprotected = unprotectedHeader.requireHeaderMap().labelledEntries()
            val wireCriticalLabels = validateBuckets(protected, unprotected)
            val header = serialFormat.decodeFromByteArray(serializer, (protected + unprotected).toMapBytes())
            val present = (protected + unprotected).mapTo(mutableSetOf()) { it.label }
            require(header.algorithm == null || ALG in present) { "Algorithm must be present on the wire" }
            require(header.kid == null || KID in present) { "Key ID must be present on the wire" }
            require(header.criticalHeaders == null || CRIT in present) { "crit must be present on the wire" }
            return CoseHeaderWrapped(
                header = header,
                unprotectedLabels = unprotected.mapTo(linkedSetOf()) { it.label },
                protectedLabels = protected.mapTo(linkedSetOf()) { it.label },
                wireCriticalLabels = wireCriticalLabels,
                plainProtectedHeader = protectedHeader.copyOf(),
                unprotectedHeader = unprotectedHeader,
            )
        }

        /** Decodes received buckets while [H] is still reified at the call site. See the non-reified overload. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline fun <reified H : CoseHeader> fromParts(
            protectedHeader: ByteArray,
            unprotectedHeader: CborRaw,
            serialFormat: Cbor = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> = fromParts(serialFormat.serializersModule.serializer<H>(), protectedHeader, unprotectedHeader, serialFormat)
    }
}

private val ALG = CoseHeaderLabel.Numeric(1)
private val CRIT = CoseHeaderLabel.Numeric(2)
private val KID = CoseHeaderLabel.Numeric(4)
private val IV = CoseHeaderLabel.Numeric(5)
private val PARTIAL_IV = CoseHeaderLabel.Numeric(6)

/** The empty unprotected bucket. */
internal val EMPTY_HEADER_MAP: CborRaw = CborRaw.deserialize(byteArrayOf(0xA0.toByte()))

internal class LabelledEntry(val label: CoseHeaderLabel, val key: CborRaw, val value: CborRaw)

internal fun CborRaw.requireHeaderMap(): CborRaw {
    if (type != CborRaw.Type.MAP || tags.isNotEmpty()) throw SerializationException("A COSE header bucket must be an untagged map")
    return this
}

internal fun CborRaw.toHeaderLabel(): CoseHeaderLabel = when {
    tags.isNotEmpty() -> throw SerializationException("COSE header labels must not be tagged")
    type == CborRaw.Type.UNSIGNED_INT || type == CborRaw.Type.NEGATIVE_INT -> {
        val value = long()
        if (value !in Int.MIN_VALUE..Int.MAX_VALUE) throw SerializationException("Header label $value exceeds the supported integer range")
        CoseHeaderLabel.Numeric(value.toInt())
    }
    type == CborRaw.Type.TEXT_STRING -> CoseHeaderLabel.Text(text())
    else -> throw SerializationException("COSE header labels must be integers or text strings")
}

internal fun CborRaw.labelledEntries(): List<LabelledEntry> = entries().map { (key, value) -> LabelledEntry(key.toHeaderLabel(), key, value) }

internal fun List<LabelledEntry>.toMapBytes(): ByteArray = CborWriter.map(map { it.key.encoded to it.value.encoded })

/** Validates both buckets and returns the protected `crit` list (RFC 9052, Section 3). */
private fun validateBuckets(protected: List<LabelledEntry>, unprotected: List<LabelledEntry>): List<CoseHeaderLabel> {
    val protectedLabels = protected.map { it.label }
    val unprotectedLabels = unprotected.map { it.label }
    require(protectedLabels.distinct().size == protectedLabels.size) { "Duplicate label in the protected header" }
    require(unprotectedLabels.distinct().size == unprotectedLabels.size) { "Duplicate label in the unprotected header" }
    require(protectedLabels.none { it in unprotectedLabels }) { "Header parameters must not occur in both buckets" }
    require(CRIT !in unprotectedLabels) { "crit must be protected" }
    val all = protectedLabels + unprotectedLabels
    require(!(IV in all && PARTIAL_IV in all)) { "IV and Partial IV are mutually exclusive" }
    return protected.firstOrNull { it.label == CRIT }?.let { crit ->
        val value = crit.value
        if (value.type != CborRaw.Type.ARRAY || value.tags.isNotEmpty()) throw SerializationException("crit must be an array")
        val critical = value.items().map { it.toHeaderLabel() }
        require(critical.isNotEmpty() && critical.distinct().size == critical.size) { "crit must be nonempty and unique" }
        require(CRIT !in critical && protectedLabels.containsAll(critical)) { "crit must refer to present protected parameters" }
        critical
    }.orEmpty()
}

/** Checks that body and signer buckets of a COSE_Sign do not share parameters. */
internal fun requireDisjoint(body: CoseHeaderWrapped<*>, signer: CoseHeaderWrapped<*>) =
    require(((body.protectedLabels + body.unprotectedLabels) intersect (signer.protectedLabels + signer.unprotectedLabels)).isEmpty()) {
        "Body and signer parameters conflict"
    }
