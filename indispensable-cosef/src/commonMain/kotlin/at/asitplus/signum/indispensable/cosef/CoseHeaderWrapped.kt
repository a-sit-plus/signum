package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.CborView
import at.asitplus.signum.indispensable.cosef.io.CborWriter
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.BinaryFormat
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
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
    val unprotectedLabels: Set<CoseIdentifier>,
    /** Labels of the parameters in the protected bucket, including those [header] does not model. */
    internal val protectedLabels: Set<CoseIdentifier>,
    private val wireCriticalLabels: List<CoseIdentifier>,
    internal val plainProtectedHeader: ByteArray,
    internal val unprotectedHeader: CborRaw,
) {

    internal fun processCritical(process: (CoseIdentifier) -> Boolean) {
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
            unprotectedLabels: Set<CoseIdentifier> = emptySet(),
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> {
            val encoded = CborView.parse(serialFormat.encodeToByteArray(serializer, header)).requireHeaderMap()
            val (unprotected, protected) = encoded.labelledEntries().partition { it.label in unprotectedLabels }
            val protectedBytes = if (protected.isEmpty()) byteArrayOf() else protected.toMapBytes()
            val wrapped = fromBuckets(serializer, protectedBytes, CborRaw.wrapFresh(unprotected.toMapBytes()), serialFormat, ::misuse)
            // Algorithms are compared by identifier: a provider may shadow a built-in identifier, in which case the
            // header decodes to the shadow, while the identifier on the wire is unchanged.
            require(wrapped.header.algorithm?.identifier == header.algorithm?.identifier &&
                    wrapped.header.keyId.contentEquals(header.keyId) &&
                    wrapped.header.crit == header.crit) { "Header serializer changed authentication parameters" }
            return wrapped
        }

        /** Splits [header] into buckets while [H] is still reified at the call site. See the non-reified overload. */
        @Throws(IllegalArgumentException::class, SerializationException::class)
        inline operator fun <reified H : CoseHeader> invoke(
            header: H,
            unprotectedLabels: Set<CoseIdentifier> = emptySet(),
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> = invoke(header, serialFormat.serializersModule.serializer<H>(), unprotectedLabels, serialFormat)

        /**
         * Checks the received buckets and decodes their union as [H]. [protectedHeader] is the content of the protected
         * header byte string (zero-length or an encoded map), [unprotectedHeader] the unprotected header map.
         *
         * @throws SerializationException if a bucket is malformed or violates RFC 9052, or if the union does not decode
         * as [H]. Whatever [serializer] throws becomes the cause of a [SerializationException], except an
         * [UnsupportedCryptoException], which passes unchanged.
         */
        @Throws(SerializationException::class, UnsupportedCryptoException::class)
        fun <H : CoseHeader> fromParts(
            serializer: KSerializer<H>,
            protectedHeader: ByteArray,
            unprotectedHeader: CborRaw,
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> = fromBuckets(serializer, protectedHeader, unprotectedHeader, serialFormat, ::decodingFailure)

        /**
         * Checks the buckets and decodes their union as [H], like [fromParts]. A violation of RFC 9052 is reported
         * through [fail]: a decoding failure for received buckets, caller misuse for created ones.
         */
        private fun <H : CoseHeader> fromBuckets(
            serializer: KSerializer<H>,
            protectedHeader: ByteArray,
            unprotectedHeader: CborRaw,
            serialFormat: BinaryFormat,
            fail: (String) -> Nothing,
        ): CoseHeaderWrapped<H> {
            val protected = if (protectedHeader.isEmpty()) emptyList()
            else CborView.parse(protectedHeader).requireHeaderMap().labelledEntries()
            val unprotected = unprotectedHeader.view.requireHeaderMap().labelledEntries()
            val wireCriticalLabels = validateBuckets(protected, unprotected, fail)
            val header = decodingStep("COSE header") {
                serialFormat.decodeFromByteArray(serializer, (protected + unprotected).toMapBytes())
            }
            val present = (protected + unprotected).mapTo(mutableSetOf()) { it.label }
            if (header.algorithm != null && ALG !in present) fail("Algorithm must be present on the wire")
            if (header.keyId != null && KID !in present) fail("Key ID must be present on the wire")
            if (header.crit != null && CRIT !in present) fail("crit must be present on the wire")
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
        @Throws(SerializationException::class, UnsupportedCryptoException::class)
        inline fun <reified H : CoseHeader> fromParts(
            protectedHeader: ByteArray,
            unprotectedHeader: CborRaw,
            // BinaryFormat, not Cbor: kotlinx has no structured CBOR, so coseCompliantSerializer is our own wrapper.
            // Deliberately this generic, so that moving to upstream CBOR later breaks nothing.
            serialFormat: BinaryFormat = coseCompliantSerializer,
        ): CoseHeaderWrapped<H> = fromParts(serialFormat.serializersModule.serializer<H>(), protectedHeader, unprotectedHeader, serialFormat)
    }
}

private fun decodingFailure(message: String): Nothing = throw SerializationException(message)

private fun misuse(message: String): Nothing = throw IllegalArgumentException(message)

internal val ALG = CoseIdentifier.Numeric(CoseHeader.Labels.ALGORITHM.toInt())
private val CRIT = CoseIdentifier.Numeric(CoseHeader.Labels.CRIT.toInt())
private val KID = CoseIdentifier.Numeric(CoseHeader.Labels.KEY_ID.toInt())
private val IV = CoseIdentifier.Numeric(CoseHeader.Labels.IV.toInt())
private val PARTIAL_IV = CoseIdentifier.Numeric(CoseHeader.Labels.PARTIAL_IV.toInt())

internal class LabelledEntry(val label: CoseIdentifier, val key: CborView, val value: CborView)

internal fun CborView.requireHeaderMap(): CborView {
    if (type != CborRaw.Type.MAP || tags.isNotEmpty()) throw SerializationException("A COSE header bucket must be an untagged map")
    return this
}

internal fun CborView.toHeaderLabel(): CoseIdentifier = when {
    tags.isNotEmpty() -> throw SerializationException("COSE header labels must not be tagged")
    type == CborRaw.Type.UNSIGNED_INT || type == CborRaw.Type.NEGATIVE_INT -> {
        val value = long()
        if (value !in Int.MIN_VALUE..Int.MAX_VALUE) throw SerializationException("Header label $value exceeds the supported integer range")
        CoseIdentifier.Numeric(value.toInt())
    }
    type == CborRaw.Type.TEXT_STRING -> CoseIdentifier.Text(text())
    else -> throw SerializationException("COSE header labels must be integers or text strings")
}

internal fun CborView.labelledEntries(): List<LabelledEntry> = entries().map { (key, value) -> LabelledEntry(key.toHeaderLabel(), key, value) }

internal fun List<LabelledEntry>.toMapBytes(): ByteArray = CborWriter.map(map { it.key.encoded() to it.value.encoded() })

/**
 * Validates both buckets and returns the protected `crit` list (RFC 9052, Section 3). A violation is reported through
 * [fail].
 */
private fun validateBuckets(
    protected: List<LabelledEntry>,
    unprotected: List<LabelledEntry>,
    fail: (String) -> Nothing,
): List<CoseIdentifier> {
    // Hash sets keep every check linear in the number of labels; received headers can hold very many.
    val protectedLabels = protected.mapTo(HashSet(protected.size)) { it.label }
    val unprotectedLabels = unprotected.mapTo(HashSet(unprotected.size)) { it.label }
    if (protectedLabels.size != protected.size) fail("Duplicate label in the protected header")
    if (unprotectedLabels.size != unprotected.size) fail("Duplicate label in the unprotected header")
    if (protectedLabels.any { it in unprotectedLabels }) fail("Header parameters must not occur in both buckets")
    if (CRIT in unprotectedLabels) fail("crit must be protected")
    fun present(label: CoseIdentifier) = label in protectedLabels || label in unprotectedLabels
    if (present(IV) && present(PARTIAL_IV)) fail("IV and Partial IV are mutually exclusive")
    return protected.firstOrNull { it.label == CRIT }?.let { crit ->
        val value = crit.value
        if (value.type != CborRaw.Type.ARRAY || value.tags.isNotEmpty()) fail("crit must be an array")
        val critical = value.items().map { it.toHeaderLabel() }
        if (critical.isEmpty() || critical.toHashSet().size != critical.size) fail("crit must be nonempty and unique")
        if (CRIT in critical || !protectedLabels.containsAll(critical)) fail("crit must refer to present protected parameters")
        critical
    }.orEmpty()
}
