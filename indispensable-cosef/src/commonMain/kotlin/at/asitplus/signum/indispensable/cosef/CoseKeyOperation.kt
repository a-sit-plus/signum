package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.io.decodeIntOrText
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE key operation (`key_ops`), see RFC 9052 Section 7.1, Table 5. Operations with the same [identifier] are equal.
 * A value outside Table 5 (an integer, or a text string) decodes to an [UNKNOWN] operation that keeps its
 * [identifier].
 */
@Serializable(with = CoseKeyOperationSerializer::class)
open class CoseKeyOperation private constructor(
    /** The name of this operation, as in [toString]: the name of its constant (such as `SIGN`), or `UNKNOWN`. */
    val name: String,
    /** The COSE `key_ops` value: an integer for the operations of RFC 9052 Table 5, or a text string (`int / tstr`). */
    val identifier: CoseIdentifier,
) {
    private constructor(name: String, value: Int) : this(name, CoseIdentifier.Numeric(value))

    /**
     * The integer COSE `key_ops` value.
     *
     * @throws UnsupportedCryptoException if the [identifier] is a text string
     */
    @Deprecated(
        "A key operation can be a text string (RFC 9052 Section 7.1); use identifier",
        ReplaceWith(
            "(identifier as CoseIdentifier.Numeric).value",
            "at.asitplus.signum.indispensable.cosef.CoseIdentifier"
        )
    )
    val value: Int
        get() = when (val id = identifier) {
            is CoseIdentifier.Numeric -> id.value
            is CoseIdentifier.Text -> throw UnsupportedCryptoException("COSE key operation $id has no integer value")
        }

    final override fun equals(other: Any?) = (other is CoseKeyOperation) && (identifier == other.identifier)
    final override fun hashCode() = identifier.hashCode()
    override fun toString(): String = name

    /**
     * A key operation that is not in RFC 9052 Table 5, with the [identifier] it was received with.
     *
     * Match it with `==` or by its [identifier], not with `is UNKNOWN`: a later release may add a constant for the
     * operation, which equals the [UNKNOWN] with the same [identifier].
     */
    class UNKNOWN(identifier: CoseIdentifier) : CoseKeyOperation("UNKNOWN", identifier) {
        override fun toString() = "Unknown COSE key operation (identifier=$identifier)"
    }

    companion object {
        val SIGN = CoseKeyOperation("SIGN", 1)
        val VERIFY = CoseKeyOperation("VERIFY", 2)
        val ENCRYPT = CoseKeyOperation("ENCRYPT", 3)
        val DECRYPT = CoseKeyOperation("DECRYPT", 4)
        val WRAP_KEY = CoseKeyOperation("WRAP_KEY", 5)
        val UNWRAP_KEY = CoseKeyOperation("UNWRAP_KEY", 6)
        val DERIVE_KEY = CoseKeyOperation("DERIVE_KEY", 7)
        val DERIVE_BITS = CoseKeyOperation("DERIVE_BITS", 8)
        val MAC_CREATE = CoseKeyOperation("MAC_CREATE", 9)
        val MAC_VERIFY = CoseKeyOperation("MAC_VERIFY", 10)

        /** The operation of RFC 9052 Table 5 with [identifier], or an [UNKNOWN] operation that keeps it. */
        internal fun of(identifier: CoseIdentifier): CoseKeyOperation = when (identifier) {
            SIGN.identifier -> SIGN
            VERIFY.identifier -> VERIFY
            ENCRYPT.identifier -> ENCRYPT
            DECRYPT.identifier -> DECRYPT
            WRAP_KEY.identifier -> WRAP_KEY
            UNWRAP_KEY.identifier -> UNWRAP_KEY
            DERIVE_KEY.identifier -> DERIVE_KEY
            DERIVE_BITS.identifier -> DERIVE_BITS
            MAC_CREATE.identifier -> MAC_CREATE
            MAC_VERIFY.identifier -> MAC_VERIFY
            else -> UNKNOWN(identifier)
        }
    }
}

/**
 * Serializes a [CoseKeyOperation] as its [identifier][CoseKeyOperation.identifier], an integer or a text string.
 * Decoding keeps a value it does not know as a [CoseKeyOperation.UNKNOWN].
 */
object CoseKeyOperationSerializer : KSerializer<CoseKeyOperation> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseKeyOperationSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseKeyOperation) =
        CoseIdentifierSerializer.serialize(encoder, value.identifier)

    override fun deserialize(decoder: Decoder): CoseKeyOperation =
        decoder.decodeIntOrText(
            { CoseKeyOperation.of(CoseIdentifier.Numeric(it)) },
            { CoseKeyOperation.of(CoseIdentifier.Text(it)) },
        )
}
