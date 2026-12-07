package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.Enumeration

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import at.asitplus.signum.indispensable.cosef.io.decodeIntExact
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * COSE key operation (`key_ops`), see RFC 9052 Section 7.1, Table 5. Values are compared by identity; [entries] lists
 * all of them.
 */
@Serializable(with = CoseKeyOperationSerializer::class)
class CoseKeyOperation private constructor(
    /** The name of this operation, as the former enum constant. */
    val name: String,
    /** The COSE `key_ops` value. */
    val value: Int,
) {
    override fun toString(): String = name

    companion object : Enumeration<CoseKeyOperation> {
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

        override val entries: Set<CoseKeyOperation> by lazy {
            linkedSetOf(
                SIGN, VERIFY, ENCRYPT, DECRYPT, WRAP_KEY, UNWRAP_KEY, DERIVE_KEY, DERIVE_BITS, MAC_CREATE, MAC_VERIFY
            )
        }

        @Deprecated("CoseKeyOperation is no longer an enum", ReplaceWith("entries.toTypedArray()"))
        fun values(): Array<CoseKeyOperation> = entries.toTypedArray()

        @Deprecated(
            "CoseKeyOperation is no longer an enum",
            ReplaceWith(
                "entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException(\"No CoseKeyOperation named \$name\")"
            )
        )
        fun valueOf(name: String): CoseKeyOperation =
            entries.firstOrNull { it.name == name } ?: throw IllegalArgumentException("No CoseKeyOperation named $name")
    }
}


object CoseKeyOperationSerializer : KSerializer<CoseKeyOperation> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("CoseKeyOperationSerializer", PrimitiveKind.INT)

    override fun serialize(encoder: Encoder, value: CoseKeyOperation) {
        value.let { encoder.encodeInt(it.value) }
    }

    override fun deserialize(decoder: Decoder): CoseKeyOperation {
        val decoded = decoder.decodeIntExact()
        return CoseKeyOperation.entries.first { it.value == decoded }
    }

}