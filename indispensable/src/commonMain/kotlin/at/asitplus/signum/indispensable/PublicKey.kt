package at.asitplus.signum.indispensable

import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.io.MultiBase
import at.asitplus.io.UVarInt
import at.asitplus.io.multibaseDecode
import at.asitplus.io.multibaseEncode
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey

/**
 * Representation of a public key structure
 */
interface PublicKey : WithSourceRepresentation {

    /**
     * This is meant for storing additional properties, which may be relevant for certain use cases.
     * For example, Json Web Keys or Cose Keys may define an arbitrary key IDs.
     * This is not meant for Algorithm parameters! If an algorithm needs parameters, the implementing classes should be extended
     */
    //must be serializable, therefore <String,String>
    val additionalProperties: MutableMap<String, String>

    /** Representation of the key in DID format */
    val didEncoded: String get() =
        PREFIX_DID_KEY +
                (didCodec.encodeToByteArray() + didKeyBytes).multibaseEncode(MultiBase.Base.BASE58_BTC)
    val didCodec: UVarInt
    val didKeyBytes: ByteArray

    @SignumInternals
    class Unknown internal constructor(
        source: SubjectPublicKeyInfo,
        lookupResult: () -> UnsupportedCryptoException,
    ) : PublicKey, ServiceLoader.UnknownShim(source, lookupResult) {
        override val didKeyBytes get() = fails
        override val didCodec get() = fails
        override val additionalProperties: MutableMap<String, String> get() = fails
    }

    companion object {
        init { Signum.installIndispensable() }

        /**
         * The longest did:key [fromDid] decodes, in characters. The largest keys in practice (ML-DSA-87, 16384-bit
         * RSA) take about 3.5k characters; longer input is rejected before base58 decoding, whose cost grows
         * quadratically with the length.
         */
        internal const val MAX_DID_KEY_LENGTH: Int = 8192

        /**
         * Parses a DID representation of a public key and
         * reconstructs the corresponding [PublicKey] from it.
         *
         * did:key itself is base58btc only, but this accepts the key in any multibase encoding; [didEncoded] always
         * writes base58btc, so use that as the key's identifier rather than [input]. A fragment must name the key
         * itself, as in a verification method (`did:key:<id>#<id>`).
         * @throws IllegalArgumentException if [input] is longer than 8192 characters, or if it has a fragment that names
         * anything but the key itself
         * @throws Throwable all sorts of exception on invalid input
         */
        @Throws(Throwable::class)
        fun fromDid(input: String): PublicKey {
            require(input.length <= MAX_DID_KEY_LENGTH) {
                "did:key is ${input.length} characters long, decoding accepts at most $MAX_DID_KEY_LENGTH"
            }
            val methodSpecificId = multiKeyRemovePrefix(input)
            val bytes = methodSpecificId.substringBefore("#")
            if ('#' in methodSpecificId) require(methodSpecificId.substringAfter("#") == bytes) {
                "The fragment of a did:key must name the key itself"
            }
            val decoded = bytes.multibaseDecode()
                ?: throw IndexOutOfBoundsException("Unsupported multibase encoding")
            val (codec, codecLength) = UVarInt.fromByteArrayPermissive(decoded)
            val keyBytes = decoded.copyOfRange(codecLength, decoded.size)

            return ServiceLoader.load<Asn1PublicKeyFormatProvider>().get(codec) {
                decodeFromDidKey(it, keyBytes)
            }
        }

    }

    @Deprecated(message = "Public key types migrated out of PublicKey as part of providerization",
        replaceWith = ReplaceWith("EcdsaPublicKey", "at.asitplus.signum.indispensable.sign.EcdsaPublicKey"))
    typealias EC = EcdsaPublicKey
    @Deprecated(message = "Public key types migrated out of PublicKey as part of providerization",
        replaceWith = ReplaceWith("RsaPublicKey", "at.asitplus.signum.indispensable.sign.RsaPublicKey"))
    typealias RSA = RsaPublicKey
}

/** Implemented by types that can be converted to a [PublicKey] using [toPublicKey]. */
interface SpecializedPublicKey {
    /** Returns the public key, throwing when parameters are missing, invalid, or unsupported. */
    @Throws(Throwable::class)
    fun toPublicKey(): PublicKey

    @Deprecated("Renamed to toPublicKey", ReplaceWith("toPublicKey()"))
    @Throws(Throwable::class)
    fun toCryptoPublicKey(): PublicKey = toPublicKey()
}

/** Alias of [equals] provided for convenience (and alignment with [SpecializedPublicKey]) */
fun PublicKey.equalsCryptographically(other: PublicKey) =
    equals(other)

/** Whether the actual underlying key (irrespective of any format-specific metadata) is equal */
fun SpecializedPublicKey.equalsCryptographically(other: PublicKey) =
    catchingUnwrapped { toPublicKey() }.getOrNull()?.equalsCryptographically(other) ?: false

/** Whether the actual underlying key (irrespective of any format-specific metadata) is equal */
fun SpecializedPublicKey.equalsCryptographically(other: SpecializedPublicKey) =
    catchingUnwrapped { toPublicKey() }.getOrNull()?.let { other.equalsCryptographically(it) } ?: false

/** Whether the actual underlying key (irrespective of any format-specific metadata) is equal */
fun PublicKey.equalsCryptographically(other: SpecializedPublicKey) =
    other.equalsCryptographically(this)

private const val PREFIX_DID_KEY = "did:key:"

@Throws(Throwable::class)
private fun multiKeyRemovePrefix(keyId: String): String =
    keyId.takeIf { it.startsWith(PREFIX_DID_KEY) }?.removePrefix(PREFIX_DID_KEY)
        ?: throw IllegalArgumentException("Input does not specify public key")

/** Deprecated alias of [PublicKey]. */
@Deprecated("Renamed to PublicKey", ReplaceWith("PublicKey", "at.asitplus.signum.indispensable.PublicKey"))
typealias CryptoPublicKey = PublicKey

/** Deprecated alias of [SpecializedPublicKey]. */
@Deprecated("Renamed to SpecializedPublicKey", ReplaceWith("SpecializedPublicKey", "at.asitplus.signum.indispensable.SpecializedPublicKey"))
typealias SpecializedCryptoPublicKey = SpecializedPublicKey
