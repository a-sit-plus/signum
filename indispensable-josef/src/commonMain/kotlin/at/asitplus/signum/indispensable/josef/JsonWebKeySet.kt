package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString

/**
 * JSON Web Key Set as per [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517#section-5)
 *
 * Unlike RFC 7517 Section 5 asks, decoding does not skip keys it cannot use (a known limitation, see "Unknown Values"
 * in the manual): a key with an unknown `kty` stays in [keys] with a [JwkType.UNKNOWN] [JsonWebKey.type], and a single
 * malformed key fails the whole set.
 */
@Serializable
data class JsonWebKeySet(
    @SerialName("keys")
    val keys: Collection<JsonWebKey>,
) {

    
    @Deprecated(
        "Use joseCompliantSerializer directly; to be removed in the next release",
        ReplaceWith("joseCompliantSerializer.encodeToString(this)", "at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer", "kotlinx.serialization.encodeToString")
    )
    @Throws(Throwable::class)
    fun serialize() =
        joseCompliantSerializer.encodeToString(this)

    companion object {

        @Deprecated(
            "Use joseCompliantSerializer directly; to be removed in the next release",
            ReplaceWith("joseCompliantSerializer.decodeFromString<JsonWebKeySet>(it)", "at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer", "kotlinx.serialization.decodeFromString")
        )
        @Throws(Throwable::class)
        fun deserialize(it: String) =
            joseCompliantSerializer.decodeFromString<JsonWebKeySet>(it)
    }

}
