@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC8392
import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC9711
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel
import kotlin.time.Instant

/**
 * Test fixture: a claim set with every claim of [CwtClaims], each under its registered key (RFC 8392 Section 4,
 * RFC 9711). Applications define their own claim sets; tests use this one wherever they need the common claims.
 */
@Serializable
internal data class TestCwtClaims(
    @CborLabel(RFC8392.ISS) @SerialName("iss") override val issuer: String? = null,
    @CborLabel(RFC8392.SUB) @SerialName("sub") override val subject: String? = null,
    @CborLabel(RFC8392.AUD) @SerialName("aud") @Serializable(with = CwtAudienceSerializer::class)
    override val audience: List<String>? = null,
    @CborLabel(RFC8392.EXP) @SerialName("exp") @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,
    @CborLabel(RFC8392.NBF) @SerialName("nbf") @Serializable(with = InstantLongSerializer::class)
    override val notBefore: Instant? = null,
    @CborLabel(RFC8392.IAT) @SerialName("iat") @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,
    @CborLabel(RFC8392.CTI) @SerialName("cti") @ByteString override val cwtId: ByteArray? = null,
    @CborLabel(RFC9711.NONCE) @SerialName("Nonce") @ByteString override val nonce: ByteArray? = null,
) : CwtClaims {
    override fun equals(other: Any?): Boolean = other is TestCwtClaims && issuer == other.issuer &&
            subject == other.subject && audience == other.audience && expiration == other.expiration &&
            notBefore == other.notBefore && issuedAt == other.issuedAt && cwtId.contentEquals(other.cwtId) &&
            nonce.contentEquals(other.nonce)

    override fun hashCode(): Int {
        var result = issuer?.hashCode() ?: 0
        result = 31 * result + (subject?.hashCode() ?: 0)
        result = 31 * result + (audience?.hashCode() ?: 0)
        result = 31 * result + (expiration?.hashCode() ?: 0)
        result = 31 * result + (notBefore?.hashCode() ?: 0)
        result = 31 * result + (issuedAt?.hashCode() ?: 0)
        result = 31 * result + (cwtId?.contentHashCode() ?: 0)
        result = 31 * result + (nonce?.contentHashCode() ?: 0)
        return result
    }
}
