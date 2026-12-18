package at.asitplus.signum.examples.cosef

import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseCertificateHash
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CriticalHeadersSerializer
import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC8392
import at.asitplus.signum.indispensable.cosef.CwtClaims
import at.asitplus.signum.indispensable.cosef.X5ChainSerializer
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel
import kotlin.time.Instant

/*
 * Application-owned header models used by the COSE examples. `CoseHeader` is an interface: every application declares
 * the parameters it uses, with their labels, in one model for both buckets.
 */

// --8<-- [start:cose-header-model]
    @Serializable
/* (1)! */ data class SigningHeader(
    /* (2)! */ @CborLabel(1) override val algorithm: CoseAlgorithm,
    /* (3)! */ @CborLabel(16) override val type: CoseContentType? = null,
    ) : CoseHeader
// --8<-- [end:cose-header-model]

// --8<-- [start:cose-header-buckets]
@Serializable
data class AppHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm,
/* (1)! */ @CborLabel(-65537) val walletVersion: Int,
/* (2)! */ @SerialName("profile") val profile: String,
/* (3)! */ @CborLabel(4) override val keyId: ByteArray? = null,
) : CoseHeader
// --8<-- [end:cose-header-buckets]

// --8<-- [start:cose-header-x5chain-model]
@Serializable
data class CertificateHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm,
    @CborLabel(33)
/* (1)! */ @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,
/* (2)! */ @CborLabel(34) override val certificateHash: CoseCertificateHash? = null,
) : CoseHeader
// --8<-- [end:cose-header-x5chain-model]

// --8<-- [start:cose-header-crit-model]
@Serializable
data class CriticalHeader(
    @CborLabel(1) override val algorithm: CoseAlgorithm,
    @CborLabel(16) override val type: CoseContentType,
    @CborLabel(2)
/* (1)! */ @Serializable(with = CriticalHeadersSerializer::class)
    override val crit: List<CoseIdentifier>,
) : CoseHeader
// --8<-- [end:cose-header-crit-model]

// --8<-- [start:cose-cwt-header]
    @Serializable
/* (1)! */ data class SensorClaims(
    /* (2)! */ @CborLabel(RFC8392.ISS) override val issuer: String? = null,
        @CborLabel(RFC8392.SUB) override val subject: String? = null,
        @CborLabel(RFC8392.EXP) @Serializable(with = InstantLongSerializer::class) override val expiration: Instant? = null,
        @CborLabel(RFC8392.IAT) @Serializable(with = InstantLongSerializer::class) override val issuedAt: Instant? = null,
    ) : CwtClaims

    @Serializable
    data class CwtHeader(
    /* (3)! */ @CborLabel(CoseHeader.Labels.ALGORITHM) override val algorithm: CoseAlgorithm,
        @CborLabel(CoseHeader.Labels.TYPE) override val type: CoseContentType,
    /* (4)! */ @CborLabel(CoseHeader.Labels.CWT_CLAIMS) override val cwtClaims: SensorClaims,
        @CborLabel(CoseHeader.Labels.CERTIFICATE_CHAIN)
    /* (5)! */ @Serializable(with = X5ChainSerializer::class)
        override val certificateChain: List<ByteArray>? = null,
    ) : CoseHeader
// --8<-- [end:cose-cwt-header]

/** The header of a COSE_Sign body: the signers' algorithms go into the signatures' own buckets. */
@Serializable
data class TypeHeader(
    @CborLabel(16) override val type: CoseContentType,
) : CoseHeader
