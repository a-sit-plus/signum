@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC8392
import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys.RFC9711
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborLabel
import kotlin.time.Instant

/**
 * Common claims of a CBOR Web Token (CWT) for application-defined claim sets, none of which are required. This
 * mirrors `JwtPayload` of _Indispensable Josef_; use it as the type of [CoseHeader.cwtClaims] or of a COSE payload.
 *
 * Serialization annotations are documentation only and are not inherited: implementations must declare their own
 * labels (see [CwtClaimKeys]) and annotate [expiration], [notBefore] and [issuedAt] with
 * `@Serializable(with = InstantLongSerializer::class)` themselves, to read every NumericDate representation, and
 * [audience] with `@Serializable(with = CwtAudienceSerializer::class)`, to accept both forms of `aud`.
 *
 * See [RFC 8392, Section 3](https://www.rfc-editor.org/rfc/rfc8392.html#section-3).
 */
interface CwtClaims {
    /** `iss`: the issuer, a StringOrURI (RFC 8392, Section 3.1.1). */
    @CborLabel(RFC8392.ISS)
    @SerialName("iss")
    val issuer: String? get() = null

    /** `sub`: the subject, a StringOrURI (RFC 8392, Section 3.1.2). */
    @CborLabel(RFC8392.SUB)
    @SerialName("sub")
    val subject: String? get() = null

    /**
     * `aud`: the audience, a StringOrURI or an array of them (RFC 8392, Section 3.1.3). Both forms decode to a list,
     * a single text string to a one-element list. [CwtAudienceSerializer] writes a single audience back as a text
     * string.
     */
    @CborLabel(RFC8392.AUD)
    @SerialName("aud")
    @Serializable(with = CwtAudienceSerializer::class)
    val audience: List<String>? get() = null

    /** `exp`: the expiration time, a NumericDate (RFC 8392, Section 3.1.4). */
    @CborLabel(RFC8392.EXP)
    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant? get() = null

    /** `nbf`: the time before which the CWT must not be accepted, a NumericDate (RFC 8392, Section 3.1.5). */
    @CborLabel(RFC8392.NBF)
    @SerialName("nbf")
    @Serializable(with = InstantLongSerializer::class)
    val notBefore: Instant? get() = null

    /** `iat`: the time the CWT was issued, a NumericDate (RFC 8392, Section 3.1.6). */
    @CborLabel(RFC8392.IAT)
    @SerialName("iat")
    @Serializable(with = InstantLongSerializer::class)
    val issuedAt: Instant? get() = null

    /** `cti`: the CWT ID, a byte string (RFC 8392, Section 3.1.7). */
    @CborLabel(RFC8392.CTI)
    @SerialName("cti")
    val cwtId: ByteArray? get() = null

    /** `Nonce`: a nonce, a byte string (RFC 9711, Section 4.1). */
    @CborLabel(RFC9711.NONCE)
    @SerialName("Nonce")
    val nonce: ByteArray? get() = null
}

/**
 * Keys (labels) of CWT claims and confirmation methods, as constants for `@CborLabel` annotations. This mirrors
 * `JwtClaimNames` of _Indispensable Josef_.
 */
@Suppress("Unused")
object CwtClaimKeys {
    /**
     * Claim keys from the [IANA CWT registries](https://www.iana.org/assignments/cwt/cwt.xhtml), grouped by the
     * specification that defines them.
     */
    object IanaRegistered {

        /** The "CBOR Web Token (CWT) Claims" registry, RFC 8392, Section 9.1. */
        object ClaimKeys {
            /** Claims of RFC 8392, Section 4. */
            object RFC8392 {
                /** RFC 8392, Section 3.1.1: Issuer */
                const val ISS = 1L

                /** RFC 8392, Section 3.1.2: Subject */
                const val SUB = 2L

                /** RFC 8392, Section 3.1.3: Audience */
                const val AUD = 3L

                /** RFC 8392, Section 3.1.4: Expiration Time */
                const val EXP = 4L

                /** RFC 8392, Section 3.1.5: Not Before */
                const val NBF = 5L

                /** RFC 8392, Section 3.1.6: Issued At */
                const val IAT = 6L

                /** RFC 8392, Section 3.1.7: CWT ID (`jti` in JWT) */
                const val CTI = 7L
            }

            /** Proof-of-possession key semantics for CWTs. */
            object RFC8747 {
                /** RFC 8747, Section 3.1: Confirmation */
                const val CNF = 8L
            }

            /** OAuth 2.0 Token Exchange. */
            object RFC8693 {
                /** RFC 8693, Section 4.2: Scope */
                const val SCOPE = 9L
            }

            /** Authentication and Authorization for Constrained Environments (ACE). */
            object RFC9200 {
                /** RFC 9200, Section 5.10: ACE profile */
                const val ACE_PROFILE = 38L

                /** RFC 9200, Section 5.10: Client nonce */
                const val CNONCE = 39L

                /** RFC 9200, Section 5.10.3: Expires in */
                const val EXI = 40L
            }

            /** Entity Attestation Token (EAT) claims. */
            object RFC9711 {
                /** RFC 9711: Nonce (`eat_nonce` in JWT) */
                const val NONCE = 10L

                /** RFC 9711: Universal Entity ID */
                const val UEID = 256L

                /** RFC 9711: Semi-permanent UEIDs */
                const val SUEIDS = 257L

                /** RFC 9711: Hardware OEM ID */
                const val OEMID = 258L

                /** RFC 9711: Hardware Model */
                const val HWMODEL = 259L

                /** RFC 9711: Hardware Version */
                const val HWVERSION = 260L

                /** RFC 9711: Uptime */
                const val UPTIME = 261L

                /** RFC 9711: OEM Authorized Boot */
                const val OEMBOOT = 262L

                /** RFC 9711: Debug Status */
                const val DBGSTAT = 263L

                /** RFC 9711: Location */
                const val LOCATION = 264L

                /** RFC 9711: EAT Profile */
                const val EAT_PROFILE = 265L

                /** RFC 9711: Submodules Section */
                const val SUBMODS = 266L

                /** RFC 9711: Boot Count */
                const val BOOTCOUNT = 267L

                /** RFC 9711: Boot Seed */
                const val BOOTSEED = 268L

                /** RFC 9711: DLOAs */
                const val DLOAS = 269L

                /** RFC 9711: Software Name */
                const val SWNAME = 270L

                /** RFC 9711: Software Version */
                const val SWVERSION = 271L

                /** RFC 9711: Software Manifests */
                const val MANIFESTS = 272L

                /** RFC 9711: Measurements */
                const val MEASUREMENTS = 273L

                /** RFC 9711: Software Measurement Results */
                const val MEASRES = 274L

                /** RFC 9711: Intended Use */
                const val INTUSE = 275L
            }

            /** Arm's Platform Security Architecture (PSA) attestation token claims. */
            object RFC9783 {
                /** RFC 9783, Section 4.1.2: Client ID */
                const val PSA_CLIENT_ID = 2394L

                /** RFC 9783, Section 4.3.1: Security Lifecycle */
                const val PSA_SECURITY_LIFECYCLE = 2395L

                /** RFC 9783, Section 4.2.2: Implementation ID */
                const val PSA_IMPLEMENTATION_ID = 2396L

                /** RFC 9783, Section 4.2.3: Certification Reference */
                const val PSA_CERTIFICATION_REFERENCE = 2398L

                /** RFC 9783, Section 4.4.1: Software Components */
                const val PSA_SOFTWARE_COMPONENTS = 2399L

                /** RFC 9783, Section 4.5.1: Verification Service Indicator */
                const val PSA_VERIFICATION_SERVICE_INDICATOR = 2400L
            }

            /** Token Status List claims; the registry references draft-ietf-oauth-status-list-21. */
            object RfcIetfOauthStatusList21 {
                /** Section 5.2: Status List */
                const val STATUS_LIST = 65533L

                /** Section 5.2: Time to Live */
                const val TTL = 65534L

                /** Section 6.1: Status */
                const val STATUS = 65535L
            }

            /** RATS Conceptual Message Wrapper; the registry references RFC 9999, Sections 3.1 to 3.3. */
            object ConceptualMessageWrapper {
                /** Conceptual Message Wrapper */
                const val CMW = 299L
            }

            /** GlobalPlatform Entity Attestation Protocol Specification (GPP_SPE_001), Section 6.5. */
            object GlobalPlatform {
                /** GlobalPlatform component */
                const val GLOBALPLATFORM_COMPONENT = -261L
            }

            /** Electronic Health Certificate Specification of the European eHealth Network. */
            object ElectronicHealthCertificate {
                /** Health certificate */
                const val HCERT = -260L
            }

            /** FIDO Device Onboard Specification. */
            object FidoDeviceOnboard {
                /** EUPH nonce */
                const val EUPH_NONCE = -259L

                /** EAT MAROE prefix */
                const val EAT_MAROE_PREFIX = -258L

                /** EAT FDO */
                const val EAT_FDO = -257L
            }

            /** CBOR Identity Data in QR Code (MOSIP), Sections 3 and 4. */
            object MosipIdentityData {
                /** Identity data */
                const val IDENTITY_DATA = 169L
            }

            /** Fast and Readable Geographical Hashing (CTA-5009). */
            object FastReadableGeographicalHashing {
                /** Geohash */
                const val GEOHASH = 282L
            }

            /** ETSI TS 104 002 V1.1.1 (watermarking, DASH Industry Forum). */
            object EtsiTs104002 {
                /** Watermark version */
                const val WMVER = 300L

                /** Watermark vendor */
                const val WMVND = 301L

                /** Watermark pattern length */
                const val WMPATLEN = 302L

                /** Watermark segment duration */
                const val WMSEGDURATION = 303L

                /** Watermark pattern */
                const val WMPATTERN = 304L

                /** Watermark ID */
                const val WMID = 305L

                /** Watermark operator ID */
                const val WMOPID = 306L

                /** Watermark key version */
                const val WMKEYVER = 307L
            }

            /** Common Access Token (CTA-5007). */
            object Cta5007 {
                /** CAT replay */
                const val CATREPLAY = 308L
                /** CAT probability of rejection */
                const val CATPOR = 309L
                /** CAT version */
                const val CATV = 310L
                /** CAT network IP */
                const val CATNIP = 311L
                /** CAT URI */
                const val CATU = 312L
                /** CAT methods */
                const val CATM = 313L
                /** CAT ALPN */
                const val CATALPN = 314L
                /** CAT header */
                const val CATH = 315L
                /** CAT geographic ISO 3166 */
                const val CATGEOISO3166 = 316L
                /** CAT geographic coordinate */
                const val CATGEOCOORD = 317L
                /** CAT altitude */
                const val CATGEOALT = 318L
                /** CAT TLS public key */
                const val CATTPK = 319L
                /** CAT if-data */
                const val CATIFDATA = 320L
                /** CAT DPoP settings */
                const val CATDPOP = 321L
                /** CAT if */
                const val CATIF = 322L
                /** CAT renewal */
                const val CATR = 323L
            }
        }

        /** The "CWT Confirmation Methods" registry, RFC 8747, Section 7.2: keys inside the `cnf` claim. */
        object ConfirmationMethods {
            /** Proof-of-possession key semantics for CWTs. */
            object RFC8747 {
                /** RFC 8747, Section 3.2: COSE_Key (`jwk` in JWT) */
                const val COSE_KEY = 1L

                /** RFC 8747, Section 3.3: Encrypted_COSE_Key (`jwe` in JWT) */
                const val ENCRYPTED_COSE_KEY = 2L

                /** RFC 8747, Section 3.4: Key Identifier */
                const val KID = 3L
            }

            /** The OSCORE profile of ACE. */
            object RFC9203 {
                /** RFC 9203, Section 3.2.1: OSCORE input material */
                const val OSC = 4L
            }

            /** COSE Key Thumbprint. */
            object RFC9679 {
                /** RFC 9679: COSE Key Thumbprint */
                const val CKT = 5L
            }

            /** Common Access Token (CTA-5007). */
            object Cta5007 {
                /** JWK SHA-256 thumbprint */
                const val JKT = 323L
            }
        }
    }
}
