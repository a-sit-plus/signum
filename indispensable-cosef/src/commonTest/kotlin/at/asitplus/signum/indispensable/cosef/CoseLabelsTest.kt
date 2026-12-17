@file:OptIn(kotlinx.serialization.ExperimentalSerializationApi::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ClaimKeys
import at.asitplus.signum.indispensable.cosef.CwtClaimKeys.IanaRegistered.ConfirmationMethods
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.*
import io.kotest.matchers.shouldBe
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel
import kotlinx.serialization.encodeToHexString

/** A header model whose labels come from [CoseHeader.Labels], to compare with [TestCoseHeader]'s literal labels. */
@Serializable
private data class LabelledHeader(
    @CborLabel(CoseHeader.Labels.ALGORITHM) override val algorithm: CoseAlgorithm? = null,
    @CborLabel(CoseHeader.Labels.KEY_ID) @ByteString override val keyId: ByteArray? = null,
    @CborLabel(CoseHeader.Labels.TYPE) override val type: CoseContentType? = null,
    @CborLabel(CoseHeader.Labels.CERTIFICATE_URL) override val certificateUrl: String? = null,
) : CoseHeader

val CoseLabelsTest by matrixSuite {
    "CoseHeader.Labels carry the registered COSE header labels" - {
        data(
            listOf(
                Triple("alg", CoseHeader.Labels.ALGORITHM, 1L),
                Triple("crit", CoseHeader.Labels.CRIT, 2L),
                Triple("content type", CoseHeader.Labels.CONTENT_TYPE, 3L),
                Triple("kid", CoseHeader.Labels.KEY_ID, 4L),
                Triple("IV", CoseHeader.Labels.IV, 5L),
                Triple("Partial IV", CoseHeader.Labels.PARTIAL_IV, 6L),
                Triple("CWT Claims", CoseHeader.Labels.CWT_CLAIMS, 15L),
                Triple("typ", CoseHeader.Labels.TYPE, 16L),
                Triple("x5chain", CoseHeader.Labels.CERTIFICATE_CHAIN, 33L),
                Triple("x5t", CoseHeader.Labels.CERTIFICATE_HASH, 34L),
                Triple("x5u", CoseHeader.Labels.CERTIFICATE_URL, 35L),
            ),
            nameFn = { "${it.first} is ${it.third}" },
        ) test { (_, constant, registered) ->
            constant shouldBe registered
        }
    }

    "a header model labelled with CoseHeader.Labels encodes like one with literal labels" {
        val labelled = LabelledHeader(CoseAlgorithm.Signature.ES256, byteArrayOf(1), CoseContentType.MediaType("x"), "https://a.b/c")
        val literal = TestCoseHeader(
            algorithm = CoseAlgorithm.Signature.ES256, keyId = byteArrayOf(1), type = CoseContentType.MediaType("x"), certificateUrl = "https://a.b/c",
        )
        coseCompliantSerializer.encodeToHexString(labelled) shouldBe coseCompliantSerializer.encodeToHexString(literal)
    }

    "CwtClaimKeys carry the registered CWT claim keys" - {
        data(
            listOf(
                Triple("iss", ClaimKeys.RFC8392.ISS, 1L),
                Triple("sub", ClaimKeys.RFC8392.SUB, 2L),
                Triple("aud", ClaimKeys.RFC8392.AUD, 3L),
                Triple("exp", ClaimKeys.RFC8392.EXP, 4L),
                Triple("nbf", ClaimKeys.RFC8392.NBF, 5L),
                Triple("iat", ClaimKeys.RFC8392.IAT, 6L),
                Triple("cti", ClaimKeys.RFC8392.CTI, 7L),
                Triple("cnf", ClaimKeys.RFC8747.CNF, 8L),
                Triple("scope", ClaimKeys.RFC8693.SCOPE, 9L),
                Triple("Nonce", ClaimKeys.RFC9711.NONCE, 10L),
                Triple("ace_profile", ClaimKeys.RFC9200.ACE_PROFILE, 38L),
                Triple("cnonce", ClaimKeys.RFC9200.CNONCE, 39L),
                Triple("exi", ClaimKeys.RFC9200.EXI, 40L),
                Triple("ueid", ClaimKeys.RFC9711.UEID, 256L),
                Triple("intuse", ClaimKeys.RFC9711.INTUSE, 275L),
                Triple("psa-client-id", ClaimKeys.RFC9783.PSA_CLIENT_ID, 2394L),
                Triple("psa-verification-service-indicator", ClaimKeys.RFC9783.PSA_VERIFICATION_SERVICE_INDICATOR, 2400L),
                Triple("status_list", ClaimKeys.RfcIetfOauthStatusList21.STATUS_LIST, 65533L),
                Triple("ttl", ClaimKeys.RfcIetfOauthStatusList21.TTL, 65534L),
                Triple("status", ClaimKeys.RfcIetfOauthStatusList21.STATUS, 65535L),
                Triple("hcert", ClaimKeys.ElectronicHealthCertificate.HCERT, -260L),
            ),
            nameFn = { "${it.first} is ${it.third}" },
        ) test { (_, constant, registered) ->
            constant shouldBe registered
        }
    }

    "CwtClaimKeys carry the registered CWT confirmation method keys" - {
        data(
            listOf(
                Triple("COSE_Key", ConfirmationMethods.RFC8747.COSE_KEY, 1L),
                Triple("Encrypted_COSE_Key", ConfirmationMethods.RFC8747.ENCRYPTED_COSE_KEY, 2L),
                Triple("kid", ConfirmationMethods.RFC8747.KID, 3L),
                Triple("osc", ConfirmationMethods.RFC9203.OSC, 4L),
                Triple("ckt", ConfirmationMethods.RFC9679.CKT, 5L),
                Triple("jkt", ConfirmationMethods.Cta5007.JKT, 323L),
            ),
            nameFn = { "${it.first} is ${it.third}" },
        ) test { (_, constant, registered) ->
            constant shouldBe registered
        }
    }

    "a claim set labelled with CwtClaimKeys writes cti under key 7" {
        coseCompliantSerializer.encodeToHexString(TestCwtClaims(cwtId = byteArrayOf(1))) shouldBe "a1" + "07" + "4101"
    }
}
