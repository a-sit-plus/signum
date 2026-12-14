package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Transient

/** A header model that marks `crit` as `@Transient`, so that it would always read `null`. */
@Serializable
private data class CritDroppingHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    val tenant: String? = null,
) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

/** The same header model, with `crit` serialized. */
@Serializable
private data class CritKeepingHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    val tenant: String? = null,
    @SerialName("crit") override val crit: List<String>? = null,
) : JwsHeader {
    @Transient override val keyId: String? = null
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
}

/**
 * RFC 7515 Section 4.1.11: a JWS whose `crit` names a parameter the recipient does not process is invalid, so
 * recipients check `header.crit`. A header model must never hide a received `crit` from that check.
 */
val JwsHeaderCritRetentionTest by matrixSuite {
    val payload = """{"sub":"alice"}""".encodeToByteArray()
    val signature = ByteArray(256) { 1 }
    fun raw(header: String) = JwsCompact.Raw(header.encodeToByteArray(), payload, signature)

    listOf(
        "an application extension" to """{"alg":"RS256","tenant":"acme","crit":["tenant"]}""",
        "RFC 7797 b64=false" to """{"alg":"RS256","b64":false,"crit":["b64"]}""",
    ).asData(nameFn = { "A protected crit naming ${it.first}" }) - { (_, header) ->
        "fails to decode into a header model without crit" {
            shouldThrow<SerializationException> { raw(header).typed<CritDroppingHeader, SigningPayload>() }
        }
        "decodes into a header model with crit, which keeps it" {
            val name = header.substringAfter("\"crit\":[\"").substringBefore('"')
            raw(header).typed<CritKeepingHeader, SigningPayload>().header.crit shouldBe listOf(name)
        }
    }

    "A header without crit decodes into a header model without crit" {
        raw("""{"alg":"RS256","tenant":"acme"}""").typed<CritDroppingHeader, SigningPayload>().header.tenant shouldBe
            "acme"
    }
}
