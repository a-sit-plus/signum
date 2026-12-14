// Target: indispensable-josef, src/commonTest/kotlin/at/asitplus/signum/indispensable/josef/
package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.pki.CertificateChainBytes
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.Transient

/**
 * The header shape the manual recommends (`AppHeader` in `JoseExamples.kt`, also `MlDsaJwsExample`,
 * `DualSignedJwsExample`, `Ed448JwtExample`, `CursoryJoseCoseExample`): every unused standard member, `crit` included,
 * is `@Transient` and stays `null`.
 */
@Serializable
internal data class SweepCritDroppingHeader(
    @SerialName("alg") override val algorithm: JwsAlgorithm,
    @SerialName("kid") override val keyId: String? = null,
    @SerialName("typ") override val type: String? = null,
    val tenant: String? = null,
) : JwsHeader {
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChainBytes? = null
    @Transient override val jsonWebKey: JsonWebKey? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

/**
 * RFC 7515 Section 4.1.11: a JWS whose `crit` names a parameter the recipient does not process is invalid. The manual
 * tells receivers to check `header.crit`; a header model that drops `crit` must therefore not silently yield a header
 * whose `crit` is `null` while the signed protected header carries one. Signing already refuses this mismatch
 * ("Header serializer changed critical parameters").
 */
val SweepJoseCritDroppedByHeaderModelTest by matrixSuite {
    val payload = """{"sub":"alice"}""".encodeToByteArray()
    val signature = ByteArray(256) { 1 }

    listOf(
        "an application extension" to """{"alg":"RS256","tenant":"acme","crit":["tenant"]}""",
        "RFC 7797 b64=false" to """{"alg":"RS256","b64":false,"crit":["b64"]}""",
    ).asData(nameFn = { "A protected crit naming ${it.first} is not dropped by a header model without crit" }) test { (_, header) ->
        val raw = JwsCompact.Raw(header.encodeToByteArray(), payload, signature)
        // Today this decodes, and typed.header.crit == null: the receiver's crit check sees nothing.
        shouldThrow<SerializationException> { raw.typed<SweepCritDroppingHeader, SigningPayload>() }
    }
}
