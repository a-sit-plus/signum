package at.asitplus.signum.indispensable.josef.mldsa

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.jwkId
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.Transient

/** A minimal JWS header: `alg`, optional `kid` and `jwk`. */
@Serializable
internal data class TestHeader(
    @SerialName("alg")
    override val algorithm: JwsAlgorithm,
    @SerialName("kid")
    override val keyId: String? = null,
    @SerialName("jwk")
    override val jsonWebKey: JsonWebKey? = null,
) : JwsHeader {
    @Transient override val type: String? = null
    @Transient override val contentType: String? = null
    @Transient override val certificateChain: CertificateChain? = null
    @Transient override val jsonWebKeySetUrl: String? = null
    @Transient override val certificateUrl: String? = null
    @Transient override val certificateSha1Thumbprint: ByteArray? = null
    @Transient override val certificateSha256Thumbprint: ByteArray? = null
    @Transient override val crit: List<String>? = null
}

@Serializable
internal data class TestPayload(val sub: String)

/** One parameter set with its JWS algorithm, as reached through the companion getter. */
internal class ParameterSetCase(
    val set: MlDsaParameterSet,
    val jwsAlgorithm: JwsAlgorithm.Signature,
    val identifier: String,
) {
    val signatureLength = set.signatureLength.bytes.toInt()
    val signatureAlgorithm get() = MlDsaSignatureAlgorithm[set]
    override fun toString() = identifier
}

internal val parameterSetCases
    get() = listOf(
        ParameterSetCase(MlDsaParameterSet.ML_DSA_65, JwsAlgorithm.Signature.ML_DSA_65, "ML-DSA-65"),
        ParameterSetCase(MlDsaParameterSet.ML_DSA_87, JwsAlgorithm.Signature.ML_DSA_87, "ML-DSA-87"),
    )

/** An RFC 9964 Appendix A.1 JOSE example. */
internal class Rfc9964JoseExample(val figure: Int, val identifier: String, jws: String, rawPublicKeyHex: String) {
    val raw = JwsCompact.Raw(jws)
    val rawPublicKey = rawPublicKeyHex.hexToByteArray()
    val headerJson get() = raw.plainProtectedHeader.decodeToString()
    fun decodeHeader() = joseCompliantSerializer.decodeFromString(TestHeader.serializer(), headerJson)
    override fun toString() = "Figure $figure ($identifier)"
}

internal val rfc9964Figure3 get() = Rfc9964JoseExample(3, "ML-DSA-44", RFC9964_FIGURE_3_JWS, RFC9964_FIGURE_3_RAW_PUBLIC_KEY)

internal val rfc9964SupportedFigures
    get() = listOf(
        Rfc9964JoseExample(4, "ML-DSA-65", RFC9964_FIGURE_4_JWS, RFC9964_FIGURE_4_RAW_PUBLIC_KEY),
        Rfc9964JoseExample(5, "ML-DSA-87", RFC9964_FIGURE_5_JWS, RFC9964_FIGURE_5_RAW_PUBLIC_KEY),
    )

/** The AKP JWK of RFC 9964 Figure 4, without its private key. */
internal val rfc9964Figure4AkpJwk
    get() = """{"kid":"$RFC9964_FIGURE_4_JWK_KID","kty":"AKP","alg":"ML-DSA-65","pub":"$RFC9964_FIGURE_4_JWK_PUB"}"""

/** A signer that returns a fixed signature: enough for signer selection, no key material involved. */
internal class FixedSigner(
    override val signatureAlgorithm: SignatureAlgorithm,
    override val publicKey: PublicKey,
    private val signature: Signature,
) : Signer {
    override val mayRequireUserUnlock get() = false
    override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.Success(signature)
}

/** Counts the signatures [delegate] produces. */
internal class CountingSigner(private val delegate: Signer) : Signer by delegate {
    var calls = 0
        private set

    override suspend fun sign(data: SignatureInput): SignatureResult<*> {
        calls++
        return delegate.sign(data)
    }
}

/** A fixed ML-DSA signer for [set] whose key carries [keyId] and whose signature bytes are all [marker]. */
internal fun fixedMlDsaSigner(set: MlDsaParameterSet, keyId: String? = null, marker: Byte = 1) = FixedSigner(
    MlDsaSignatureAlgorithm[set],
    MlDsaPublicKey(set, ByteArray(set.publicKeyLength.bytes.toInt()) { marker }).also { it.jwkId = keyId },
    MlDsaSignature(ByteArray(set.signatureLength.bytes.toInt()) { marker }),
)

