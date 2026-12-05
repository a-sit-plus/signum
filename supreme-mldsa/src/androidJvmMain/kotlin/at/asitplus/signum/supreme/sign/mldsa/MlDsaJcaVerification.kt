package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.JCAProviderRefO
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaAsn1Provider
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import java.security.KeyFactory
import java.security.Provider
import java.security.Security
import java.security.spec.X509EncodedKeySpec
import java.security.PublicKey as JcaPublicKey
import java.security.Signature as JcaSignature

/** Whether [this] is a Bouncy Castle: ours (never registered globally) or a platform copy such as Android's "BC". */
internal fun Provider.isBouncyCastle(): Boolean {
    val className = javaClass.name
    return name == "BC" || className.startsWith("org.bouncycastle.") || className.contains(".bouncycastle.")
}

/** A JCA provider able to verify signatures of one ML-DSA key, with the key imported into that provider. */
internal class MlDsaJcaVerification(val provider: Provider, val key: JcaPublicKey, private val signatureName: String) {
    fun newSignature(): JcaSignature = JcaSignature.getInstance(signatureName, provider)
}

/** The canonical RFC 9881 SPKI (absent parameters), whatever encoding [key] was decoded from. */
private fun MlDsaPublicKey.canonicalSpki(): ByteArray =
    Signum.Der.encodeToByteArray(SubjectPublicKeyInfo.serializer(), checkNotNull(MlDsaAsn1Provider.encodeToAsn1(this)))

/** Imports [key] into [this] provider and checks that it can verify with it; `null` if the provider cannot. */
private fun Provider.mlDsaVerificationOrNull(key: MlDsaPublicKey): MlDsaJcaVerification? {
    val names = listOf(key.parameterSet.jcaName, "ML-DSA")
    val keyFactoryName = names.firstOrNull { getService("KeyFactory", it) != null } ?: return null
    val signatureName = names.firstOrNull { getService("Signature", it) != null } ?: return null
    return catchingUnwrapped {
        val jcaKey = KeyFactory.getInstance(keyFactoryName, this).generatePublic(X509EncodedKeySpec(key.canonicalSpki()))
        JcaSignature.getInstance(signatureName, this).initVerify(jcaKey)
        MlDsaJcaVerification(this, jcaKey, signatureName)
    }.getOrNull()
}

/**
 * Selects how to verify signatures of [key].
 *
 * A configured [JCAProviderRef] verifies with a Bouncy Castle key, as before. Without one, verification is
 * platform-first: the first of [candidates] that is not Bouncy Castle (nor Android Keystore, which only handles its own
 * keys) and can import and verify with the key, e.g. Conscrypt on Android 17+ or the JDK's `SUN` provider on JDK 24+.
 * Otherwise, Signum's own Bouncy Castle instance, which is never registered with [Security].
 */
internal fun selectMlDsaVerification(
    key: MlDsaPublicKey,
    configured: JCAProviderRef,
    candidates: () -> List<Provider> = { Security.getProviders().toList() },
): MlDsaJcaVerification {
    val name = key.parameterSet.jcaName
    val explicit = when (configured) {
        is JCAProviderRef.ByName -> Security.getProvider(configured.provider)
            ?: throw UnsupportedCryptoException("JCA provider ${configured.provider} is not registered")
        is JCAProviderRefO -> configured.provider
        else -> null
    }
    if (explicit != null) {
        val bcKey = KeyFactory.getInstance("ML-DSA", mlDsaBouncyCastleProvider).generatePublic(X509EncodedKeySpec(key.canonicalSpki()))
        return catchingUnwrapped {
            MlDsaJcaVerification(explicit, bcKey, name).also { it.newSignature().initVerify(bcKey) }
        }.getOrElse { throw UnsupportedCryptoException("$name is not supported by the JCA provider ($configured)", it) }
    }
    return candidates()
        .filterNot { it.isBouncyCastle() || it.name.startsWith("AndroidKeyStore") }
        .firstNotNullOfOrNull { it.mlDsaVerificationOrNull(key) }
        ?: mlDsaBouncyCastleProvider.mlDsaVerificationOrNull(key)
        ?: throw UnsupportedCryptoException("No JCA provider can verify $name signatures")
}
