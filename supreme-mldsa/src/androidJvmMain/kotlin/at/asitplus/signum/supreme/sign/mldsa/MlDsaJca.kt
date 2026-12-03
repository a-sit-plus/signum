package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.JCAProviderRefO
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Provider
import java.security.spec.X509EncodedKeySpec
import java.security.PublicKey as JcaPublicKey
import java.security.PrivateKey as JcaPrivateKey
import java.security.Signature as JcaSignature

/** Maps ML-DSA to the JCA. Android uses the system providers, and the JVM supplies a Bouncy Castle instance. */
internal class MlDsaJcaMapping(private val defaultProvider: Provider?) : JcaMappingProvider {

    override fun getJCASignatureInstance(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JcaSignature? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        val name = algorithm.parameterSet.jcaName
        return try {
            when (jcaProviderRef) {
                is JCAProviderRef.ByName -> JcaSignature.getInstance(name, jcaProviderRef.provider)
                is JCAProviderRefO -> JcaSignature.getInstance(name, jcaProviderRef.provider)
                else -> if (defaultProvider == null) JcaSignature.getInstance(name) else JcaSignature.getInstance(name, defaultProvider)
            }
        } catch (e: GeneralSecurityException) {
            throw UnsupportedCryptoException("$name is not supported by the JCA provider ($jcaProviderRef)", e)
        }
    }

    override fun getJCASignatureInstancePreHashed(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JcaSignature? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        throw UnsupportedCryptoException("Pure ML-DSA requires the original message")
    }

    override fun parseJCASignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray): Signature? =
        if (algorithm is MlDsaSignatureAlgorithm) MlDsaSignature(sigBytes) else null

    override fun getJCASignatureBytes(signature: Signature): ByteArray? = (signature as? MlDsaSignature)?.rawBytes

    override fun jcaPublicKeyToPublicKey(publicKey: JcaPublicKey): PublicKey? {
        if (publicKey.format?.equals("X.509", ignoreCase = true) != true) return null
        val encoded = publicKey.encoded ?: return null
        return catchingUnwrapped { PublicKey.fromAsn1(encoded) }.getOrNull() as? MlDsaPublicKey
    }

    override fun publicKeyToJcaPublicKey(publicKey: PublicKey): JcaPublicKey? {
        if (publicKey !is MlDsaPublicKey) return null
        val spec = X509EncodedKeySpec(publicKey.asn1.toDer())
        return try {
            val factory = if (defaultProvider == null) KeyFactory.getInstance("ML-DSA")
            else KeyFactory.getInstance("ML-DSA", defaultProvider)
            factory.generatePublic(spec)
        } catch (e: GeneralSecurityException) {
            throw UnsupportedCryptoException("No JCA KeyFactory for ${publicKey.parameterSet.jcaName}", e)
        }
    }

    override fun privateKeyToJcaPrivateKey(privateKey: PrivateKey): JcaPrivateKey? =
        (privateKey as? MlDsaJcaPrivateKey)?.jcaPrivateKey
}
