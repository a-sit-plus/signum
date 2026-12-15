package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.JCAProviderRefO
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.redactProviderFailure
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaAsn1Provider
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPrivateKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaPublicKey
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Provider
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.security.PrivateKey as JcaPrivateKey
import java.security.PublicKey as JcaPublicKey
import java.security.Signature as JcaSignature

/**
 * The Bouncy Castle instance that backs software ML-DSA on the JVM and on Android.
 * It is used directly and never registered with `java.security.Security`, so it does not change the application's
 * provider list. In-memory signing and key generation always use it unless a [JCAProviderRef] is configured, so they
 * behave identically on every JVM and Android version. Verification prefers the platform's ML-DSA and falls back to
 * this instance (see [selectMlDsaVerification]).
 */
internal val mlDsaBouncyCastleProvider: Provider by lazy { BouncyCastleProvider() }

private fun JCAProviderRef.signatureInstance(name: String): JcaSignature = when (this) {
    is JCAProviderRef.ByName -> JcaSignature.getInstance(name, provider)
    is JCAProviderRefO -> JcaSignature.getInstance(name, provider)
    else -> JcaSignature.getInstance(name, mlDsaBouncyCastleProvider)
}

internal fun generateMlDsaKeyPair(set: MlDsaParameterSet, provider: JCAProviderRef): KeyPair =
    when (provider) {
        is JCAProviderRef.ByName -> KeyPairGenerator.getInstance(set.jcaName, provider.provider)
        is JCAProviderRefO -> KeyPairGenerator.getInstance(set.jcaName, provider.provider)
        else -> KeyPairGenerator.getInstance(set.jcaName, mlDsaBouncyCastleProvider)
    }.generateKeyPair()

/** Whether [this] JCA key names ML-DSA (generic, by parameter set, or by OID). */
private fun java.security.Key.isMlDsa(): Boolean {
    val algorithm = algorithm ?: return false
    return algorithm.equals("ML-DSA", ignoreCase = true) || MlDsaParameterSet.entries.any {
        algorithm.equals(it.jcaName, ignoreCase = true) || algorithm == it.oid.toString()
    }
}

/**
 * Decodes an ML-DSA X.509 public key without going through the provider registry: JCA conversions keep no source.
 * Returns `null` for keys that are not ML-DSA; throws for malformed ML-DSA keys.
 */
internal fun JcaPublicKey.toMlDsaPublicKeyOrNull(): MlDsaPublicKey? {
    if (format?.equals("X.509", ignoreCase = true) != true) return null
    val encoded = encoded ?: return null
    // A key whose encoding is not even an SPKI is not recognisably ML-DSA.
    val spki = catchingUnwrapped { Signum.Der.decodeFromByteArray(SubjectPublicKeyInfo.serializer(), encoded) }
        .getOrNull() ?: return null
    if (MlDsaParameterSet.byOid(spki.algorithmOid) == null) return null
    return MlDsaAsn1Provider.decodeFromAsn1(spki) as MlDsaPublicKey
}

/**
 * Returns [this] as a Bouncy Castle ML-DSA key, re-importing it from PKCS#8 if another provider holds it.
 * Returns `null` for keys that are not ML-DSA; throws a redacted failure for ML-DSA keys that cannot be imported.
 */
@OptIn(SignumInternals::class)
internal fun JcaPrivateKey.toBcMlDsaKey(): MLDSAPrivateKey? {
    if (this is MLDSAPrivateKey) return this
    if (!isMlDsa() || format?.equals("PKCS#8", ignoreCase = true) != true) return null
    return redactProviderFailure("Cannot import JCA ML-DSA private key") {
        KeyFactory.getInstance("ML-DSA", mlDsaBouncyCastleProvider)
            .generatePrivate(PKCS8EncodedKeySpec(checkNotNull(encoded))) as MLDSAPrivateKey
    }
}

/** Imports [this] into Bouncy Castle. */
@OptIn(SignumInternals::class, SecretExposure::class)
internal fun MlDsaPrivateKey.toBcMlDsaKey(): MLDSAPrivateKey =
    redactProviderFailure("Cannot import ML-DSA private key") {
        KeyFactory.getInstance("ML-DSA", mlDsaBouncyCastleProvider)
            .generatePrivate(PKCS8EncodedKeySpec(asn1.toDer())) as MLDSAPrivateKey
    }

/** The public key Bouncy Castle derives from this private key. */
internal val MLDSAPrivateKey.mlDsaPublicKey: MlDsaPublicKey
    get() = checkNotNull(publicKey.toMlDsaPublicKeyOrNull()) { "Bouncy Castle returned a non-ML-DSA public key" }

/** Exports a JCA ML-DSA private key as a Signum key with the given [publicKey]. */
@OptIn(SignumInternals::class)
internal fun JcaPrivateKey.toMlDsaPrivateKey(publicKey: MlDsaPublicKey): MlDsaPrivateKey.WithPublicKey {
    val encoded = encoded
        ?: throw UnsupportedCryptoException("The JCA provider does not expose the ML-DSA private key encoding")
    val decoded = redactProviderFailure("Cannot decode JCA ML-DSA private key") {
        MlDsaAsn1Provider.decodeFromAsn1(Signum.Der.decodeFromByteArray(Pkcs8PrivateKeyInfo.serializer(), encoded))
            as MlDsaPrivateKey.WithoutPublicKey
    }
    return decoded.withPublicKey(publicKey)
}

/**
 * Maps ML-DSA to and from the JCA, backed by Bouncy Castle on both the JVM and Android.
 * Signum's ML-DSA verifiers do not use [getJCASignatureInstance]; they select a provider platform-first.
 */
internal object MlDsaJcaMapping : JcaMappingProvider {

    override fun getJCASignatureInstance(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JcaSignature? {
        if (algorithm !is MlDsaSignatureAlgorithm) return null
        val name = algorithm.parameterSet.jcaName
        return try {
            jcaProviderRef.signatureInstance(name)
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

    override fun jcaPublicKeyToPublicKey(publicKey: JcaPublicKey): PublicKey? = publicKey.toMlDsaPublicKeyOrNull()

    override fun publicKeyToJcaPublicKey(publicKey: PublicKey): JcaPublicKey? {
        if (publicKey !is MlDsaPublicKey) return null
        return try {
            KeyFactory.getInstance("ML-DSA", mlDsaBouncyCastleProvider)
                .generatePublic(X509EncodedKeySpec(publicKey.asn1.toDer()))
        } catch (e: GeneralSecurityException) {
            throw UnsupportedCryptoException("No JCA KeyFactory for ${publicKey.parameterSet.jcaName}", e)
        }
    }

    override fun privateKeyToJcaPrivateKey(privateKey: PrivateKey): JcaPrivateKey? =
        (privateKey as? MlDsaPrivateKey)?.toBcMlDsaKey()

    override fun jcaPrivateKeyToPrivateKey(privateKey: JcaPrivateKey): MlDsaPrivateKey.WithPublicKey? {
        val key = privateKey.toBcMlDsaKey() ?: return null
        return key.toMlDsaPrivateKey(key.mlDsaPublicKey)
    }
}
