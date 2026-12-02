package at.asitplus.signum.indispensable

import at.asitplus.awesn1.toAsn1Integer
import at.asitplus.awesn1.toJavaBigInteger
import at.asitplus.signum.HazardousMaterials
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.dsl.Of
import at.asitplus.signum.indispensable.asymmetric.AsymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.security.*
import java.security.cert.CertificateFactory
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.*
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import java.security.PrivateKey as JCAPrivateKey
import java.security.PublicKey as JCAPublicKey
import java.security.Signature as JCASignature

private val certificateFactoryMutex = Mutex()
private val certFactory = CertificateFactory.getInstance("X.509")

internal val RsaAlgorithm.Parameters.PssPadded.jcaPSSParams : PSSParameterSpec get() {
    val mgfAlgorithm = mgfAlgorithm
    if (mgfAlgorithm !is RsaAlgorithm.Parameters.PssPadded.MaskGenerationFunction.Pkcs1Mgf1)
        throw UnsupportedCryptoException("Only Pkcs1MGF1 is supported")
    val outerDigest = digest
    if (outerDigest !is WellKnownDigest)
        throw UnsupportedCryptoException("Unknown outer digest")
    val innerDigest = mgfAlgorithm.digest
    if (innerDigest !is WellKnownDigest)
        throw UnsupportedCryptoException("Unknown inner digest")
    return PSSParameterSpec(
        outerDigest.jcaName,
        "MGF1",
        when (innerDigest) {
            is WellKnownDigest.SHA1 -> MGF1ParameterSpec.SHA1
            is WellKnownDigest.SHA256 -> MGF1ParameterSpec.SHA256
            is WellKnownDigest.SHA384 -> MGF1ParameterSpec.SHA384
            is WellKnownDigest.SHA512 -> MGF1ParameterSpec.SHA512
        },
        saltLength.toInt(),
        trailerField
    )
}

interface JcaMappingProvider {
    /**
     * Should return a pre-configured JCA [MessageDigest] instance for this recognized digest, ready for
     * [MessageDigest.update]/[MessageDigest.digest]. This also powers `.digest` on JVM targets if Supreme is loaded.
     */
    fun getJCAMessageDigestInstance(digest: Digest, jcaProviderRef: JCAProviderRef): MessageDigest? { return null }

    /**
     * Should return a pre-configured JCA [JCASignature] instance for this recognized algorithm, ready for
     * [JCASignature.initSign]/[JCASignature.initVerify]. This allows integration into Supreme's signer providers.
     * - If the algorithm is not recognized, the provider should return `null`.
     * - If the algorithm is recognized but its particular configuration is unsupported by the JCA, the provider should throw [UnsupportedCryptoException].
     * - If the provider does not wish to implement mapping this algorithm for the JCA, it can choose to return `null`, allowing fall-through.
     *
     * The [jcaProviderRef], if non-`null`, should be respected and passed to the JCA.
     * If the provided algorithm is unsupported by the provider in question, the JCA may then throw [NoSuchAlgorithmException].
     * This is intended. The [SignatureAlgorithm.getJCASignatureInstance] wrapper will map this to [UnsupportedCryptoException].
     */
    fun getJCASignatureInstance(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JCASignature? { return null }

    /**
     * Should return a pre-configured JCA [JCASignature] instance for this algorithm, ready for [JCASignature.initSign]/[JCASignature.initVerify].
     * This instance should accept pre-hashed input data. Its output should be identical to providing the pre-image to [getJCASignatureInstance].
     * If this is impossible for the algorithm, for example because the pre-hashed version uses different domain separators, [UnsupportedCryptoException] should be thrown.
     *
     * All other implementor notes from [getJCASignatureInstance] also apply.
     */
    fun getJCASignatureInstancePreHashed(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef): JCASignature? { return null }

    /**
     * Should take the bytes produced by signing using the instances returned from
     * [getJCASignatureInstance]/[getJCASignatureInstancePreHashed] and map them to a [Signature].
     */
    fun parseJCASignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray): Signature? { return null }

    /**
     * Should take a [Signature] and produce the raw bytes expected for verification using the instances returned
     * from [getJCASignatureInstance]/[getJCASignatureInstancePreHashed].
     */
    fun getJCASignatureBytes(signature: Signature): ByteArray? { return null }

    /** Maps this PublicKey to a JCA PublicKey instance. */
    fun publicKeyToJcaPublicKey(publicKey: PublicKey): JCAPublicKey? { return null }

    /** Maps this JCA PublicKey instance to a PublicKey. */
    fun jcaPublicKeyToPublicKey(publicKey: JCAPublicKey): PublicKey? { return null }

    /** Maps this PrivateKey to a JCA PrivateKey instance. */
    fun privateKeyToJcaPrivateKey(privateKey: PrivateKey): JCAPrivateKey? { return null }

    /** Maps this JCA PrivateKey instance to a PrivateKey. */
    fun jcaPrivateKeyToPrivateKey(privateKey: JCAPrivateKey): PrivateKey.WithPublicKey? { return null }

    /** Resolves a JCA curve name, or returns null when the provider does not recognize it. */
    fun curveForJcaName(name: String): ECCurve? = null

    /** Returns the JCA name of a supported curve, or null when the provider does not recognize it. */
    fun jcaNameForCurve(curve: ECCurve): String? = null
}

/** Get a pre-configured JCA [MessageDigest] instance for this digest */
fun Digest.getJCAMessageDigestInstance(provider: JCAProviderRef) =
    ServiceLoader.load<JcaMappingProvider>().get(this)
        { getJCAMessageDigestInstance(it, provider) }

/** Get a pre-configured JCA [MessageDigest] instance for this digest */
fun Digest.getJCAMessageDigestInstance(provider: String? = null) =
    getJCAMessageDigestInstance(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA [MessageDigest] instance for this digest */
fun Digest.getJCAMessageDigestInstance(provider: Provider?) =
    getJCAMessageDigestInstance(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstance(provider: JCAProviderRef) =
    ServiceLoader.load<JcaMappingProvider>().get(this)
        { getJCASignatureInstance(it, provider) }

/** Get a pre-configured JCA instance for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstance(provider: String? = null) =
    getJCASignatureInstance(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstance(provider: Provider?) =
    getJCASignatureInstance(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstance(provider: JCAProviderRef) =
    this.algorithm.getJCASignatureInstance(provider)

/** Get a pre-configured JCA instance for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstance(provider: String? = null) =
    this.algorithm.getJCASignatureInstance(provider)

/** Get a pre-configured JCA instance for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstance(provider: Provider?) =
    this.algorithm.getJCASignatureInstance(provider)

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstancePreHashed(provider: JCAProviderRef) =
    ServiceLoader.load<JcaMappingProvider>().get(this)
        { getJCASignatureInstancePreHashed(it, provider) }

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstancePreHashed(provider: String? = null) =
    getJCASignatureInstancePreHashed(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SignatureAlgorithm.getJCASignatureInstancePreHashed(provider: Provider?) =
    getJCASignatureInstancePreHashed(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstancePreHashed(provider: JCAProviderRef) =
    this.algorithm.getJCASignatureInstancePreHashed(provider)

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstancePreHashed(provider: String? = null) =
    this.algorithm.getJCASignatureInstancePreHashed(JCAProviderRef.Of(provider))

/** Get a pre-configured JCA instance for pre-hashed data for this algorithm */
fun SpecializedSignatureAlgorithm.getJCASignatureInstancePreHashed(provider: Provider?) =
    this.algorithm.getJCASignatureInstancePreHashed(JCAProviderRef.Of(provider))

/** The bytes of this signature in the format expected by the JCA, as determined by the loaded [JcaMappingProvider]s. */
val Signature.jcaSignatureBytes: ByteArray get() =
    ServiceLoader.load<JcaMappingProvider>()
        .get(this, JcaMappingProvider::getJCASignatureBytes)

/** Parses the signature produced by the instances from [SignatureAlgorithm.getJCASignatureInstance]. */
fun SignatureAlgorithm.parseJCASignature(sigBytes: ByteArray) =
    ServiceLoader.load<JcaMappingProvider>()
        .get(this) { parseJCASignatureBytes(it, sigBytes) }

/** Parses the signature produced by the instances from [SignatureAlgorithm.getJCASignatureInstance]. */
fun SpecializedSignatureAlgorithm.parseJCASignature(sigBytes: ByteArray) =
    this.algorithm.parseJCASignature(sigBytes)

/** Parses the signature produced by the instances from [SignatureAlgorithm.getJCASignatureInstance]. */
@Deprecated("Use algorithm.parseJCASignature", replaceWith = ReplaceWith("algorithm.parseJCASignature(input)"))
fun Signature.Companion.parseFromJca(input: ByteArray, algorithm: SignatureAlgorithm): Signature =
    algorithm.parseJCASignature(input)

/** Parses the signature produced by the instances from [SignatureAlgorithm.getJCASignatureInstance]. */
@Deprecated("Use algorithm.parseJCASignature", replaceWith = ReplaceWith("algorithm.parseJCASignature(input)"))
fun Signature.Companion.parseFromJca(input: ByteArray, algorithm: SpecializedSignatureAlgorithm) =
    algorithm.algorithm.parseJCASignature(input)

internal val WellKnownDigest.jcaName
    get() = when (this) {
        is WellKnownDigest.SHA1 -> "SHA-1"
        is WellKnownDigest.SHA256 -> "SHA-256"
        is WellKnownDigest.SHA384 -> "SHA-384"
        is WellKnownDigest.SHA512 -> "SHA-512"
    }

internal val WellKnownDigest?.jcaAlgorithmComponent
    get() = when (this) {
        null -> "NONE"
        is WellKnownDigest.SHA1 -> "SHA1"
        is WellKnownDigest.SHA256 -> "SHA256"
        is WellKnownDigest.SHA384 -> "SHA384"
        is WellKnownDigest.SHA512 -> "SHA512"
    }

/** Resolves a curve's JCA name using installed mappings and the built-in curve names. */
val ECCurve.jcaName: String
    get() = try {
        ServiceLoader.load<JcaMappingProvider>().get(this, JcaMappingProvider::jcaNameForCurve)
    } catch (failure: UnsupportedCryptoException) {
        IndispensableJcaExtensionProvider.jcaNameForCurve(this) ?: throw failure
    }

/** Resolves a JCA curve name using installed mappings and the built-in curve names. */
fun ECCurve.Companion.byJcaName(name: String): ECCurve? = try {
    ServiceLoader.load<JcaMappingProvider>().get(name, JcaMappingProvider::curveForJcaName)
} catch (_: UnsupportedCryptoException) {
    IndispensableJcaExtensionProvider.curveForJcaName(name)
}

/** Converts this key to a JCA public key, as determined by the loaded [JcaMappingProvider]s. */
fun PublicKey.toJcaPublicKey() =
    ServiceLoader.load<JcaMappingProvider>().get(this, JcaMappingProvider::publicKeyToJcaPublicKey)

private inline fun <reified Key, Result : Any> mapTypedEcKey(
    key: Key,
    mapping: JcaMappingProvider.(Key) -> Result?,
): Result {
    val providers = ServiceLoader.load<JcaMappingProvider>()
    if (providers.none()) IndispensableJcaExtensionProvider.mapping(key)?.let { return it }
    // Registered providers take precedence. If all of them decline (e.g. only an add-on is registered because the
    // built-ins were never installed), still try the built-in NIST mapping before failing.
    return try {
        providers.get(key, mapping)
    } catch (failure: UnsupportedCryptoException) {
        IndispensableJcaExtensionProvider.mapping(key) ?: throw failure
    }
}

/** Converts this key to a JCA [ECPublicKey]. */
fun EcdsaPublicKey.toJcaPublicKey(): ECPublicKey =
    mapTypedEcKey(this) { publicKeyToJcaPublicKey(it) as? ECPublicKey }

private val rsaFactory = KeyFactory.getInstance("RSA")

/** Converts this key to a JCA RSA public key. */
fun RsaPublicKey.toJcaPublicKey(): java.security.interfaces.RSAPublicKey =
    rsaFactory.generatePublic(
        RSAPublicKeySpec(n.toJavaBigInteger(), e.toJavaBigInteger())
    ) as java.security.interfaces.RSAPublicKey

/** Converts this JCA key to an [EcdsaPublicKey]. */
fun ECPublicKey.toPublicKey(): EcdsaPublicKey =
    mapTypedEcKey(this) { jcaPublicKeyToPublicKey(it) as? EcdsaPublicKey }

/** Converts this JCA key to an [RsaPublicKey]. */
fun java.security.interfaces.RSAPublicKey.toPublicKey(): RsaPublicKey =
    RsaPublicKey(modulus.toAsn1Integer(), publicExponent.toAsn1Integer())

/** Converts this JCA key to a [PublicKey], as determined by the loaded [JcaMappingProvider]s. */
fun JCAPublicKey.toPublicKey(): PublicKey =
    ServiceLoader.load<JcaMappingProvider>()
        .get(this) { jcaPublicKeyToPublicKey(it) }

/**
 * Converts this [Certificate] to a [java.security.cert.X509Certificate].
 * This function is suspending, because it uses a mutex to lock the underlying certificate factory (which is reused for performance reasons
 */
suspend fun Certificate.toJcaCertificate(): java.security.cert.X509Certificate =
    certificateFactoryMutex.withLock {
        certFactory.generateCertificate(this@toJcaCertificate.asn1.toDer().inputStream()) as java.security.cert.X509Certificate
    }

/**
 * blocking implementation of [toJcaCertificate]
 */
fun Certificate.toJcaCertificateBlocking(): java.security.cert.X509Certificate =
    runBlocking { toJcaCertificate() }

/**
 * Converts this [java.security.cert.Certificate] to an [Certificate]
 */
fun java.security.cert.Certificate.toKmpCertificate() : Certificate {
    require (this is java.security.cert.X509Certificate)
    return Certificate.fromAsn1(this.encoded)
}

/** Converts this key to a JCA private key, as determined by the loaded [JcaMappingProvider]s. */
fun PrivateKey.toJcaPrivateKey() =
    ServiceLoader.load<JcaMappingProvider>()
        .get(this) { privateKeyToJcaPrivateKey(it) }

/** Converts this key to a JCA [ECPrivateKey]. */
fun EcdsaPrivateKey.toJcaPrivateKey(): ECPrivateKey =
    mapTypedEcKey(this) { privateKeyToJcaPrivateKey(it) as? ECPrivateKey }

/** Converts this key to a JCA RSA private key. */
fun RsaPrivateKey.toJcaPrivateKey() =
    KeyFactory.getInstance("RSA")
        .generatePrivate(PKCS8EncodedKeySpec(this@toJcaPrivateKey.asn1.toDer()))
            as java.security.interfaces.RSAPrivateKey

/** Converts this JCA key to a [PrivateKey]. */
fun JCAPrivateKey.toPrivateKey() =
    ServiceLoader.load<JcaMappingProvider>()
        .get(this) { jcaPrivateKeyToPrivateKey(it) }

/** Converts this JCA key to an [EcdsaPrivateKey.WithPublicKey]. */
fun ECPrivateKey.toPrivateKey(): EcdsaPrivateKey.WithPublicKey =
    mapTypedEcKey(this) { jcaPrivateKeyToPrivateKey(it) as? EcdsaPrivateKey.WithPublicKey }

/** Converts this JCA key to an [RsaPrivateKey]. */
fun java.security.interfaces.RSAPrivateKey.toPrivateKey(): RsaPrivateKey =
    encoded?.let { bytes -> declineMalformedPrivateKey("JCA RSA private key") { RsaPrivateKey.fromAsn1(bytes) } }
        ?: throw UnsupportedCryptoException("Malformed or unsupported JCA RSA private key")

@Deprecated("Use toPublicKey() instead", ReplaceWith("this.toPublicKey()", "at.asitplus.signum.indispensable.toPublicKey"))
fun java.security.interfaces.ECPublicKey.toCryptoPublicKey(): EcdsaPublicKey = toPublicKey()

@Deprecated("Use toPublicKey() instead", ReplaceWith("this.toPublicKey()", "at.asitplus.signum.indispensable.toPublicKey"))
fun java.security.interfaces.RSAPublicKey.toCryptoPublicKey(): RsaPublicKey = toPublicKey()

@Deprecated("Use toPublicKey() instead", ReplaceWith("this.toPublicKey()", "at.asitplus.signum.indispensable.toPublicKey"))
fun JCAPublicKey.toCryptoPublicKey(): PublicKey = toPublicKey()

@Deprecated("Use toPrivateKey() instead", ReplaceWith("this.toPrivateKey()", "at.asitplus.signum.indispensable.toPrivateKey"))
fun java.security.interfaces.ECPrivateKey.toCryptoPrivateKey(): EcdsaPrivateKey.WithPublicKey = toPrivateKey()

@Deprecated("Use toPrivateKey() instead", ReplaceWith("this.toPrivateKey()", "at.asitplus.signum.indispensable.toPrivateKey"))
fun java.security.interfaces.RSAPrivateKey.toCryptoPrivateKey(): RsaPrivateKey = toPrivateKey()

@Deprecated("Use toPrivateKey() instead", ReplaceWith("this.toPrivateKey()", "at.asitplus.signum.indispensable.toPrivateKey"))
fun JCAPrivateKey.toCryptoPrivateKey(): PrivateKey.WithPublicKey = toPrivateKey()

/** The JCA transformation name of this algorithm. Throws [UnsupportedCryptoException] for algorithms without a JCA mapping. */
val SymmetricEncryptionAlgorithm<*, *>.jcaName: String
    @OptIn(HazardousMaterials::class)
    get() = when (this) {
        is SymmetricEncryptionAlgorithm.AES.GCM -> "AES/GCM/NoPadding"
        is SymmetricEncryptionAlgorithm.AES.CBC.Unauthenticated,
        is SymmetricEncryptionAlgorithm.AES.CBC.HMAC -> "AES/CBC/PKCS5Padding"
        is SymmetricEncryptionAlgorithm.AES.ECB -> "AES/ECB/PKCS5Padding"
        is SymmetricEncryptionAlgorithm.AES.ECB_NOPADDING -> "AES/ECB/NoPadding"
        is SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394 -> "AESWrap"
        is SymmetricEncryptionAlgorithm.ChaCha20Poly1305 -> "ChaCha20-Poly1305"
        else -> throw UnsupportedCryptoException("Unsupported JCA symmetric encryption algorithm $this")
    }

/** The JCA key specification algorithm name for keys of this algorithm. */
val SymmetricEncryptionAlgorithm<*, *>.jcaKeySpec: String
    @OptIn(HazardousMaterials::class)
    get() = when (this) {
        is SymmetricEncryptionAlgorithm.AES.GCM,
        is SymmetricEncryptionAlgorithm.AES.CBC.Unauthenticated,
        is SymmetricEncryptionAlgorithm.AES.CBC.HMAC,
        is SymmetricEncryptionAlgorithm.AES.ECB,
        is SymmetricEncryptionAlgorithm.AES.ECB_NOPADDING,
        is SymmetricEncryptionAlgorithm.AES.WRAP.RFC3394 -> "AES"
        is SymmetricEncryptionAlgorithm.ChaCha20Poly1305 -> "ChaCha20"
        else -> throw UnsupportedCryptoException("Unsupported JCA symmetric encryption algorithm $this")
    }
val HMAC.jcaName: String
    get() = when (this) {
        HMAC.SHA1 -> "HmacSHA1"
        HMAC.SHA256 -> "HmacSHA256"
        HMAC.SHA384 -> "HmacSHA384"
        HMAC.SHA512 -> "HmacSHA512"
        else -> throw UnsupportedCryptoException("Unsupported JCA MAC algorithm $this")
    }
/**
 * An encryption algorithm's JCA name. This is publicly exposed because it could come in handy under _very specific_ circumstances.
 * **Double and triple check before feeding this into `Cipher.getInstance`!**.
 * Then think again, pull in Signum Supreme and call `encryptorFor`/`decryptorFor` on whatever pre-configured instance of
 * [AsymmetricEncryptionAlgorithm] you will be actually using.
 */
val AsymmetricEncryptionAlgorithm.jcaName: String
    get() = when (this) {
        is AsymmetricEncryptionAlgorithm.RSA -> when (padding) {
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA1 -> "RSA/ECB/OAEPWithSHA-1AndMGF1Padding"
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA256 -> "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA384 -> "RSA/ECB/OAEPWithSHA-384AndMGF1Padding"
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA512 -> "RSA/ECB/OAEPWithSHA-512AndMGF1Padding"
            @OptIn(HazardousMaterials::class)
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.PKCS1 -> "RSA/ECB/PKCS1Padding"

            @OptIn(HazardousMaterials::class)
            at.asitplus.signum.indispensable.asymmetric.RSAPadding.NONE -> "RSA/ECB/NoPadding"
        }
        else -> throw UnsupportedCryptoException("Unsupported JCA asymmetric encryption algorithm $this")
    }

/**
 * An encryption algorithm's JCA parameters. This is publicly exposed because it could come in handy under _very specific_ circumstances.
 * **Double and triple check before feeding this into `Cipher.init`!**.
 * Then think again, pull in Signum Supreme and call `encryptorFor`/`decryptorFor` on whatever pre-configured instance of
 * [AsymmetricEncryptionAlgorithm] you will be actually using.
 */
val AsymmetricEncryptionAlgorithm.jcaParameterSpec: AlgorithmParameterSpec?
    get() =
        when (this) {
            is AsymmetricEncryptionAlgorithm.RSA -> when (padding) {
                @OptIn(HazardousMaterials::class)
                at.asitplus.signum.indispensable.asymmetric.RSAPadding.NONE -> null

                at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA1 -> OAEPParameterSpec(
                    "SHA-1",
                    "MGF1",
                    MGF1ParameterSpec.SHA1,
                    PSource.PSpecified.DEFAULT
                )

                at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA256 -> OAEPParameterSpec(
                    "SHA-256",
                    "MGF1",
                    MGF1ParameterSpec.SHA256,
                    PSource.PSpecified.DEFAULT
                )

                at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA384 -> OAEPParameterSpec(
                    "SHA-384",
                    "MGF1",
                    MGF1ParameterSpec.SHA384,
                    PSource.PSpecified.DEFAULT
                )

                at.asitplus.signum.indispensable.asymmetric.RSAPadding.OAEP.SHA512 -> OAEPParameterSpec(
                    "SHA-512",
                    "MGF1",
                    MGF1ParameterSpec.SHA512,
                    PSource.PSpecified.DEFAULT
                )

                @OptIn(HazardousMaterials::class)
                at.asitplus.signum.indispensable.asymmetric.RSAPadding.PKCS1 -> null
            }
            else -> throw UnsupportedCryptoException("Unsupported JCA asymmetric encryption algorithm $this")
        }

/** Get a pre-configured JCA Cipher instance for this algorithm to use for **encryption** */
fun AsymmetricEncryptionAlgorithm.getJCAEncryptorInstance(publicKey: RsaPublicKey, provider: String? = null): Cipher =
    (if (provider != null) Cipher.getInstance(jcaName, provider) else Cipher.getInstance(jcaName)).apply {
        init(Cipher.ENCRYPT_MODE, publicKey.toJcaPublicKey(), jcaParameterSpec)
    }

/** Get a pre-configured JCA Cipher instance for this algorithm to use for **decryption** */
fun AsymmetricEncryptionAlgorithm.getJCADecryptorInstance(privateKey: RsaPrivateKey, provider: String? = null): Cipher =
    (if (provider != null) Cipher.getInstance(jcaName, provider) else Cipher.getInstance(jcaName)).apply {
        init(Cipher.DECRYPT_MODE, privateKey.toJcaPrivateKey(), jcaParameterSpec)
    }
