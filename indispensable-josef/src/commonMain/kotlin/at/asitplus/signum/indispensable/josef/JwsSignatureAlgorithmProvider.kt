@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm

/**
 * Provider contract for JWS signature algorithms and their signature values
 * ([RFC 7515 Section 5](https://www.rfc-editor.org/rfc/rfc7515#section-5)).
 *
 * Register implementations with `ServiceLoader.register<JwsSignatureAlgorithmProvider>(…)` after calling
 * [Signum.installJosef]. Providers registered later are consulted first.
 *
 * Signature values are looked up keyed on the [SignatureAlgorithm]: the newest provider first, a `null` result
 * declines and lets the next provider try, and exhaustion throws [UnsupportedCryptoException]. A non-fatal throw is
 * collected and the next provider is tried as well, so a provider must claim exactly its own algorithms and must
 * not accept alternative encodings.
 *
 * Construct a fresh [Signature] of the scheme directly from the value's bytes and validate their length (e.g.
 * `RsaSignature(bytes)`); do not go through `X509SignatureValue` or `Signature.fromRawSignatureValue`, whose content
 * is DER for ECDSA. Encode to the scheme's raw bytes. **Never DER for ECDSA**: JOSE requires the IEEE P1363 form
 * ([RFC 7518 Section 3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)).
 */
interface JwsSignatureAlgorithmProvider {
    /**
     * JWS signature algorithms of this provider. Contributes to [JwsAlgorithm.Signature.entries].
     *
     * Return the same instances on every access: JWS algorithms are compared by identity. Listing a value does not
     * change the identifier an algorithm that is already mapped encodes to (see [SignatureAlgorithm.toJwsAlgorithm]),
     * but a value listed here shadows an older value with the same identifier when decoding.
     */
    val knownJwsAlgorithms: Iterable<JwsAlgorithm.Signature> get() = emptyList()

    /**
     * Parses a JWS signature value for [signatureAlgorithm]. Returns `null` if this provider does not handle
     * [signatureAlgorithm]; throws if it does, but [signature] is invalid for it. Must return a fresh instance.
     */
    fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue): Signature?

    /** The JWS signature value of [value]; `null` if this provider does not handle it. */
    fun encodeToJws(value: Signature): JwsSignatureValue? = null
}

/**
 * The JWS form of a signature value: the bytes of the JWS Signature
 * ([RFC 7515 Section 2](https://www.rfc-editor.org/rfc/rfc7515#section-2)), before base64url encoding.
 *
 * A [Signature] decoded from a JWS retains this as its source representation, so that re-encoding it reproduces the
 * received bytes. This is not a serializable type: the JWS structures keep their raw bytes.
 */
class JwsSignatureValue(bytes: ByteArray) {
    private val content = bytes.copyOf()

    /** A copy of the signature bytes. */
    val bytes: ByteArray get() = content.copyOf()

    override fun equals(other: Any?) = (other is JwsSignatureValue) && content.contentEquals(other.content)
    override fun hashCode() = content.contentHashCode()
    override fun toString() = "JwsSignatureValue(${content.toHexString()})"
}

/**
 * The built-in JWS signature algorithms ([JwsAlgorithm.Signature.EC] and [JwsAlgorithm.Signature.RSA]) and their
 * signature values: IEEE P1363 for ECDSA on any curve, the raw signature for RSA.
 */
object IndispensableJwsSignatureAlgorithms : JwsSignatureAlgorithmProvider {
    override val knownJwsAlgorithms: Iterable<JwsAlgorithm.Signature>
        get() = JwsAlgorithm.Signature.EC.entries + JwsAlgorithm.Signature.RSA.entries

    override fun parseJwsSignature(signatureAlgorithm: SignatureAlgorithm, signature: JwsSignatureValue): Signature? =
        when (signatureAlgorithm) {
            is EcdsaAlgorithm -> signature.bytes.let { bytes ->
                signatureAlgorithm.requiredCurve?.let { EcdsaSignature.fromP1363Bytes(it, bytes) }
                    ?: EcdsaSignature.fromP1363Bytes(bytes)
            }

            is RsaAlgorithm -> RsaSignature(signature.bytes)
            else -> null
        }

    override fun encodeToJws(value: Signature): JwsSignatureValue? = when (value) {
        is EcdsaSignature.DefiniteLength -> JwsSignatureValue(value.p1363Bytes)
        is EcdsaSignature.IndefiniteLength ->
            throw UnsupportedCryptoException("Cannot convert indefinite length ECDSA signature to JOSE")

        is RsaSignature -> JwsSignatureValue(value.rawBytes)
        else -> null
    }
}

private val initializeJosef by lazy {
    Signum.installIndispensable()
    ServiceLoader.register<JwsSignatureAlgorithmProvider>(IndispensableJwsSignatureAlgorithms)
}

/**
 * Installs the built-in JWS signature algorithm provider ([IndispensableJwsSignatureAlgorithms]) once, after
 * [Signum.installIndispensable]. Lazy and idempotent; every JOSE lookup calls it. Call it before registering
 * overrides, so that they take precedence.
 */
fun Signum.installJosef() { initializeJosef }

/** The registered JWS signature algorithm providers, newest first, after installing the built-ins. */
internal val jwsSignatureProviders: ServiceLoader.ServiceProviders<JwsSignatureAlgorithmProvider>
    get() {
        Signum.installJosef()
        return ServiceLoader.load<JwsSignatureAlgorithmProvider>()
    }

/**
 * Decodes [value] as a signature of [algorithm]. The result retains [value] as its source representation.
 * @throws UnsupportedCryptoException if no provider parses it
 */
internal fun decodeJwsSignature(algorithm: SignatureAlgorithm, value: JwsSignatureValue): Signature {
    val signature = jwsSignatureProviders.get(algorithm) { parseJwsSignature(it, value) }
    return decodeFrom<JwsSignatureValue, Signature> { signature }(value)
}

/**
 * The JWS signature bytes of this signature ([RFC 7515 Section 2](https://www.rfc-editor.org/rfc/rfc7515#section-2)):
 * the retained bytes of a signature decoded from a JWS, otherwise computed by the registered
 * [JwsSignatureAlgorithmProvider]s.
 *
 * @throws UnsupportedCryptoException if no provider encodes this signature (e.g. an indefinite-length ECDSA
 * signature, or a scheme without a JWS provider)
 */
val Signature.joseBytes: ByteArray
    get() {
        Signum.installJosef()
        return encodeWith<JwsSignatureAlgorithmProvider, JwsSignatureValue, Signature> { encodeToJws(it) }.bytes
    }
