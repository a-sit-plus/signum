@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.catchingUnwrapped
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.isBuiltIn
import at.asitplus.signum.indispensable.requireBuiltIn
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey

/**
 * Representation provider for public keys as JSON Web Keys ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)).
 *
 * Register implementations with `ServiceLoader.register<JwkPublicKeyFormatProvider>(…)` after calling
 * [Signum.installJosef]. Providers registered later are consulted first, in both directions. A `null` result declines
 * and lets the next provider try, a non-fatal throw is collected and the next provider is tried as well, and
 * exhaustion throws [UnsupportedCryptoException]. So a provider claims exactly its own kind of key: by `kty`, and for
 * the generic AKP key type ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) by `alg`.
 *
 * A key decoded from a JWK retains that JWK as its source representation, so [PublicKey.jsonWebKey] returns it
 * unchanged, metadata (`kid`, `use`, `key_ops`, `x5c`, …) included.
 */
interface JwkPublicKeyFormatProvider {
    /**
     * The JWK of [value]: `kty`, the key members and, where the key type requires it (AKP), `alg`. No `kid`, `use`,
     * `key_ops` or `x5*` members. `null` if this provider does not handle [value].
     */
    fun encodeToJwk(value: PublicKey): JsonWebKey? = null

    /**
     * The public key of [jwk], or `null` if this provider does not handle its kind of key. Throws if it is this
     * provider's kind of key, but malformed. The caller retains [jwk] as the result's source representation, so the
     * result must be a fresh instance.
     */
    fun decodeFromJwk(jwk: JsonWebKey): PublicKey?
}

/**
 * Built-in [JwkPublicKeyFormatProvider] for EC keys on the built-in curves
 * ([RFC 7518 Section 6.2](https://www.rfc-editor.org/rfc/rfc7518#section-6.2)) and RSA keys
 * ([RFC 7518 Section 6.3](https://www.rfc-editor.org/rfc/rfc7518#section-6.3)). Declines everything else, including
 * OKP and AKP keys and EC keys on other curves (including a [JwkCurve.UNKNOWN] `crv`).
 */
object IndispensableJwkFormats : JwkPublicKeyFormatProvider {
    override fun encodeToJwk(value: PublicKey): JsonWebKey? = when (value) {
        is EcdsaPublicKey -> JwkCurve.ofBuiltIn(value.curve)?.let { curve ->
            JsonWebKey(type = JwkType.EC, curve = curve, x = value.xBytes, y = value.yBytes)
        }

        is RsaPublicKey -> JsonWebKey(type = JwkType.RSA, n = value.n.magnitude, e = value.e.magnitude)
        else -> null
    }

    override fun decodeFromJwk(jwk: JsonWebKey): PublicKey? = when (jwk.type) {
        JwkType.EC -> if (jwk.curve is JwkCurve.UNKNOWN) null else EcdsaPublicKey.fromUncompressed(
            curve = (jwk.curve ?: throw IllegalArgumentException("Missing curve")).toEcCurve().requireBuiltIn(),
            x = jwk.x ?: throw IllegalArgumentException("Missing x-coordinate"),
            y = jwk.y ?: throw IllegalArgumentException("Missing y-coordinate"),
        )

        JwkType.RSA -> RsaPublicKey(
            n = Asn1Integer.fromUnsignedByteArray(jwk.n ?: throw IllegalArgumentException("Missing modulus n")),
            e = Asn1Integer.fromUnsignedByteArray(jwk.e ?: throw IllegalArgumentException("Missing exponent e")),
        )

        else -> null
    }
}

/** The registered JWK representation providers, newest first, after installing the built-ins. */
internal val jwkFormatProviders: ServiceLoader.ServiceProviders<JwkPublicKeyFormatProvider>
    get() {
        Signum.installJosef()
        return ServiceLoader.load<JwkPublicKeyFormatProvider>()
    }

/**
 * The JSON Web Key of this public key: the JWK it was decoded from, unchanged and with all its members, or otherwise
 * the JWK computed by the registered [JwkPublicKeyFormatProvider]s, which carries no `kid`, `use`, `key_ops` or `x5*`
 * members. Add those with [JsonWebKey.copy] (e.g. `jsonWebKey.copy(keyId = …)`).
 *
 * @throws UnsupportedCryptoException if no provider encodes this key (e.g. an EC key on a curve without a JWK name)
 */
val PublicKey.jsonWebKey: JsonWebKey
    get() {
        Signum.installJosef()
        return encodeWith<JwkPublicKeyFormatProvider, JsonWebKey, PublicKey> { encodeToJwk(it) }
    }

/**
 * Decodes [jwk] through the registered [JwkPublicKeyFormatProvider]s. The result retains [jwk] as its source
 * representation and carries its `kid` as [jwkId]. If [jwk] has an `x5c`, its leaf certificate must hold the same key
 * (RFC 7517 Section 4.7).
 */
internal fun decodeJwkPublicKey(jwk: JsonWebKey): PublicKey =
    decodeFrom<JsonWebKey, PublicKey> { source ->
        jwkFormatProviders.get(source) { decodeFromJwk(it) }.also { it.jwkId = source.keyId }
    }(jwk).also { key -> jwk.certificateChain?.let { requireLeafKey(it, key) } }

/**
 * Throws unless the leaf of [chain] holds [key]. Otherwise, validating the chain would vouch for a certificate whose
 * key the JWK does not carry. Only the leaf is parsed. A leaf that does not parse cannot be matched, so it fails as well.
 */
private fun requireLeafKey(chain: List<ByteArray>, key: PublicKey) {
    val leafKey = catchingUnwrapped { Certificate.fromAsn1(chain.first()).publicKey }.getOrElse {
        throw UnsupportedCryptoException("The x5c leaf certificate of the JWK does not parse, so its key cannot be matched", it)
    }
    if (leafKey != key)
        throw UnsupportedCryptoException("The x5c leaf certificate of the JWK holds a different key (RFC 7517 Section 4.7)")
}
