@file:OptIn(SignumInternals::class)

package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom
import at.asitplus.signum.indispensable.SignumEncodingHelpers.encodeWith
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey
import com.ionspin.kotlin.bignum.integer.Sign

/**
 * Representation provider for public keys as COSE keys ([RFC 9052 Section 7](https://www.rfc-editor.org/rfc/rfc9052#section-7)).
 *
 * Register implementations with `ServiceLoader.register<CosePublicKeyFormatProvider>(…)` after calling
 * [Signum.installCosef]. Providers registered later are consulted first, in both directions. A `null` result declines
 * and lets the next provider try, a non-fatal throw is collected and the next provider is tried as well, and
 * exhaustion throws [UnsupportedCryptoException]. So a provider claims exactly its own kind of key: by `kty`, and for
 * the generic AKP key type ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) by `alg`.
 *
 * A key decoded from a COSE key retains that COSE key as its source representation, so [PublicKey.coseKey] returns it
 * unchanged, metadata (`kid`, `alg`, `key_ops`, Base IV) included.
 */
interface CosePublicKeyFormatProvider {
    /**
     * The COSE key of [value]: `kty`, the key parameters and, where the key type requires it (AKP), `alg`. No `kid`,
     * `key_ops` or Base IV. `null` if this provider does not handle [value].
     */
    fun encodeToCose(value: PublicKey): CoseKey? = null

    /**
     * The public key of [key], or `null` if this provider does not handle its kind of key. Throws if it is this
     * provider's kind of key, but malformed. The caller retains [key] as the result's source representation, so the
     * result must be a fresh instance.
     */
    fun decodeFromCose(key: CoseKey): PublicKey?
}

/**
 * Built-in [CosePublicKeyFormatProvider] for EC2 keys on the curves P-256, P-384 and P-521 and for RSA keys
 * ([RFC 9053 Section 7](https://www.rfc-editor.org/rfc/rfc9053#section-7), [RFC 8230](https://www.rfc-editor.org/rfc/rfc8230)).
 * Declines everything else, including OKP and AKP keys and EC keys on other curves. An EC key that prefers the
 * compressed representation is encoded with a boolean `y`.
 */
object IndispensableCoseKeyFormats : CosePublicKeyFormatProvider {
    override fun encodeToCose(value: PublicKey): CoseKey? = when (value) {
        is EcdsaPublicKey -> CoseEllipticCurve.ofBuiltIn(value.curve)?.let { curve -> CoseKey(
            type = CoseKeyType.EC2,
            keyParams = if (value.preferCompressedRepresentation)
                CoseKeyParams.EcYBoolParams(
                    curve = curve,
                    x = value.xBytes,
                    y = value.yCompressed == Sign.POSITIVE
                )
            else CoseKeyParams.EcYByteArrayParams(curve = curve, x = value.xBytes, y = value.yBytes),
        ) }

        is RsaPublicKey -> CoseKey(
            type = CoseKeyType.RSA,
            keyParams = CoseKeyParams.RsaParams(n = value.n.magnitude, e = value.e.magnitude),
        )

        else -> null
    }

    override fun decodeFromCose(key: CoseKey): PublicKey? = when (val params = key.keyParams) {
        // An EC2 key on an unknown curve is declined, so that a newer provider can still decode it.
        is CoseKeyParams.EcKeyParams<*> -> if (params.curve is CoseEllipticCurve.UNKNOWN) null else params.toPublicKey()
        is CoseKeyParams.RsaParams -> params.toPublicKey()

        else -> null
    }
}

/** The registered COSE key representation providers, newest first, after installing the built-ins. */
internal val coseKeyFormatProviders: ServiceLoader.ServiceProviders<CosePublicKeyFormatProvider>
    get() {
        Signum.installCosef()
        return ServiceLoader.load<CosePublicKeyFormatProvider>()
    }

/**
 * The COSE key of this public key: the COSE key it was decoded from, unchanged and with all its parameters, or
 * otherwise the COSE key computed by the registered [CosePublicKeyFormatProvider]s. A computed key carries no `kid`,
 * `key_ops` or Base IV, and `alg` only where the key type requires it (AKP). Add those with [CoseKey.copy]
 * (e.g. `coseKey.copy(keyId = …)`).
 *
 * @throws UnsupportedCryptoException if no provider encodes this key (e.g. an EC key on a curve without a COSE value)
 */
val PublicKey.coseKey: CoseKey
    get() {
        Signum.installCosef()
        return encodeWith<CosePublicKeyFormatProvider, CoseKey, PublicKey> { encodeToCose(it) }
    }

/**
 * Decodes [key] through the registered [CosePublicKeyFormatProvider]s. The result retains [key] as its source
 * representation and carries its `kid` as [coseKid].
 */
internal fun decodeCosePublicKey(key: CoseKey): PublicKey =
    decodeFrom<CoseKey, PublicKey> { source ->
        coseKeyFormatProviders.get(source) { decodeFromCose(it) }.also { it.coseKid = source.keyId }
    }(key)
