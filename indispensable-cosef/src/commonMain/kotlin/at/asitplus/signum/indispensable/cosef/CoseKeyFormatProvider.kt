package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.indispensable.PublicKey

// @Service
/**
 * Provider contract for converting public keys to and from [CoseKey]s of types which are not built into Signum.
 * Register implementations with `ServiceLoader.register<CoseKeyFormatProvider>(…)`.
 *
 * Signum consults providers only for what it does not cover itself. Several providers may share a key type, e.g. one per
 * algorithm family, so every function returns `null` for keys which the provider does not recognize.
 *
 * Keys of contributed types carry [CoseKeyParams.AkpParams], which is the only parameter layout Signum (de)serializes
 * for them.
 */
interface CoseKeyFormatProvider {
    /** The key types this provider contributes to [CoseKeyType.entries]; `kty` values are resolved against these. */
    val keyTypes: Iterable<CoseKeyType>

    /**
     * Returns the representation of [key] for [algorithm], or `null` if this provider does not support [key].
     * Throws if [key] is supported, but [algorithm] does not fit it. [CoseKey.keyId] is set by Signum.
     */
    fun toCoseKey(key: PublicKey, algorithm: CoseAlgorithm.Signature?): CoseKey?

    /**
     * Returns the public key represented by [coseKey], or `null` if this provider does not support it.
     * Throws if [coseKey] is supported, but invalid. The `coseKid` of the result is set by Signum.
     */
    fun toPublicKey(coseKey: CoseKey): PublicKey?
}
