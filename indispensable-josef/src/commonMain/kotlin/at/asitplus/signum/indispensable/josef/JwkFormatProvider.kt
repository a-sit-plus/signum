package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.indispensable.PublicKey

// @Service
/**
 * Provider contract for converting public keys to and from [JsonWebKey]s of types which are not built into Signum.
 * Register implementations with `ServiceLoader.register<JwkFormatProvider>(…)`.
 *
 * Signum consults providers only for what it does not cover itself. Several providers may share a key type, e.g. one per
 * algorithm family, so every function returns `null` for keys which the provider does not recognize.
 */
interface JwkFormatProvider {
    /** The key types this provider contributes to [JwkType.entries]; `kty` values are resolved against these. */
    val keyTypes: Iterable<JwkType>

    /**
     * Returns the representation of [key], or `null` if this provider does not support it.
     * [JsonWebKey.keyId] is set by Signum.
     */
    fun toJsonWebKey(key: PublicKey): JsonWebKey?

    /**
     * Returns the public key represented by [jwk], or `null` if this provider does not support it.
     * Throws if [jwk] is supported, but invalid. The `jwkId` of the result is set by Signum.
     */
    fun toPublicKey(jwk: JsonWebKey): PublicKey?

    /**
     * Returns a [JsonWebKey] consisting of exactly the members of [jwk] which are required for its key type, as used for
     * the [JsonWebKey.jwkThumbprint] ([RFC 7638 Section 3.2](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.2)),
     * or `null` if this provider does not support [jwk].
     */
    fun toMinimalJsonWebKey(jwk: JsonWebKey): JsonWebKey?
}
