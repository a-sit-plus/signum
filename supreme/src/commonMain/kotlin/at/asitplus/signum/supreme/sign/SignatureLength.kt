package at.asitplus.signum.supreme.sign

import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.EcdsaVerifier
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.RsaVerifier

/**
 * Checks that [sig] is an ECDSA signature that fits this verifier's key curve, before any verification.
 *
 * Platform verifiers only see `r` and `s` (DER on the JCA and the Security framework), so they cannot tell a
 * zero-padded IEEE P1363 encoding from a canonical one: a [EcdsaSignature.DefiniteLength] must therefore have exactly
 * the curve's scalar length, and the scalars of an [EcdsaSignature.IndefiniteLength] must fit it.
 *
 * @throws IllegalArgumentException if [sig] is not an [EcdsaSignature]
 * @throws InvalidSignature if [sig] does not fit the key's curve
 */
internal fun EcdsaVerifier.requireSignatureFitsCurve(sig: Signature) {
    require(sig is EcdsaSignature) { "Attempted to validate ${sig::class.simpleName} signature using EC public key" }
    val curve = publicKey.curve
    when (sig) {
        is EcdsaSignature.DefiniteLength -> if (sig.scalarByteLength != curve.scalarLength.bytes)
            throw InvalidSignature(
                "Signature has ${sig.scalarByteLength}-byte scalars, $curve requires ${curve.scalarLength.bytes} bytes"
            )

        is EcdsaSignature.IndefiniteLength -> try {
            val _ = sig.withCurve(curve)
        } catch (e: IllegalArgumentException) {
            throw InvalidSignature("Signature scalars do not fit $curve", e)
        }
    }
}

/**
 * Checks that [sig] is an RSA signature of exactly the modulus length, before any verification (RFC 8017 Sections
 * 8.1.2 and 8.2.2, step 1: a signature that is not `k` octets long is invalid). Platform APIs differ here: some reject
 * such signatures with their own exception types, others might accept them.
 *
 * @throws IllegalArgumentException if [sig] is not an [RsaSignature]
 * @throws InvalidSignature if [sig] is not exactly as long as the key's modulus
 */
internal fun RsaVerifier.requireSignatureFitsModulus(sig: Signature) {
    require(sig is RsaSignature) { "Attempted to validate ${sig::class.simpleName} signature using RSA public key" }
    val k = ((publicKey.n.bitLength() + 7u) / 8u).toInt()
    if (sig.rawBytes.size != k)
        throw InvalidSignature("Signature is ${sig.rawBytes.size} bytes long, the ${publicKey.bits} key requires $k bytes")
}
