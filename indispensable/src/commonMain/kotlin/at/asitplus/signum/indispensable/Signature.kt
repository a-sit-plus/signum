@file:OptIn(at.asitplus.signum.SignumInternals::class)

package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.RsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SpecializedSignatureAlgorithm
import at.asitplus.signum.indispensable.SignumEncodingHelpers.decodeFrom

/**
 * Parsed signature value. Unparsed values are [AbstractSignature] but not [Signature].
 */
interface Signature : WithSourceRepresentation, AbstractSignature {

    override fun withSignatureAlgorithm(signatureAlgorithm: SignatureAlgorithm) = this

    // TODO: providerize this; the names do not need to be preserved
    val joseBytes: ByteArray get() = TODO("providerize JOSE/COSE for generic provider-provided signature types")
    val coseBytes: ByteArray get() = joseBytes

    val humanReadableString: String get() = "${this::class.simpleName ?: "Signature"}(signature=${this@Signature.asn1.toTlv().prettyPrint()})"

    @Deprecated(message = "Signature types migrated out of Signature as part of providerization",
        replaceWith = ReplaceWith("EcdsaSignature", "at.asitplus.signum.indispensable.sign.EcdsaSignature"))
    typealias EC = EcdsaSignature
    @Deprecated(message = "Signature types migrated out of Signature as part of providerization",
        replaceWith = ReplaceWith("RsaSignature", "at.asitplus.signum.indispensable.sign.RsaSignature"))
    typealias RSA = RsaSignature

    companion object {
        init { Signum.installIndispensable() }
        operator fun invoke(signatureAlgorithm: SignatureAlgorithm, asn1Representation: X509SignatureValue) =
            fromAsn1(asn1Representation).withSignatureAlgorithm(signatureAlgorithm)
        operator fun invoke(x509Algorithm: X509AlgorithmIdentifier, asn1Representation: X509SignatureValue) =
            fromAsn1(asn1Representation).withX509Algorithm(x509Algorithm)
        /** Loads the raw signature bytes (the *content* of the X509SignatureValue BIT STRING) */
        fun fromRawSignatureValue(sigBytes: ByteArray) =
            fromAsn1(X509SignatureValue(sigBytes))

        fun signaturesEqual(leftAlg: SignatureAlgorithm, left: AbstractSignature, rightAlg: SignatureAlgorithm, right: AbstractSignature): Boolean {
            if (!leftAlg.equalsCryptographically(rightAlg)) return false
            if (left is Signature && right is Signature) return (left == right)
            // this covers unparsed signatures on both sides
            if (left.sourceRepresentation presentAndEquals right.sourceRepresentation) return true
            // ok, now we need to be able to parse both
            return catchingUnwrapped {
                left.withSignatureAlgorithm(leftAlg) == right.withSignatureAlgorithm(rightAlg)
            }.getOrElse { false }
        }
    }
}

fun AbstractSignature.withSignatureAlgorithm(signatureAlgorithm: SpecializedSignatureAlgorithm) =
    withSignatureAlgorithm(signatureAlgorithm.algorithm)

fun AbstractSignature.withX509Algorithm(x509Algorithm: X509AlgorithmIdentifier) =
    parseX509Signature(x509Algorithm) { algorithm, raw -> parseSignature(algorithm, raw) }

internal fun parseWithSignatureAlgorithm(value: AbstractSignature, algorithm: SignatureAlgorithm): Signature =
    value.parseX509Signature(algorithm) { key, raw -> parseSignature(key, raw) }

private inline fun <reified Algorithm : Any> AbstractSignature.parseX509Signature(
    algorithm: Algorithm,
    crossinline parse: SignatureFormatProvider.(Algorithm, X509SignatureValue) -> Signature?,
): Signature {
    // resolved before the lookup: a signature without an X.509 representation is unsupported, not a provider failure
    val raw = realSourceRepresentation as? X509SignatureValue ?: try {
        asn1.toRepresentation()
    } catch (unavailable: Asn1Exception) {
        throw UnsupportedCryptoException("This signature has no X.509 representation", unavailable)
    }
    val signature = ServiceLoader.load<SignatureFormatProvider>().get(algorithm) { parse(it, raw) }
    return decodeFrom<X509SignatureValue, Signature> { signature }(raw)
}

// @Service
/** Provider contract for converting [Signature]s to and from their X.509 signature value form. Functions return `null` if the provider does not support the value. */
interface SignatureFormatProvider {
    /** Return the ASN.1 representation, or null if this provider does not support the value. */
    fun encodeToAsn1(value: Signature): X509SignatureValue? = null

    /**
     * If the provider recognizes this [SignatureAlgorithm], it should try to parse the provided [signature].
     * the provided [signature] as such.
     * If the [signatureAlgorithm] is unknown, `null` should be returned. */
    // TODO: do we want this to stay pegged to asn1?
    fun parseSignature(signatureAlgorithm: SignatureAlgorithm, signature: X509SignatureValue): Signature?

    /**
     * If the provider recognizes this [X509AlgorithmIdentifier], it should try to parse the provided [signature].
     * If the [X509AlgorithmIdentifier] is unknown, `null` should be returned.
     */
    fun parseSignature(x509Algorithm: X509AlgorithmIdentifier, signature: X509SignatureValue): Signature?
}

/** A potentially-malleable signature, which needs algorithm information to be fully specified. */
interface AbstractSignature : WithSourceRepresentation {
    fun withSignatureAlgorithm(signatureAlgorithm: SignatureAlgorithm): Signature
    companion object
}

/** Deprecated alias of [Signature]. */
@Deprecated("Renamed to Signature", ReplaceWith("Signature", "at.asitplus.signum.indispensable.Signature"))
typealias CryptoSignature = Signature
