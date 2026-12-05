package at.asitplus.signum.indispensable.sign

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.Enumeration
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.WithSourceRepresentation
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.providerEntries

interface SignatureAlgorithm : WithSourceRepresentation {

    @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
        replaceWith = ReplaceWith("EcdsaAlgorithm", "at.asitplus.signum.indispensable.sign.EcdsaAlgorithm"))
    typealias ECDSA = EcdsaAlgorithm

    @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
        replaceWith = ReplaceWith("RsaAlgorithm", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
    typealias RSA = RsaAlgorithm

    /** The signature input format in which this algorithm accepts pre-hashed input, if any */
    val preHashedSignatureFormat: SignatureInputFormat get() = null

    /**
     * Whether [other] denotes the same signature operation, irrespective of identifier-specific metadata.
     *
     * Defaults to [equals]. Algorithms that carry metadata which only some formats can express override this.
     * For example, [EcdsaAlgorithm.requiredCurve] is expressed by JOSE and COSE identifiers, but not by X.509.
     * Signum compares the signature algorithms of certificates and certification requests this way, so that a
     * value signed with a curve-bound signer equals its decoded X.509 form.
     *
     * Implementations must be an equivalence relation, and must hold whenever [equals] holds. Override
     * [cryptographicHashCode] together with this function.
     */
    fun equalsCryptographically(other: SignatureAlgorithm): Boolean = this == other

    /** A hash code consistent with [equalsCryptographically]. Defaults to [hashCode]. */
    fun cryptographicHashCode(): Int = hashCode()

    @OptIn(SignumInternals::class)
    class Unknown internal constructor(
        source: X509AlgorithmIdentifier,
        lookupResult: UnsupportedCryptoException,
    ) : SignatureAlgorithm, ServiceLoader.UnknownShim(source, lookupResult) {
        override val preHashedSignatureFormat get() = fails
    }

    companion object : Enumeration<SignatureAlgorithm> {
        init { Signum.installIndispensable() }

        /** Currently known signature algorithms, as contributed by registered [Asn1SignatureAlgorithmProvider]s. */
        override val entries: Set<SignatureAlgorithm>
            @OptIn(SignumInternals::class)
            get() = providerEntries<Asn1SignatureAlgorithmProvider, _> { knownAlgorithms }

        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("EcdsaAlgorithm.withSHA256", "at.asitplus.signum.indispensable.sign.EcdsaAlgorithm"))
        val ECDSAwithSHA256 get() = EcdsaAlgorithm.withSHA256
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("EcdsaAlgorithm.withSHA384", "at.asitplus.signum.indispensable.sign.EcdsaAlgorithm"))
        val ECDSAwithSHA384 get() = EcdsaAlgorithm.withSHA384
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("EcdsaAlgorithm.withSHA512", "at.asitplus.signum.indispensable.sign.EcdsaAlgorithm"))
        val ECDSAwithSHA512 get() = EcdsaAlgorithm.withSHA512

        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA256andPKCS1Padding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA256andPKCS1Padding get() = RsaAlgorithm.withSHA256andPKCS1Padding
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA384andPKCS1Padding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA384andPKCS1Padding get() = RsaAlgorithm.withSHA384andPKCS1Padding
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA512andPKCS1Padding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA512andPKCS1Padding get() = RsaAlgorithm.withSHA512andPKCS1Padding

        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA256andPSSPadding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA256andPSSPadding get() = RsaAlgorithm.withSHA256andPSSPadding
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA384andPSSPadding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA384andPSSPadding get() = RsaAlgorithm.withSHA384andPSSPadding
        @Deprecated(message = "Concrete algorithms migrated out of SignatureAlgorithm as part of providerization",
            replaceWith = ReplaceWith("RsaAlgorithm.withSHA512andPSSPadding", "at.asitplus.signum.indispensable.sign.RsaAlgorithm"))
        val RSAwithSHA512andPSSPadding get() = RsaAlgorithm.withSHA512andPSSPadding

    }
}

/** Implemented by types that wrap a [SignatureAlgorithm] in [algorithm]. */
interface SpecializedSignatureAlgorithm {
    val algorithm: SignatureAlgorithm
}
