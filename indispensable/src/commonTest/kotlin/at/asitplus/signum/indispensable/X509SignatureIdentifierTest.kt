package at.asitplus.signum.indispensable

import at.asitplus.awesn1.KnownOIDs
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.crypto.X509SignatureValue
import at.asitplus.awesn1.ecdsaWithSHA256
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.rsaPSS
import at.asitplus.awesn1.sha256WithRSAEncryption
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.IndispensableAsn1SignatureAlgorithmProvider
import at.asitplus.signum.indispensable.sign.RsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.BigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/**
 * `Signature(X509AlgorithmIdentifier, X509SignatureValue)` validates the identifier like certificates do: it parses
 * exactly as `Signature(SignatureAlgorithm.fromAsn1(identifier), value)`, and rejects identifiers whose parameters
 * Signum does not decode, even if the signature value alone would parse.
 */
val X509SignatureIdentifierTest by matrixSuite {
    val ecdsaValue = EcdsaSignature.fromRS(BigInteger.ONE, BigInteger.TWO).asn1.toRepresentation()
    val rsaValue = X509SignatureValue(ByteArray(256) { 1 })

    fun encoded(algorithm: SignatureAlgorithm) = IndispensableAsn1SignatureAlgorithmProvider.encodeToAsn1(algorithm)!!

    data(
        "identifiers Signum decodes parse like their decoded algorithm",
        listOf(
            Triple("ECDSA with absent parameters", X509AlgorithmIdentifier(KnownOIDs.ecdsaWithSHA256, null), ecdsaValue),
            Triple("ECDSA as encoded", encoded(EcdsaAlgorithm.withSHA256), ecdsaValue),
            Triple("PKCS#1 as encoded", encoded(RsaAlgorithm.withSHA256andPKCS1Padding), rsaValue),
            Triple("RSASSA-PSS as encoded", encoded(RsaAlgorithm.withSHA256andPSSPadding), rsaValue),
        ),
        nameFn = { it.first },
    ) test { (_, identifier, value) ->
        Signature(identifier, value) shouldBe Signature(SignatureAlgorithm.fromAsn1(identifier), value)
    }

    data(
        "identifiers Signum does not decode are rejected",
        listOf(
            Triple("ECDSA with SEQUENCE parameters", X509AlgorithmIdentifier(KnownOIDs.ecdsaWithSHA256, Asn1.Sequence {}), ecdsaValue),
            Triple("PKCS#1 with SEQUENCE parameters", X509AlgorithmIdentifier(KnownOIDs.sha256WithRSAEncryption, Asn1.Sequence {}), rsaValue),
            Triple("RSASSA-PSS without parameters", X509AlgorithmIdentifier(KnownOIDs.rsaPSS, null), rsaValue),
        ),
        nameFn = { it.first },
    ) test { (_, identifier, value) ->
        shouldThrow<UnsupportedCryptoException> { Signature(identifier, value) }
    }
}
