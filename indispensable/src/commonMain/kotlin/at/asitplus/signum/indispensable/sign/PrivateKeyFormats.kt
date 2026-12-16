@file:OptIn(at.asitplus.signum.SignumInternals::class, SecretExposure::class)

package at.asitplus.signum.indispensable.sign

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.awesn1.*
import at.asitplus.awesn1.crypto.Pkcs8PrivateKeyInfo
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.ecmath.times
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey.Companion.asPublicKey
import at.asitplus.signum.internals.ensureSize
import com.ionspin.kotlin.bignum.integer.BigInteger
import com.ionspin.kotlin.bignum.integer.Sign

/** An RSA [PrivateKey]. */
class RsaPrivateKey(
    private val parameters: Parameters,
) : PrivateKey, PrivateKey.WithPublicKey {
    override val sourceRepresentation = SourceRepresentationStorage()

    /** The RSA components form one unit: every semantic access requires valid CRT relationships. */
    data class Parameters(
        val publicKey: RsaPublicKey,
        val privateKey: BigInteger,
        val prime1: BigInteger,
        val prime2: BigInteger,
        val prime1exponent: BigInteger,
        val prime2exponent: BigInteger,
        val crtCoefficient: BigInteger,
        val otherPrimeInfos: List<PrimeInfo>?,
    ) {
        init {
            val n = publicKey.n.toBigInteger()
            val e = publicKey.e.toBigInteger()
            val primeInfo1 =
                RsaPrivateKey.PrimeInfo(prime = prime2, exponent = prime2exponent, coefficient = BigInteger.ONE)
            val primeInfo2 =
                RsaPrivateKey.PrimeInfo(prime = prime1, exponent = prime1exponent, coefficient = crtCoefficient)

            // Range checks come first, so that oversized components fail before any modular arithmetic.
            require(privateKey.isPositive && privateKey < n) { "d is outside (0, n)" }
            val nBits = n.bitLength()
            var product = BigInteger.ONE
            (sequenceOf(primeInfo1, primeInfo2) + (otherPrimeInfos?.asSequence() ?: sequenceOf()))
                .forEachIndexed { i, info ->
                    require(info.prime > BigInteger.ONE && info.prime.bitLength() <= nBits) { "r_$i is out of range" }
                    require(!info.exponent.isNegative && info.exponent < info.prime) { "d_$i is out of range" }
                    require(!info.coefficient.isNegative && info.coefficient < info.prime) { "t_$i is out of range" }
                    val pminusone = info.prime - BigInteger.ONE
                    require(product.times(info.coefficient).mod(info.prime) == BigInteger.ONE) {
                        "t_$i != (r_0 * ... * r_${i - 1})^(-1) mod r_$i"
                    }
                    product *= info.prime
                    require(product <= n) { "p1 * p2 * ... * pk != n" }
                    require(info.exponent == privateKey.mod(pminusone)) { "d_$i != d mod (p_$i - 1)" }
                    require(e.multiply(info.exponent).mod(pminusone) == BigInteger.ONE)
                }
            require(product == n) { "p1 * p2 * ... * pk != n" }
        }

        /** Renders the public key only, never a private component. */
        override fun toString() = "RsaPrivateKey.Parameters(publicKey=$publicKey, private components redacted)"
    }

    constructor(
        publicKey: RsaPublicKey,
        privateKey: BigInteger,
        prime1: BigInteger,
        prime2: BigInteger,
        prime1exponent: BigInteger,
        prime2exponent: BigInteger,
        crtCoefficient: BigInteger,
        otherPrimeInfos: List<PrimeInfo>?,
    ) : this(Parameters(
            publicKey = publicKey,
            privateKey = privateKey,
            prime1 = prime1,
            prime2 = prime2,
            prime1exponent = prime1exponent,
            prime2exponent = prime2exponent,
            crtCoefficient = crtCoefficient,
            otherPrimeInfos = otherPrimeInfos,
        ),
    )

    override val publicKey: RsaPublicKey get() = parameters.publicKey
    @SecretExposure
    val privateKey: BigInteger get() = parameters.privateKey
    @SecretExposure
    val prime1: BigInteger get() = parameters.prime1
    @SecretExposure
    val prime2: BigInteger get() = parameters.prime2
    @SecretExposure
    val prime1exponent: BigInteger get() = parameters.prime1exponent
    @SecretExposure
    val prime2exponent: BigInteger get() = parameters.prime2exponent
    @SecretExposure
    val crtCoefficient: BigInteger get() = parameters.crtCoefficient
    @SecretExposure
    val otherPrimeInfos: List<PrimeInfo>? get() = parameters.otherPrimeInfos

    override fun equals(other: Any?): Boolean {
        if (other !is RsaPrivateKey) return false
        return publicKey.equalsCryptographically(other.publicKey)
    }

    override fun hashCode() = publicKey.hashCode()

    override fun toString() = "RSA private key for public key $publicKey"

    data class PrimeInfo(
        val prime: BigInteger,
        val exponent: BigInteger,
        val coefficient: BigInteger,
    ) : WithSourceRepresentation {
        override val sourceRepresentation = SourceRepresentationStorage()

        /** Renders nothing of the prime, exponent or coefficient. */
        override fun toString() = "RsaPrivateKey.PrimeInfo(redacted)"

        companion object
    }

    companion object {
        val oid: ObjectIdentifier = KnownOIDs.rsaEncryption
    }

}

/** Derives the public point for ECDSA private keys on external short-Weierstrass curves. */
interface EcdsaPublicKeyDerivationProvider {
    /** Returns the public point on [curve], or null when this provider does not support the curve. */
    fun derivePublicPoint(curve: PrimeFieldWeierstrassCurve, privateKey: BigInteger): PrimeFieldWeierstrassCurve.Point.Normalized?
}

private fun deriveEcdsaPublicPoint(curve: PrimeFieldWeierstrassCurve, privateKey: BigInteger): PrimeFieldWeierstrassCurve.Point {
    require(privateKey > BigInteger.ZERO && privateKey < curve.order) { "EC private scalar is out of range" }
    if (curve.isBuiltIn) return privateKey * curve.generator
    return ServiceLoader.load<EcdsaPublicKeyDerivationProvider>().get(curve) {
        derivePublicPoint(it, privateKey)?.also { point ->
            require(point.curve === curve) { "Derived public point uses a different curve" }
        }
    }
}

sealed class EcdsaPrivateKey private constructor(
    @property:SecretExposure
    val privateKey: BigInteger
) : PrivateKey {

    override val sourceRepresentation = SourceRepresentationStorage()

    /** The private scalar as big-endian bytes, padded to the curve's order length. */
    @SecretExposure
    abstract val privateKeyBytes: ByteArray

    override fun equals(other: Any?): Boolean {
        if (other !is EcdsaPrivateKey) return false
        return privateKey == other.privateKey
    }

    override fun hashCode() = privateKey.hashCode()

    class WithPublicKey private constructor(
        privateKey: BigInteger,
        override val publicKey: EcdsaPublicKey,
        /** Whether [publicKey] was just derived from [privateKey], so that checking it would only derive it again. */
        derived: Boolean,
    ) : EcdsaPrivateKey(privateKey),
        PrivateKey.WithPublicKey,
        KeyAgreementPrivateValue.ECDH {

        init {
            if (!derived) require(publicKey.publicPoint == deriveEcdsaPublicPoint(curve, privateKey)) {
                "Public key must match the private key!"
            }
        }

        /**
         * A private key with its [publicKey], which must match. Checking it derives the public point once, which is not
         * constant-time (see [at.asitplus.signum.ecmath.times]).
         */
        constructor(privateKey: BigInteger, publicKey: EcdsaPublicKey) : this(privateKey, publicKey, derived = false)

        /** A private key on [curve], deriving its public key once, which is not constant-time (see [at.asitplus.signum.ecmath.times]). */
        constructor(
            privateKey: BigInteger,
            curve: PrimeFieldWeierstrassCurve,
        ) : this(
            privateKey,
            deriveEcdsaPublicPoint(curve, privateKey).asPublicKey(preferCompressed = curve.isBuiltIn),
            derived = true,
        )

        val curve: PrimeFieldWeierstrassCurve get() = publicKey.curve

        @SecretExposure
        override val privateKeyBytes: ByteArray
            get() = privateKey.toByteArray().ensureSize(curve.scalarLength.bytes)

        override val publicValue get() = publicKey

        override fun toString() = "EC private key for public key $publicKey"
    }

    class WithoutPublicKey(
        privateKey: BigInteger,
        val publicKeyBytes: ByteArray?,
        private val curveOrderLengthInBytes: Int,
    ) : EcdsaPrivateKey(privateKey) {

        fun withCurve(
            curve: PrimeFieldWeierstrassCurve,
        ): WithPublicKey {
            require(curve.scalarLength.bytes.toInt() == curveOrderLengthInBytes) {
                "Encoded private key was padded to $curveOrderLengthInBytes bytes, but curve $curve needs padding to ${curve.scalarLength.bytes.toInt()} bytes"
            }
            return if (publicKeyBytes != null) {
                WithPublicKey(
                    privateKey,
                    EcdsaPublicKey.fromAnsiX963Bytes(curve, publicKeyBytes),
                )
            } else {
                WithPublicKey(privateKey, curve)
            }
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is WithoutPublicKey) return false
            if (!super.equals(other)) return false
            return curveOrderLengthInBytes == other.curveOrderLengthInBytes
        }

        override fun hashCode(): Int = 31 * super.hashCode() + curveOrderLengthInBytes

        @SecretExposure
        override val privateKeyBytes: ByteArray
            get() = privateKey.toByteArray().ensureSize(curveOrderLengthInBytes)

    }

    companion object {
        val oid: ObjectIdentifier = KnownOIDs.ecPublicKey

        internal fun iosDecodeInternal(keyBytes: ByteArray): EcdsaPrivateKey.WithPublicKey {
            val crv = ECCurve.fromIosEncodedPrivateKeyLength(keyBytes.size)
                ?: throw IllegalArgumentException("Unknown curve in iOS raw key")
            return WithPublicKey(
                BigInteger.fromByteArray(
                    keyBytes.sliceArray(crv.iosEncodedPublicKeyLength..<keyBytes.size),
                    Sign.POSITIVE,
                ),
                publicKey = EcdsaPublicKey.fromIosEncoded(
                    keyBytes.sliceArray(0..<crv.iosEncodedPublicKeyLength)
                ),
            )
        }
    }

}

internal fun positive(value: BigInteger): Asn1Integer.Positive =
    value.toAsn1Integer() as Asn1Integer.Positive

/**
 * Built-in PKCS#8 provider for RSA and ECDSA on built-in curves.
 * Returns `null` for algorithms and curves it does not handle. A handled key that is malformed throws
 * without exposing private input or parser diagnostics.
 */
object IndispensableAsn1PrivateKeyFormatsProvider : Asn1PrivateKeyFormatProvider {
    override fun encodeToAsn1(value: PrivateKey): Pkcs8PrivateKeyInfo? = when (value) {
        is RsaPrivateKey -> value.asn1.toRepresentation()
        is EcdsaPrivateKey.WithPublicKey -> if (value.curve.isBuiltIn) value.asn1.toRepresentation() else null
        is EcdsaPrivateKey.WithoutPublicKey -> value.asn1.toRepresentation()
        else -> null
    }

    override fun decodeFromAsn1(privateKeyInfo: Pkcs8PrivateKeyInfo) : PrivateKey? {
        require(privateKeyInfo.version == Pkcs8PrivateKeyInfo.Version.V1) { "PKCS#8 private key version must be 1" }
        return when (privateKeyInfo.algorithmOid) {
            RsaPrivateKey.oid -> redactProviderFailure("Malformed RSA private key") { RsaPrivateKey.fromAsn1(privateKeyInfo) }
            EcdsaPrivateKey.oid -> {
                when (val parameters = privateKeyInfo.algorithmParameters) {
                    null -> Unit // SEC1 may name the curve inside the key body.
                    is Asn1Primitive -> {
                        val oid = redactProviderFailure("Malformed EC private key curve") { ObjectIdentifier.decodeFromTlv(parameters) }
                        if (BuiltInECCurve.entries.none { it.oid == oid }) return null
                    }
                    else -> return null // explicit curve parameters belong to other providers
                }
                redactProviderFailure("Malformed EC private key") { EcdsaPrivateKey.fromAsn1(privateKeyInfo) }
            }
            else -> null
        }
    }
}
