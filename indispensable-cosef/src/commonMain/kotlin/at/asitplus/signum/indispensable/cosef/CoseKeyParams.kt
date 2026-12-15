package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SpecializedPublicKey
import at.asitplus.signum.indispensable.requireBuiltIn
import at.asitplus.awesn1.Asn1Integer
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.RsaPublicKey

/**
 * Wrapper to handle parameters for different COSE public key types.
 *
 * Not sealed: code dispatching over the key parameters must handle unknown subclasses.
 */
abstract class CoseKeyParams internal constructor() : SpecializedPublicKey {

    /**
     * The public key parameters of an EC2 key (RFC 9053 Section 7.1.1): [curve] (`crv`, label -1), [x] (label -2) and
     * [y] (label -3). Every property is nullable, since a received key may lack any of them; an unknown integer `crv`
     * decodes to a [CoseEllipticCurve.UNKNOWN] [curve], whose [CoseEllipticCurve.toEcCurve] throws. The private key `d` (label -4) is not modelled: decoding
     * drops it.
     */
    abstract class EcKeyParams<T> internal constructor() : CoseKeyParams() {
        abstract val curve: CoseEllipticCurve?
        abstract val x: ByteArray?
        abstract val y: T?
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || other !is EcKeyParams<*>) return false

            if (curve != other.curve) return false
            if (x != null) {
                if (other.x == null) return false
                if (!x.contentEquals(other.x)) return false
            } else if (other.x != null) return false
            if (y != null) {
                if (other.y == null) return false
                if (!yEquals(other)) return false
            } else if (other.y != null) return false

            return true
        }

        protected abstract fun yEquals(other: EcKeyParams<*>): Boolean

        protected abstract fun yHashCode(): Int

        override fun hashCode(): Int {
            var result = curve?.hashCode() ?: 0
            result = 31 * result + (x?.contentHashCode() ?: 0)
            result = 31 * result + yHashCode()
            return result
        }
    }

    /**
     * EC2 public key parameters **without point compression**: the y coordinate is a byte string. Every property is
     * nullable (see [EcKeyParams]).
     */
    data class EcYByteArrayParams(
        override val curve: CoseEllipticCurve? = null,
        override val x: ByteArray? = null,
        override val y: ByteArray? = null,
    ) : EcKeyParams<ByteArray>() {


        // A data class would generate equals and hashCode that compare the byte arrays by identity. These overrides keep
        // the content-based ones of EcKeyParams.
        override fun equals(other: Any?): Boolean {
            return super.equals(other)
        }

        override fun hashCode(): Int {
            return super.hashCode()
        }

        override fun yEquals(other: EcKeyParams<*>): Boolean {
            if (other.y !is ByteArray) return false
            else if (!y.contentEquals(other.y as ByteArray)) return false
            return true
        }

        override fun yHashCode(): Int = y?.contentHashCode() ?: 0

        override fun toPublicKey(): PublicKey {
            return EcdsaPublicKey.fromUncompressed(
                curve = curve?.toEcCurve()?.requireBuiltIn() ?: throw IllegalArgumentException("Missing or invalid curve"),
                x = x ?: throw IllegalArgumentException("Missing x-coordinate"),
                y = y ?: throw IllegalArgumentException("Missing y-coordinate")
            )
        }

    }

    /**
     * EC2 public key parameters **with point compression**: the y coordinate is the sign bit, a boolean
     * (RFC 9053 Section 7.1.1). Every property is nullable (see [EcKeyParams]).
     */
    data class EcYBoolParams(
        override val curve: CoseEllipticCurve? = null,
        override val x: ByteArray? = null,
        override val y: Boolean? = null,
    ) : EcKeyParams<Boolean>() {

        // A data class would generate equals and hashCode that compare the byte arrays by identity. These overrides keep
        // the content-based ones of EcKeyParams.
        override fun equals(other: Any?): Boolean {
            return super.equals(other)
        }

        override fun hashCode(): Int {
            return super.hashCode()
        }

        override fun yEquals(other: EcKeyParams<*>): Boolean = y == other.y

        override fun yHashCode(): Int = y?.hashCode() ?: 0

        override fun toPublicKey(): PublicKey {
            val curve = curve ?: throw IllegalArgumentException("Cannot determine Curve - Missing Curve")
            val x = x ?: throw IllegalArgumentException("Cannot determine key - Missing x coordinate")
            val yFlag = y ?: throw IllegalArgumentException("Cannot determine key - Missing Indicator y")
            return EcdsaPublicKey.fromCompressed(curve.toEcCurve().requireBuiltIn(), x, yFlag)
        }
    }

    /**
     * The public key parameters of an RSA key (RFC 8230 Section 4): the modulus [n] (label -1) and the public exponent
     * [e] (label -2). Every property is nullable, since a received key may lack any of them. The private key
     * parameters (labels -3 to -12) are not modelled: decoding drops them.
     */
    data class RsaParams(
        val n: ByteArray? = null,
        val e: ByteArray? = null,
    ) : CoseKeyParams() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other == null || this::class != other::class) return false

            other as RsaParams

            if (n != null) {
                if (other.n == null) return false
                if (!n.contentEquals(other.n)) return false
            } else if (other.n != null) return false
            if (e != null) {
                if (other.e == null) return false
                if (!e.contentEquals(other.e)) return false
            } else if (other.e != null) return false

            return true
        }

        override fun hashCode(): Int {
            var result = n?.contentHashCode() ?: 0
            result = 31 * result + (e?.contentHashCode() ?: 0)
            return result
        }

        override fun toPublicKey(): PublicKey {
            return RsaPublicKey(
                n = Asn1Integer.fromUnsignedByteArray(
                    n ?: throw IllegalArgumentException("Missing modulus n")),
                e = Asn1Integer.fromUnsignedByteArray(
                    e ?: throw IllegalArgumentException("Missing or invalid exponent e"))
            )
        }
    }


    /** The key value [k] (label -1) of a symmetric key (RFC 9053 Section 7.3). */
    data class SymmKeyParams(
        val k: ByteArray,
    ) : CoseKeyParams() {
        override fun toPublicKey(): PublicKey =
            throw IllegalArgumentException("Symmetric keys do not have public component")

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SymmKeyParams) return false

            if (!k.contentEquals(other.k)) return false

            return true
        }

        override fun hashCode(): Int {
            return k.contentHashCode()
        }

        /** Renders the length of [k], never its value. */
        override fun toString() = "SymmKeyParams(k=<${k.size} bytes redacted>)"
    }

    /**
     * The public key parameters of an octet key pair ([CoseKeyType.OKP], RFC 9053 Section 7.2): [curve] (`crv`,
     * label -1) and the public key [x] (label -2). Both are nullable, since a received key may lack either. The OKP
     * curves (such as Ed25519, 6, and Ed448, 7) have no constants, because none of them is an
     * [ECCurve][at.asitplus.signum.indispensable.ECCurve]: they decode to a [CoseEllipticCurve.UNKNOWN] that keeps
     * their value. The private key `d` (label -4) is not modelled: decoding drops it.
     *
     * _Indispensable Cosef_ knows the wire format only, so [toPublicKey] throws: convert the whole key with
     * [CoseKey.toPublicKey], which asks the registered [CosePublicKeyFormatProvider]s.
     */
    class OkpParams(
        /** The curve (`crv`); `null` if it was absent or a text string. */
        val curve: CoseEllipticCurve?,
        x: ByteArray?,
    ) : CoseKeyParams() {
        private val xBytes = x?.copyOf()

        /** The public key (copy); `null` if it was absent. */
        val x: ByteArray? get() = xBytes?.copyOf()

        /**
         * @throws UnsupportedCryptoException always: OKP keys are converted by providers, so use [CoseKey.toPublicKey]
         */
        override fun toPublicKey(): PublicKey =
            throw UnsupportedCryptoException("OKP key parameters are converted by providers; use CoseKey.toPublicKey()")

        override fun equals(other: Any?): Boolean =
            (this === other) || ((other is OkpParams) && (curve == other.curve) && xBytes.contentEquals(other.xBytes))

        override fun hashCode(): Int = 31 * (curve?.hashCode() ?: 0) + (xBytes?.contentHashCode() ?: 0)

        override fun toString(): String = "OkpParams(curve=$curve, x=${xBytes?.size} bytes)"
    }

    /**
     * The public key of an algorithm key pair ([CoseKeyType.AKP], RFC 9964 Section 3): [pub] (label `-1`), in the
     * format the key's [CoseKey.algorithm] defines. The private key `priv` (label `-2`) is not modelled: decoding
     * drops it.
     *
     * The bytes mean nothing without that algorithm, so [toPublicKey] throws: convert the whole key with
     * [CoseKey.toPublicKey] instead.
     */
    class AkpParams(pub: ByteArray) : CoseKeyParams() {
        private val pubBytes = pub.copyOf()

        /** The public key (copy). */
        val pub: ByteArray get() = pubBytes.copyOf()

        /**
         * @throws UnsupportedCryptoException always: the meaning of [pub] depends on the key's algorithm, so use
         * [CoseKey.toPublicKey]
         */
        override fun toPublicKey(): PublicKey =
            throw UnsupportedCryptoException("AKP key parameters need the key's algorithm; use CoseKey.toPublicKey()")

        override fun equals(other: Any?): Boolean =
            (this === other) || ((other is AkpParams) && pubBytes.contentEquals(other.pubBytes))

        override fun hashCode(): Int = pubBytes.contentHashCode()

        override fun toString(): String = "AkpParams(pub=${pubBytes.size} bytes)"
    }
}
