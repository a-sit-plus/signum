package at.asitplus.signum.indispensable.cosef

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SpecializedPublicKey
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
     * COSE EC public key parameters
     * Since this is used as part of a COSE-specific DTO, every property is nullable
     */
    abstract class EcKeyParams<T> internal constructor() : CoseKeyParams() {
        abstract val curve: CoseEllipticCurve?
        abstract val x: ByteArray?
        abstract val y: T?
        abstract val d: ByteArray?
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
            if (d != null) {
                if (other.d == null) return false
                if (!d.contentEquals(other.d)) return false
            } else if (other.d != null) return false

            return true
        }

        protected abstract fun yEquals(other: EcKeyParams<*>): Boolean

        protected abstract fun yHashCode(): Int

        override fun hashCode(): Int {
            var result = curve?.hashCode() ?: 0
            result = 31 * result + (x?.contentHashCode() ?: 0)
            result = 31 * result + yHashCode()
            result = 31 * result + (d?.contentHashCode() ?: 0)
            return result
        }
    }

    /**
     * COSE EC public key parameters **without point compression**, i.e. the y coordinate being a ByteArray.
     * Since this is used as part of a COSE-specific DTO, every property is nullable
     */
    data class EcYByteArrayParams(
        override val curve: CoseEllipticCurve? = null,
        override val x: ByteArray? = null,
        override val y: ByteArray? = null,
        override val d: ByteArray? = null,
    ) : EcKeyParams<ByteArray>() {


        //do not remove or IT WILL break
        override fun equals(other: Any?): Boolean {
            return super.equals(other)
        }

        //do not remove or IT WILL break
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
                curve = curve?.toEcCurve() ?: throw IllegalArgumentException("Missing or invalid curve"),
                x = x ?: throw IllegalArgumentException("Missing x-coordinate"),
                y = y ?: throw IllegalArgumentException("Missing y-coordinate")
            )
        }

    }

    data class EcYBoolParams(
        override val curve: CoseEllipticCurve? = null,
        override val x: ByteArray? = null,
        override val y: Boolean? = null,
        override val d: ByteArray? = null,
    ) : EcKeyParams<Boolean>() {

        //do not remove or IT WILL break
        override fun equals(other: Any?): Boolean {
            return super.equals(other)
        }

        //do not remove or IT WILL break
        override fun hashCode(): Int {
            return super.hashCode()
        }

        override fun yEquals(other: EcKeyParams<*>): Boolean = y == other.y

        override fun yHashCode(): Int = y?.hashCode() ?: 0

        override fun toPublicKey(): PublicKey {
            val curve = curve ?: throw IllegalArgumentException("Cannot determine Curve - Missing Curve")
            val x = x ?: throw IllegalArgumentException("Cannot determine key - Missing x coordinate")
            val yFlag = y ?: throw IllegalArgumentException("Cannot determine key - Missing Indicator y")
            return EcdsaPublicKey.fromCompressed(curve.toEcCurve(), x, yFlag)
        }
    }

    /**
     * COSE RSA public key params. Since this is used as part of a COSE-specific DTO, every property is nullable
     */
    data class RsaParams(
        val n: ByteArray? = null,
        val e: ByteArray? = null,
        val d: ByteArray? = null,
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
            if (d != null) {
                if (other.d == null) return false
                if (!d.contentEquals(other.d)) return false
            } else if (other.d != null) return false

            return true
        }

        override fun hashCode(): Int {
            var result = n?.contentHashCode() ?: 0
            result = 31 * result + (e?.contentHashCode() ?: 0)
            result = 31 * result + (d?.contentHashCode() ?: 0)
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
    }

    /**
     * The public key of an algorithm key pair ([CoseKeyType.AKP], RFC 9964 Section 3): [pub] (label `-1`), in the
     * format the key's [CoseKey.algorithm] defines. Private AKP keys (label `-2`) are not supported.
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
