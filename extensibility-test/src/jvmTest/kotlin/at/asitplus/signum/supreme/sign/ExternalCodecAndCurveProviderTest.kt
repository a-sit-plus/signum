package at.asitplus.signum.supreme.sign

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo
import at.asitplus.awesn1.crypto.Sec1EcPublicKeyInfo.Companion.from
import at.asitplus.awesn1.crypto.SubjectPublicKeyInfo
import at.asitplus.catchingUnwrapped
import at.asitplus.io.UVarInt
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.rsa
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.testballoon.matrix.matrixSuite
import com.ionspin.kotlin.bignum.integer.toBigInteger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

private val codecExtCurve = object : ShortWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val oid = ObjectIdentifier("1.3.6.1.4.1.55555.31")
}

/** Encodes [codecExtCurve] keys as standard `id-ecPublicKey` SPKIs with the external curve OID. */
private object ExtCurveSpkiProvider : Asn1PublicKeyFormatProvider {
    override fun encodeToAsn1(value: PublicKey): SubjectPublicKeyInfo? =
        if (value is EcdsaPublicKey && value.curve === codecExtCurve)
            SubjectPublicKeyInfo.from(Sec1EcPublicKeyInfo.Uncompressed(codecExtCurve.oid, value.xBytes, value.yBytes))
        else null

    override fun decodeFromAsn1(publicKeyInfo: SubjectPublicKeyInfo): PublicKey? {
        val sec1 = catchingUnwrapped { Sec1EcPublicKeyInfo.of(publicKeyInfo, Signum.Der) }.getOrNull() ?: return null
        if (sec1.curveOid != codecExtCurve.oid || sec1 !is Sec1EcPublicKeyInfo.Uncompressed) return null
        return EcdsaPublicKey.fromUncompressed(codecExtCurve, sec1.x, sec1.y)
    }

    override fun decodeFromDidKey(codec: UVarInt, keyBytes: ByteArray): PublicKey? = null
}

/** Inert unless [failing] is set. */
private object FlakyCurveProvider : ECCurveProvider {
    @Volatile var failing = false
    override val curves: Iterable<ECCurve>
        get() = if (failing) throw UnsupportedCryptoException("optional provider unavailable") else emptyList()
}

val ExternalCodecAndCurveProviderTest by matrixSuite {
    Signum.installSupreme()
    // Registered exactly once per JVM, while the suite is built: the registry is not safe for registration during
    // concurrent lookups. The providers are inert unless a test activates them.
    ServiceLoader.register<Asn1PublicKeyFormatProvider>(ExtCurveSpkiProvider)
    ServiceLoader.register<ECCurveProvider>(FlakyCurveProvider)

    "typed SPKI conversion of external-curve keys uses the installed codecs" {
        val point = EcdsaPrivateKey.WithPublicKey(7.toBigInteger(), ECCurve.SECP_256_R_1).publicKey
        val key = EcdsaPublicKey.fromUncompressed(codecExtCurve, point.xBytes, point.yBytes)

        val der = key.asn1.toDer()
        der shouldBe (key as PublicKey).asn1.toDer()
        EcdsaPublicKey.fromAsn1(der).curve shouldBeSameInstanceAs codecExtCurve
        EcdsaPublicKey.fromAsn1(der) shouldBe key

        // built-in curves keep working through the typed path
        EcdsaPublicKey.fromAsn1(point.asn1.toDer()) shouldBe point
        // a non-EC SPKI is rejected by the typed decoder
        val rsa = (Signer.Ephemeral { rsa { } } as Signer).publicKey
        val _ = shouldThrow<Throwable> { EcdsaPublicKey.fromAsn1(rsa.asn1.toDer()) }
    }

    "a failing curve provider does not hide the built-in curves" {
        FlakyCurveProvider.failing = true
        try {
            ECCurve.withOid(ECCurve.SECP_256_R_1.oid) shouldBeSameInstanceAs ECCurve.SECP_256_R_1
            ECCurve.entries.containsAll(listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) shouldBe true
        } finally {
            FlakyCurveProvider.failing = false
        }
    }
}
