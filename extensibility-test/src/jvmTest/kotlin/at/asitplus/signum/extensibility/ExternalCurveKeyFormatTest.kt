package at.asitplus.signum.extensibility

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.examples.ext.BouncyCastleCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.*
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves

private val externalCurve = BouncyCastleCurve(
    "brainpoolP320r1", ObjectIdentifier("1.3.36.3.3.2.8.1.1.9"), TeleTrusTNamedCurves.getByName("brainpoolP320r1")
)

/** JWKs and COSE_Keys on [externalCurve]: the curve has no constants, so its names are `UNKNOWN` wire values. */
private object ExternalCurveFormats : JwkPublicKeyFormatProvider, CosePublicKeyFormatProvider {
    private val jwkCurve = JwkCurve.UNKNOWN("ExternalCurveKeyFormatTest")
    private val coseCurve = CoseEllipticCurve.UNKNOWN(-70_001)

    private val PublicKey.onCurve get() = (this as? EcdsaPublicKey)?.takeIf { it.curve == externalCurve }

    override fun encodeToJwk(value: PublicKey) = value.onCurve?.let {
        JsonWebKey(type = JwkType.EC, curve = jwkCurve, x = it.xBytes, y = it.yBytes)
    }

    override fun decodeFromJwk(jwk: JsonWebKey): PublicKey? =
        if (jwk.type != JwkType.EC || jwk.curve != jwkCurve) null
        else EcdsaPublicKey.fromUncompressed(externalCurve, jwk.x!!, jwk.y!!)

    override fun encodeToCose(value: PublicKey) = value.onCurve?.let {
        CoseKey(type = CoseKeyType.EC2, keyParams = CoseKeyParams.EcYByteArrayParams(coseCurve, it.xBytes, it.yBytes))
    }

    override fun decodeFromCose(key: CoseKey): PublicKey? =
        (key.keyParams as? CoseKeyParams.EcYByteArrayParams)?.takeIf { it.curve == coseCurve }
            ?.let { EcdsaPublicKey.fromUncompressed(externalCurve, it.x!!, it.y!!) }
}

/** The manual promises JWKs and COSE_Keys for keys on external curves, through representation providers. */
val ExternalCurveKeyFormatTest by matrixSuite {
    Signum.installJosef()
    Signum.installCosef()
    ServiceLoader.register<JwkPublicKeyFormatProvider>(ExternalCurveFormats)
    ServiceLoader.register<CosePublicKeyFormatProvider>(ExternalCurveFormats)

    "A public key on an external curve" - {
        val key = EcdsaPublicKey(externalCurve.generator, preferCompressedRepresentation = false)

        "survives a round trip through JSON" {
            val json = joseCompliantSerializer.encodeToString(JsonWebKey.serializer(), key.jsonWebKey)
            json shouldContain """"crv":"ExternalCurveKeyFormatTest""""
            joseCompliantSerializer.decodeFromString(JsonWebKey.serializer(), json).toPublicKey() shouldBe key
        }
        "survives a round trip through CBOR" {
            val cbor = coseCompliantSerializer.encodeToByteArray(key.coseKey)
            coseCompliantSerializer.decodeFromByteArray<CoseKey>(cbor).toPublicKey() shouldBe key
        }
    }
}
