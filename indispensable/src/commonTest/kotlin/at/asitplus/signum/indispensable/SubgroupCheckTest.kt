package at.asitplus.signum.indispensable

import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldNotThrowAny
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/** A curve with P-256's arithmetic, but claiming cofactor 4, so that subgroup membership is not trivial. */
private open class CofactorCurve(oid: String) : ShortWeierstrassCurve by ECCurve.SECP_256_R_1 {
    override val oid = ObjectIdentifier(oid)
    override val name = "cofactor-test-$oid"
    override val cofactor = 4

    // without this, delegation forwards to P-256, where the default sees P-256's cofactor (1) and returns true
    override fun isInSubgroup(point: ShortWeierstrassCurve.Point) = super<ShortWeierstrassCurve>.isInSubgroup(point)
}

private fun pointOn(curve: ShortWeierstrassCurve) = ECCurve.SECP_256_R_1.generator.let {
    ShortWeierstrassCurve.Point.fromUncompressed(curve, it.xBytes, it.yBytes)
}

val SubgroupCheckTest by matrixSuite {

    "Built-in curves trivially pass the subgroup check" {
        for (curve in listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1)) {
            curve.generator.isInSubgroup() shouldBe true
            shouldNotThrowAny { EcdsaPublicKey(curve.generator, false) }
        }
    }

    "Cofactor curve without a subgroup check cannot construct public keys" {
        val curve = CofactorCurve("1.3.6.1.4.1.55555.10")
        val point = pointOn(curve)
        shouldThrow<UnsupportedCryptoException> { point.isInSubgroup() }
        shouldThrow<UnsupportedCryptoException> { EcdsaPublicKey(point, false) }
        shouldThrow<UnsupportedCryptoException> {
            EcdsaPublicKey.fromUncompressed(curve, point.xBytes, point.yBytes)
        }
    }

    "Cofactor curve rejects points outside the subgroup" {
        val curve = object : CofactorCurve("1.3.6.1.4.1.55555.11") {
            override fun isInSubgroup(point: ShortWeierstrassCurve.Point) = false
        }
        shouldThrow<IllegalArgumentException> { EcdsaPublicKey(pointOn(curve), false) }
    }

    "Cofactor curve accepts points inside the subgroup" {
        val curve = object : CofactorCurve("1.3.6.1.4.1.55555.12") {
            override fun isInSubgroup(point: ShortWeierstrassCurve.Point) = true
        }
        val point = pointOn(curve)
        EcdsaPublicKey(point, false).publicPoint shouldBe point
    }
}
