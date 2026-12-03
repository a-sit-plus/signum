package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe

val MlDsaAsn1Test by testSuite {
    Signum.installIndispensableMlDsa()

    MlDsaParameterSet.entries.forEach { set ->
        test("${set.jcaName} ASN.1 round trips with Indispensable ML-DSA") {
            val algorithm = MlDsaSignatureAlgorithm[set]
            val key = MlDsaPublicKey(set, ByteArray(set.publicKeySize) { it.toByte() })
            val signature = MlDsaSignature(ByteArray(set.signatureSize) { it.toByte() })

            SignatureAlgorithm.fromAsn1(algorithm.asn1.toDer()) shouldBe algorithm
            PublicKey.fromAsn1(key.asn1.toDer()) shouldBe key
            Signature(algorithm, signature.asn1.toRepresentation()) shouldBe signature
        }
    }
}
