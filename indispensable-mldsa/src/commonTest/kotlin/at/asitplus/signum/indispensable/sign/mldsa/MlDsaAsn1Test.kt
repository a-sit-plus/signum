package at.asitplus.signum.indispensable.sign.mldsa

import at.asitplus.awesn1.Asn1Null
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldNotBeSameInstanceAs

val MlDsaAsn1Test by testSuite {
    Signum.installIndispensableMlDsa()

    MlDsaParameterSet.entries.forEach { set ->
        test("${set.jcaName} key and signature ASN.1 round trips") {
            val algorithm = MlDsaSignatureAlgorithm[set]
            val key = MlDsaPublicKey(set, ByteArray(set.publicKeySize) { it.toByte() })
            val signature = MlDsaSignature(ByteArray(set.signatureSize) { it.toByte() })

            PublicKey.fromAsn1(key.asn1.toDer()) shouldBe key
            Signature(algorithm, signature.asn1.toRepresentation()) shouldBe signature
        }

        test("${set.jcaName} signature algorithms retain independent ASN.1 sources") {
            val preset = MlDsaSignatureAlgorithm[set]
            val withoutParameters = Signum.Der.encodeToByteArray(X509AlgorithmIdentifier.serializer(), set.algorithmIdentifier)
            val withNull = Signum.Der.encodeToByteArray(
                X509AlgorithmIdentifier.serializer(),
                X509AlgorithmIdentifier(set.oid, Asn1Null),
            )
            val decodedWithoutParameters = SignatureAlgorithm.fromAsn1(withoutParameters)
            val decodedWithNull = SignatureAlgorithm.fromAsn1(withNull)

            decodedWithoutParameters shouldNotBeSameInstanceAs decodedWithNull
            decodedWithoutParameters shouldNotBeSameInstanceAs preset
            decodedWithNull shouldNotBeSameInstanceAs preset
            decodedWithoutParameters shouldBe decodedWithNull
            decodedWithNull shouldBe preset
            decodedWithNull.hashCode() shouldBe decodedWithoutParameters.hashCode()
            decodedWithNull.hashCode() shouldBe preset.hashCode()
            decodedWithoutParameters.asn1.toDer() shouldBe withoutParameters
            decodedWithNull.asn1.toDer() shouldBe withNull
            preset.asn1.toDer() shouldBe withoutParameters
            MlDsaSignatureAlgorithm(set).asn1.toDer() shouldBe withoutParameters

            val other = MlDsaParameterSet.entries.first { it != set }
            decodedWithNull shouldNotBe MlDsaSignatureAlgorithm[other]
            SignatureAlgorithm.fromAsn1(X509AlgorithmIdentifier(set.oid, Asn1.Sequence {}))
                .shouldBeInstanceOf<SignatureAlgorithm.Unknown>()
        }
    }
}
