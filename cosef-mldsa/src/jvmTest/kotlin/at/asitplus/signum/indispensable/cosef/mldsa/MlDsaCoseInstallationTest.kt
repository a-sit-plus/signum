package at.asitplus.signum.indispensable.cosef.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.installCosef
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.installIndispensableMlDsa
import at.asitplus.signum.test.isolatedScenario
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlinx.serialization.SerializationException

/** Scenarios that depend on whether the bridge is installed; each runs with fresh library globals. */
val MlDsaCoseInstallationTest by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    data(MlDsaCoseInstallationScenarios.all, nameFn = { it.second }) test { (method, _) ->
        isolatedScenario(MlDsaCoseInstallationScenarios::class.java, method)
    }
}

internal object MlDsaCoseInstallationScenarios {
    val all = listOf(
        "coseKeyAlgWithoutBridge" to "-49 in CoseKey.alg decodes as UNKNOWN without the bridge",
        "keyDecodedBeforeInstall" to "a COSE key decoded before installing the bridge keeps its UNKNOWN alg",
        "algorithmWithoutBridge" to "-49 and -50 do not decode without the bridge, even with ML-DSA installed",
        "sign1WithoutBridge" to "RFC 9964 Figure 7 is rejected without the bridge",
        "gettersDoNotInstall" to "the companion getters do not install the bridge",
        "installAfterFirstLookup" to "installing after a first COSE lookup makes -49 decode to the bridge's value in CoseKey.alg",
    )

    private fun coseKeyAlg(identifier: Int) =
        coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), coseKeyWithAlg(identifier)).algorithm

    private val unknown49 = CoseAlgorithm.UNKNOWN(CoseIdentifier.Numeric(-49))

    @JvmStatic fun coseKeyAlgWithoutBridge() {
        Signum.installCosef()
        Signum.installIndispensableMlDsa()
        coseKeyAlg(-49) shouldBe unknown49
    }

    @JvmStatic fun keyDecodedBeforeInstall() {
        val early = coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), rfc9964Figure7MlDsa65.publicKey)
        Signum.installCosefMlDsa()
        early.algorithm shouldBe unknown49
        shouldThrow<UnsupportedCryptoException> { early.toPublicKey() }
        coseCompliantSerializer.decodeFromByteArray(CoseKey.serializer(), rfc9964Figure7MlDsa65.publicKey)
            .algorithm shouldBeSameInstanceAs MlDsaCoseSignatureAlgorithms.ML_DSA_65
    }

    @JvmStatic fun algorithmWithoutBridge() {
        Signum.installCosef()
        Signum.installIndispensableMlDsa()
        shouldThrow<SerializationException> { decodeCoseAlgorithm(-49) }
        shouldThrow<SerializationException> { decodeCoseAlgorithm(-50) }
    }

    @JvmStatic fun sign1WithoutBridge() {
        Signum.installCosef()
        shouldThrow<SerializationException> { CoseSign1<MlDsaHeader, ByteArray>(rfc9964Figure7MlDsa65.sign1) }
    }

    @JvmStatic fun gettersDoNotInstall() {
        val getters = listOf(CoseAlgorithm.Signature.ML_DSA_65, CoseAlgorithm.Signature.ML_DSA_87)
        CoseAlgorithm.Signature.entries.none { entry -> getters.any { it === entry } } shouldBe true
        shouldThrow<SerializationException> { decodeCoseAlgorithm(-49) }
    }

    @JvmStatic fun installAfterFirstLookup() {
        coseKeyAlg(-49) shouldBe unknown49
        Signum.installCosefMlDsa()
        coseKeyAlg(-49) shouldBeSameInstanceAs MlDsaCoseSignatureAlgorithms.ML_DSA_65
    }
}
