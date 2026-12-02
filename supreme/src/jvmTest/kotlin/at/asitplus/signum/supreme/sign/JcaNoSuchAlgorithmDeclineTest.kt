package at.asitplus.signum.supreme.sign

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.indispensable.IndispensableJcaExtensionProvider
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.types.shouldBeSameInstanceAs
import java.security.NoSuchAlgorithmException
import java.security.Signature

val JcaNoSuchAlgorithmDeclineTest by matrixSuite {
    "Lookup continues after a JCA mapping throws NoSuchAlgorithmException" {
        val algorithm = EcdsaAlgorithm.withSHA256
        val noEcdsa = JCAProviderRef.Of("SunJCE")
        shouldThrow<NoSuchAlgorithmException> {
            IndispensableJcaExtensionProvider.getJCASignatureInstance(algorithm, noEcdsa)
        }

        val signature = Signature.getInstance("SHA256withECDSA")
        val fallback = object : JcaMappingProvider {
            override fun getJCASignatureInstance(algorithm: SignatureAlgorithm, jcaProviderRef: JCAProviderRef) = signature
        }
        val providers = ServiceLoader.ServiceProviders("JcaMappingProvider", listOf(IndispensableJcaExtensionProvider, fallback))
        providers.get(algorithm) { getJCASignatureInstance(it, noEcdsa) } shouldBeSameInstanceAs signature
    }
}
