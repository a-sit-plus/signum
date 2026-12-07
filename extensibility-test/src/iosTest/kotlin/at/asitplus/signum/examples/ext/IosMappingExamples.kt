@file:OptIn(ExperimentalForeignApi::class, SignumInternals::class)

package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.SignumInternals
import at.asitplus.signum.indispensable.IosMappingProvider
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.parseSecKeySignature
import at.asitplus.signum.indispensable.secKeyAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.internals.OwnedCFValue
import at.asitplus.signum.internals.corecall
import at.asitplus.signum.internals.createCFDictionary
import at.asitplus.signum.internals.giveToCF
import at.asitplus.signum.internals.takeFromCF
import at.asitplus.signum.internals.toByteArray
import at.asitplus.signum.internals.toNSData
import at.asitplus.testballoon.matrix.ExecutionMode
import at.asitplus.testballoon.matrix.matrixConfig
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.memScoped
import platform.Foundation.NSData
import platform.Security.SecKeyAlgorithm
import platform.Security.SecKeyCopyPublicKey
import platform.Security.SecKeyCreateRandomKey
import platform.Security.SecKeyCreateSignature
import platform.Security.SecKeyVerifySignature
import platform.Security.kSecAttrKeySizeInBits
import platform.Security.kSecAttrKeyType
import platform.Security.kSecAttrKeyTypeECSECPrimeRandom
import platform.Security.kSecKeyAlgorithmECDSASignatureMessageX962SHA224

// --8<-- [start:ext-mapping-ios]
    object EcdsaSha224 : SignatureAlgorithm {
        override val sourceRepresentation get() = SourceRepresentationStorage()
    }

/* (1)! */ object EcdsaSha224IosMapping : IosMappingProvider {
        override fun signatureAlgorithmToSecKeyAlgorithm(algorithm: SignatureAlgorithm): SecKeyAlgorithm? =
        /* (2)! */ kSecKeyAlgorithmECDSASignatureMessageX962SHA224.takeIf { algorithm === EcdsaSha224 }

        override fun parseSignatureBytes(algorithm: SignatureAlgorithm, sigBytes: ByteArray): Signature? =
            if (algorithm === EcdsaSha224) EcdsaSignature.fromRawSignatureValue(sigBytes).withCurve(ECCurve.SECP_384_R_1)
        /* (3)! */ else null
    }
// --8<-- [end:ext-mapping-ios]

private val message = byteArrayOf(1, 2, 3)

/** A native signature of [message], made with a fresh P-384 key and the mapped algorithm, and whether it verifies natively. */
private fun nativeSignature(): Pair<ByteArray, Boolean> {
    val secKeyAlgorithm = EcdsaSha224.secKeyAlgorithm
    return memScoped {
        val key = OwnedCFValue(corecall {
            SecKeyCreateRandomKey(createCFDictionary {
                kSecAttrKeyType mapsTo kSecAttrKeyTypeECSECPrimeRandom
                kSecAttrKeySizeInBits mapsTo 384
            }, error)
        })
        val nativeSignature = corecall {
            SecKeyCreateSignature(key.value, secKeyAlgorithm, message.toNSData().giveToCF(), error)
        }.takeFromCF<NSData>().toByteArray()
        val publicKey = SecKeyCopyPublicKey(key.value)
        nativeSignature to corecall {
            SecKeyVerifySignature(
                publicKey, secKeyAlgorithm, message.toNSData().giveToCF(), nativeSignature.toNSData().giveToCF(), error
            )
        }
    }
}

// The first test registers the mapping; the suite runs sequentially, so the tests after it see the registration.
val IosMappingExamples by matrixSuite(matrixConfig { execution = ExecutionMode.Sequential }) {
    "A registered iOS mapping" - {
        "maps the custom algorithm to its SecKeyAlgorithm" {
            Signum.installIndispensable()
            // --8<-- [start:ext-mapping-ios-register]
            ServiceLoader.register<IosMappingProvider>(EcdsaSha224IosMapping)
            // --8<-- [end:ext-mapping-ios-register]
            // --8<-- [start:ext-mapping-ios-use]
        /* (1)! */ val secKeyAlgorithm = EcdsaSha224.secKeyAlgorithm
            // --8<-- [end:ext-mapping-ios-use]
            (secKeyAlgorithm == kSecKeyAlgorithmECDSASignatureMessageX962SHA224) shouldBe true
        }
        "yields native signatures that verify natively" {
            nativeSignature().second shouldBe true
        }
        "parses a native signature of the mapped algorithm into a Signum signature" {
            val (nativeSignature, _) = nativeSignature()
            // --8<-- [start:ext-mapping-ios-parse]
            val signature = EcdsaSha224.parseSecKeySignature(nativeSignature)
            // --8<-- [end:ext-mapping-ios-parse]
            signature.shouldBeInstanceOf<EcdsaSignature>()
        }
        "does not make the algorithm a known signature algorithm" {
            SignatureAlgorithm.entries.contains(EcdsaSha224) shouldBe false
        }
    }
}
