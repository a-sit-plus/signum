package at.asitplus.signum.examples.ext

import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.supreme.installSupreme
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe

/** A digest that no provider implements. */
private object UnimplementedDigest : Digest {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val name = "UNIMPLEMENTED"
    override val inputBlockSize = 512.bit
    override val outputLength = 256.bit
}

// --8<-- [start:ext-contract-mandatory-dependency]
/** A (demonstration-only) MAC that hashes the key followed by the message with [digest]. */
class PrefixMac(val digest: Digest) : MessageAuthenticationCode {
    override val sourceRepresentation get() = SourceRepresentationStorage()
    override val outputLength get() = digest.outputLength
}

object PrefixMacProvider : MessageAuthenticationCodeOperationProvider {
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        if (mac !is PrefixMac) return null /* (1)! */
        return try {
            mac.digest.digest(sequenceOf(key) + message) /* (2)! */
        } catch (_: UnsupportedCryptoException) {
            throw ProviderOperationFailed( /* (3)! */
                operation = "PrefixMac",
                provider = "PrefixMacProvider",
                message = "PrefixMac requires a provider for its digest",
            )
        }
    }
}
// --8<-- [end:ext-contract-mandatory-dependency]

val ProviderContractExamples by testSuite {
    Signum.installSupreme()
    ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(PrefixMacProvider)

    test("ext-contract-mandatory-dependency: a missing mandatory dependency fails the request") {
        val key = byteArrayOf(1, 2, 3)
        val message = "hello".encodeToByteArray()
        // --8<-- [start:ext-contract-mandatory-dependency-use]
        val tag = PrefixMac(Digest.SHA256).mac(key, message)
        shouldThrow<ProviderOperationFailed> {
            PrefixMac(UnimplementedDigest).mac(key, message)
        }
        // --8<-- [end:ext-contract-mandatory-dependency-use]
        tag shouldBe Digest.SHA256.digest(key + message)
    }
}
