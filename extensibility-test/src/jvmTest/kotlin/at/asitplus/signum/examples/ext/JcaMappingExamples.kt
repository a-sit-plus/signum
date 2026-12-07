package at.asitplus.signum.examples.ext

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.indispensable.JcaMappingProvider
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.getJCAMessageDigestInstance
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.indispensable.installIndispensable
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import java.security.MessageDigest
import java.security.PublicKey as JcaPublicKey

// --8<-- [start:ext-mapping-jca]
/* (1)! */ class CursoryJcaPublicKey(val bit: Boolean) : JcaPublicKey {
        override fun getAlgorithm() = "CURSORY"
        override fun getFormat() = "X.509"
        override fun getEncoded() = CursoryPublicKey(bit).asn1.toDer()
    }

    class XorMessageDigest : MessageDigest("XOR-8") {
        private var state: Byte = 0
        override fun engineUpdate(input: Byte) { state = (state.toInt() xor input.toInt()).toByte() }
        override fun engineUpdate(input: ByteArray, offset: Int, len: Int) =
            (offset until offset + len).forEach { engineUpdate(input[it]) }
        override fun engineDigest() = byteArrayOf(state).also { engineReset() }
        override fun engineReset() { state = 0 }
    }

/* (2)! */ object CursoryJcaMapping : JcaMappingProvider {
        override fun publicKeyToJcaPublicKey(publicKey: PublicKey): JcaPublicKey? =
        /* (3)! */ (publicKey as? CursoryPublicKey)?.let { CursoryJcaPublicKey(it.bit) }

        override fun jcaPublicKeyToPublicKey(publicKey: JcaPublicKey): PublicKey? =
            (publicKey as? CursoryJcaPublicKey)?.let { CursoryPublicKey(it.bit) }

        override fun getJCAMessageDigestInstance(digest: Digest, jcaProviderRef: JCAProviderRef): MessageDigest? =
            if (digest == XorDigest) XorMessageDigest() else null
    }
// --8<-- [end:ext-mapping-jca]

val JcaMappingExamples by testSuite {
    test("ext-mapping-jca: custom keys and digests map to JCA objects") {
        Signum.installIndispensable()
        // --8<-- [start:ext-mapping-jca-register]
        ServiceLoader.register<JcaMappingProvider>(CursoryJcaMapping)
        // --8<-- [end:ext-mapping-jca-register]
        // --8<-- [start:ext-mapping-jca-use]
    /* (1)! */ val jcaKey = CursoryPublicKey(true).toJcaPublicKey()
        val backAgain = jcaKey.toPublicKey()

    /* (2)! */ val digest = XorDigest.getJCAMessageDigestInstance()
        val result = digest.digest(byteArrayOf(0x0f, 0x33, 0x01))
        // --8<-- [end:ext-mapping-jca-use]
        jcaKey.shouldBeInstanceOf<CursoryJcaPublicKey>()
        jcaKey.algorithm shouldBe "CURSORY"
        backAgain shouldBe CursoryPublicKey(true)
        result.toList() shouldBe listOf(0x3d.toByte())
        // the built-in mapping is still consulted for everything the custom one declines
        Digest.SHA256.getJCAMessageDigestInstance().algorithm shouldBe "SHA-256"
    }
}
