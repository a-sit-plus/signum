package at.asitplus.signum.spi.layer3

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.test.isolatedScenario
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.runBlocking

private fun registerDigestOverride() {
    ServiceLoader.register<DigestOperationProvider>(object : DigestOperationProvider {
        override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>) = ByteArray(32) { 7 }
    })
}

private suspend fun sha256abc() = Digest.SHA256.digest("abc".encodeToByteArray())

private interface InterruptingService {
    fun probe(): Int?
}

object Layer3Scenarios {
    @JvmStatic
    fun overrideBeforeInstall() {
        registerDigestOverride()
        Signum.installSupreme()
        runBlocking { sha256abc().toHexString() } shouldBe "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }

    @JvmStatic
    fun overrideAfterInstall() {
        Signum.installSupreme()
        registerDigestOverride()
        Signum.installSupreme()
        runBlocking { sha256abc() } shouldBe ByteArray(32) { 7 }
    }

    @JvmStatic
    fun missingProvider() {
        shouldThrow<UnsupportedCryptoException> { runBlocking { sha256abc() } }
    }

    @JvmStatic
    fun interruptedProvider() {
        ServiceLoader.register<InterruptingService>(object : InterruptingService {
            override fun probe(): Int? = throw InterruptedException("simulated interrupt")
        })
        shouldThrow<InterruptedException> { ServiceLoader.load<InterruptingService>().get("probe") { probe() } }
    }
}

val Layer3SpiTest by testSuite {
    test("P4 a module installed after an override puts its providers ahead of it: install modules first") {
        isolatedScenario(Layer3Scenarios::class.java, "overrideBeforeInstall")
    }
    test("P4 an override registered after installSupreme() takes precedence, and a second install does not undo it") {
        isolatedScenario(Layer3Scenarios::class.java, "overrideAfterInstall")
    }
    test("P6 without any digest provider, digesting is exhaustion: UnsupportedCryptoException") {
        isolatedScenario(Layer3Scenarios::class.java, "missingProvider")
    }
    test("C5 JVM interruption from a provider propagates unchanged") {
        isolatedScenario(Layer3Scenarios::class.java, "interruptedProvider")
    }
}
