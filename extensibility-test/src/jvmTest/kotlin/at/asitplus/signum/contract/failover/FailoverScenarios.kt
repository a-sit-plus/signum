package at.asitplus.signum.contract.failover

import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Asn1DigestAlgorithmProvider
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.kdf.KDF
import at.asitplus.signum.indispensable.kdf.KDFOperationProvider
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.remote.RemoteEcdsaSigner
import at.asitplus.signum.remote.RemoteEcdsaVerifier
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.registerAsProviders
import at.asitplus.signum.supreme.installSupreme
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

// ---------------------------------------------------------------------------------------------------------------
// Local providers and helpers
// ---------------------------------------------------------------------------------------------------------------

/** A KDF that only the probes below know. */
private object ProbeKdf : KDF

/** One request as a probe saw it. */
private class ProbeCall(val provider: String, val kdf: KDF, val salt: ByteArray, val ikm: ByteArray, val length: BitLength)

/** A KDF provider that records each call and then answers with [answer] (null declines). */
private class Probe(
    val name: String,
    val calls: MutableList<ProbeCall>,
    val answer: () -> ByteArray?,
) : KDFOperationProvider {
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray? {
        calls += ProbeCall(name, kdf, salt, ikm, derivedKeyLength)
        if (kdf != ProbeKdf) return null
        return answer()
    }
}

/** A KDF provider that always fails with [failure]. */
private class FailingProvider(val failure: Throwable) : KDFOperationProvider {
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray? =
        throw failure
}

/** A digest that is not SHA-256, so that a format override returning it is recognizable. */
private class OverrideDigest : Digest {
    override val sourceRepresentation = SourceRepresentationStorage()
    override val name = "override-digest"
    override val inputBlockSize = 512.bit
    override val outputLength = 256.bit
}

/** Claims every algorithm identifier. Fresh instances: decoders must not reuse values. */
private object OverrideDigestFormat : Asn1DigestAlgorithmProvider {
    override fun decodeFromAsn1(algorithmIdentifier: X509AlgorithmIdentifier): Digest = OverrideDigest()
}

/** A digest nobody can compute. */
private object NobodysDigest : Digest {
    override val sourceRepresentation = SourceRepresentationStorage()
    override val name = "nobodys-digest"
    override val inputBlockSize = 512.bit
    override val outputLength = 256.bit
}

private val message = "failover contract message".encodeToByteArray()
private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

/** A P-256 key and a signature over [message], made with plain JCA so that no Signum provider is consulted. */
private class LocalKey(val publicKey: EcdsaPublicKey, val signature: at.asitplus.signum.indispensable.Signature)

private fun localKey(): LocalKey {
    val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val der = java.security.Signature.getInstance("SHA256withECDSA").run {
        initSign(pair.private)
        update(message)
        sign()
    }
    return LocalKey((pair.public as ECPublicKey).toPublicKey(), EcdsaAlgorithm.withSHA256.parseJCASignature(der))
}

private fun fault(kind: String, hsm: String): Fault = when (kind) {
    "http503" -> Fault.Http(HttpStatusCode.ServiceUnavailable)
    "http500" -> Fault.Http(HttpStatusCode.InternalServerError)
    "connectionRefused" -> Fault.ConnectionRefused
    "malformedAnswer" -> Fault.Malformed
    "transportException" -> Fault.Throw { IOException("$hsm: transport down") }
    else -> error("unknown outage kind $kind")
}

/** The first request an HSM receives for [operation]; for digests this is before the input iterator is obtained. */
private fun requestOf(operation: String) = when (operation) {
    "digest" -> "digest-init"
    "keyGeneration" -> "generate"
    "verifierLookup" -> "supports"
    else -> error("unknown operation $operation")
}

/**
 * Optionally installs Supreme, then registers the older HSM ("secondary") and the newest HSM ("primary"), which is
 * tried first. Both HSMs are closed afterwards.
 */
private inline fun <T> hsmPair(supreme: Boolean = true, block: (primary: RemoteHsm, secondary: RemoteHsm) -> T): T {
    if (supreme) Signum.installSupreme()
    return RemoteHsm(name = "secondary").use { secondary ->
        secondary.registerAsProviders()
        RemoteHsm(name = "primary").use { primary ->
            primary.registerAsProviders()
            block(primary, secondary)
        }
    }
}

private fun RemoteHsm.servedOneDigest() {
    withClue("$name should have served exactly one complete digest session") {
        sessions shouldHaveSize 1
        sessions.single().finished shouldBe true
        sessions.single().bytes shouldBe message.size
    }
}

private fun RemoteHsm.untouched() = withClue("$name should not have been contacted") { log.shouldBeEmpty() }

private inline fun <reified T : Any> providerCount() = ServiceLoader.load<T>().count()

/**
 * Asserts the exhaustion contract: the suppressed exceptions are exactly [originals] (by identity), and each one's
 * message appears in the exception message. The diagnostic format itself is not part of the contract.
 */
private fun UnsupportedCryptoException.shouldCollectExactly(originals: List<Throwable>) {
    val text = message.orEmpty()
    withClue("suppressed exceptions are exactly the original failures") {
        suppressedExceptions shouldHaveSize originals.size
        originals.forEach { original -> suppressedExceptions.any { it === original } shouldBe true }
    }
    withClue("each provider's failure is reported in the message:\n$text") {
        originals.forEach { text shouldContain it.message.shouldNotBeNull() }
    }
}

/** Performs [operation] with [key], and asserts it was served by [hsm] (`null`: a built-in provider). */
private suspend fun performAndExpect(operation: String, key: LocalKey, hsm: RemoteHsm?) {
    when (operation) {
        "digest" -> {
            Digest.SHA256.digest(message) shouldBe sha256(message)
            hsm?.servedOneDigest()
        }

        "keyGeneration" -> {
            val signer = Signer.Ephemeral { ec { } }
            if (hsm == null) signer.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            else {
                signer.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs hsm
                hsm.liveKeys() shouldBe setOf(signer.handle)
            }
            // checked with plain JCA, so that no verifier lookup reaches the HSMs
            val signature = signer.sign(message).signature
            java.security.Signature.getInstance("SHA256withECDSA").run {
                initVerify(signer.publicKey.toJcaPublicKey())
                update(message)
                verify(signature.jcaSignatureBytes)
            } shouldBe true
        }

        "verifierLookup" -> {
            val verifier = EcdsaAlgorithm.withSHA256.verifierFor(key.publicKey)
            if (hsm == null) verifier.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
            else verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs hsm
            verifier.verify(message, key.signature) shouldBe SignatureVerifier.Success
            hsm?.let { it.ops() shouldContainExactly listOf("supports", "verify") }
        }

        else -> error("unknown operation $operation")
    }
}

/** Starts [operation] without asserting anything about the result, for exhaustion tests. */
private suspend fun attempt(operation: String, key: LocalKey): Any = when (operation) {
    "digest" -> Digest.SHA256.digest(message)
    "keyGeneration" -> Signer.Ephemeral { ec { } }
    "verifierLookup" -> EcdsaAlgorithm.withSHA256.verifierFor(key.publicKey)
    else -> error("unknown operation $operation")
}

// ---------------------------------------------------------------------------------------------------------------
// Scenarios (run reflectively in a fresh class loader, so that every scenario starts from an empty registry)
// ---------------------------------------------------------------------------------------------------------------

internal object FailoverScenarios {

    // ------------------------------------------------------------------- lookup order and declining

    @JvmStatic fun newestWinsAlone() = runBlocking {
        val calls = mutableListOf<ProbeCall>()
        ServiceLoader.register<KDFOperationProvider>(Probe("oldest", calls) { byteArrayOf(1, 1, 1, 1) })
        ServiceLoader.register<KDFOperationProvider>(Probe("middle", calls) { byteArrayOf(2, 2, 2, 2) })
        ServiceLoader.register<KDFOperationProvider>(Probe("newest", calls) { byteArrayOf(3, 3, 3, 3) })

        ProbeKdf.deriveKey(byteArrayOf(9), byteArrayOf(8), 4.bytes).toList() shouldBe listOf<Byte>(3, 3, 3, 3)
        calls.map { it.provider } shouldContainExactly listOf("newest")
    }

    @JvmStatic fun healthyNewestHsmServesEverything() = runBlocking {
        hsmPair { primary, secondary ->
            Digest.SHA256.digest(message) shouldBe sha256(message)
            primary.servedOneDigest()

            val signer = Signer.Ephemeral { ec { } }
            signer.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs primary

            val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
            verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs primary
            verifier.verify(message, signer.sign(message).signature) shouldBe SignatureVerifier.Success

            secondary.untouched()
        }
    }

    @JvmStatic fun lookupWalksNewestFirst() = runBlocking {
        val calls = mutableListOf<ProbeCall>()
        ServiceLoader.register<KDFOperationProvider>(Probe("oldest", calls) { byteArrayOf(1, 1) })
        ServiceLoader.register<KDFOperationProvider>(Probe("older", calls) { byteArrayOf(2, 2) })
        ServiceLoader.register<KDFOperationProvider>(Probe("newer", calls) { null })
        ServiceLoader.register<KDFOperationProvider>(Probe("newest", calls) { null })

        ProbeKdf.deriveKey(byteArrayOf(9), byteArrayOf(8), 2.bytes).toList() shouldBe listOf<Byte>(2, 2)
        calls.map { it.provider } shouldContainExactly listOf("newest", "newer", "older")
    }

    @JvmStatic fun allNullConsultsEveryProviderOnce() = runBlocking {
        val calls = mutableListOf<ProbeCall>()
        ServiceLoader.register<KDFOperationProvider>(Probe("oldest", calls) { null })
        ServiceLoader.register<KDFOperationProvider>(Probe("middle", calls) { null })
        ServiceLoader.register<KDFOperationProvider>(Probe("newest", calls) { null })

        val failure = shouldThrow<UnsupportedCryptoException> {
            ProbeKdf.deriveKey(byteArrayOf(1), byteArrayOf(2), 4.bytes)
        }
        calls.map { it.provider } shouldContainExactly listOf("newest", "middle", "oldest")
        withClue("a null decline is no failure, so nothing is suppressed") {
            failure.suppressedExceptions.shouldBeEmpty()
        }
    }

    @JvmStatic fun nullHandsSameRequestToOlder() = runBlocking {
        val calls = mutableListOf<ProbeCall>()
        ServiceLoader.register<KDFOperationProvider>(Probe("older", calls) { byteArrayOf(7, 7, 7) })
        ServiceLoader.register<KDFOperationProvider>(Probe("newest", calls) { null })
        val salt = byteArrayOf(1, 2, 3)
        val ikm = byteArrayOf(4, 5)

        ProbeKdf.deriveKey(salt, ikm, 3.bytes).toList() shouldBe listOf<Byte>(7, 7, 7)
        calls.map { it.provider } shouldContainExactly listOf("newest", "older")
        val (first, second) = calls
        second.kdf shouldBeSameInstanceAs first.kdf
        second.salt.toList() shouldBe salt.toList()
        second.ikm.toList() shouldBe ikm.toList()
        second.length shouldBe first.length
    }

    @JvmStatic fun notOfferedFallsThrough() = runBlocking {
        hsmPair { primary, secondary ->
            primary.offered = emptySet()

            Digest.SHA256.digest(message) shouldBe sha256(message)
            secondary.servedOneDigest()

            Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs secondary
            primary.untouched()
        }
    }

    @JvmStatic fun unsupportedCurveFallsThrough() = runBlocking {
        val key = localKey()
        hsmPair { primary, secondary ->
            primary.supportedCurves = emptySet()

            val verifier = EcdsaAlgorithm.withSHA256.verifierFor(key.publicKey)
            verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs secondary
            verifier.verify(message, key.signature) shouldBe SignatureVerifier.Success
            primary.ops() shouldContainExactly listOf("supports")
        }
    }

    @JvmStatic fun lateDeclineFallsThrough(throwing: String) = runBlocking {
        hsmPair { primary, secondary ->
            primary.lateDeclineThrows = throwing.toBooleanStrict()
            primary.inject("digest-init", Fault.Unsupported)

            Digest.SHA256.digest(message) shouldBe sha256(message)
            primary.ops() shouldContainExactly listOf("digest-init")
            secondary.servedOneDigest()
        }
    }

    @JvmStatic fun unsupportedExceptionDeclines() = runBlocking {
        val calls = mutableListOf<ProbeCall>()
        ServiceLoader.register<KDFOperationProvider>(Probe("older", calls) { byteArrayOf(1, 1) })
        ServiceLoader.register<KDFOperationProvider>(
            Probe("newest", calls) { throw UnsupportedCryptoException("newest only supports something else") })

        ProbeKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes).toList() shouldBe listOf<Byte>(1, 1)
        calls.map { it.provider } shouldContainExactly listOf("newest", "older")
    }

    // ------------------------------------------------------------------- outages

    @JvmStatic fun outageFailsOver(operation: String, kind: String) = runBlocking {
        val key = localKey()
        hsmPair { primary, secondary ->
            primary.inject(requestOf(operation), fault(kind, primary.name))

            performAndExpect(operation, key, secondary)
            primary.sessions.shouldBeEmpty()
            primary.liveKeys().shouldBeEmpty()
            withClue("the newest HSM saw only the failed request (none for a client-side transport failure)") {
                if (kind == "transportException") primary.log.shouldBeEmpty()
                else primary.ops() shouldContainExactly listOf(requestOf(operation))
            }
        }
    }

    @JvmStatic fun allHsmsDownBuiltInServes(operation: String) = runBlocking {
        val key = localKey()
        hsmPair { primary, secondary ->
            primary.inject(requestOf(operation), Fault.Http(HttpStatusCode.ServiceUnavailable))
            secondary.inject(requestOf(operation), Fault.ConnectionRefused)

            performAndExpect(operation, key, null)
            primary.sessions.shouldBeEmpty()
            secondary.sessions.shouldBeEmpty()
            primary.ops() shouldContainExactly listOf(requestOf(operation))
            secondary.ops() shouldContainExactly listOf(requestOf(operation))
        }
    }

    @JvmStatic fun exhaustionCollectsHsmOutages(operation: String) = runBlocking {
        val key = localKey()
        // no Supreme: the two HSMs are the only providers for the operation
        hsmPair(supreme = false) { primary, secondary ->
            val secondaryOutage = IOException("secondary: transport down")
            secondary.inject(requestOf(operation), Fault.Throw { secondaryOutage })
            primary.inject(requestOf(operation), Fault.Http(HttpStatusCode.ServiceUnavailable))

            val failure = shouldThrow<UnsupportedCryptoException> { attempt(operation, key) }
            val primaryOutage = failure.suppressedExceptions.singleOrNull { it !== secondaryOutage }
                .shouldNotBeNull()
            withClue("the HTTP outage comes from the newest HSM") {
                generateSequence(primaryOutage) { it.cause }.any { it.message.orEmpty().contains("primary") } shouldBe true
            }
            failure.shouldCollectExactly(listOf(primaryOutage, secondaryOutage))
            primary.ops() shouldContainExactly listOf(requestOf(operation))
        }
    }

    @JvmStatic fun exhaustionCollectsEveryFailure() = runBlocking {
        val outage = IOException("remote KDF service is down")
        val refusal = UnsupportedCryptoException("refusing provider supports no such KDF")
        val calls = mutableListOf<ProbeCall>()
        // only these three KDF providers exist: Supreme is not installed
        ServiceLoader.register<KDFOperationProvider>(Probe("decliner", calls) { null })
        ServiceLoader.register<KDFOperationProvider>(FailingProvider(outage))
        ServiceLoader.register<KDFOperationProvider>(FailingProvider(refusal))

        val failure = shouldThrow<UnsupportedCryptoException> {
            ProbeKdf.deriveKey(byteArrayOf(0), byteArrayOf(0), 2.bytes)
        }
        calls.map { it.provider } shouldContainExactly listOf("decliner")
        withClue("a null decline contributes no suppressed exception") {
            failure.shouldCollectExactly(listOf(refusal, outage))
        }
    }

    @JvmStatic fun unknownRequestExhausts() = runBlocking {
        hsmPair { primary, secondary ->
            val _ = shouldThrow<UnsupportedCryptoException> { NobodysDigest.digest(message) }
            primary.untouched()
            secondary.untouched()
        }
    }

    // ------------------------------------------------------------------- installation order

    @JvmStatic fun overrideAfterSupremeWins() = runBlocking {
        Signum.installSupreme()
        RemoteHsm(name = "override").use { hsm ->
            hsm.registerAsProviders()

            Digest.SHA256.digest(message) shouldBe sha256(message)
            hsm.servedOneDigest()
            Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs hsm
        }
    }

    @JvmStatic fun supremeAfterOverrideBuiltInWins() = runBlocking {
        RemoteHsm(name = "override").use { hsm ->
            hsm.registerAsProviders()
            Signum.installSupreme()

            Digest.SHA256.digest(message) shouldBe sha256(message)
            Signer.Ephemeral { ec { } }.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            hsm.untouched()
        }
    }

    @JvmStatic fun formatOverrideAfterInstallWins() {
        Signum.installIndispensable()
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(OverrideDigestFormat)

        Digest.fromAsn1(Digest.SHA256.asn1.toDer()).shouldBeInstanceOf<OverrideDigest>()
    }

    @JvmStatic fun lazyInstallAfterFormatOverrideBuiltInWins() {
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(OverrideDigestFormat)
        withClue("precondition: nothing has installed Indispensable yet") {
            providerCount<Asn1DigestAlgorithmProvider>() shouldBe 1
        }

        // first use of Signum triggers the lazy installation, after the override's registration
        Digest.fromAsn1(Digest.SHA256.asn1.toDer()) shouldBe Digest.SHA256
    }

    @JvmStatic fun repeatedSupremeInstallIsIdempotent() = runBlocking {
        Signum.installSupreme()
        RemoteHsm(name = "override").use { hsm ->
            hsm.registerAsProviders()
            val digests = providerCount<DigestOperationProvider>()
            val keys = providerCount<InMemoryKeysProvider>()

            Signum.installSupreme()
            Signum.installIndispensable()

            providerCount<DigestOperationProvider>() shouldBe digests
            providerCount<InMemoryKeysProvider>() shouldBe keys
            Digest.SHA256.digest(message) shouldBe sha256(message)
            hsm.servedOneDigest()
            Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs hsm
        }
    }

    @JvmStatic fun repeatedIndispensableInstallIsIdempotent() {
        Signum.installIndispensable()
        ServiceLoader.register<Asn1DigestAlgorithmProvider>(OverrideDigestFormat)
        val formats = providerCount<Asn1DigestAlgorithmProvider>()

        Signum.installIndispensable()
        Signum.installSupreme() // installs Indispensable as well

        providerCount<Asn1DigestAlgorithmProvider>() shouldBe formats
        Digest.fromAsn1(Digest.SHA256.asn1.toDer()).shouldBeInstanceOf<OverrideDigest>()
    }

    @JvmStatic fun lateOperationRegistrationTakesPrecedence() = runBlocking {
        Signum.installSupreme()
        Digest.SHA256.digest(message) shouldBe sha256(message)
        val builtInSigner = Signer.Ephemeral { ec { } }
        builtInSigner.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
        builtInSigner.signatureAlgorithm.verifierFor(builtInSigner.publicKey).shouldNotBeInstanceOf<RemoteEcdsaVerifier>()

        RemoteHsm(name = "late").use { late ->
            late.registerAsProviders()
            Digest.SHA256.digest(message) shouldBe sha256(message)
            late.servedOneDigest()
            Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs late
            builtInSigner.signatureAlgorithm.verifierFor(builtInSigner.publicKey)
                .shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs late

            RemoteHsm(name = "later").use { later ->
                later.registerAsProviders()
                Digest.SHA256.digest(message) shouldBe sha256(message)
                later.servedOneDigest()
                late.sessions shouldHaveSize 1
                Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs later

                withClue("the earlier late registration is still there behind the newest one") {
                    later.inject("generate", Fault.ConnectionRefused)
                    Signer.Ephemeral { ec { } }.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs late
                }
            }
        }
    }

    @JvmStatic fun lateFormatRegistrationTakesPrecedence() {
        Signum.installIndispensable()
        val der = Digest.SHA256.asn1.toDer()
        Digest.fromAsn1(der) shouldBe Digest.SHA256

        ServiceLoader.register<Asn1DigestAlgorithmProvider>(OverrideDigestFormat)
        Digest.fromAsn1(der).shouldBeInstanceOf<OverrideDigest>()
    }
}
