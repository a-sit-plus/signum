package at.asitplus.signum.contract.streaming

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.remote.RemoteDigestProvider
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.RemoteMacProvider
import at.asitplus.signum.spi.layer2.CountingSequence
import at.asitplus.signum.spi.layer2.StreamSequence
import at.asitplus.signum.supreme.mac.SupremeHMACOperationsProvider
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.assertions.withClue
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldBeTypeOf
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.ktor.client.plugins.ResponseException
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.SerializationException
import java.io.IOException
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// ------------------------------------------------------------------------------------------------ parameters

internal const val DIGEST = "digest"
internal const val MAC = "mac"
internal const val ONE_SHOT = "one-shot"
internal const val REITERABLE = "re-iterable"

/** Number of input chunks and their size. */
internal const val CHUNKS = 5
private const val CHUNK_SIZE = 7

/** Ways a provider declines before it obtains the input iterator. */
internal const val NOT_OFFERED = "not-offered"
internal const val INIT_UNSUPPORTED = "init-unsupported"
internal const val INIT_UNSUPPORTED_THROWS = "init-unsupported-throws"
internal const val INIT_REFUSED = "init-refused"
internal const val INIT_HTTP_503 = "init-http-503"

/** Ways a provider declines after it obtained the input iterator. */
internal const val FINAL_UNSUPPORTED = "final-unsupported"
internal const val FINAL_UNSUPPORTED_THROWS = "final-unsupported-throws"
/** A local provider that obtains the iterator, reads nothing and returns `null` / throws [UnsupportedCryptoException]. */
internal const val PEEK_NULL = "peek-then-null"
internal const val PEEK_THROWS = "peek-then-unsupported"

/** Outage kinds. */
internal const val REFUSED = "connection-refused"
internal const val HTTP_503 = "http-503"
internal const val MALFORMED = "malformed-answer"

/** Failure position: chunk number 1..[CHUNKS], the final request, or the single request of a non-streaming upload. */
internal const val FINAL = "final"
internal const val COLLECTED = "collected"

private val KEY = ByteArray(32) { (0xA0 + it).toByte() }

// ------------------------------------------------------------------------------------------------ helpers

private class TestInput(kind: String) {
    val chunks = List(CHUNKS) { i -> ByteArray(CHUNK_SIZE) { (i * CHUNK_SIZE + it + 1).toByte() } }
    val bytes = chunks.fold(ByteArray(0)) { a, b -> a + b }
    private val stream = if (kind == ONE_SHOT) StreamSequence(bytes, CHUNK_SIZE) else null
    private val counting = if (kind == REITERABLE) CountingSequence(chunks) else null
    init { require(stream != null || counting != null) { "unknown input kind $kind" } }
    val sequence: Sequence<ByteArray> = stream ?: counting!!
    val iterations get() = stream?.iterations?.get() ?: counting!!.iterations.get()

    /** For one-shot input: the bytes nobody has read yet (iterates once more, so read [iterations] before). */
    fun unreadRest(): ByteArray = stream!!.fold(ByteArray(0)) { a, b -> a + b }
}

private fun opName(op: String) = when (op) {
    DIGEST -> "digest"
    MAC -> "hmac"
    else -> error("unknown op $op")
}

private fun jcaDigest(alg: String, data: ByteArray): ByteArray = MessageDigest.getInstance(alg).digest(data)
private fun jcaHmac(alg: String, key: ByteArray, data: ByteArray): ByteArray =
    Mac.getInstance("Hmac" + alg.replace("-", "")).run { init(SecretKeySpec(key, algorithm)); doFinal(data) }

private fun digestFor(alg: String): Digest = when (alg) {
    "SHA-256" -> Digest.SHA256
    "SHA-384" -> Digest.SHA384
    "SHA-512" -> Digest.SHA512
    else -> error("unknown alg $alg")
}

private fun hmacFor(alg: String): HMAC = when (alg) {
    "SHA-256" -> HMAC.SHA256
    "SHA-384" -> HMAC.SHA384
    "SHA-512" -> HMAC.SHA512
    else -> error("unknown alg $alg")
}

private suspend fun compute(op: String, input: Sequence<ByteArray>, alg: String = "SHA-256"): ByteArray = when (op) {
    DIGEST -> digestFor(alg).digest(input)
    MAC -> hmacFor(alg).mac(KEY, input)
    else -> error("unknown op $op")
}

private fun expected(op: String, data: ByteArray, alg: String = "SHA-256"): ByteArray = when (op) {
    DIGEST -> jcaDigest(alg, data)
    MAC -> jcaHmac(alg, KEY, data)
    else -> error("unknown op $op")
}

private fun register(op: String, hsm: RemoteHsm) = when (op) {
    DIGEST -> ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider { hsm })
    MAC -> ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(RemoteMacProvider { hsm })
    else -> error("unknown op $op")
}

private fun RemoteHsm.Session.received(): ByteArray = chunks.fold(ByteArray(0)) { a, b -> a + b }

/** Registers `secondary` (older) and then `primary` (newer, tried first) for [op], and runs [block]. */
private fun withTwoHsms(op: String, block: suspend (primary: RemoteHsm, secondary: RemoteHsm) -> Unit) {
    RemoteHsm(name = "primary").use { primary ->
        RemoteHsm(name = "secondary").use { secondary ->
            register(op, secondary)
            register(op, primary)
            runBlocking { block(primary, secondary) }
        }
    }
}

/**
 * Built-in HMAC nesting, oldest first: `secondary` as a remote MAC provider, optionally `older-digest` as a remote
 * digest provider, Supreme's built-in HMAC, and `primary` as the newest digest provider. Supreme's JCA digests are
 * deliberately not installed, so without `older-digest` the digest lookup can exhaust. With `older-digest`, a digest
 * fallthrough after the message iterator was obtained would succeed and is therefore visible.
 */
private fun withNestedHmac(
    olderDigest: Boolean = false,
    block: suspend (primary: RemoteHsm, secondary: RemoteHsm, olderDigest: RemoteHsm?) -> Unit,
) {
    RemoteHsm(name = "primary").use { primary ->
        RemoteHsm(name = "secondary").use { secondary ->
            RemoteHsm(name = "older-digest").use { older ->
                ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(RemoteMacProvider { secondary })
                if (olderDigest) ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider { older })
                ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(SupremeHMACOperationsProvider)
                ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider { primary })
                runBlocking { block(primary, secondary, if (olderDigest) older else null) }
            }
        }
    }
}

/** The registry's decline guard: exactly [IllegalStateException] (not a subclass such as ktor's `ServerResponseException`). */
private fun assertDeclineGuard(thrown: Throwable, throwingDecline: Boolean) = withClue(thrown.stackTraceToString()) {
    thrown.shouldBeTypeOf<IllegalStateException>()
    if (throwingDecline) thrown.cause.shouldBeInstanceOf<UnsupportedCryptoException>()
}

/** The operation ended with the injected outage itself: no lookup exhaustion, no decline wrapper. */
private fun assertInjectedOutage(thrown: Throwable, kind: String) = withClue(thrown.stackTraceToString()) {
    thrown.shouldNotBeInstanceOf<UnsupportedCryptoException>()
    when (kind) {
        REFUSED -> {
            thrown.shouldBeInstanceOf<IOException>()
            thrown.message shouldBe "primary: injected connection refused"
        }
        HTTP_503 -> thrown.shouldBeInstanceOf<ResponseException>().response.status shouldBe HttpStatusCode.ServiceUnavailable
        MALFORMED -> thrown.shouldBeInstanceOf<SerializationException>()
        else -> error("unknown kind $kind")
    }
}

private fun outageFault(kind: String): Fault = when (kind) {
    REFUSED -> Fault.ConnectionRefused
    HTTP_503 -> Fault.Http(HttpStatusCode.ServiceUnavailable)
    MALFORMED -> Fault.Malformed
    else -> error("unknown kind $kind")
}

/** Injects [fault] at the given update number (1-based), at `final`, or at the single non-streaming request. */
private fun RemoteHsm.injectAt(opName: String, position: String, fault: Fault, updateOffset: Int = 0) {
    if (position == FINAL) inject("$opName-final", fault)
    else if (position == COLLECTED) { streaming = false; inject(opName, fault) }
    else {
        val k = position.toInt() + updateOffset
        inject("$opName-update", *Array(k - 1) { Fault.Pass }, fault)
    }
}

/** Configures a decline before the iterator is obtained. */
private fun RemoteHsm.declineEarly(opName: String, how: String) = when (how) {
    NOT_OFFERED -> offered = offered - opName
    INIT_UNSUPPORTED -> inject("$opName-init", Fault.Unsupported)
    INIT_UNSUPPORTED_THROWS -> { lateDeclineThrows = true; inject("$opName-init", Fault.Unsupported) }
    INIT_REFUSED -> inject("$opName-init", Fault.ConnectionRefused)
    INIT_HTTP_503 -> inject("$opName-init", Fault.Http(HttpStatusCode.ServiceUnavailable))
    else -> error("unknown decline $how")
}

/** A provider that obtains the input iterator, reads nothing, and then declines. */
private class Peeker(private val throws: Boolean) : DigestOperationProvider, MessageAuthenticationCodeOperationProvider {
    @Volatile var peeked = 0
    @Volatile var declined: UnsupportedCryptoException? = null
    private fun peek(data: Sequence<ByteArray>): ByteArray? {
        val _ = data.iterator()
        peeked++
        if (throws) throw UnsupportedCryptoException("peeker declines after obtaining the iterator").also { declined = it }
        return null
    }
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>) = peek(data)
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>) = peek(message)
}

private fun registerPeeker(op: String, peeker: Peeker) = when (op) {
    DIGEST -> ServiceLoader.register<DigestOperationProvider>(peeker)
    MAC -> ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(peeker)
    else -> error("unknown op $op")
}

// ------------------------------------------------------------------------------------------------ scenarios

/** Run through `isolatedScenario`, so each scenario has a fresh provider registry. */
internal object StreamingScenarios {

    /** The newer HSM declines before it obtains the iterator; the older HSM computes over the complete input. */
    @JvmStatic fun earlyDecline(op: String, inputKind: String, how: String) = withTwoHsms(op) { primary, secondary ->
        val input = TestInput(inputKind)
        primary.declineEarly(opName(op), how)

        compute(op, input.sequence) shouldBe expected(op, input.bytes)

        primary.sessions.shouldBeEmpty()
        val session = secondary.sessions.shouldHaveSize(1).single()
        session.received() shouldBe input.bytes
        session.chunks shouldHaveSize CHUNKS
        session.finished shouldBe true
        input.iterations shouldBe 1
    }

    /** The newer HSM declines after it obtained (and consumed) the iterator: [IllegalStateException], no fallthrough. */
    @JvmStatic fun lateDecline(op: String, inputKind: String, how: String) = withTwoHsms(op) { primary, secondary ->
        val input = TestInput(inputKind)
        val name = opName(op)
        when (how) {
            FINAL_UNSUPPORTED -> primary.inject("$name-final", Fault.Unsupported)
            FINAL_UNSUPPORTED_THROWS -> { primary.lateDeclineThrows = true; primary.inject("$name-final", Fault.Unsupported) }
            else -> error("unknown decline $how")
        }

        val thrown = shouldThrow<IllegalStateException> { compute(op, input.sequence) }
        assertDeclineGuard(thrown, throwingDecline = how == FINAL_UNSUPPORTED_THROWS)

        primary.sessions.single().received() shouldBe input.bytes
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }

    /** A provider that merely obtains the iterator and then declines ends the operation; the older HSM sees nothing. */
    @JvmStatic fun peekDecline(op: String, inputKind: String, how: String) = withTwoHsms(op) { _, secondary ->
        val input = TestInput(inputKind)
        val peeker = Peeker(throws = how == PEEK_THROWS)
        registerPeeker(op, peeker)

        val thrown = shouldThrow<IllegalStateException> { compute(op, input.sequence) }
        assertDeclineGuard(thrown, throwingDecline = how == PEEK_THROWS)
        // the provider's own exception is the cause, not a copy
        if (how == PEEK_THROWS) thrown.cause shouldBeSameInstanceAs peeker.declined

        peeker.peeked shouldBe 1
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }

    /**
     * Outage at chunk [position], at `final`, or at the single request of a non-streaming (collect, then send) upload to
     * the newer HSM ends the operation with that outage.
     */
    @JvmStatic fun outage(op: String, inputKind: String, position: String, kind: String) = withTwoHsms(op) { primary, secondary ->
        val input = TestInput(inputKind)
        primary.injectAt(opName(op), position, outageFault(kind))

        val thrown = shouldThrowAny { compute(op, input.sequence) }
        assertInjectedOutage(thrown, kind)

        if (position == COLLECTED) {
            primary.sessions.shouldBeEmpty()
            primary.ops() shouldBe listOf(opName(op))
        } else {
            val session = primary.sessions.shouldHaveSize(1).single()
            session.chunks shouldHaveSize (if (position == FINAL) CHUNKS else position.toInt() - 1)
            session.finished shouldBe false
        }
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }

    /**
     * One-shot input: after the newer provider obtained the iterator and the operation ended, nobody else read from the
     * stream. The rest the newer provider did not read is still unread.
     */
    @JvmStatic fun oneShotStays(op: String, outcome: String) = withTwoHsms(op) { primary, secondary ->
        val input = TestInput(ONE_SHOT)
        val name = opName(op)
        var readByPrimary: Int? = null
        when (outcome) {
            FINAL_UNSUPPORTED -> primary.inject("$name-final", Fault.Unsupported)
            FINAL_UNSUPPORTED_THROWS -> { primary.lateDeclineThrows = true; primary.inject("$name-final", Fault.Unsupported) }
            REFUSED -> primary.injectAt(name, "3", Fault.ConnectionRefused)
            PEEK_NULL, PEEK_THROWS -> { registerPeeker(op, Peeker(throws = outcome == PEEK_THROWS)); readByPrimary = 0 }
            else -> error("unknown outcome $outcome")
        }

        val _ = shouldThrowAny { compute(op, input.sequence) }

        input.iterations shouldBe 1
        secondary.log.shouldBeEmpty()
        val read = readByPrimary ?: (primary.sessions.single().bytes + if (outcome == REFUSED) CHUNK_SIZE else 0)
        // the chunk whose upload failed was read from the stream, too
        input.unreadRest() shouldBe input.bytes.copyOfRange(read, input.bytes.size)
    }

    /** Built-in HMAC: the inner digest lookup exhausts before the message iterator is obtained; the older MAC provider computes. */
    @JvmStatic fun nestedEarly(inputKind: String, how: String) = withNestedHmac { primary, secondary, _ ->
        val input = TestInput(inputKind)
        primary.declineEarly("digest", how)
        nestedOlderMacComputes(input, primary, secondary)
    }

    /**
     * Built-in HMAC: the inner digest provider obtained its iterator and fails on the key-pad chunk, before the message
     * iterator is obtained; the older MAC provider computes.
     */
    @JvmStatic fun nestedKeyPadFailure(inputKind: String) = withNestedHmac { primary, secondary, _ ->
        val input = TestInput(inputKind)
        // update 1 carries the inner key pad
        primary.inject("digest-update", Fault.ConnectionRefused)
        nestedOlderMacComputes(input, primary, secondary)
    }

    private suspend fun nestedOlderMacComputes(input: TestInput, primary: RemoteHsm, secondary: RemoteHsm) {
        HMAC.SHA256.mac(KEY, input.sequence) shouldBe jcaHmac("SHA-256", KEY, input.bytes)

        primary.sessions.forEach { it.chunks.shouldBeEmpty() }
        val session = secondary.sessions.shouldHaveSize(1).single()
        session.op shouldBe "hmac"
        session.received() shouldBe input.bytes
        session.chunks shouldHaveSize CHUNKS
        input.iterations shouldBe 1
    }

    /** Built-in HMAC: the inner digest provider fails after it obtained the message iterator; the MAC operation ends. */
    @JvmStatic fun nestedLate(inputKind: String, position: String, kind: String) = withNestedHmac(olderDigest = true) { primary, secondary, olderDigest ->
        val input = TestInput(inputKind)
        val fault = when (kind) {
            FINAL_UNSUPPORTED, FINAL_UNSUPPORTED_THROWS -> {
                primary.lateDeclineThrows = kind == FINAL_UNSUPPORTED_THROWS
                Fault.Unsupported
            }
            else -> outageFault(kind)
        }
        // update 1 carries the inner key pad; message chunk k is update k + 1
        primary.injectAt("digest", position, fault, updateOffset = 1)

        val thrown = shouldThrowAny { HMAC.SHA256.mac(KEY, input.sequence) }
        when (kind) {
            FINAL_UNSUPPORTED, FINAL_UNSUPPORTED_THROWS ->
                assertDeclineGuard(thrown, throwingDecline = kind == FINAL_UNSUPPORTED_THROWS)
            else -> assertInjectedOutage(thrown, kind)
        }

        val session = primary.sessions.shouldHaveSize(1).single()
        session.chunks shouldHaveSize (if (position == FINAL) 1 + CHUNKS else position.toInt())
        olderDigest!!.log.shouldBeEmpty()
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }

    /** Successful remote computation matches the JCA. */
    @JvmStatic fun success(op: String, inputKind: String, alg: String, streaming: String) = withTwoHsms(op) { primary, secondary ->
        val input = TestInput(inputKind)
        primary.streaming = streaming.toBooleanStrict()

        compute(op, input.sequence, alg) shouldBe expected(op, input.bytes, alg)

        if (primary.streaming) {
            val session = primary.sessions.shouldHaveSize(1).single()
            session.chunks shouldHaveSize CHUNKS
            session.received() shouldBe input.bytes
            session.finished shouldBe true
        } else {
            primary.ops() shouldBe listOf(opName(op))
        }
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }

    /** Built-in HMAC over the remote streaming digest matches the JCA HMAC. */
    @JvmStatic fun nestedSuccess(inputKind: String, alg: String) = withNestedHmac { primary, secondary, _ ->
        val input = TestInput(inputKind)

        hmacFor(alg).mac(KEY, input.sequence) shouldBe jcaHmac(alg, KEY, input.bytes)

        // inner hash (key pad + message) and outer hash
        val inner = primary.sessions.shouldHaveSize(2).first()
        inner.chunks shouldHaveSize 1 + CHUNKS
        inner.bytes shouldBe digestFor(alg).inputBlockSize.bytes.toInt() + input.bytes.size
        secondary.log.shouldBeEmpty()
        input.iterations shouldBe 1
    }
}
