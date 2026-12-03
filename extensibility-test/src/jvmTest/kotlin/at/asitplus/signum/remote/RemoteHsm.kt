package at.asitplus.signum.remote

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.toByteArray
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.IOException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.time.Duration

/**
 * A fake remote HSM for tests: a ktor [MockEngine] whose handler performs every operation with the JCA.
 * Private keys stay "on the server" (in [keys]) unless they are explicitly imported or exported.
 *
 * Tests steer it through [inject] (latency, gates, HTTP errors, connection failures, malformed bodies) and observe it
 * through [log] and the counters. Each test should use its own instance.
 */
class RemoteHsm(
    /** Name used in diagnostics and server-side error messages, to tell several HSMs apart. */
    val name: String = "hsm",
    /** Curves (JCA names) the server claims to support; used by capability queries. */
    @Volatile var supportedCurves: Set<String> = setOf("secp256r1", "secp384r1"),
    /** Request timeout configured on the client (`HttpTimeout`); `null` for none. */
    requestTimeout: Duration? = null,
    /**
     * The remote providers' own deadline per request (`withTimeout`), translated to
     * [java.io.IOException] at the provider boundary; `null` for none.
     */
    val providerTimeout: Duration? = null,
    /** Whether the providers translate [providerTimeout]'s expiry themselves (`false`: they forget to). */
    val translateProviderTimeout: Boolean = true,
) : AutoCloseable {

    /** A fault applied to the next request for an operation. Faults for one operation are consumed in order. */
    sealed interface Fault {
        /** No fault: lets a later fault in the queue target the k-th request of an operation. */
        data object Pass : Fault
        /**
         * Thrown on the *client* side by [call], before anything is sent (so the server logs nothing): models the
         * provider's own code or transport throwing an arbitrary [Throwable] (cancellation, interruption, fatal error).
         */
        class Throw(val throwable: () -> Throwable) : Fault
        /** Answer HTTP 400 with an error body that echoes every request field (secrets included), as a careless server would. */
        data object EchoSecret : Fault
        /** Wait before handling the request. */
        data class Delay(val duration: Duration) : Fault
        /** Wait until the test completes [gate]; [reached] completes when the request arrives at the gate. */
        class Gate : Fault {
            val reached = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
        }
        /** Answer with an HTTP error status. */
        data class Http(val status: HttpStatusCode) : Fault
        /** Fail the request with an [IOException], as a refused connection would. */
        data object ConnectionRefused : Fault
        /** Answer 200 with a body that is not JSON. */
        data object Malformed : Fault
        /** Perform the operation (side effects included), then fail with an HTTP 500 instead of answering. */
        data object FailAfterEffect : Fault
        /** Take the request (data included), then answer `{"unsupported": true}`: a late decline. */
        data object Unsupported : Fault
        /**
         * Answer with a result that does not fit the request: a truncated digest or MAC, or a key generated on
         * another curve than requested.
         */
        data object Mismatch : Fault
    }

    enum class Outcome { IN_FLIGHT, COMPLETED, FAILED, ABANDONED }

    /** One request as the server saw it. */
    class Record(val op: String, val handle: String?, val receivedPrivateKey: Boolean) {
        @Volatile var outcome: Outcome = Outcome.IN_FLIGHT
        override fun toString() = "$op(handle=$handle, receivedPrivateKey=$receivedPrivateKey) -> $outcome"
    }

    /** Operations the client-side providers offer at all; for others they decline before sending anything. */
    @Volatile var offered: Set<String> = setOf("digest", "hmac", "supports", "generate", "import", "jks")

    /**
     * Whether the digest and MAC providers upload their input chunk by chunk (`*-init`, one `*-update` per chunk of the
     * input sequence, `*-final`) while iterating; `false`: they collect the whole input and send one `digest`/`hmac` request.
     */
    @Volatile var streaming: Boolean = true

    /** Whether the key provider deletes a key it created on the HSM before it fails or declines (atomicity). */
    @Volatile var rollbackOnDecline: Boolean = true

    /** Whether the providers signal a late decline (see [Fault.Unsupported]) by throwing instead of returning `null`. */
    @Volatile var lateDeclineThrows: Boolean = false

    val log = CopyOnWriteArrayList<Record>()
    val keysCreated = AtomicInteger()
    val keysImported = AtomicInteger()

    /** A streaming digest or MAC session as the server saw it. */
    class Session(val op: String, val id: String) {
        val chunks = CopyOnWriteArrayList<ByteArray>()
        val bytes get() = chunks.sumOf { it.size }
        @Volatile var finished = false
        internal var digest: MessageDigest? = null
        internal var mac: Mac? = null
    }
    /** All streaming sessions, in the order they were opened. */
    val sessions = CopyOnWriteArrayList<Session>()
    private val openSessions = ConcurrentHashMap<String, Session>()

    private val keys = ConcurrentHashMap<String, KeyPair>()
    private val faults = ConcurrentHashMap<String, ConcurrentLinkedQueue<Fault>>()
    private val handleCounter = AtomicInteger()

    /** Queue [fault]s for the next requests of [op]. */
    fun inject(op: String, vararg fault: Fault) {
        faults.computeIfAbsent(op) { ConcurrentLinkedQueue() }.addAll(fault)
    }

    fun hasKey(handle: String) = keys.containsKey(handle)
    /** Handles of the keys currently held by the server (created or imported, and not deleted). */
    fun liveKeys(): Set<String> = keys.keys.toSet()
    fun ops() = log.map { it.op }

    val engine = MockEngine { request -> handle(request) }
    val client = HttpClient(engine) {
        expectSuccess = true
        install(HttpTimeout) { requestTimeout?.let { requestTimeoutMillis = it.inWholeMilliseconds } }
    }

    override fun close() = client.close()

    /** Client side: performs [op] with [fields] (ByteArray values are Base64-encoded) and returns the JSON answer. */
    suspend fun call(op: String, vararg fields: Pair<String, Any>): JsonObject {
        faults[op]?.let { queue -> (queue.peek() as? Fault.Throw)?.let { if (queue.remove(it)) throw it.throwable() } }
        val body = buildJsonObject {
            fields.forEach { (k, v) ->
                when (v) {
                    is ByteArray -> put(k, Base64.encode(v))
                    else -> put(k, v.toString())
                }
            }
        }
        val response = client.post("https://hsm.test/$op") { setBody(body.toString()) }
        return Json.parseToJsonElement(response.bodyAsText()).jsonObject
    }

    // ---------------------------------------------------------------- server side

    private suspend fun MockRequestHandleScope.handle(request: HttpRequestData): HttpResponseData {
        val op = request.url.encodedPath.removePrefix("/")
        val req = Json.parseToJsonElement(request.body.toByteArray().decodeToString()).jsonObject
        val record = Record(op, req["handle"]?.jsonPrimitive?.content, receivedPrivateKey = "pkcs8" in req)
        log += record
        try {
            var failAfterEffect = false
            var mismatch = false
            faults[op]?.let { queue ->
                when (val fault = queue.poll()) {
                    null, Fault.Pass -> {}
                    is Fault.Throw -> error("unreachable: client-side fault")
                    Fault.EchoSecret -> {
                        record.outcome = Outcome.FAILED
                        return respond("$name rejected request $req", HttpStatusCode.BadRequest)
                    }
                    is Fault.Delay -> delay(fault.duration)
                    is Fault.Gate -> { fault.reached.complete(Unit); fault.gate.await() }
                    is Fault.Http -> { record.outcome = Outcome.FAILED; return respond("$name: injected ${fault.status}", fault.status) }
                    Fault.ConnectionRefused -> { record.outcome = Outcome.FAILED; throw IOException("$name: injected connection refused") }
                    Fault.Malformed -> { record.outcome = Outcome.FAILED; return respond("<<not json>>") }
                    Fault.FailAfterEffect -> failAfterEffect = true
                    Fault.Unsupported -> { record.outcome = Outcome.COMPLETED; return respond(answer("unsupported" to true).toString()) }
                    Fault.Mismatch -> mismatch = true
                }
            }
            val answer = try {
                if (mismatch) performMismatched(op, req) else perform(op, req)
            } catch (x: CancellationException) {
                throw x
            } catch (x: Exception) {
                // a real server answers bad requests with 4xx; the client sees a ktor ClientRequestException
                record.outcome = Outcome.FAILED
                return respond("server rejected request: ${x.message}", HttpStatusCode.BadRequest)
            }
            if (failAfterEffect) {
                record.outcome = Outcome.FAILED
                return respond("injected failure after effect", HttpStatusCode.InternalServerError)
            }
            record.outcome = Outcome.COMPLETED
            return respond(answer.toString())
        } catch (x: CancellationException) {
            record.outcome = Outcome.ABANDONED
            throw x
        }
    }

    private fun JsonObject.bytes(k: String) = Base64.decode(getValue(k).jsonPrimitive.content)
    private fun JsonObject.str(k: String) = getValue(k).jsonPrimitive.content
    private fun key(req: JsonObject) = keys[req.str("handle")] ?: throw IllegalArgumentException("unknown handle")
    private fun spki(bytes: ByteArray) = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes))
    private fun answer(vararg fields: Pair<String, Any>) = buildJsonObject {
        fields.forEach { (k, v) ->
            when (v) {
                is ByteArray -> put(k, Base64.encode(v))
                is Boolean -> put(k, JsonPrimitive(v))
                else -> put(k, v.toString())
            }
        }
    }

    private val sessionCounter = AtomicInteger()
    private fun openSession(op: String, init: Session.() -> Unit): JsonObject {
        val session = Session(op.substringBefore('-'), "s${sessionCounter.incrementAndGet()}").apply(init)
        openSessions[session.id] = session
        sessions += session
        return answer("session" to session.id)
    }
    private fun session(req: JsonObject) = openSessions[req.str("session")] ?: throw IllegalArgumentException("unknown session")

    private fun performMismatched(op: String, req: JsonObject): JsonObject = when (op) {
        "digest", "hmac", "digest-final", "hmac-final" -> perform(op, req).let { answer("value" to it.bytes("value").copyOf(it.bytes("value").size - 1)) }
        "generate" -> perform(op, buildJsonObject {
            put("curve", if (req.str("curve") == "secp384r1") "secp256r1" else "secp384r1")
        })
        else -> throw IllegalArgumentException("no mismatch defined for $op")
    }

    private fun perform(op: String, req: JsonObject): JsonObject = when (op) {
        "digest" -> answer("value" to MessageDigest.getInstance(req.str("alg")).digest(req.bytes("data")))
        "hmac" -> answer("value" to Mac.getInstance(req.str("alg")).run {
            init(SecretKeySpec(req.bytes("key"), req.str("alg"))); doFinal(req.bytes("data")) })
        "digest-init" -> openSession(op) { digest = MessageDigest.getInstance(req.str("alg")) }
        "hmac-init" -> openSession(op) {
            mac = Mac.getInstance(req.str("alg")).apply { init(SecretKeySpec(req.bytes("key"), req.str("alg"))) }
        }
        "digest-update", "hmac-update" -> session(req).run {
            val chunk = req.bytes("data")
            chunks += chunk; digest?.update(chunk); mac?.update(chunk)
            answer("received" to bytes)
        }
        "digest-final", "hmac-final" -> session(req).run {
            openSessions.remove(id); finished = true
            answer("value" to (digest?.digest() ?: mac!!.doFinal()))
        }
        "supports" -> answer("supported" to (req.str("curve") in supportedCurves))
        "generate" -> {
            require(req.str("curve") in supportedCurves) { "unsupported curve" }
            val pair = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec(req.str("curve"))); generateKeyPair() }
            val handle = "k${handleCounter.incrementAndGet()}"
            keys[handle] = pair
            keysCreated.incrementAndGet()
            answer("handle" to handle, "spki" to pair.public.encoded)
        }
        "import" -> {
            require(req.str("curve") in supportedCurves) { "unsupported curve" }
            val kf = KeyFactory.getInstance("EC")
            val pair = KeyPair(spki(req.bytes("spki")), kf.generatePrivate(PKCS8EncodedKeySpec(req.bytes("pkcs8"))))
            val handle = "k${handleCounter.incrementAndGet()}"
            keys[handle] = pair
            keysImported.incrementAndGet()
            answer("handle" to handle)
        }
        "export" -> answer("pkcs8" to key(req).private.encoded, "spki" to key(req).public.encoded)
        "sign" -> answer("sig" to Signature.getInstance(req.str("alg")).run {
            initSign(key(req).private); update(req.bytes("data")); sign() })
        "verify" -> {
            require(req.str("curve") in supportedCurves) { "unsupported curve" }
            answer("valid" to Signature.getInstance(req.str("alg")).run {
                initVerify(spki(req.bytes("spki"))); update(req.bytes("data")); verify(req.bytes("sig")) })
        }
        "ecdh" -> answer("secret" to KeyAgreement.getInstance("ECDH").run {
            init(key(req).private); doPhase(spki(req.bytes("peer")), true); generateSecret() })
        "delete" -> answer("deleted" to (keys.remove(req.str("handle")) != null))
        else -> throw IllegalArgumentException("unknown op $op")
    }
}

internal suspend fun RemoteHsm.Record.awaitOutcome(expected: RemoteHsm.Outcome): RemoteHsm.Outcome {
    repeat(300) { if (outcome == expected) return outcome; delay(10) }
    return outcome
}
