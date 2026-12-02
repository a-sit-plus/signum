@file:OptIn(SecretExposure::class)

package at.asitplus.signum.spi.layer2

import at.asitplus.catching
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.kdf.HKDF
import at.asitplus.signum.indispensable.kdf.KDF
import at.asitplus.signum.indispensable.kdf.deriveKey
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.mac
import at.asitplus.signum.indispensable.misc.bytes
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteEcdsaSigner
import at.asitplus.signum.remote.RemoteEcdsaVerifier
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.armed
import at.asitplus.signum.remote.awaitOutcome
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.ktor.http.HttpStatusCode
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.ServerResponseException
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeout
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

private val input = ByteArray(1000) { (it * 7).toByte() }
private object UnknownTestKdf : KDF
private fun sha(alg: String, b: ByteArray) = MessageDigest.getInstance(alg).digest(b)
private fun sha256(b: ByteArray) = sha("SHA-256", b)
private fun hmac(alg: String, key: ByteArray, b: ByteArray) =
    Mac.getInstance(alg).run { init(SecretKeySpec(key, alg)); doFinal(b) }
private fun hmac256(key: ByteArray, b: ByteArray) = hmac("HmacSHA256", key, b)

private suspend fun thrown(block: suspend () -> Any): Throwable? = catching { block() }.exceptionOrNull()
private fun Throwable.typeName() = this::class.qualifiedName ?: this::class.java.name

private val faults: List<Pair<String, Fault>> = listOf(
    "Http503" to Fault.Http(HttpStatusCode.ServiceUnavailable),
    "ConnectionRefused" to Fault.ConnectionRefused,
    "Malformed" to Fault.Malformed,
)

/** What ktor actually throws for each fault, as seen directly by a provider (`hsm.call`). Pinned in E1. */
private val ktorTypes = mapOf(
    "Http503" to "io.ktor.client.plugins.ServerResponseException",
    "ConnectionRefused" to "java.io.IOException",
    "Malformed" to "kotlinx.serialization.json.JsonDecodingException",
)

/**
 * Layer 2: real call sites through the global registry, with the remote HSM harness as provider A and Supreme's
 * built-ins as provider B. Each test states the provider contract it checks.
 */
val Layer2RemoteTest by matrixSuite {
    Layer2Providers.install()

    // ------------------------------------------------------------------------------------------ E1
    for ((name, fault) in faults) {
        "E1 a remote digest failing with $name reaches the caller and the built-in digest is not consulted" {
            RemoteHsm().use { hsm ->
                hsm.inject("digest", fault, fault)
                // what the provider itself sees
                val direct = thrown { hsm.call("digest", "alg" to "SHA-256", "data" to input) }
                direct.shouldNotBeNull().typeName() shouldBe ktorTypes.getValue(name)

                val seq = CountingSequence(listOf(input))
                hsm.armed { thrown { Digest.SHA256.digest(seq) } }.shouldNotBeNull().typeName() shouldBe ktorTypes.getValue(name)
                seq.iterations.get() shouldBe 1 // only the remote provider read the input
                hsm.ops() shouldBe listOf("digest", "digest")
            }
        }
    }

    "E1 a remote HMAC failing with HTTP 503 throws ServerResponseException and the built-in HMAC is not consulted" {
        RemoteHsm().use { hsm ->
            hsm.inject("hmac", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val seq = CountingSequence(listOf(input))
            shouldThrow<ServerResponseException> { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 1 }, seq) } }
            seq.iterations.get() shouldBe 1
            hsm.ops() shouldBe listOf("hmac") // the built-in HMAC would have asked the (armed) remote digest
        }
    }

    "E1 a KDF provider failure allows fallback or is collected if no provider can derive the key" {
        val failure = IOException("KDF backend down")
        val scenario = Scenario().apply { onCall = { throw failure } }
        val hkdf = HKDF.SHA256(byteArrayOf(1))
        val expected = hkdf.deriveKey(byteArrayOf(2), input, 32.bytes)
        scenario.armed { hkdf.deriveKey(byteArrayOf(2), input, 32.bytes) } shouldBe expected

        val exhausted = scenario.armed {
            shouldThrow<UnsupportedCryptoException> { UnknownTestKdf.deriveKey(byteArrayOf(2), input, 32.bytes) }
        }
        exhausted.suppressedExceptions.single() shouldBeSameInstanceAs failure
    }

    "E1 a remote digest answering a result of the wrong length throws IllegalStateException" {
        RemoteHsm().use { hsm ->
            hsm.inject("digest", Fault.Mismatch)
            val seq = CountingSequence(listOf(input))
            shouldThrow<IllegalStateException> { hsm.armed { Digest.SHA256.digest(seq) } }
            seq.iterations.get() shouldBe 1
        }
    }

    // ------------------------------------------------------------------------------------------ E2
    for ((name, fault) in faults) {
        "E2 a remote verifier's capability check failing with $name falls through to a built-in verifier" {
            RemoteHsm().use { hsm ->
                hsm.inject("supports", fault)
                val signer = Signer.Ephemeral { ec { } }
                val verifier = hsm.armed { EcdsaAlgorithm.withSHA256.verifierFor(signer.publicKey) }
                verifier.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
                verifier.verify(input, signer.sign(input).signature) shouldBe SignatureVerifier.Success
                hsm.ops() shouldBe listOf("supports")
            }
        }
    }

    // ------------------------------------------------------------------------------------------ C2
    "C2 a ktor request timeout throws HttpRequestTimeoutException and the built-in digest is not consulted" {
        RemoteHsm(requestTimeout = 100.milliseconds).use { hsm ->
            hsm.inject("digest", Fault.Delay(5.seconds), Fault.Delay(5.seconds))
            val direct = thrown { hsm.call("digest", "alg" to "SHA-256", "data" to input) }
            direct.shouldNotBeNull().typeName() shouldBe "io.ktor.client.plugins.HttpRequestTimeoutException"
            (direct is CancellationException) shouldBe false

            val seq = CountingSequence(listOf(input))
            shouldThrow<HttpRequestTimeoutException> { hsm.armed { Digest.SHA256.digest(seq) } }
            seq.iterations.get() shouldBe 1
            hsm.log.last().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
        }
    }

    "C2 a provider's own timeout, translated at its boundary, throws IOException and the built-in digest is not consulted" {
        RemoteHsm(providerTimeout = 100.milliseconds).use { hsm ->
            hsm.inject("digest", Fault.Delay(5.seconds))
            val seq = CountingSequence(listOf(input))
            shouldThrow<IOException> { hsm.armed { Digest.SHA256.digest(seq) } }
            currentCoroutineContext().isActive shouldBe true
            seq.iterations.get() shouldBe 1
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
        }
    }

    "C2 caller cancellation wins over a provider's own timeout" {
        RemoteHsm(providerTimeout = 30.seconds).use { hsm ->
            val gate = Fault.Gate()
            hsm.inject("digest", gate)
            val seq = CountingSequence(listOf(input))
            coroutineScope {
                val call = async { hsm.armed { Digest.SHA256.digest(seq) } }
                gate.reached.await()
                call.cancel()
                val ex = shouldThrow<CancellationException> { call.await() }
                ex.shouldNotBeInstanceOf<TimeoutCancellationException>()
            }
            seq.iterations.get() shouldBe 1
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
        }
    }

    "C2 a provider's untranslated withTimeout throws TimeoutCancellationException while the caller is active; no other provider is consulted" {
        val scenario = Scenario().apply { onCall = { withTimeout(50.milliseconds) { awaitCancellation() } } }
        val seq = CountingSequence(listOf(input))
        shouldThrow<TimeoutCancellationException> { scenario.armed { Digest.SHA256.digest(seq) } }
        currentCoroutineContext().isActive shouldBe true // the caller itself was never cancelled
        scenario.calls.get() shouldBe 1
        seq.iterations.get() shouldBe 0 // neither the remote nor the built-in provider was consulted
    }

    "C2 a remote provider that forgets to translate its own timeout throws TimeoutCancellationException; the built-in is not consulted" {
        RemoteHsm(providerTimeout = 100.milliseconds, translateProviderTimeout = false).use { hsm ->
            hsm.inject("digest", Fault.Delay(5.seconds))
            val seq = CountingSequence(listOf(input))
            shouldThrow<TimeoutCancellationException> { hsm.armed { Digest.SHA256.digest(seq) } }
            currentCoroutineContext().isActive shouldBe true
            seq.iterations.get() shouldBe 1
        }
    }

    "C2 a provider's untranslated timeout inside a nested lookup reaches the caller as TimeoutCancellationException" {
        RemoteHsm(providerTimeout = 100.milliseconds, translateProviderTimeout = false).use { hsm ->
            hsm.offered = setOf("digest") // the built-in HMAC calls the remote digest, which times out
            hsm.inject("digest", Fault.Delay(5.seconds))
            shouldThrow<TimeoutCancellationException> { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 1 }, input) } }
            currentCoroutineContext().isActive shouldBe true
        }
    }

    "C2 a caller's own withTimeout around the call stays a TimeoutCancellationException" {
        RemoteHsm(providerTimeout = 30.seconds, translateProviderTimeout = false).use { hsm ->
            hsm.inject("digest", Fault.Delay(5.seconds))
            shouldThrow<TimeoutCancellationException> {
                withTimeout(100.milliseconds) { hsm.armed { Digest.SHA256.digest(input) } }
            }
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
        }
    }

    // ------------------------------------------------------------------------------------------ C3
    "C3 caller cancelled while the remote digest waits at a gate: CancellationException, built-in not consulted, request ABANDONED" {
        RemoteHsm().use { hsm ->
            val gate = Fault.Gate()
            hsm.inject("digest", gate)
            val seq = CountingSequence(listOf(input))
            coroutineScope {
                val call = async { hsm.armed { Digest.SHA256.digest(seq) } }
                gate.reached.await()
                call.cancel()
                shouldThrow<CancellationException> { call.await() }
            }
            seq.iterations.get() shouldBe 1 // only the remote provider read the input
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
            hsm.ops() shouldBe listOf("digest")
        }
    }

    "C3 caller cancelled while the remote HMAC waits at a gate: CancellationException, built-in not consulted, request ABANDONED" {
        RemoteHsm().use { hsm ->
            val gate = Fault.Gate()
            hsm.inject("hmac", gate)
            val seq = CountingSequence(listOf(input))
            coroutineScope {
                val call = async { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 1 }, seq) } }
                gate.reached.await()
                call.cancel()
                shouldThrow<CancellationException> { call.await() }
            }
            seq.iterations.get() shouldBe 1
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
        }
    }

    "C3 caller cancelled while the remote key generation waits at a gate: request ABANDONED, no key created, no software fallback" {
        RemoteHsm().use { hsm ->
            val gate = Fault.Gate()
            hsm.inject("generate", gate)
            coroutineScope {
                val call = async { hsm.armed { Signer.Ephemeral { ec { } } } }
                gate.reached.await()
                call.cancel()
                shouldThrow<CancellationException> { call.await() }
            }
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
            hsm.keysCreated.get() shouldBe 0
        }
    }

    "C3 cancellation in HKDF's remote HMAC aborts derivation before expansion" {
        RemoteHsm().use { hsm ->
            val gate = Fault.Gate()
            hsm.inject("hmac", gate)
            coroutineScope {
                val call = async { hsm.armed { HKDF.SHA256(byteArrayOf(1)).deriveKey(byteArrayOf(2), input, 32.bytes) } }
                gate.reached.await()
                call.cancel()
                shouldThrow<CancellationException> { call.await() }
            }
            hsm.log.single().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
            hsm.ops() shouldBe listOf("hmac")
        }
    }

    // ------------------------------------------------------------------------------------------ I1, I2
    "I1 one-shot input consumed by a failing remote digest: ServerResponseException, the built-in never iterates it" {
        RemoteHsm().use { hsm ->
            hsm.inject("digest", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val seq = sequenceOf(input).constrainOnce()
            shouldThrow<ServerResponseException> { hsm.armed { Digest.SHA256.digest(seq) } }
        }
    }

    "I2 stream-backed input consumed by a failing remote digest: ServerResponseException, never the digest of the remainder" {
        RemoteHsm().use { hsm ->
            hsm.inject("digest", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val seq = StreamSequence(input, chunk = 64)
            shouldThrow<ServerResponseException> { hsm.armed { Digest.SHA256.digest(seq) } }
            seq.iterations.get() shouldBe 1
            hsm.ops() shouldBe listOf("digest")
        }
    }

    "I2 stream-backed input consumed by a failing remote HMAC: ServerResponseException, never the MAC of the remainder" {
        RemoteHsm().use { hsm ->
            hsm.inject("hmac", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val seq = StreamSequence(input, chunk = 64)
            shouldThrow<ServerResponseException> { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 9 }, seq) } }
            seq.iterations.get() shouldBe 1
            hsm.ops() shouldBe listOf("hmac")
        }
    }

    // ------------------------------------------------------------------------------------------ I4: late declines
    for (throwing in listOf(false, true)) {
        val how = if (throwing) "throwing UnsupportedCryptoException" else "returning null"
        "I4 a remote digest declining after reading the input ($how) fails the call; the sequence goes to no other provider" {
            RemoteHsm().use { hsm ->
                hsm.lateDeclineThrows = throwing
                hsm.inject("digest", Fault.Unsupported)
                val seq = StreamSequence(input, chunk = 64)
                shouldThrow<IllegalStateException> { hsm.armed { Digest.SHA256.digest(seq) } }
                seq.iterations.get() shouldBe 1
            }
        }

        "I4 a remote HMAC declining after reading the input ($how) fails the call; the sequence goes to no other provider" {
            RemoteHsm().use { hsm ->
                hsm.lateDeclineThrows = throwing
                hsm.inject("hmac", Fault.Unsupported)
                val seq = StreamSequence(input, chunk = 64)
                shouldThrow<IllegalStateException> { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 9 }, seq) } }
                seq.iterations.get() shouldBe 1
                hsm.ops() shouldBe listOf("hmac")
            }
        }
    }

    "I4 obtaining the iterator alone prevents a digest decline" {
        val scenario = Scenario().apply {
            digestResult = { chunks ->
                val _ = chunks.iterator()
                null
            }
        }
        val seq = CountingSequence(listOf(input))
        shouldThrow<IllegalStateException> { scenario.armed { Digest.SHA256.digest(seq) } }
        seq.iterations.get() shouldBe 1
    }

    "I4 the built-in HMAC fails when its digest provider declines after reading the message; no MAC of the remainder" {
        RemoteHsm().use { hsm ->
            hsm.offered = setOf("digest") // the remote HMAC declines early, the built-in HMAC uses the remote digest
            hsm.inject("digest", Fault.Unsupported)
            val seq = StreamSequence(input, chunk = 64)
            shouldThrow<IllegalStateException> { hsm.armed { HMAC.SHA256.mac(ByteArray(32) { 9 }, seq) } }
            seq.iterations.get() shouldBe 1
            hsm.ops() shouldBe listOf("digest")
        }
    }

    // ------------------------------------------------------------------------------------------ I5: early declines
    "I5 an early null decline lets the built-in digest compute the full digest of stream-backed input" {
        RemoteHsm().use { hsm -> // the remote digest does not offer SHA-1 and declines before reading
            val seq = StreamSequence(input, chunk = 64)
            hsm.armed { Digest.SHA1.digest(seq) } shouldBe sha("SHA-1", input)
            seq.iterations.get() shouldBe 1
            hsm.log.size shouldBe 0
        }
    }

    "I5 an early UnsupportedCryptoException lets the next digest provider compute the full digest of stream-backed input" {
        val scenario = Scenario().apply { onCall = { throw UnsupportedCryptoException("not mine") } }
        val seq = StreamSequence(input, chunk = 64)
        scenario.armed { Digest.SHA256.digest(seq) } shouldBe sha256(input)
        scenario.calls.get() shouldBe 1
        seq.iterations.get() shouldBe 1
    }

    "I5 a thrown MAC decline leaves the full message for the next provider" {
        var tried = false
        val scenario = Scenario().apply {
            onCall = {
                if (!tried) {
                    tried = true
                    throw UnsupportedCryptoException("MAC unsupported")
                }
            }
        }
        val key = ByteArray(32) { 1 }
        val seq = StreamSequence(input, chunk = 64)
        scenario.armed { HMAC.SHA256.mac(key, seq) } shouldBe hmac256(key, input)
        seq.iterations.get() shouldBe 1
    }

    "I5 an early decline lets the built-in HMAC compute the full MAC of stream-backed input" {
        RemoteHsm().use { hsm -> // neither the remote HMAC nor the remote digest offers SHA-1
            val key = ByteArray(20) { 3 }
            val seq = StreamSequence(input, chunk = 64)
            hsm.armed { HMAC.SHA1.mac(key, seq) } shouldBe hmac("HmacSHA1", key, input)
            hsm.log.size shouldBe 0
        }
    }

    "I3 chosen signer and verifier process one-shot payloads without another provider lookup" {
        RemoteHsm().use { hsm ->
            val result = hsm.armed {
                val signer = Signer.Ephemeral { ec { } }
                val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
                val sig = signer.sign(sequenceOf(input).constrainOnce()).signature
                verifier.verify(sequenceOf(input).constrainOnce(), sig)
            }
            result shouldBe SignatureVerifier.Success
            hsm.ops() shouldBe listOf("generate", "supports", "sign", "verify")
        }
    }

    // ------------------------------------------------------------------------------------------ K1
    "K1 HKDF exhaustion collects a remote HMAC failure after consumption" {
        RemoteHsm().use { hsm ->
            hsm.inject("hmac", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val exhausted = hsm.armed {
                shouldThrow<UnsupportedCryptoException> { HKDF.SHA256(byteArrayOf(1)).deriveKey(byteArrayOf(2), input, 32.bytes) }
            }
            exhausted.suppressedExceptions.single().shouldBeInstanceOf<ServerResponseException>()
            hsm.ops() shouldBe listOf("hmac")
        }
    }

    // ------------------------------------------------------------------------------------------ X1, X3
    "X1 a remote generation failure after taking effect falls through to a software signer" {
        RemoteHsm().use { hsm ->
            hsm.inject("generate", Fault.FailAfterEffect)
            hsm.armed { Signer.Ephemeral { ec { } } }.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            hsm.keysCreated.get() shouldBe 1 // the orphan on the server is the remote provider's business
            hsm.ops() shouldBe listOf("generate")
        }
    }

    for ((name, fault) in faults) {
        "X3 remote key generation failing with $name falls through to a software signer" {
            RemoteHsm().use { hsm ->
                hsm.inject("generate", fault)
                hsm.armed { Signer.Ephemeral { ec { } } }.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
                hsm.keysCreated.get() shouldBe 0
                hsm.ops() shouldBe listOf("generate")
            }
        }
    }

    "X3 remote key generation answering a key on the wrong curve falls through to a signer on the requested curve" {
        RemoteHsm().use { hsm ->
            hsm.inject("generate", Fault.Mismatch)
            val signer = hsm.armed { Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } } }
            signer.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            signer.publicKey.shouldBeInstanceOf<at.asitplus.signum.indispensable.sign.EcdsaPublicKey>()
                .curve shouldBeSameInstanceAs ECCurve.SECP_256_R_1
            hsm.ops() shouldBe listOf("generate")
        }
    }

    // ------------------------------------------------------------------------------------------ X2
    "X2 an HSM import failing with HTTP 503 falls through to a software signer" {
        RemoteHsm().use { hsm ->
            hsm.inject("import", Fault.Http(HttpStatusCode.ServiceUnavailable))
            val key = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
            val signer = hsm.armed { EcdsaAlgorithm.withSHA256.signerFor(key) }
            signer.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            signer.publicKey shouldBe key.publicKey
            hsm.log.single().receivedPrivateKey shouldBe true
            hsm.keysImported.get() shouldBe 0
        }
    }

    "X2 an HSM import failing after taking effect falls through to a software signer" {
        RemoteHsm().use { hsm ->
            hsm.inject("import", Fault.FailAfterEffect)
            val key = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
            hsm.armed { EcdsaAlgorithm.withSHA256.signerFor(key) }.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            hsm.log.single().receivedPrivateKey shouldBe true
            hsm.keysImported.get() shouldBe 1
        }
    }

    // ------------------------------------------------------------------------------------------ X5
    "X5 key agreement fails with IllegalStateException when the selected provider returns a signer that cannot agree" {
        val key: KeyAgreementPrivateValue = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
        val peer = EcdsaPrivateKey.WithPublicKey(Canary.scalar + 1, ECCurve.SECP_256_R_1)
        val scenario = Scenario().apply { offerSigningOnlyKey = true }
        val ex = shouldThrow<IllegalStateException> { scenario.armed { key.keyAgreement(peer.publicKey) } }
        Canary.scan(ex, Canary.needles("scalar", Canary.scalar)) shouldBe emptySet()
        scenario.calls.get() shouldBe 1
    }

    // ------------------------------------------------------------------------------------------ X6: ECDH intent
    "X6 ephemeral ECDH carries the intent: a provider without key agreement declines before generating a key" {
        RemoteHsm().use { hsm ->
            hsm.ecdh = false
            val peer = Signer.Ephemeral { ec { } }.publicKey as at.asitplus.signum.indispensable.sign.EcdsaPublicKey
            val value = hsm.armed { KeyAgreementPrivateValue.ECDH.Ephemeral() }
            value.keyAgreement(peer).size shouldBe 32
            hsm.log.size shouldBe 0
            hsm.keysCreated.get() shouldBe 0
        }
    }

    "X6 private-key ECDH carries the intent: a provider without key agreement declines before importing the key" {
        RemoteHsm().use { hsm ->
            hsm.ecdh = false
            val ecKey = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
            val key: KeyAgreementPrivateValue = ecKey
            val peer = EcdsaPrivateKey.WithPublicKey(Canary.scalar + 1, ECCurve.SECP_256_R_1)
            val peerValue: KeyAgreementPrivateValue = peer
            val expected = peerValue.keyAgreement(ecKey.publicKey)
            hsm.armed { key.keyAgreement(peer.publicKey) } shouldBe expected
            hsm.log.size shouldBe 0 // the private key never left
        }
    }

    "X6 a provider with key agreement serves the ECDH intent" {
        RemoteHsm().use { hsm ->
            val ecKey = EcdsaPrivateKey.WithPublicKey(Canary.scalar, ECCurve.SECP_256_R_1)
            val key: KeyAgreementPrivateValue = ecKey
            val peer = EcdsaPrivateKey.WithPublicKey(Canary.scalar + 1, ECCurve.SECP_256_R_1)
            val peerValue: KeyAgreementPrivateValue = peer
            val expected = peerValue.keyAgreement(ecKey.publicKey)
            hsm.armed { key.keyAgreement(peer.publicKey) } shouldBe expected
            hsm.ops() shouldBe listOf("import", "ecdh")
        }
    }

    "S4 digest data never appears in the exception when a digest provider fails" {
        val data = Canary.token.encodeToByteArray()
        val scenario = Scenario().apply { onCall = { throw IllegalStateException("backend down") } }
        val ex = scenario.armed { thrown { UnknownTestDigest.digest(sequenceOf(data)) } }.shouldNotBeNull()
        Canary.scan(ex, Canary.needles("data", data) + ("data/text" to Canary.token)) shouldBe emptySet()
    }

    "S4 MAC key and message never appear in the exception when a MAC provider fails" {
        val key = "CANARY-MAC-KEY-5b2d8e".encodeToByteArray()
        val msg = "CANARY-MAC-MSG-91c4a0".encodeToByteArray()
        val scenario = Scenario().apply { onCall = { throw IllegalStateException("backend down") } }
        val ex = scenario.armed { thrown { UnknownTestMac.mac(key, msg) } }.shouldNotBeNull()
        val needles = Canary.needles("key", key) + Canary.needles("msg", msg) +
            mapOf("key/text" to "CANARY-MAC-KEY-5b2d8e", "msg/text" to "CANARY-MAC-MSG-91c4a0")
        Canary.scan(ex, needles) shouldBe emptySet()
        scenario.calls.get() shouldBe 1
    }

    "S4 KDF input key material and salt never appear in the exception when a KDF provider fails" {
        val ikm = "CANARY-KDF-IKM-51ff09"
        val salt = "CANARY-KDF-SALT-c190ac"
        val scenario = Scenario().apply { onCall = { throw IllegalStateException("backend down") } }
        val ex = scenario.armed {
            thrown { UnknownTestKdf.deriveKey(salt.encodeToByteArray(), ikm.encodeToByteArray(), 32.bytes) }
        }.shouldNotBeNull()
        Canary.scan(ex, Canary.needles("ikm", ikm.encodeToByteArray()) + Canary.needles("salt", salt.encodeToByteArray()) +
            mapOf("ikm/text" to ikm, "salt/text" to salt)) shouldBe emptySet()
    }
}
