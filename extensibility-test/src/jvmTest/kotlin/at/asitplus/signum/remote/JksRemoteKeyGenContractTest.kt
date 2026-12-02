package at.asitplus.signum.remote

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.ktor.client.plugins.ServerResponseException
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asContextElement
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.Executors
import kotlin.time.Duration.Companion.seconds

/*
 * Contract tests for a remote key generator behind the JKS operations hook (moved from SuspendChallengeTest).
 *
 * JKS stores a local `KeyPair`, so such a generator must export the private key: it is only suitable when the key
 * may leave the remote service. Custody-preserving remote keys go through `SigningProviderI` instead.
 * The hook must not block the caller's dispatcher, must honour caller cancellation, and its failures must be terminal
 * (no other backend generates the key, no alias is published).
 */

/** Arms [RemoteKeyGenJksOps] for the current coroutine. */
private val remoteJksArm = ThreadLocal<RemoteHsm?>()

private suspend fun <T> RemoteHsm.armedForJks(block: suspend () -> T): T =
    withContext(remoteJksArm.asContextElement(this)) { block() }

/** Generates a P-256 key in the HSM and exports it, as the local `KeyPair` contract of JKS requires. */
private suspend fun RemoteHsm.generateExportable(): Pair<SignatureAlgorithm, KeyPair> {
    val generated = call("generate", "curve" to "secp256r1")
    val exported = call("export", "handle" to generated.str("handle"))
    val kf = KeyFactory.getInstance("EC")
    return Pair(EcdsaAlgorithm.withSHA256, KeyPair(
        kf.generatePublic(X509EncodedKeySpec(exported.bytes("spki"))),
        kf.generatePrivate(PKCS8EncodedKeySpec(exported.bytes("pkcs8")))))
}

private object RemoteKeyGenJksOps : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? =
        remoteJksArm.get()?.generateExportable()

    override suspend fun getJKSSigner(jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration,
                              attestation: SelfAttestation): JKSSigner? = null
}

private object RemoteJksProviders {
    private val installed by lazy {
        RemoteProviders.install()
        ServiceLoader.register<JavaKeyStoreOperationsProvider>(RemoteKeyGenJksOps)
    }
    fun install() = installed
}

private class ObservedStore {
    val store: KeyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null) }
    val provider = JKSProvider { withBackingObject { store = this@ObservedStore.store } }
    fun has(alias: String) = store.containsAlias(alias)
}

/** Waits (in real time, off the dispatcher under test) for [block] to finish; `false` if it did not within [seconds]. */
private suspend fun finishesWithin(seconds: Int, block: suspend () -> Unit): Boolean =
    withContext(Dispatchers.Default) { withTimeoutOrNull(seconds.seconds) { block(); true } ?: false }

val JksRemoteKeyGenContractTest by matrixSuite {
    RemoteJksProviders.install()

    "KR0 a remote generator that exports its key pair stores it in JKS and signs" {
        RemoteHsm().use { hsm ->
            val jks = ObservedStore()
            val signer = hsm.armedForJks { jks.provider.createSigningKey("kr0") }
            hsm.ops() shouldBe listOf("generate", "export")
            jks.has("kr0") shouldBe true
            val data = byteArrayOf(9)
            signer.signatureAlgorithm.verifierFor(signer.publicKey).verify(data, signer.sign(data).signature) shouldBe
                SignatureVerifier.Success
        }
    }

    "KR1 a suspended remote key generation leaves a single-threaded caller dispatcher free" {
        RemoteHsm().use { hsm ->
            val executor = Executors.newSingleThreadExecutor()
            try {
                val dispatcher = executor.asCoroutineDispatcher()
                val jks = ObservedStore()
                val gate = RemoteHsm.Fault.Gate().also { hsm.inject("generate", it) }
                supervisorScope {
                    val create = launch(dispatcher) { hsm.armedForJks { val _ = jks.provider.createSigningKey("kr1") } }
                    gate.reached.await()
                    val probe = launch(dispatcher) { }
                    val dispatcherFree = finishesWithin(3) { probe.join() }
                    gate.gate.complete(Unit)
                    create.join()
                    dispatcherFree shouldBe true
                }
            } finally {
                executor.shutdownNow()
            }
        }
    }

    "KR2 caller cancellation abandons the remote generation and leaves the alias absent" {
        RemoteHsm().use { hsm ->
            val jks = ObservedStore()
            val gate = RemoteHsm.Fault.Gate().also { hsm.inject("generate", it) }
            supervisorScope {
                val create = launch(Dispatchers.IO) { hsm.armedForJks { val _ = jks.provider.createSigningKey("kr2") } }
                gate.reached.await()
                create.cancel()
                val stopped = finishesWithin(3) { create.join() }
                gate.gate.complete(Unit)
                create.join()
                stopped shouldBe true
                hsm.log.first().awaitOutcome(RemoteHsm.Outcome.ABANDONED) shouldBe RemoteHsm.Outcome.ABANDONED
                jks.has("kr2") shouldBe false
            }
        }
    }

    "KR3 an HTTP failure during remote generation surfaces ServerResponseException; no other backend creates the key" {
        RemoteHsm().use { hsm ->
            val jks = ObservedStore()
            hsm.inject("generate", RemoteHsm.Fault.Http(HttpStatusCode.ServiceUnavailable))
            shouldThrow<ServerResponseException> { hsm.armedForJks { jks.provider.createSigningKey("kr3") } }
            hsm.ops() shouldBe listOf("generate")
            jks.has("kr3") shouldBe false
        }
    }

    "KR4 a failure after the remote key was generated surfaces IOException; no other backend creates the key" {
        RemoteHsm().use { hsm ->
            val jks = ObservedStore()
            hsm.inject("export", RemoteHsm.Fault.ConnectionRefused)
            shouldThrow<IOException> { hsm.armedForJks { jks.provider.createSigningKey("kr4") } }
            hsm.ops() shouldBe listOf("generate", "export")
            jks.has("kr4") shouldBe false
        }
    }
}
