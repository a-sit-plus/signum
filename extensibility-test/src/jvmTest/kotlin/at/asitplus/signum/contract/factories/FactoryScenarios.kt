package at.asitplus.signum.contract.factories

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.signum.indispensable.sign.verifierFor
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.remote.RemoteEcdsaSigner
import at.asitplus.signum.remote.RemoteEcdsaVerifier
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.RemoteKeysProvider
import at.asitplus.signum.remote.RemoteVerifierProvider
import at.asitplus.signum.remote.registerAsProviders
import at.asitplus.signum.remote.spki
import at.asitplus.signum.remote.str
import at.asitplus.signum.supreme.installSupreme
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.async
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.util.concurrent.Executors
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The remote request each factory makes before it can answer. */
private fun remoteOpOf(factory: String) = when (factory) {
    "makeEphemeralSigner" -> "generate"
    "createSignerForKey" -> "import"
    "verifierFor" -> "supports"
    else -> error("unknown factory $factory")
}

/** Calls the public entry point that reaches [factory] through the registry. */
private suspend fun callFactory(factory: String, key: EcdsaPrivateKey.WithPublicKey): Any =
    when (factory) {
        "makeEphemeralSigner" -> Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
        "createSignerForKey" -> P256_SHA256.signerFor(key)
        "verifierFor" -> P256_SHA256.verifierFor(key.publicKey)
        else -> error("unknown factory $factory")
    }

/** Asserts that [result] of [factory] came from [hsm]. */
private fun shouldComeFrom(result: Any, factory: String, hsm: RemoteHsm) {
    when (factory) {
        "verifierFor" -> result.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs hsm
        else -> result.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs hsm
    }
}

private fun outageFault(outage: String): Fault = when (outage) {
    "connectionRefused" -> Fault.ConnectionRefused
    "http503" -> Fault.Http(HttpStatusCode.ServiceUnavailable)
    "malformedAnswer" -> Fault.Malformed
    else -> error("unknown outage $outage")
}

/** An in-memory keys provider that creates a key on [hsm] and then declines, undoing the key first or not. */
private class CreateThenDecline(val hsm: RemoteHsm, val undo: Boolean, val throwing: Boolean) : InMemoryKeysProvider {
    val ephemeralRequests = mutableListOf<EphemeralSignerConfiguration>()
    val importRequests = mutableListOf<Triple<SignatureAlgorithm, PrivateKey.WithPublicKey, InMemorySignerConfiguration>>()

    private suspend fun decline(handle: String): Nothing? {
        if (undo) { val _ = hsm.call("delete", "handle" to handle) }
        if (throwing) throw IllegalStateException("${hsm.name}: declined after creating a key")
        return null
    }

    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        ephemeralRequests += config
        return decline(hsm.call("generate", "curve" to "secp256r1").str("handle"))
    }

    @OptIn(SecretExposure::class)
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        importRequests += Triple(algorithm, privateKey, config)
        val key = privateKey as EcdsaPrivateKey.WithPublicKey
        return decline(hsm.call("import", "curve" to "secp256r1",
            "pkcs8" to key.toJcaPrivateKey().encoded, "spki" to key.publicKey.spki()).str("handle"))
    }
}

/** Records what it is asked and declines, so the request moves on to the built-ins. */
private class RecordingDecliner : InMemoryKeysProvider {
    val ephemeralRequests = mutableListOf<EphemeralSignerConfiguration>()
    val importRequests = mutableListOf<Triple<SignatureAlgorithm, PrivateKey.WithPublicKey, InMemorySignerConfiguration>>()
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? {
        ephemeralRequests += config
        return null
    }
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        importRequests += Triple(algorithm, privateKey, config)
        return null
    }
}

internal object FactoryScenarios {

    private val data = "contract test payload".encodeToByteArray()
    private val otherData = "something else".encodeToByteArray()

    // ------------------------------------------------------------ suspending factories

    /**
     * Holds [factory]'s remote request at a gate and shows that the single calling thread keeps running other
     * coroutines meanwhile; after release, the remote result is selected.
     */
    @JvmStatic fun factoryAwaitsRemoteWorkWithoutBlocking(factory: String) = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            val key = jcaP256Key()
            hsm.registerAsProviders()
            val gate = Fault.Gate()
            hsm.inject(remoteOpOf(factory), gate)

            val executor = Executors.newSingleThreadExecutor()
            val single = executor.asCoroutineDispatcher()
            try {
                val callingThread = withContext(single) { Thread.currentThread() }
                val call = async(single) { callFactory(factory, key) }
                withTimeout(STEP_TIMEOUT) { gate.reached.await() }

                // the factory is suspended on its remote request: the same thread must still run another coroutine
                val probe = withTimeoutOrNull(2.seconds) { withContext(single) { Thread.currentThread() } }
                probe.shouldNotBeNull() shouldBeSameInstanceAs callingThread
                call.isCompleted shouldBe false

                gate.gate.complete(Unit)
                val result = withTimeout(STEP_TIMEOUT) { call.await() }
                shouldComeFrom(result, factory, hsm)
                hsm.ops() shouldBe listOf(remoteOpOf(factory))
            } finally {
                gate.gate.complete(Unit)
                executor.shutdownNow()
            }
        }
    }

    /** A remote factory that answers slowly is still the one selected over an older, fast remote one. */
    @JvmStatic fun slowRemoteFactoryIsStillSelected(factory: String) = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            val key = jcaP256Key()
            secondary.registerAsProviders()
            primary.registerAsProviders()
            primary.inject(remoteOpOf(factory), Fault.Delay(400.milliseconds))

            val result = callFactory(factory, key)
            shouldComeFrom(result, factory, primary)
            secondary.ops().shouldBeEmpty()
            if (result is Signer) signsVerifiably(result)
        }
    }

    // ------------------------------------------------------------ verification outcome

    /** The selected remote verifier accepts a valid signature, and the decision is made remotely. */
    @JvmStatic fun remoteVerifierAcceptsValidSignature() = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.registerAsProviders()
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            signer.shouldBeInstanceOf<RemoteEcdsaSigner>()
            val signature = signer.sign(data).signature
            val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
            verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs hsm
            verifier.verify(data, signature) shouldBe SignatureVerifier.Success
            hsm.ops() shouldBe listOf("generate", "sign", "supports", "verify")
        }
    }

    /** The selected remote verifier reports tampered data and a signature by another key as exactly `InvalidSignature`. */
    @JvmStatic fun remoteVerifierRejectsWithInvalidSignature() = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.registerAsProviders()
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            val signature = signer.sign(data).signature
            val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
            verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs hsm

            // the Indispensable type, so that providers without Supreme can report it
            val tampered = shouldThrow<InvalidSignature> { verifier.verify(otherData, signature) }
            tampered::class shouldBe InvalidSignature::class

            val foreignSignature = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }.sign(data).signature
            val foreign = shouldThrow<InvalidSignature> { verifier.verify(data, foreignSignature) }
            foreign::class shouldBe InvalidSignature::class

            // both decisions were made remotely
            hsm.ops().count { it == "verify" } shouldBe 2
        }
    }

    /** Control: the built-in verifier reports a mismatching remote signature the same way. */
    @JvmStatic fun builtInVerifierRejectsWithInvalidSignature() = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.offered = setOf("generate")
            hsm.registerAsProviders()
            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            signer.shouldBeInstanceOf<RemoteEcdsaSigner>()
            val signature = signer.sign(data).signature
            val verifier = signer.signatureAlgorithm.verifierFor(signer.publicKey)
            verifier.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
            val failure = shouldThrow<InvalidSignature> { verifier.verify(otherData, signature) }
            failure::class shouldBe InvalidSignature::class
        }
    }

    /** A remote signature verifies with the built-in verifier, and a built-in signature with the remote verifier. */
    @JvmStatic fun remoteAndBuiltInInteroperate() = scenario {
        withHsms("keys", "verifier") { (keysHsm, verifyingHsm) ->
            Signum.installSupreme()
            // remote keys only; the remote verifier is registered separately below
            keysHsm.offered = setOf("generate", "import")
            keysHsm.registerAsProviders()
            val remote = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            remote.shouldBeInstanceOf<RemoteEcdsaSigner>()
            val remoteSignature = remote.sign(data).signature
            val builtInVerifier = remote.signatureAlgorithm.verifierFor(remote.publicKey)
            builtInVerifier.shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
            builtInVerifier.verify(data, remoteSignature) shouldBe SignatureVerifier.Success

            ServiceLoader.register<SignatureVerifierProvider>(RemoteVerifierProvider { verifyingHsm })
            keysHsm.offered = emptySet() // built-in signer from here on
            val builtIn = P256_SHA256.signerFor(jcaP256Key())
            builtIn.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
            val builtInSignature = builtIn.sign(data).signature
            val remoteVerifier = builtIn.signatureAlgorithm.verifierFor(builtIn.publicKey)
            remoteVerifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs verifyingHsm
            remoteVerifier.verify(data, builtInSignature) shouldBe SignatureVerifier.Success
            shouldThrow<InvalidSignature> { remoteVerifier.verify(otherData, builtInSignature) }
        }
    }

    // ------------------------------------------------------------ outages

    /**
     * An [outage] of [factory]'s remote request lets Supreme's built-in provider serve. The result works, and the HSM
     * keeps no key.
     */
    @JvmStatic fun outageFallsBackToBuiltIn(factory: String, outage: String) = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            val key = jcaP256Key()
            // for the verifier: built-in signer, remote verifier
            if (factory == "verifierFor") hsm.offered = setOf("supports")
            hsm.registerAsProviders()
            hsm.inject(remoteOpOf(factory), outageFault(outage))

            when (factory) {
                "verifierFor" -> {
                    val signer = P256_SHA256.signerFor(key)
                    signer.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
                    val signature = signer.sign(data).signature
                    val verifier = callFactory(factory, key)
                    verifier.shouldBeInstanceOf<SignatureVerifier>().shouldNotBeInstanceOf<RemoteEcdsaVerifier>()
                    verifier.verify(data, signature) shouldBe SignatureVerifier.Success
                    shouldThrow<InvalidSignature> { verifier.verify(otherData, signature) }
                }
                else -> {
                    val signer = callFactory(factory, key).shouldBeInstanceOf<Signer>()
                    signer.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
                    if (factory == "createSignerForKey") signer.publicKey shouldBe key.publicKey
                    signsVerifiably(signer)
                }
            }
            hsm.ops() shouldBe listOf(remoteOpOf(factory))
            hsm.liveKeys().shouldBeEmpty()
        }
    }

    /** Outages of the newer HSM in all three factories let the older HSM serve them. */
    @JvmStatic fun newerHsmOutageFailsOverToOlder() = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            secondary.registerAsProviders()
            primary.registerAsProviders() // newer: tried first
            primary.inject("generate", Fault.ConnectionRefused)
            primary.inject("import", Fault.Http(HttpStatusCode.ServiceUnavailable))
            primary.inject("supports", Fault.Http(HttpStatusCode.BadGateway))

            val ephemeral = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            ephemeral.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs secondary
            signsVerifiably(ephemeral)
            val imported = P256_SHA256.signerFor(jcaP256Key())
            imported.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs secondary
            signsVerifiably(imported)
            val signature = ephemeral.sign(data).signature
            val verifier = ephemeral.signatureAlgorithm.verifierFor(ephemeral.publicKey)
            verifier.shouldBeInstanceOf<RemoteEcdsaVerifier>().hsm shouldBeSameInstanceAs secondary
            verifier.verify(data, signature) shouldBe SignatureVerifier.Success

            primary.ops() shouldBe listOf("generate", "import", "supports")
            primary.liveKeys().shouldBeEmpty()
        }
    }

    /**
     * Without Supreme, the remote provider is the only key provider. Its outage in [factory] is kept as a suppressed
     * failure on the `UnsupportedCryptoException` the caller catches.
     */
    @JvmStatic fun outageIsCollectedWhenLookupIsExhausted(factory: String) = scenario {
        withHsms("only") { (hsm) ->
            Signum.installIndispensable()
            val key = jcaP256Key()
            ServiceLoader.register<InMemoryKeysProvider>(RemoteKeysProvider { hsm })
            hsm.inject(remoteOpOf(factory), Fault.ConnectionRefused)

            val failure = shouldThrow<UnsupportedCryptoException> { callFactory(factory, key) }
            failure.suppressed.toList() shouldHaveSize 1
            generateSequence(failure.suppressed.single()) { it.cause }.any { it is IOException } shouldBe true
            hsm.ops() shouldBe listOf(remoteOpOf(factory))
        }
    }

    // ------------------------------------------------------------ atomicity

    /**
     * A provider creates a key on the HSM and then declines ([declineBy]: `null` or `exception`), with or without
     * undoing it ([undo]). The registry does not roll anything back, and the next provider gets the same request.
     */
    @JvmStatic fun declineAfterRemoteKeyCreation(factory: String, declineBy: String, undo: String) = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            val key = jcaP256Key()
            val next = RecordingDecliner()
            val decliner = CreateThenDecline(hsm, undo = undo.toBooleanStrict(), throwing = declineBy == "exception")
            ServiceLoader.register<InMemoryKeysProvider>(next)
            ServiceLoader.register<InMemoryKeysProvider>(decliner)

            val signer = callFactory(factory, key).shouldBeInstanceOf<Signer>()
            signsVerifiably(signer) // served by Supreme, after both declined

            when (factory) {
                "makeEphemeralSigner" -> {
                    next.ephemeralRequests.single() shouldBeSameInstanceAs decliner.ephemeralRequests.single()
                }
                "createSignerForKey" -> {
                    val (seenAlg, seenKey, seenConfig) = next.importRequests.single()
                    val (declAlg, declKey, declConfig) = decliner.importRequests.single()
                    seenAlg shouldBeSameInstanceAs declAlg
                    seenKey shouldBeSameInstanceAs declKey
                    seenConfig shouldBeSameInstanceAs declConfig
                    seenKey shouldBeSameInstanceAs key
                }
            }

            if (undo.toBooleanStrict()) {
                hsm.liveKeys().shouldBeEmpty()
            } else {
                // nobody undid the key: the registry does no rollback between attempts
                hsm.liveKeys() shouldHaveSize 1
                hsm.ops() shouldNotContain "delete"
            }
        }
    }

    /**
     * The harness's remote keys provider receives a key on the wrong curve and fails; with [rollback] it deletes the
     * key first. The older remote provider then serves the same request.
     */
    @JvmStatic fun mismatchedRemoteKeyIsLeftOnlyWithoutRollback(rollback: String) = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            secondary.registerAsProviders()
            primary.registerAsProviders()
            primary.rollbackOnDecline = rollback.toBooleanStrict()
            primary.inject("generate", Fault.Mismatch)

            val signer = Signer.Ephemeral { ec { curve = ECCurve.SECP_256_R_1 } }
            signer.shouldBeInstanceOf<RemoteEcdsaSigner>().hsm shouldBeSameInstanceAs secondary
            signsVerifiably(signer)
            primary.keysCreated.get() shouldBe 1
            if (rollback.toBooleanStrict()) {
                primary.liveKeys().shouldBeEmpty()
            } else {
                primary.liveKeys() shouldHaveSize 1
                primary.ops() shouldNotContain "delete"
            }
        }
    }
}
