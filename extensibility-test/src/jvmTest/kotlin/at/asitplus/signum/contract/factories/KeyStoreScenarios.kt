package at.asitplus.signum.contract.factories

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.SelfAttestation
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.remote.RemoteEcdsaSigner
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.remote.RemoteHsm.Fault
import at.asitplus.signum.remote.RemoteJksOperationsProvider
import at.asitplus.signum.remote.RemoteKeysProvider
import at.asitplus.signum.remote.bytes
import at.asitplus.signum.supreme.installSupreme
import at.asitplus.signum.supreme.os.JKSProvider
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.SigningProvider
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.matchers.types.shouldBeSameInstanceAs
import io.kotest.matchers.types.shouldNotBeInstanceOf
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey

private fun RemoteHsm.registerJksOperations() =
    ServiceLoader.register<JavaKeyStoreOperationsProvider>(RemoteJksOperationsProvider { this })

private fun emptyStore(): KeyStore = KeyStore.getInstance("pkcs12").apply { load(null) }

private val PASSWORD = "factories".toCharArray()

private fun fileStore(path: Path) = JKSProvider {
    file {
        this.file = path
        password = PASSWORD
    }
}

/** Observes the requests an operations provider gets, delegating to [inner]. */
private class Observing(private val inner: JavaKeyStoreOperationsProvider) : JavaKeyStoreOperationsProvider {
    val creations = mutableListOf<JKSSigningKeyConfiguration>()
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        creations += config
        return inner.createKeyPair(config)
    }
    override suspend fun getJKSSigner(
        jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
    ): JKSSigner? = inner.getJKSSigner(jcaPrivateKey, alias, config, attestation)
}

/** Records key creation requests and declines everything. */
private class RecordingJksDecliner : JavaKeyStoreOperationsProvider {
    val creations = mutableListOf<JKSSigningKeyConfiguration>()
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        creations += config
        return null
    }
    override suspend fun getJKSSigner(
        jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
    ): JKSSigner? = null
}

internal object KeyStoreScenarios {

    // ------------------------------------------------------------ JKS backed by a remote HSM

    /**
     * The key is created on the HSM and exported into a file-backed store. The signer's public key is the HSM's key and
     * the stored certificate's key, and a fresh store on the same file resolves the signer again.
     */
    @JvmStatic fun hsmBackedKeyIsCreatedStoredAndLoaded() = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.rollbackOnDecline = false // keep the remote copy, to compare it with what JKS stored
            hsm.registerJksOperations()
            withTempDir { dir ->
                val path = dir.resolve("store.p12")
                val created = fileStore(path).createSigningKey("remote") { ec { } }
                created.alias shouldBe "remote"
                hsm.ops() shouldBe listOf("generate", "export", "supports")
                aliasesInFile(path, PASSWORD) shouldBe setOf("remote")

                val handle = hsm.liveKeys().single()
                val remoteSpki = hsm.call("export", "handle" to handle).bytes("spki")
                created.publicKey.toJcaPublicKey().encoded.toList() shouldBe remoteSpki.toList()
                created.attestation.certificate.publicKey shouldBe created.publicKey

                val loaded = fileStore(path).getSignerForKey("remote")
                hsm.ops().last() shouldBe "supports"
                loaded.shouldBeInstanceOf<JKSSigner>()
                loaded.publicKey shouldBe created.publicKey
                loaded.attestation.certificate.publicKey shouldBe loaded.publicKey
                signsVerifiably(loaded)
                signsVerifiably(created)
            }
        }
    }

    /**
     * The newer HSM's `createKeyPair` declines ([how]: `null`) or fails (`failure`); the older HSM's provider
     * creates the key, and the alias is published.
     */
    @JvmStatic fun declinedKeyCreationFallsThrough(how: String) = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            secondary.registerJksOperations()
            primary.registerJksOperations()
            when (how) {
                "null" -> primary.offered = primary.offered - "jks"
                "failure" -> primary.inject("generate", Fault.Http(HttpStatusCode.ServiceUnavailable))
                else -> error("unknown mode $how")
            }
            val ks = emptyStore()
            val store = JKSProvider { withBackingObject { store = ks } }
            val signer = store.createSigningKey("fallthrough") { ec { } }
            secondary.keysCreated.get() shouldBe 1
            primary.liveKeys().shouldBeEmpty()
            if (how == "null") primary.ops().shouldBeEmpty()
            ks.containsAlias("fallthrough") shouldBe true
            signsVerifiably(signer)
        }
    }

    /** The newer HSM's `getJKSSigner` fails; the next operations provider resolves the signer and the alias is published. */
    @JvmStatic fun failedSignerResolutionFallsThrough() = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            secondary.registerJksOperations()
            primary.registerJksOperations()
            primary.inject("supports", Fault.Http(HttpStatusCode.InternalServerError))
            val ks = emptyStore()
            val store = JKSProvider { withBackingObject { store = ks } }
            val signer = store.createSigningKey("resolved") { ec { } }
            primary.keysCreated.get() shouldBe 1
            secondary.ops() shouldContain "supports"
            ks.containsAlias("resolved") shouldBe true
            signsVerifiably(signer)
        }
    }

    /** While key creation ([stage] `generate`) or signer resolution (`supports`) is in progress, the alias does not exist. */
    @JvmStatic fun aliasIsAbsentUntilCreationCompletes(stage: String) = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.registerJksOperations()
            val gate = Fault.Gate()
            hsm.inject(stage, gate)
            val ks = emptyStore()
            val store = JKSProvider { withBackingObject { store = ks } }
            try {
                val creation = async { store.createSigningKey("pending") { ec { } } }
                withTimeout(STEP_TIMEOUT) { gate.reached.await() }
                ks.containsAlias("pending") shouldBe false
                shouldThrow<NoSuchElementException> { store.getSignerForKey("pending") }
                gate.gate.complete(Unit)
                val signer = withTimeout(STEP_TIMEOUT) { creation.await() }
                ks.containsAlias("pending") shouldBe true
                signer.alias shouldBe "pending"
                signsVerifiably(signer)
            } finally {
                gate.gate.complete(Unit)
            }
        }
    }

    /**
     * Without Supreme's operations provider, the HSM provider is the only one. If its key creation ([stage]
     * `createKeyPair`) or its signer resolution (`getJKSSigner`) fails, creation fails and no alias is published.
     * A retry without the fault succeeds, so no reservation was left behind.
     */
    @JvmStatic fun noAliasWhenNoProviderCompletes(stage: String) = scenario {
        withHsms("only") { (hsm) ->
            Signum.installIndispensable()
            hsm.registerJksOperations()
            val fault = Fault.Http(HttpStatusCode.ServiceUnavailable)
            when (stage) {
                "createKeyPair" -> hsm.inject("generate", fault)
                "getJKSSigner" -> hsm.inject("supports", fault)
                else -> error("unknown stage $stage")
            }
            withTempDir { dir ->
                val file = dir.resolve("store.p12")
                val store = fileStore(file)
                shouldThrow<UnsupportedCryptoException> { store.createSigningKey("never") }
                aliasesInFile(file, PASSWORD) shouldNotContain "never"
                shouldThrow<NoSuchElementException> { store.getSignerForKey("never") }
                hsm.liveKeys().shouldBeEmpty()

                // control: the same request succeeds once the HSM answers
                val signer = store.createSigningKey("never")
                signer.alias shouldBe "never"
                aliasesInFile(file, PASSWORD) shouldBe setOf("never")
            }
        }
    }

    // ------------------------------------------------------------ atomicity in key stores

    /**
     * The HSM provider creates a remote key, then fails to export it. With [rollback] it deletes the remote key, otherwise
     * the key stays: the store does no rollback. The next operations provider receives the same configuration.
     */
    @JvmStatic fun jksDeclineAfterRemoteKeyCreation(rollback: String) = scenario {
        withHsms("primary") { (hsm) ->
            Signum.installSupreme()
            hsm.rollbackOnDecline = rollback.toBooleanStrict()
            hsm.inject("export", Fault.Http(HttpStatusCode.InternalServerError))
            val next = RecordingJksDecliner()
            val remote = Observing(RemoteJksOperationsProvider { hsm })
            ServiceLoader.register<JavaKeyStoreOperationsProvider>(next)
            ServiceLoader.register<JavaKeyStoreOperationsProvider>(remote)

            val ks = emptyStore()
            val signer = JKSProvider { withBackingObject { store = ks } }.createSigningKey("atomic") { ec { } }
            signsVerifiably(signer) // created by Supreme's provider
            ks.containsAlias("atomic") shouldBe true
            next.creations.single() shouldBeSameInstanceAs remote.creations.single()
            hsm.keysCreated.get() shouldBe 1
            if (rollback.toBooleanStrict()) {
                hsm.liveKeys().shouldBeEmpty()
            } else {
                hsm.liveKeys() shouldHaveSize 1
                hsm.ops() shouldNotContain "delete"
            }
        }
    }

    // ------------------------------------------------------------ concrete store selection

    /**
     * Two file-backed stores, used only through `SigningProvider`: each owns its aliases, and key creation goes through
     * the store's own operations providers, not through the in-memory keys providers.
     */
    @JvmStatic fun concreteStoreOwnsItsAliases() = scenario {
        withHsms("jks", "in-memory") { (hsm, inMemory) ->
            Signum.installSupreme()
            // JKS signs the self-signed certificate of a new key through the global in-memory keys providers
            // (`createSignerForKey`), so an import-capable remote provider would be handed the fresh private key.
            // Whether it should is still open; offering only `generate` keeps this test about store selection.
            inMemory.offered = setOf("generate")
            ServiceLoader.register<InMemoryKeysProvider>(RemoteKeysProvider { inMemory })
            hsm.registerJksOperations()
            withTempDir { dir ->
                val fileA = dir.resolve("a.p12")
                val fileB = dir.resolve("b.p12")
                val a: SigningProvider = fileStore(fileA)
                val b: SigningProvider = fileStore(fileB)

                val inA = a.createSigningKey("shared")
                inA.shouldBeInstanceOf<JKSSigner>()
                inA.shouldNotBeInstanceOf<RemoteEcdsaSigner>()
                inA.alias shouldBe "shared"
                hsm.keysCreated.get() shouldBe 1
                inMemory.ops().shouldBeEmpty()
                aliasesInFile(fileA, PASSWORD) shouldBe setOf("shared")
                aliasesInFile(fileB, PASSWORD) shouldNotContain "shared"
                shouldThrow<NoSuchElementException> { b.getSignerForKey("shared") }
                shouldThrow<NoSuchElementException> { a.createSigningKey("shared") }

                val inB = b.createSigningKey("shared")
                inB.shouldBeInstanceOf<JKSSigner>()
                inB.publicKey shouldNotBe inA.publicKey
                hsm.keysCreated.get() shouldBe 2
                a.getSignerForKey("shared").publicKey shouldBe inA.publicKey

                a.deleteSigningKey("shared")
                shouldThrow<NoSuchElementException> { a.getSignerForKey("shared") }
                b.getSignerForKey("shared").publicKey shouldBe inB.publicKey
                signsVerifiably(b.getSignerForKey("shared"))
                inMemory.ops().shouldBeEmpty()
            }
        }
    }

    /** A store consults its operations providers with the registry's rules: newest first, a decline falls through. */
    @JvmStatic fun storeConsultsItsProvidersNewestFirst() = scenario {
        withHsms("secondary", "primary") { (secondary, primary) ->
            Signum.installSupreme()
            secondary.registerJksOperations()
            primary.registerJksOperations()
            val ks = emptyStore()
            val store: SigningProvider = JKSProvider { withBackingObject { store = ks } }

            val first = store.createSigningKey("newest")
            primary.keysCreated.get() shouldBe 1
            secondary.keysCreated.get() shouldBe 0

            primary.offered = primary.offered - "jks"
            val second = store.createSigningKey("older")
            primary.keysCreated.get() shouldBe 1
            secondary.keysCreated.get() shouldBe 1

            ks.aliases().toList().toSet() shouldBe setOf("newest", "older")
            signsVerifiably(first)
            signsVerifiably(second)
        }
    }
}
