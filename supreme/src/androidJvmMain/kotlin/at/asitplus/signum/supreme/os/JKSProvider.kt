package at.asitplus.signum.supreme.os

import at.asitplus.awesn1.crypto.pki.X500AttributeTypeAndValue
import at.asitplus.awesn1.nextPositiveBigInteger
import at.asitplus.signum.ProviderOperationFailed
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.*
import at.asitplus.signum.indispensable.*
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.pki.*
import at.asitplus.signum.indispensable.sign.*
import at.asitplus.signum.internals.ImplementationError
import at.asitplus.signum.supreme.sign.SupremeEphemeralJvmSigner
import at.asitplus.signum.supreme.sign.getKPGInstance
import com.ionspin.kotlin.bignum.integer.base63.toJavaBigInteger
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.kotlincrypto.random.CryptoRand
import java.nio.channels.Channels
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Provider
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import java.util.concurrent.ConcurrentHashMap
import kotlin.io.path.extension
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.use

/** Key configuration of the [JKSProvider], on top of the common [PlatformSigningKeyConfigurationBase] options. */
class JKSSigningKeyConfiguration: PlatformSigningKeyConfigurationBase<JKSSignerConfiguration>() {
    /** The registered JCA provider to use. */
    var provider: JCAProviderRef = JCAProviderRef.None
    /** The password with which to protect the private key. */
    var privateKeyPassword: CharArray? = null
    /** The lifetime of the private key's certificate. */
    var certificateValidityPeriod: Duration = (365*100).days

    override fun validate() {
        super.validate()
        val old = signer.v
        signer { this.privateKeyPassword = this@JKSSigningKeyConfiguration.privateKeyPassword; if (old != null) old() }
    }
}

/** Signer configuration of the [JKSProvider]. */
class JKSSignerConfiguration: PlatformSignerConfigurationBase() {
    /** The registered JCA provider to use. */
    var provider: JCAProviderRef = JCAProviderRef.None
    /** The password protecting the stored private key. */
    var privateKeyPassword: CharArray? = null
}

// @Service
/**
 * Extension point of the [JKSProvider]: decides how key pairs are generated and which [JKSSigner] wraps a stored key.
 * Implementations are discovered through the [ServiceLoader] and tried in order (the most recently registered first).
 *
 * Selection follows the Signum provider contract:
 * * return `null` (or throw [UnsupportedCryptoException]) to decline, so that the next provider is tried. Decline
 *   *before* any side effect, such as generating a key in a remote backend;
 * * throw [ProviderOperationFailed] (or let any other exception escape) to fail terminally: no further provider is
 *   consulted, and the [JKSProvider] publishes nothing. Signum converts other exceptions into a safe
 *   [ProviderOperationFailed]. A late decline after a side effect cannot be detected by Signum, so a provider that
 *   has already generated a key must fail instead of declining (and clean up after itself).
 *
 * Both hooks may suspend; they are never called while the key store is locked.
 *
 * A Java key store holds a local [KeyPair], so [createKeyPair] must return a key whose private part the JCA can
 * store. A non-exportable key (such as one generated in a remote HSM that must keep custody of it) does not fit
 * this hook: expose it as a [Signer] through your own [SigningProviderI] instead.
 */
interface JavaKeyStoreOperationsProvider {
    /**
     * Generates a key pair for [config], returning it together with the signature algorithm that its self-signed
     * certificate is signed with. Return `null` to decline.
     *
     * The certificate is signed through the JCA (with [JKSSigningKeyConfiguration.provider]), so the returned
     * algorithm needs a JCA mapping (see `JcaMappingProvider`).
     */
    suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>?

    /**
     * Construct a [JKSSigner] for the given values. Return `null` to decline.
     * Implementers likely only need to determine the [SignatureAlgorithm] to expose, and have their subclass
     * implement the relevant [Signer] marker interface (if applicable).
     *
     * When creating a key, this is called before the key is published to the key store; a failure leaves the alias
     * absent.
     *
     * Independently of this provider, they also need to integrate with X.509 classes to ensure certificate/public key
     * parsing for their algorithm works, as the public key is retrieved from the key's key store certificate.
     */
    suspend fun getJKSSigner(jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation) : JKSSigner?
}

/**
 * Built-in [JavaKeyStoreOperationsProvider]: handles EC keys on built-in curves and RSA keys.
 *
 * Signers for stored keys use the configured digest (and padding for RSA); if none is configured, they default to
 * SHA-256 (and RSA-PSS).
 */
object SupremeJKSOperationsProvider : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? =
        when (val algSpec = DSL.options(config.ec, config.rsa)) {
            is SigningKeyConfiguration.ECConfiguration -> if (!algSpec.curve.isBuiltIn) null else Pair(
                EcdsaAlgorithm(when {
                    algSpec.digests.contains(algSpec.curve.nativeDigest) -> algSpec.curve.nativeDigest
                    algSpec.digests.contains(Digest.SHA256) -> Digest.SHA256
                    algSpec.digests.contains(Digest.SHA384) -> Digest.SHA384
                    algSpec.digests.contains(Digest.SHA512) -> Digest.SHA512
                    else -> algSpec.digests.first()
                }),
                getKPGInstance("EC", config.provider).run {
                    val curveName = checkNotNull(IndispensableJcaExtensionProvider.jcaNameForCurve(algSpec.curve))
                    initialize(ECGenParameterSpec(curveName))
                    generateKeyPair()
                })
            is SigningKeyConfiguration.RSAConfiguration -> {
                val keySizeBytes = algSpec.bits/8
                if (keySizeBytes < 64) {
                    throw UnsupportedCryptoException("The JCA has a hard lower key length limit of 64 bytes. (512 bits)")
                }
                return Pair(
                    sequenceOf(
                        Pair(RsaAlgorithm.Padding.PSS, Digest.SHA512),
                        Pair(RsaAlgorithm.Padding.PSS, Digest.SHA384),
                        Pair(RsaAlgorithm.Padding.PSS, Digest.SHA256),
                        Pair(RsaAlgorithm.Padding.PKCS1, Digest.SHA512),
                        Pair(RsaAlgorithm.Padding.PKCS1, Digest.SHA384),
                        Pair(RsaAlgorithm.Padding.PKCS1, Digest.SHA256),
                        Pair(RsaAlgorithm.Padding.PSS, Digest.SHA1),
                        Pair(RsaAlgorithm.Padding.PKCS1, Digest.SHA1),
                        Pair(RsaAlgorithm.Padding.PSS, algSpec.digests.first()),
                        Pair(RsaAlgorithm.Padding.PKCS1, algSpec.digests.first()),
                    ).firstNotNullOfOrNull { (padding, digest) ->
                        RsaAlgorithm(padding, digest).takeIf {
                            algSpec.digests.contains(digest) &&
                                    algSpec.paddings.contains(padding) &&
                                    (it.minimumKeySize <= keySizeBytes)
                        }
                    } ?: throw UnsupportedCryptoException("No selected padding/digest combination works with $keySizeBytes byte keys!"),
                    getKPGInstance("RSA", config.provider).run {
                        initialize(RSAKeyGenParameterSpec(algSpec.bits, algSpec.publicExponent.toJavaBigInteger()))
                        generateKeyPair()
                    })
            }
            else -> null
        }

    override suspend fun getJKSSigner(jcaPrivateKey: PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation): JKSSigner? =
        when (val publicKey = attestation.certificate.publicKey) {
            is EcdsaPublicKey -> if (publicKey.curve.isBuiltIn && jcaPrivateKey is ECPrivateKey) {
                JKSSigner.EC(jcaPrivateKey, config.provider, publicKey,
                    EcdsaAlgorithm(
                        digest = if (config.ec.v.digestSpecified) config.ec.v.digest else Digest.SHA256,
                        requiredCurve = publicKey.curve),
                    alias, attestation)
            } else null
            is RsaPublicKey -> {
                val padding = if (config.rsa.v.paddingSpecified) config.rsa.v.padding else RsaAlgorithm.Padding.PSS
                val digest= if (config.rsa.v.digestSpecified) config.rsa.v.digest else Digest.SHA256
                JKSSigner.RSA(
                    jcaPrivateKey as RSAPrivateKey, config.provider, publicKey,
                    RsaAlgorithm(padding, digest), alias, attestation
                )
            }
            else -> null
        }
}

/**
 * A [Signer] for a key stored in a [JKSProvider]. Its [attestation] is a [SelfAttestation] wrapping the key's certificate.
 */
interface JKSSigner: Signer, Signer.WithAlias, Signer.Attestable<SelfAttestation> {
    /** [JKSSigner] for ECDSA keys. */
    class EC internal constructor (privateKey: PrivateKey, provider: JCAProviderRef,
                                   publicKey: EcdsaPublicKey, signatureAlgorithm: EcdsaAlgorithm,
                                   override val alias: String, override val attestation: SelfAttestation)
        : SupremeEphemeralJvmSigner.EC(privateKey, provider, publicKey, signatureAlgorithm), JKSSigner

    /** [JKSSigner] for RSA keys. */
    class RSA internal constructor (privateKey: PrivateKey, provider: JCAProviderRef,
                                    publicKey: RsaPublicKey, signatureAlgorithm: RsaAlgorithm,
                                    override val alias: String, override val attestation: SelfAttestation)
        : SupremeEphemeralJvmSigner.RSA(privateKey, provider, publicKey, signatureAlgorithm), JKSSigner

    override val attestation: SelfAttestation
}

private fun keystoreGetInstance(type: String, provider: JCAProviderRef) = when (provider) {
    is JCAProviderRef.ByName -> KeyStore.getInstance(type, provider.provider)
    is JCAProviderRefO -> KeyStore.getInstance(type, provider.provider)
    is JCAProviderRef.None -> KeyStore.getInstance(type)
    else -> throw ImplementationError("invalid JCAProvider ref")
}

/** Read handle, [requested][JKSAccessor.forReading] whenever the provider needs to perform a read operation.
 * This handle should serve as a shared lock on the underlying data to avoid data races. */
interface ReadAccessorBase: AutoCloseable {
    /** An ephemeral JCA [KeyStore] object which the provider may read from within the lifetime of the [ReadAccessorBase]. */
    val ks: KeyStore
}

/** Write handle, [requested][JKSAccessor.forWriting] whenever the provider needs to perform a write operation.
 * This handle should serve as an exclusive lock on the underlying data to avoid data races. */
abstract class WriteAccessorBase: AutoCloseable {
    /** An ephemeral JCA [KeyStore] object which the provider may read from and write to within the lifetime of the [WriteAccessorBase]. */
    abstract val ks: KeyStore
    /** If the provider has made changes to the keystore data, this is set to `true` before calling `.close()`. */
    protected var dirty = false; private set
    /** Marks the keystore data as changed, so that the changes are persisted when this handle is closed. */
    fun markAsDirty() { dirty = true }
}

/**
 * Interface for advanced domain-specific keystore access.
 * Allows for concurrency via [AutoCloseable] locking.
 *
 * @see forReading
 * @see forWriting
 */
interface JKSAccessor {
    /** Obtains an accessor handle for reading from the KeyStore.
     * The handle will be closed when the provider is done reading from the KeyStore. */
    fun forReading(): ReadAccessorBase
    /** Obtains an accessor handle for reading from and writing to the KeyStore.
     * The handle will be closed when the provider is done.
     * Check the [dirty][WriteAccessorBase.dirty] flag to see if changes were made to the data. */
    fun forWriting(): WriteAccessorBase
}

/**
 * Signing provider backed by a Java [KeyStore] (JKS, PKCS#12, ...), available on the JVM and on Android.
 * Create instances using [JKSProvider.invoke] (configured through [JKSProviderConfiguration]) or [JKSProvider.Ephemeral].
 *
 * Created keys are stored together with a self-signed certificate whose subject is `CN=<alias>`.
 *
 * Key creation runs in three steps, so that no lock is held while a [JavaKeyStoreOperationsProvider] suspends:
 * 1. the alias is checked and reserved (within this process),
 * 2. the key pair is generated, its certificate signed and its signer resolved, outside any key store lock,
 * 3. the entry is published under the write lock (the alias is checked again, for other processes sharing a file).
 *
 * A concurrent create for a reserved alias fails at once with [NoSuchElementException], without generating a key.
 * If creation fails or is cancelled, nothing is published and the reservation is released.
 *
 * Hardware backing: Java key stores hold software keys. `hardware { backing = PREFERRED }` (and `DISCOURAGED`) yields a
 * software key; `backing = REQUIRED` fails with [ProviderOperationFailed] before any key is generated.
 */
class JKSProvider internal constructor (private val access: JKSAccessor)
    : SigningProviderI<JKSSigner, JKSSignerConfiguration, JKSSigningKeyConfiguration> {

    /**
     * Creates a key under [alias] as described on [JKSProvider].
     *
     * @throws NoSuchElementException if [alias] exists or is being created concurrently
     * @throws ProviderOperationFailed if hardware backing is `REQUIRED`, or if key generation, certificate signing or
     * signer construction fails after a provider claimed the request
     * @throws UnsupportedCryptoException if no [JavaKeyStoreOperationsProvider] supports the configuration
     */
    override suspend fun createSigningKey(
        alias: String,
        configure: DSLConfigureFn<JKSSigningKeyConfiguration>
    ): JKSSigner {
        val config = DSL.resolve(::JKSSigningKeyConfiguration, configure)
        if (config.hardware.v?.backing == REQUIRED)
            throw ProviderOperationFailed(operation = "JKS key creation", provider = "JKSProvider",
                message = "Hardware-backed storage is required, but a Java KeyStore only holds software keys")

        // 1. reserve the alias
        val reservation = JksAliasReservations.reserve(access.reservationScope, alias)
            ?: throw NoSuchElementException("Key with alias $alias is being created")
        try {
            access.forReading().use { ctx ->
                if (ctx.ks.containsAlias(alias))
                    throw NoSuchElementException("Key with alias $alias already exists")
            }

            // 2. generate, certify and resolve the signer; may suspend, no lock held
            val (certAlg, keyPair) = ServiceLoader.load<JavaKeyStoreOperationsProvider>()
                .getSuspending(config) { createKeyPair(it) }
            val cert = selfSignedCertificate(alias, certAlg, keyPair, config)
            val signer = resolveSigner(alias, DSL.resolve(::JKSSignerConfiguration, config.signer.v), keyPair.private, cert,
                afterKeyGeneration = true)

            // 3. publish
            currentCoroutineContext().ensureActive()
            access.forWriting().use { ctx ->
                if (ctx.ks.containsAlias(alias))
                    throw NoSuchElementException("Key with alias $alias already exists")
                ctx.ks.setKeyEntry(alias, keyPair.private, config.privateKeyPassword, arrayOf(cert.toJcaCertificate()))
                ctx.markAsDirty()
            }
            return signer
        } finally {
            withContext(NonCancellable) { reservation.release() }
        }
    }

    /** Signs the key's certificate through the JCA, the one certificate-signing path of the key store. */
    private fun selfSignedCertificate(alias: String, certAlg: SignatureAlgorithm, keyPair: KeyPair,
                                      config: JKSSigningKeyConfiguration): Certificate {
        // CN=… subject via the awesn1 builder; no dependency on the typed CommonName in indispensable-pkix.
        val cn = Name(listOf(RelativeDistinguishedName(X500AttributeTypeAndValue.CommonName(alias))))
        try {
            val tbsCert = TbsCertificate(
                serialNumber = CryptoRand.Default.nextPositiveBigInteger(20),
                signatureAlgorithm = certAlg,
                issuerName = cn,
                subjectName = cn,
                validFrom = Clock.System.now(),
                validUntil = Clock.System.now() + config.certificateValidityPeriod,
                publicKey = keyPair.public.toPublicKey()
            )
            val signature = certAlg.getJCASignatureInstance(provider = config.provider).run {
                initSign(keyPair.private)
                update(tbsCert.asn1.toDer())
                sign()
            }
            return Certificate(tbsCert, certAlg.parseJCASignature(signature))
        } catch (x: Exception) {
            if (x is ProviderOperationFailed || x is kotlinx.coroutines.CancellationException) throw x
            // a mandatory dependency after key generation: never a decline
            throw ProviderOperationFailed(operation = "JKS certificate signing", provider = "JKSProvider",
                failureType = x::class.simpleName)
        }
    }

    private suspend fun resolveSigner(alias: String, config: JKSSignerConfiguration, privateKey: PrivateKey,
                                      certificate: Certificate, afterKeyGeneration: Boolean): JKSSigner =
        try {
            ServiceLoader.load<JavaKeyStoreOperationsProvider>()
                .getSuspending(alias) { getJKSSigner(privateKey, alias, config, SelfAttestation(certificate)) }
        } catch (x: UnsupportedCryptoException) {
            // when creating, the key already exists: no signer for it is a terminal failure, not a decline
            if (!afterKeyGeneration) throw x
            throw ProviderOperationFailed(operation = "JKS signer construction", provider = "JKSProvider",
                failureType = x::class.simpleName)
        }

    override suspend fun getSignerForKey(
        alias: String,
        configure: DSLConfigureFn<JKSSignerConfiguration>
    ): JKSSigner {
        val config = DSL.resolve(::JKSSignerConfiguration, configure)
        // read under the lock, resolve the signer (which may suspend) after releasing it
        val (privateKey, leaf) = access.forReading().use { ctx ->
            if (!ctx.ks.containsAlias(alias)) throw NoSuchElementException("No key with alias $alias in keystore")
            val privateKey = ctx.ks.getKey(alias, config.privateKeyPassword) as PrivateKey
            Pair(privateKey, ctx.ks.getCertificateChain(alias).map { it.toKmpCertificate() }.leaf)
        }
        return resolveSigner(alias, config, privateKey, leaf, afterKeyGeneration = false)
    }

    override suspend fun deleteSigningKey(alias: String) {
        access.forWriting().use { ctx ->
            if (ctx.ks.containsAlias(alias)) {
                ctx.ks.deleteEntry(alias)
                ctx.markAsDirty()
            }
        }
    }

    companion object {
        /** Creates a provider as specified by [configure]. Without configuration, the provider is [ephemeral][JKSProviderConfiguration.ephemeral]. */
        operator fun invoke(configure: DSLConfigureFn<JKSProviderConfiguration> = null) =
            makePlatformSigningProvider(DSL.resolve(::JKSProviderConfiguration, configure))
        /** Creates a provider backed by a new, empty, in-memory key store of the given [type]. Its keys are lost with the provider. */
        fun Ephemeral(type: String = KeyStore.getDefaultType(), provider: JCAProviderRef) =
            JKSProvider(DummyJKSAccessor(keystoreGetInstance(type, provider).apply { load(null) }))
        /** Like the other `Ephemeral` overloads, selecting the JCA provider by name (`null`: any provider). */
        fun Ephemeral(type: String = KeyStore.getDefaultType(), provider: String? = null) =
            Ephemeral(type, JCAProviderRef.Of(provider))
        /** Like the other `Ephemeral` overloads, selecting the JCA provider by instance (`null`: any provider). */
        fun Ephemeral(type: String = KeyStore.getDefaultType(), provider: Provider?) =
            Ephemeral(type, JCAProviderRef.Of(provider))
    }
}

/** In-process reservations of aliases being created (step 1 of [JKSProvider.createSigningKey]). */
internal object JksAliasReservations {
    private val reserved: MutableSet<Pair<Any, String>> = ConcurrentHashMap.newKeySet()

    class Reservation internal constructor(private val key: Pair<Any, String>) {
        fun release() { reserved.remove(key) }
    }

    /** Reserves [alias] within [scope], or returns `null` if it is already reserved. */
    fun reserve(scope: Any, alias: String): Reservation? =
        Pair(scope, alias).let { key -> if (reserved.add(key)) Reservation(key) else null }
}

/** Identifies the key store behind an accessor, so that reservations are shared by all providers on it. */
internal val JKSAccessor.reservationScope: Any get() = when (this) {
    is JKSFileAccessor -> file.toAbsolutePath().normalize()
    is DummyJKSAccessor -> ks
    is CallbackJKSAccessor -> ks
    else -> this
}

internal class DummyJKSAccessor(override val ks: KeyStore): JKSAccessor, ReadAccessorBase, WriteAccessorBase() {
    override fun forReading() = this
    override fun forWriting() = this
    override fun close() {}
}

internal class CallbackJKSAccessor(override val ks: KeyStore, private val callback: ((KeyStore)->Unit)?): ReadAccessorBase, JKSAccessor {
    inner class WriteAccessor: WriteAccessorBase() {
        override val ks: KeyStore get() = this@CallbackJKSAccessor.ks
        override fun close() { if (dirty) this@CallbackJKSAccessor.callback?.invoke(this@CallbackJKSAccessor.ks) }
    }

    override fun close() {}
    override fun forReading() = this
    override fun forWriting() = WriteAccessor()
}

internal class JKSFileAccessor(opt: JKSProviderConfiguration.KeyStoreFile) : JKSAccessor {
    val type = opt.storeType
    val file = opt.file
    val password = opt.password
    val readOnly = opt.readOnly
    val provider = opt.provider
    init {
        if (opt.createIfMissing && !readOnly) {
            try {
                FileChannel.open(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            } catch (_: java.nio.file.FileAlreadyExistsException) { null }
                ?.use { channel ->
                    channel.lock().use {
                        channel.truncate(0L)
                        keystoreGetInstance(type, provider).apply { load(null) }
                            .store(Channels.newOutputStream(channel), password)
                    }
                }
        }
    }
    inner class ReadAccessor: ReadAccessorBase {
        private val channel: FileChannel
        private val lock: FileLock
        override val ks: KeyStore
        init {
            channel = FileChannel.open(file, StandardOpenOption.READ)
            try {
                lock = channel.lock(0L, Long.MAX_VALUE, true)
                try {
                    ks = keystoreGetInstance(type, provider)
                        .apply { load(Channels.newInputStream(channel), password) }
                } catch (x: Throwable) {
                    lock.close()
                    throw x
                }
            } catch (x: Throwable) {
                channel.close()
                throw x
            }
        }

        override fun close() { try { lock.close(); } finally { channel.close() } }
    }
    override fun forReading() = ReadAccessor()

    inner class WriteAccessor: WriteAccessorBase() {
        private val channel: FileChannel
        private val lock: FileLock
        override val ks: KeyStore
        init {
            channel = FileChannel.open(file, StandardOpenOption.READ, StandardOpenOption.WRITE)
            try {
                lock = channel.lock(0L, Long.MAX_VALUE, false)
                try {
                    ks = keystoreGetInstance(type, provider)
                        .apply { load(Channels.newInputStream(channel), password) }
                } catch (x: Throwable) {
                    lock.close()
                    throw x
                }
            } catch (x: Throwable) {
                channel.close()
                throw x
            }
        }

        override fun close() {
            try {
                if (dirty) {
                    channel.truncate(0L)
                    ks.store(Channels.newOutputStream(channel), password)
                }
            } finally {
                channel.use { channel ->
                    lock.close()
                }
            }
        }
    }
    override fun forWriting() = WriteAccessor()
}

/**
 * Specifies what the keystore should be backed by.
 *
 * Options are:
 * * [ephemeral] (the default)
 * * [file] (backed by a file on disk)
 * * [withBackingObject] (backed by the specified [KeyStore] object)
 * * [customAccessor] (backed by a custom [JKSAccessor] object)
 *
 * @see JKSSignerConfiguration
 */
class JKSProviderConfiguration internal constructor(): PlatformSigningProviderConfigurationBase() {
    /** Base of the options selecting what the keystore is backed by. */
    sealed class KeyStoreConfiguration constructor(): DSL.Data()
    private val _keystore = subclassOf<KeyStoreConfiguration>("KEYSTORE_CONFIG")

    /** Constructs an ephemeral keystore. This is the default. */
    val ephemeral get() = _keystore.defaultOption("EPHEMERAL", ::EphemeralKeyStore)
    class EphemeralKeyStore internal constructor(): KeyStoreConfiguration() {
        /** The KeyStore type to use. */
        var storeType: String = KeyStore.getDefaultType()
        /** The JCA provider to use. Leave as [JCAProviderRef.None] to not care. */
        var provider: JCAProviderRef = JCAProviderRef.None
    }

    /** Constructs a keystore that accesses the provided Java [KeyStore] object. Use `withBackingObject { store = ... }`. */
    val withBackingObject get() = _keystore.option("WITH_BACKING_OBEJCT", ::KeyStoreObject)
    class KeyStoreObject internal constructor(): KeyStoreConfiguration() {
        /** The KeyStore object to use */
        lateinit var store: KeyStore
        /** The function to be called after the keystore has been modified. Can be `null`. */
        var flushCallback: ((KeyStore)->Unit)? = null
        override fun validate() {
            super.validate()
            require(this::store.isInitialized)
        }
    }

    /** Accesses a keystore on disk. Automatically flushes back to disk. Use `file { file = ... }`. */
    val file get() = _keystore.option("FILE_KEYSTORE", ::KeyStoreFile)
    class KeyStoreFile internal constructor(): KeyStoreConfiguration() {
        companion object {
            /** file-based keystore types per
             * [spec](https://docs.oracle.com/en/java/javase/17/docs/specs/security/standard-names.html#keystore-types) */
            private fun typeForFile(file: Path) =
                when (file.extension.lowercase()) {
                    "jks" -> "jks"
                    "p12", "pfx" -> "pkcs12"
                    "jceks" -> "jceks"
                    else -> null
                }
        }
        private var _storeType: String? = null
        /** The KeyStore type to use. By default, auto-detects from the file extension, and falls back to [KeyStore.getDefaultType]. */
        var storeType get() = _storeType ?: typeForFile(file) ?: KeyStore.getDefaultType()
            set(v) { _storeType = v }
        /** The file to use */
        lateinit var file: Path
        /** The password to protect the keystore with */
        var password: CharArray? = null
        /** The JCA provider to use. Leave as [JCAProviderRef.None] to use any. */
        var provider: JCAProviderRef = JCAProviderRef.None
        /**
 * Whether to treat the keystore file as read-only. Defaults to false.
 * Currently, this only prevents [createIfMissing] from creating a missing file; changes made through the provider
 * are still written back to the file.
 */
        var readOnly = false
        /** Whether to create the keystore file if missing. Defaults to true. Will be forced to false if `readOnly = true` is set. */
        var createIfMissing = true

        override fun validate() {
            super.validate()
            require(this::file.isInitialized)
        }
    }

    /** Accesses a keystore via a custom [JKSAccessor]. Use `customAccessor { accessor = ... }`. */
    val customAccessor get() = _keystore.option("CUSTOM_ACCESSOR", ::KeyStoreAccessor)
    class KeyStoreAccessor internal constructor(): KeyStoreConfiguration() {
        /** A custom [JKSAccessor] to use. */
        lateinit var accessor: JKSAccessor

        override fun validate() {
            super.validate()
            require(this::accessor.isInitialized)
        }
    }
}

internal /*actual*/ fun makePlatformSigningProvider(config: JKSProviderConfiguration): JKSProvider =
    when (val opt = DSL.options(config.ephemeral, config.withBackingObject, config.file, config.customAccessor)) {
        is JKSProviderConfiguration.EphemeralKeyStore ->
            JKSProvider.Ephemeral(opt.storeType, opt.provider)
        is JKSProviderConfiguration.KeyStoreObject ->
            JKSProvider(opt.flushCallback?.let { CallbackJKSAccessor(opt.store, it) } ?: DummyJKSAccessor(opt.store))
        is JKSProviderConfiguration.KeyStoreFile ->
            JKSProvider(JKSFileAccessor(opt))
        is JKSProviderConfiguration.KeyStoreAccessor ->
            JKSProvider(opt.accessor)
        null -> error("unreachable")
    }
