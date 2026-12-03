package at.asitplus.signum.remote

import java.io.IOException
import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.dsl.VerifierConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.Signature
import at.asitplus.signum.indispensable.agree.KeyAgreementPublicValue
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.mac.HMAC
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.parseJCASignature
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.EcdsaVerifier
import at.asitplus.signum.indispensable.sign.ExportableECDSASigner
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureInput
import at.asitplus.signum.indispensable.sign.SignatureResult
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.SignatureVerifierProvider
import at.asitplus.signum.indispensable.toJcaPrivateKey
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.indispensable.toPublicKey
import at.asitplus.signum.supreme.installSupreme
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonPrimitive
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.io.encoding.Base64
import java.security.KeyPair
import at.asitplus.signum.supreme.os.JKSSigner
import at.asitplus.signum.supreme.os.JavaKeyStoreOperationsProvider
import at.asitplus.signum.supreme.os.SupremeJKSOperationsProvider
import at.asitplus.signum.supreme.os.JKSSigningKeyConfiguration
import at.asitplus.signum.supreme.os.JKSSignerConfiguration
import at.asitplus.signum.indispensable.SelfAttestation

/**
 * Arms the globally registered remote providers for one coroutine: without this element in the context they decline
 * (`null`), so the suite's other tests, which run concurrently in the same JVM, never see them.
 */
class RemoteHsmArm(val hsm: RemoteHsm) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<RemoteHsmArm>
}

/** Runs [block] with the remote providers armed for this [RemoteHsm]. */
suspend fun <T> RemoteHsm.armed(block: suspend () -> T): T = withContext(RemoteHsmArm(this)) { block() }

internal suspend fun armedHsm(): RemoteHsm? = currentCoroutineContext()[RemoteHsmArm]?.hsm

internal fun JsonObject.bytes(k: String) = Base64.decode(getValue(k).jsonPrimitive.content)
internal fun JsonObject.str(k: String) = getValue(k).jsonPrimitive.content
internal fun JsonObject.bool(k: String) = getValue(k).jsonPrimitive.boolean

internal val ECCurve.jcaName: String? get() = when (this) {
    ECCurve.SECP_256_R_1 -> "secp256r1"
    ECCurve.SECP_384_R_1 -> "secp384r1"
    ECCurve.SECP_521_R_1 -> "secp521r1"
    else -> null
}
internal val Digest.jcaName: String? get() = when (this) {
    Digest.SHA256 -> "SHA-256"
    Digest.SHA384 -> "SHA-384"
    Digest.SHA512 -> "SHA-512"
    else -> null
}

internal fun EcdsaPublicKey.spki(): ByteArray = toJcaPublicKey().encoded
internal fun ecPublicKeyFromSpki(spki: ByteArray) =
    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)).toPublicKey() as EcdsaPublicKey

/** Collects one-shot input, as any remote client has to before sending it. */
internal fun Sequence<ByteArray>.collect(): ByteArray = fold(ByteArray(0)) { acc, b -> acc + b }

/**
 * A provider-side request: applies the provider's own deadline ([RemoteHsm.providerTimeout]) and translates its expiry
 * into [IOException] at this boundary. Caller cancellation still wins: if the caller was cancelled, its
 * [kotlinx.coroutines.CancellationException] propagates instead.
 */
internal suspend fun RemoteHsm.providerCall(op: String, vararg fields: Pair<String, Any>): JsonObject {
    val timeout = providerTimeout ?: return call(op, *fields)
    if (!translateProviderTimeout) return withTimeout(timeout) { call(op, *fields) }
    return try {
        withTimeout(timeout) { call(op, *fields) }
    } catch (_: TimeoutCancellationException) {
        currentCoroutineContext().ensureActive()
        throw IOException("Remote HSM request timed out")
    }
}

/** A late decline: the server took the request and then answered "unsupported" (see [RemoteHsm.Fault.Unsupported]). */
private fun RemoteHsm.lateDecline(answer: JsonObject): Boolean {
    if (answer["unsupported"]?.jsonPrimitive?.boolean != true) return false
    if (lateDeclineThrows) throw UnsupportedCryptoException("remote HSM does not support this request")
    return true
}

// ---------------------------------------------------------------- operations

/** Where a provider instance finds its HSM: the coroutine-armed one ([armed]) or a fixed instance. */
typealias HsmSource = suspend () -> RemoteHsm?

/**
 * Uploads [data] to the HSM. Streaming ([RemoteHsm.streaming]): `<op>-init` (the input iterator is NOT obtained yet,
 * so a late decline or failure there still lets the next provider try), then one `<op>-update` per chunk while
 * iterating, then `<op>-final`. Otherwise one `<op>` request with the collected input.
 * Returns `null` for a late decline (see [RemoteHsm.Fault.Unsupported]) at `init` or `final`.
 */
private suspend fun RemoteHsm.upload(op: String, data: Sequence<ByteArray>, vararg fields: Pair<String, Any>): ByteArray? {
    if (!streaming) {
        val answer = providerCall(op, *fields, "data" to data.collect())
        return if (lateDecline(answer)) null else answer.bytes("value")
    }
    val init = providerCall("$op-init", *fields)
    if (lateDecline(init)) return null
    val session = init.str("session")
    for (chunk in data) providerCall("$op-update", "session" to session, "data" to chunk)
    val final = providerCall("$op-final", "session" to session)
    return if (lateDecline(final)) null else final.bytes("value")
}

/** Remote digests (SHA-2), uploaded chunk by chunk (see [RemoteHsm.streaming]). */
class RemoteDigestProvider(private val source: HsmSource) : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        val hsm = source() ?: return null
        if ("digest" !in hsm.offered) return null
        val name = digest.jcaName ?: return null
        return hsm.upload("digest", data, "alg" to name)?.also {
            check(it.size == digest.outputLength.bytes.toInt()) { "${hsm.name}: remote digest has the wrong length" }
        }
    }
    companion object {
        /** The instance that uses the coroutine-armed HSM. */
        val Armed = RemoteDigestProvider { armedHsm() }
    }
}

/** Remote HMAC (SHA-2), uploaded chunk by chunk (see [RemoteHsm.streaming]). */
class RemoteMacProvider(private val source: HsmSource) : MessageAuthenticationCodeOperationProvider {
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        val hsm = source() ?: return null
        if ("hmac" !in hsm.offered) return null
        if (mac !is HMAC) return null
        val name = "Hmac" + (mac.digest.jcaName ?: return null).replace("-", "")
        return hsm.upload("hmac", message, "alg" to name, "key" to key)?.also {
            check(it.size == mac.outputLength.bytes.toInt()) { "${hsm.name}: remote MAC has the wrong length" }
        }
    }
    companion object {
        /** The instance that uses the coroutine-armed HSM. */
        val Armed = RemoteMacProvider { armedHsm() }
    }
}

// ---------------------------------------------------------------- keys

/** An ECDSA signer whose private key lives in the [RemoteHsm] under [handle]. */
class RemoteEcdsaSigner(
    val hsm: RemoteHsm,
    val handle: String,
    override val publicKey: EcdsaPublicKey,
    override val signatureAlgorithm: EcdsaAlgorithm,
) : ExportableECDSASigner {
    override val mayRequireUserUnlock get() = false

    override suspend fun sign(data: SignatureInput): SignatureResult<*> = SignatureResult.make {
        require(data.format == null) { "pre-hashed input unsupported" }
        val alg = signatureAlgorithm.getJCASignatureInstance().algorithm
        val sig = hsm.call("sign", "handle" to handle, "alg" to alg, "data" to data.data.collect()).bytes("sig")
        signatureAlgorithm.parseJCASignature(sig)
    }

    override suspend fun keyAgreement(publicValue: KeyAgreementPublicValue.ECDH): ByteArray =
        hsm.call("ecdh", "handle" to handle, "peer" to publicValue.asPublicKey().spki()).bytes("secret")

    @SecretExposure
    override suspend fun exportPrivateKey(): EcdsaPrivateKey.WithPublicKey =
        KeyFactory.getInstance("EC")
            .generatePrivate(PKCS8EncodedKeySpec(hsm.call("export", "handle" to handle).bytes("pkcs8")))
            .toPrivateKey() as EcdsaPrivateKey.WithPublicKey
}

/**
 * Remote ephemeral key generation and key import. If the HSM answers with a key on another curve
 * ([RemoteHsm.Fault.Mismatch]), the provider fails non-fatally; with [RemoteHsm.rollbackOnDecline] it deletes the
 * key it just created first, otherwise the key is left behind on the HSM.
 */
class RemoteKeysProvider(private val source: HsmSource) : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): RemoteEcdsaSigner? {
        val hsm = source() ?: return null
        if ("generate" !in hsm.offered) return null
        val ec = config.ec.v ?: return null
        val curve = ec.curve.jcaName ?: return null
        val answer = hsm.providerCall("generate", "curve" to curve)
        val handle = answer.str("handle")
        val publicKey = ecPublicKeyFromSpki(answer.bytes("spki"))
        if (publicKey.curve != ec.curve) {
            if (hsm.rollbackOnDecline) hsm.providerCall("delete", "handle" to handle)
            throw IllegalStateException("${hsm.name} generated a key on another curve")
        }
        return RemoteEcdsaSigner(hsm, handle, publicKey, EcdsaAlgorithm(ec.digest, ec.curve))
    }

    @OptIn(SecretExposure::class)
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ): RemoteEcdsaSigner? {
        val hsm = source() ?: return null
        if ("import" !in hsm.offered) return null
        if (algorithm !is EcdsaAlgorithm || privateKey !is EcdsaPrivateKey.WithPublicKey) return null
        val publicKey = privateKey.publicKey
        if (publicKey.curve.jcaName == null) return null
        val handle = hsm.providerCall("import", "curve" to publicKey.curve.jcaName!!,
            "pkcs8" to privateKey.toJcaPrivateKey().encoded, "spki" to publicKey.spki()).str("handle")
        return RemoteEcdsaSigner(hsm, handle, publicKey, algorithm)
    }
    companion object {
        /** The instance that uses the coroutine-armed HSM. */
        val Armed = RemoteKeysProvider { armedHsm() }
    }
}

/** A verifier that verifies remotely. */
class RemoteEcdsaVerifier(
    val hsm: RemoteHsm,
    override val signatureAlgorithm: EcdsaAlgorithm,
    override val publicKey: EcdsaPublicKey,
) : EcdsaVerifier {
    override suspend fun verify(data: SignatureInput, sig: Signature): SignatureVerifier.Success {
        require(data.format == null) { "pre-hashed input unsupported" }
        val alg = signatureAlgorithm.getJCASignatureInstance().algorithm
        val valid = hsm.call("verify", "alg" to alg, "curve" to (publicKey.curve.jcaName ?: "unknown"), "spki" to publicKey.spki(),
            "data" to data.data.collect(), "sig" to sig.jcaSignatureBytes).bool("valid")
        if (!valid) throw InvalidSignature("remote HSM rejected the signature")
        return SignatureVerifier.Success
    }
}

/** Remote verification: asks the server (`supports`) before claiming the lookup. */
class RemoteVerifierProvider(private val source: HsmSource) : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        val hsm = source() ?: return null
        if ("supports" !in hsm.offered) return null
        if (algorithm !is EcdsaAlgorithm || key !is EcdsaPublicKey) return null
        val curve = key.curve.jcaName ?: return null
        if (!hsm.providerCall("supports", "curve" to curve).bool("supported")) return null
        return RemoteEcdsaVerifier(hsm, algorithm, key)
    }
    companion object {
        /** The instance that uses the coroutine-armed HSM. */
        val Armed = RemoteVerifierProvider { armedHsm() }
    }
}

/**
 * A JKS operations provider whose keys are generated on the HSM (`generate`, then `export` into the key store,
 * deleting the remote copy afterwards). Signer resolution asks the HSM (`supports`) and then delegates to
 * [SupremeJKSOperationsProvider], so faults on `supports` make `getJKSSigner` fail or decline.
 * Offered only if `"jks"` is in [RemoteHsm.offered].
 */
class RemoteJksOperationsProvider(private val source: HsmSource) : JavaKeyStoreOperationsProvider {
    override suspend fun createKeyPair(config: JKSSigningKeyConfiguration): Pair<SignatureAlgorithm, KeyPair>? {
        val hsm = source() ?: return null
        if ("jks" !in hsm.offered) return null
        val curve = ECCurve.SECP_256_R_1
        val handle = hsm.providerCall("generate", "curve" to curve.jcaName!!).str("handle")
        try {
            val exported = hsm.providerCall("export", "handle" to handle)
            val kf = KeyFactory.getInstance("EC")
            val pair = KeyPair(
                kf.generatePublic(X509EncodedKeySpec(exported.bytes("spki"))),
                kf.generatePrivate(PKCS8EncodedKeySpec(exported.bytes("pkcs8"))),
            )
            return EcdsaAlgorithm(Digest.SHA256, curve) to pair
        } finally {
            if (hsm.rollbackOnDecline) hsm.providerCall("delete", "handle" to handle)
        }
    }

    override suspend fun getJKSSigner(
        jcaPrivateKey: java.security.PrivateKey, alias: String, config: JKSSignerConfiguration, attestation: SelfAttestation,
    ): JKSSigner? {
        val hsm = source() ?: return null
        if ("jks" !in hsm.offered) return null
        if (!hsm.providerCall("supports", "curve" to "secp256r1").bool("supported")) return null
        return SupremeJKSOperationsProvider.getJKSSigner(jcaPrivateKey, alias, config, attestation)
    }
    companion object {
        /** The instance that uses the coroutine-armed HSM. */
        val Armed = RemoteJksOperationsProvider { armedHsm() }
    }
}

/**
 * Registers providers backed by this HSM directly (not armed): digest, MAC, keys, verifier and JKS operations.
 * Meant for `isolatedScenario`s, where the registry is fresh; register several HSMs to model primary/secondary.
 * Call `Signum.installSupreme()` first if the HSM should take precedence over the built-ins.
 */
fun RemoteHsm.registerAsProviders() {
    val source: HsmSource = { this }
    ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider(source))
    ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(RemoteMacProvider(source))
    ServiceLoader.register<InMemoryKeysProvider>(RemoteKeysProvider(source))
    ServiceLoader.register<SignatureVerifierProvider>(RemoteVerifierProvider(source))
    ServiceLoader.register<JavaKeyStoreOperationsProvider>(RemoteJksOperationsProvider(source))
}

/** Registers the remote providers once per JVM, after Supreme's built-ins, so that they are tried first when armed. */
object RemoteProviders {
    private val installed by lazy {
        Signum.installSupreme()
        ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider.Armed)
        ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(RemoteMacProvider.Armed)
        ServiceLoader.register<InMemoryKeysProvider>(RemoteKeysProvider.Armed)
        ServiceLoader.register<SignatureVerifierProvider>(RemoteVerifierProvider.Armed)
        ServiceLoader.register<JavaKeyStoreOperationsProvider>(RemoteJksOperationsProvider.Armed)
    }
    fun install() = installed
}
