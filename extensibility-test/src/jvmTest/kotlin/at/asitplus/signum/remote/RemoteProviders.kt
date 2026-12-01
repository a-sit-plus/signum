package at.asitplus.signum.remote

import at.asitplus.signum.ProviderOperationFailed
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
 * into [ProviderOperationFailed] at this boundary. Caller cancellation still wins: if the caller was cancelled, its
 * [kotlinx.coroutines.CancellationException] propagates instead.
 */
internal suspend fun RemoteHsm.providerCall(op: String, vararg fields: Pair<String, Any>): JsonObject {
    val timeout = providerTimeout ?: return call(op, *fields)
    if (!translateProviderTimeout) return withTimeout(timeout) { call(op, *fields) }
    return try {
        withTimeout(timeout) { call(op, *fields) }
    } catch (_: TimeoutCancellationException) {
        currentCoroutineContext().ensureActive()
        throw ProviderOperationFailed("remote $op", "RemoteHsm", "timeout")
    }
}

/** A late decline: the server took the request and then answered "unsupported" (see [RemoteHsm.Fault.Unsupported]). */
private fun RemoteHsm.lateDecline(answer: JsonObject): Boolean {
    if (answer["unsupported"]?.jsonPrimitive?.boolean != true) return false
    if (lateDeclineThrows) throw UnsupportedCryptoException("remote HSM does not support this request")
    return true
}

// ---------------------------------------------------------------- operations

/** Remote digests (SHA-2). */
object RemoteDigestProvider : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        val hsm = armedHsm() ?: return null
        if ("digest" !in hsm.offered) return null
        val name = digest.jcaName ?: return null
        val answer = hsm.providerCall("digest", "alg" to name, "data" to data.collect())
        if (hsm.lateDecline(answer)) return null
        return answer.bytes("value").also {
            check(it.size == digest.outputLength.bytes.toInt()) { "remote digest has the wrong length" }
        }
    }
}

/** Remote HMAC (SHA-2). */
object RemoteMacProvider : MessageAuthenticationCodeOperationProvider {
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        val hsm = armedHsm() ?: return null
        if ("hmac" !in hsm.offered) return null
        if (mac !is HMAC) return null
        val name = "Hmac" + (mac.digest.jcaName ?: return null).replace("-", "")
        val answer = hsm.providerCall("hmac", "alg" to name, "key" to key, "data" to message.collect())
        if (hsm.lateDecline(answer)) return null
        return answer.bytes("value").also {
            check(it.size == mac.outputLength.bytes.toInt()) { "remote MAC has the wrong length" }
        }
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

/** Remote ephemeral key generation and key import (shape S1: `suspend`, fail-fast). */
object RemoteKeysProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): RemoteEcdsaSigner? {
        val hsm = armedHsm() ?: return null
        if ("generate" !in hsm.offered) return null
        if (config.keyAgreement && !hsm.ecdh) return null // declines on the ECDH intent before generating
        val ec = config.ec.v ?: return null
        val curve = ec.curve.jcaName ?: return null
        val answer = hsm.providerCall("generate", "curve" to curve)
        val publicKey = ecPublicKeyFromSpki(answer.bytes("spki"))
        check(publicKey.curve == ec.curve) { "remote HSM generated a key on another curve" }
        return RemoteEcdsaSigner(hsm, answer.str("handle"), publicKey, EcdsaAlgorithm(ec.digest, ec.curve))
    }

    @OptIn(SecretExposure::class)
    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration
    ): RemoteEcdsaSigner? {
        val hsm = armedHsm() ?: return null
        if ("import" !in hsm.offered) return null
        if (config.keyAgreement && !hsm.ecdh) return null // declines on the ECDH intent before importing
        if (algorithm !is EcdsaAlgorithm || privateKey !is EcdsaPrivateKey.WithPublicKey) return null
        val publicKey = privateKey.publicKey
        if (publicKey.curve.jcaName == null) return null
        val handle = hsm.providerCall("import", "curve" to publicKey.curve.jcaName!!,
            "pkcs8" to privateKey.toJcaPrivateKey().encoded, "spki" to publicKey.spki()).str("handle")
        return RemoteEcdsaSigner(hsm, handle, publicKey, algorithm)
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

/** Remote verification (shape S1: `suspend`, asks the server before claiming the lookup). */
object RemoteVerifierProvider : SignatureVerifierProvider {
    override suspend fun verifierFor(algorithm: SignatureAlgorithm, key: PublicKey, config: VerifierConfiguration): SignatureVerifier? {
        val hsm = armedHsm() ?: return null
        if ("supports" !in hsm.offered) return null
        if (algorithm !is EcdsaAlgorithm || key !is EcdsaPublicKey) return null
        val curve = key.curve.jcaName ?: return null
        if (!hsm.providerCall("supports", "curve" to curve).bool("supported")) return null
        return RemoteEcdsaVerifier(hsm, algorithm, key)
    }
}

/** Registers the remote providers once per JVM, after Supreme's built-ins, so that they are tried first when armed. */
object RemoteProviders {
    private val installed by lazy {
        Signum.installSupreme()
        ServiceLoader.register<DigestOperationProvider>(RemoteDigestProvider)
        ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(RemoteMacProvider)
        ServiceLoader.register<InMemoryKeysProvider>(RemoteKeysProvider)
        ServiceLoader.register<SignatureVerifierProvider>(RemoteVerifierProvider)
    }
    fun install() = installed
}
