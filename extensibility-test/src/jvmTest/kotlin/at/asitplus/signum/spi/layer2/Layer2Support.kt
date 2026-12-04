package at.asitplus.signum.spi.layer2

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.indispensable.SourceRepresentationStorage
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.kdf.KDF
import at.asitplus.signum.indispensable.kdf.KDFOperationProvider
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCode
import at.asitplus.signum.indispensable.mac.MessageAuthenticationCodeOperationProvider
import at.asitplus.signum.indispensable.misc.bit
import at.asitplus.signum.indispensable.misc.BitLength
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.InMemorySignerConfiguration
import at.asitplus.signum.indispensable.sign.InMemoryKeysProvider
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.remote.RemoteProviders
import at.asitplus.signum.supreme.sign.SupremeJVMInMemoryKeysProvider
import com.ionspin.kotlin.bignum.integer.BigInteger
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.io.encoding.Base64

// ---------------------------------------------------------------------------------------------------------------
// These providers decline unless armed in the current test's coroutine context.

class Scenario {
    var onCall: (suspend () -> Unit)? = null
    var digestResult: ((Sequence<ByteArray>) -> ByteArray?)? = null
    var offerSigningOnlyKey = false
    /** How often a gated provider was invoked for this scenario. */
    val calls = AtomicInteger()
}

class ScenarioArm(val scenario: Scenario) : AbstractCoroutineContextElement(Key) {
    companion object Key : CoroutineContext.Key<ScenarioArm>
}

/** Arms the gated providers for [block]. */
suspend fun <T> Scenario.armed(block: suspend () -> T): T = withContext(ScenarioArm(this)) { block() }

internal suspend fun armedScenario(): Scenario? = currentCoroutineContext()[ScenarioArm]?.scenario

// ---------------------------------------------------------------------------------------------------------------
// Gated providers (registered once)
// ---------------------------------------------------------------------------------------------------------------

object GatedDigestProvider : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? {
        val s = armedScenario() ?: return null
        s.calls.incrementAndGet()
        s.onCall?.invoke()
        return s.digestResult?.invoke(data)
    }
}

object GatedMacProvider : MessageAuthenticationCodeOperationProvider {
    override suspend fun doMAC(mac: MessageAuthenticationCode, key: ByteArray, message: Sequence<ByteArray>): ByteArray? {
        val s = armedScenario() ?: return null
        s.calls.incrementAndGet()
        s.onCall?.invoke()
        return null
    }
}

private object GatedKdfProvider : KDFOperationProvider {
    override suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray? {
        armedScenario()?.onCall?.invoke()
        return null
    }
}

private object SigningOnlyProvider : InMemoryKeysProvider {
    override suspend fun makeEphemeralSigner(config: EphemeralSignerConfiguration): Signer.WithExportableKey? = null

    override suspend fun createSignerForKey(
        algorithm: SignatureAlgorithm, privateKey: PrivateKey.WithPublicKey, config: InMemorySignerConfiguration,
    ): Signer.WithExportableKey? {
        val scenario = armedScenario()?.takeIf { it.offerSigningOnlyKey } ?: return null
        val signer = SupremeJVMInMemoryKeysProvider.createSignerForKey(algorithm, privateKey, config) ?: return null
        scenario.calls.incrementAndGet()
        return object : Signer.WithExportableKey by signer {}
    }
}

object Layer2Providers {
    private val installed by lazy {
        RemoteProviders.install() // also installs Supreme; the remote providers sit below ours
        ServiceLoader.register<DigestOperationProvider>(GatedDigestProvider)
        ServiceLoader.register<MessageAuthenticationCodeOperationProvider>(GatedMacProvider)
        ServiceLoader.register<KDFOperationProvider>(GatedKdfProvider)
        ServiceLoader.register<InMemoryKeysProvider>(SigningOnlyProvider)
    }
    fun install() = installed
}

// ---------------------------------------------------------------------------------------------------------------
// Inputs that no provider understands, so that the built-ins decline as well
// ---------------------------------------------------------------------------------------------------------------

object UnknownTestDigest : Digest {
    override val name = "layer2-unknown-digest"
    override val inputBlockSize: BitLength = 512.bit
    override val outputLength: BitLength = 256.bit
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun toString() = name
}

object UnknownTestMac : MessageAuthenticationCode {
    override val outputLength: BitLength = 256.bit
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun toString() = "layer2-unknown-mac"
}

/** A third-party private key with a naive `toString`, as Signum cannot control it. */
class NaivePrivateKey(val secret: BigInteger, override val publicKey: PublicKey) : PrivateKey.WithPublicKey {
    override val sourceRepresentation = SourceRepresentationStorage()
    override fun toString() = "NaivePrivateKey(secret=$secret)"
}

// ---------------------------------------------------------------------------------------------------------------
// Input sequences
// ---------------------------------------------------------------------------------------------------------------

/** A sequence over a shared stream: every iteration continues where the previous one stopped (like `InputStream`-backed input). */
class StreamSequence(bytes: ByteArray, private val chunk: Int) : Sequence<ByteArray> {
    private val stream = ByteArrayInputStream(bytes)
    val iterations = AtomicInteger()
    override fun iterator(): Iterator<ByteArray> {
        iterations.incrementAndGet()
        return generateSequence {
            val buf = ByteArray(chunk)
            val n = stream.read(buf)
            if (n <= 0) null else buf.copyOf(n)
        }.iterator()
    }
}

/** A re-iterable sequence that counts how often iteration started, i.e. how many providers consumed it. */
class CountingSequence(private val chunks: List<ByteArray>) : Sequence<ByteArray> {
    val iterations = AtomicInteger()
    override fun iterator(): Iterator<ByteArray> { iterations.incrementAndGet(); return chunks.iterator() }
}

// ---------------------------------------------------------------------------------------------------------------
// Canary scanning
// ---------------------------------------------------------------------------------------------------------------

object Canary {
    /** A recognizable P-256 scalar (< group order). */
    val scalar: BigInteger = BigInteger.parseString("deadbeefcafebabe0123456789abcdef0fedcba9876543210f1e2d3c4b5a6978", 16)
    const val token = "CANARY-TOKEN-7f3a9c1e"

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** Renderings of [bytes] as hex and Base64 (standard and URL-safe). */
    fun needles(label: String, bytes: ByteArray): Map<String, String> = mapOf(
        "$label/hex" to hex(bytes),
        "$label/base64" to Base64.encode(bytes),
        "$label/base64url" to Base64.UrlSafe.encode(bytes),
    )

    fun needles(label: String, value: BigInteger): Map<String, String> {
        val bytes = value.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
        return needles(label, bytes) + mapOf("$label/decimal" to value.toString(10), "$label/hex-nolead" to value.toString(16))
    }

    private fun graph(root: Throwable): List<Throwable> {
        val seen = java.util.IdentityHashMap<Throwable, Boolean>()
        val out = mutableListOf<Throwable>()
        fun walk(t: Throwable?) {
            if (t == null || seen.put(t, true) != null) return
            out += t
            walk(t.cause)
            t.suppressed.forEach(::walk)
        }
        walk(root)
        return out
    }

    /** Hits as `"<needle name>"`; searched are message and `toString()` of the whole cause/suppressed graph. */
    fun scan(root: Throwable, needles: Map<String, String>): Set<String> =
        scanText(graph(root).flatMap { listOf(it.message ?: "", it.toString()) }.joinToString("\n"), needles)

    fun scanText(text: String, needles: Map<String, String>): Set<String> {
        val squashed = text.lowercase().filter { !it.isWhitespace() && it != ':' && it != '-' && it != ',' }
        return needles.filter { (_, v) ->
            text.contains(v) || squashed.contains(v.lowercase().filter { !it.isWhitespace() })
        }.keys
    }
}
