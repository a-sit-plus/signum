package at.asitplus.signum.contract.factories

import at.asitplus.signum.indispensable.getJCASignatureInstance
import at.asitplus.signum.indispensable.jcaSignatureBytes
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.toJcaPublicKey
import at.asitplus.signum.indispensable.toPrivateKey
import at.asitplus.signum.remote.RemoteHsm
import at.asitplus.signum.test.isolatedScenario
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.FileInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.time.Duration.Companion.seconds

/** Upper bound for a single await inside a scenario. */
internal val STEP_TIMEOUT = 10.seconds

/**
 * Runs a scenario method in a fresh class loader (fresh provider registry) on a daemon thread, bounded in time, so that
 * a factory that blocks or hangs fails the test instead of stalling the run.
 */
internal fun runIsolated(scenarioClass: Class<*>, method: String, vararg arguments: String) {
    val task = FutureTask<Unit>(Callable { isolatedScenario(scenarioClass, method, *arguments) })
    Thread(task, "factories-$method").apply { isDaemon = true }.start()
    try {
        task.get(90, TimeUnit.SECONDS)
    } catch (failure: TimeoutException) {
        throw AssertionError("$method ${arguments.toList()} did not finish in time", failure)
    } catch (failure: ExecutionException) {
        throw failure.cause ?: failure
    } finally {
        val _ = task.cancel(true)
    }
}

/** Body of a scenario: blocking on the scenario thread, but bounded. */
internal fun scenario(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

/** Runs [block] with fresh HSMs named [names] (in that order), closing them afterwards. */
internal inline fun <T> withHsms(vararg names: String, block: (List<RemoteHsm>) -> T): T {
    val hsms = names.map { RemoteHsm(it) }
    try {
        return block(hsms)
    } finally {
        hsms.forEach { it.close() }
    }
}

/** A fresh P-256 key, created with the JCA (so no Signum provider is involved). */
internal fun jcaP256Key(): EcdsaPrivateKey.WithPublicKey =
    KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
        .private.toPrivateKey() as EcdsaPrivateKey.WithPublicKey

internal val P256_SHA256 = EcdsaAlgorithm.withSHA256

/** Signs [data] with [signer] and checks the signature independently, with the JCA. */
internal suspend fun signsVerifiably(signer: Signer, data: ByteArray = "contract test payload".encodeToByteArray()) {
    val signature = signer.sign(data).signature
    val jca = signer.signatureAlgorithm.getJCASignatureInstance().apply {
        initVerify(signer.publicKey.toJcaPublicKey())
        update(data)
    }
    jca.verify(signature.jcaSignatureBytes) shouldBe true
}

/** A temporary directory for key store files, removed afterwards. */
internal inline fun <T> withTempDir(block: (Path) -> T): T {
    val dir = Files.createTempDirectory("signum-factories")
    try {
        return block(dir)
    } finally {
        val _ = dir.toFile().deleteRecursively()
    }
}

/** The aliases stored in the PKCS#12 file at [file], read with the JCA (empty if the file does not exist). */
internal fun aliasesInFile(file: Path, password: CharArray): Set<String> {
    if (!Files.exists(file) || Files.size(file) == 0L) return emptySet()
    return KeyStore.getInstance("pkcs12").run {
        FileInputStream(file.toFile()).use { load(it, password) }
        aliases().toList().toSet()
    }
}
