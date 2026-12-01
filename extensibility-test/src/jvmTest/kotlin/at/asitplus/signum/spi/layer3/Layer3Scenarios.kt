package at.asitplus.signum.spi.layer3

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.DigestOperationProvider
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.supreme.installSupreme
import kotlinx.coroutines.runBlocking

/** Test-only service interface for C5. */
interface C5Service {
    fun probe(): Int?
}

private object InterruptingProvider : C5Service {
    override fun probe(): Int? = throw InterruptedException("simulated interrupt")
}

/** A third-party digest override with a recognisable result. */
private object ThirdPartyDigestProvider : DigestOperationProvider {
    override suspend fun doDigest(digest: Digest, data: Sequence<ByteArray>): ByteArray? = ByteArray(32) { 7 }
}

private fun hex(b: ByteArray) = b.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }

private fun sha256abc(): String = try {
    hex(runBlocking { Digest.SHA256.digest("abc".encodeToByteArray()) })
} catch (e: Throwable) {
    e::class.simpleName!!
}

/** Entry point of all Layer 3 scenarios; each runs in its own JVM and prints a single result line. */
object Layer3Scenarios {
    @JvmStatic
    fun main(args: Array<String>) {
        when (args[0]) {
            "P4-before" -> {
                ServiceLoader.register<DigestOperationProvider>(ThirdPartyDigestProvider)
                Signum.installSupreme()
                println("sha256(abc)=" + sha256abc())
            }

            "P4-after" -> {
                Signum.installSupreme()
                ServiceLoader.register<DigestOperationProvider>(ThirdPartyDigestProvider)
                Signum.installSupreme() // idempotent: must not re-register built-ins on top of the override
                println("sha256(abc)=" + sha256abc())
            }

            "P6" -> println("sha256(abc)=" + sha256abc())

            "C5" -> {
                ServiceLoader.register<C5Service>(InterruptingProvider)
                val thrown = try {
                    val _ = ServiceLoader.load<C5Service>().get("probe") { probe() }
                    "none"
                } catch (t: Throwable) {
                    t::class.java.name
                }
                println("thrown=$thrown")
            }

            else -> error("unknown scenario ${args[0]}")
        }
    }
}
