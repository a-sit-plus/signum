package at.asitplus.signum.supreme.sign.mldsa

import at.asitplus.signum.Signum
import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.makeVerifier
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignature
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import at.asitplus.signum.indispensable.sign.verify
import at.asitplus.signum.supreme.installSupremeMlDsa
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.bind
import io.kotest.property.arbitrary.byte
import io.kotest.property.arbitrary.byteArray
import io.kotest.property.arbitrary.filter
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.nonNegativeInt
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Random messages of up to 4 KiB. */
private val messages = Arb.byteArray(Arb.int(0..4096), Arb.byte())

/** A bit position, reduced modulo the size of what it flips. */
private val bitPositions = Arb.nonNegativeInt()

private fun ByteArray.withBitFlipped(position: Int) = copyOf().also {
    val bit = position % (size * 8)
    it[bit / 8] = (it[bit / 8].toInt() xor (1 shl (bit % 8))).toByte()
}

/** One ephemeral signer per parameter set, created on first use and shared by its (concurrently running) tests. */
private class SharedSigner(private val set: MlDsaParameterSet) {
    private val mutex = Mutex()
    private var signer: Signer? = null
    suspend fun get(): Signer = mutex.withLock { signer ?: Signer.Ephemeral { mlDsa { parameterSet = set } }.also { signer = it } }
}

/** Ephemeral ML-DSA signing and verification over wide input spaces, on every target. */
val MlDsaSignaturePropertyTest by matrixSuite {
    Signum.installSupremeMlDsa()

    data("ephemeral signers", MlDsaParameterSet.entries, nameFn = { it.jcaName }) - { set ->
        val shared = SharedSigner(set)

        property("signatures of random messages verify", messages, iterations = 32, nameFn = { "${it.size}-byte message" }) test { message ->
            val signer = shared.get()
            signer.makeVerifier().verify(message, signer.sign(message).signature) shouldBe SignatureVerifier.Success
        }

        property(
            "a bit flip anywhere in the signature fails verification",
            Arb.bind(messages, bitPositions, ::Pair),
            iterations = 32,
            nameFn = { (message, position) -> "${message.size}-byte message, bit position $position" },
        ) test { (message, position) ->
            val signer = shared.get()
            val signature = (signer.sign(message).signature as MlDsaSignature).rawBytes
            shouldThrow<InvalidSignature> {
                signer.makeVerifier().verify(message, MlDsaSignature(signature.withBitFlipped(position)))
            }
        }

        // The last k bytes of the hint encoding count the hints per row; a count above ω is malformed (FIPS 204
        // Algorithm 21). Random bit flips only sometimes hit this, and the JDK's ML-DSA throws on it instead of
        // returning false.
        test("a malformed hint encoding fails verification") {
            val signer = shared.get()
            val message = byteArrayOf(1, 2, 3)
            val signature = (signer.sign(message).signature as MlDsaSignature).rawBytes
            val malformed = signature.copyOf().also { it[it.lastIndex] = 0xFF.toByte() }
            shouldThrow<InvalidSignature> { signer.makeVerifier().verify(message, MlDsaSignature(malformed)) }
        }

        property(
            "a bit flip anywhere in the message fails verification",
            Arb.bind(messages.filter { it.isNotEmpty() }, bitPositions, ::Pair),
            iterations = 32,
            nameFn = { (message, position) -> "${message.size}-byte message, bit position $position" },
        ) test { (message, position) ->
            val signer = shared.get()
            val signature = signer.sign(message).signature
            shouldThrow<InvalidSignature> { signer.makeVerifier().verify(message.withBitFlipped(position), signature) }
        }

        property(
            "signatures of the wrong length fail verification",
            Arb.int(0..2 * set.signatureLength.bytes.toInt()).filter { it != set.signatureLength.bytes.toInt() },
            iterations = 32,
            nameFn = { "$it bytes" },
        ) test { length ->
            val signer = shared.get()
            shouldThrow<InvalidSignature> { signer.makeVerifier().verify(byteArrayOf(1, 2, 3), MlDsaSignature(ByteArray(length))) }
        }
    }
}
