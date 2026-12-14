package at.asitplus.signum.indispensable.josef

import at.asitplus.signum.SignumInternals
import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.rethrowingAs
import kotlinx.serialization.SerializationException

/**
 * Runs [block], a step of decoding a received JOSE structure, and turns what it throws into a
 * [SerializationException] with the original as its cause. A [SerializationException] and an
 * [UnsupportedCryptoException] pass unchanged; fatal errors and cancellation propagate.
 */
@OptIn(SignumInternals::class)
internal inline fun <T> joseDecodingStep(what: String, block: () -> T): T =
    rethrowingAs<SerializationException, T>({ SerializationException("Malformed $what: ${it.message}", it) }, block)
