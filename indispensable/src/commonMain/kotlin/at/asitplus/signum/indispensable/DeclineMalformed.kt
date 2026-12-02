package at.asitplus.signum.indispensable

import at.asitplus.awesn1.Asn1Exception
import at.asitplus.signum.UnsupportedCryptoException

/**
 * Decodes a public value whose format the calling built-in codec has recognised. A malformed payload never yields
 * `null` (which would read as "not mine"); it throws [UnsupportedCryptoException] with the parser failure as cause.
 * The registry treats that as a decline, so that another provider can still recover the value, and otherwise the
 * lookup fails or keeps the value as an unknown one with its original encoding.
 *
 * @param what a short, safe description of the recognised value, such as `"ECDSA signature"`
 */
internal inline fun <T> declineMalformed(what: String, decode: () -> T): T = try {
    decode()
} catch (e: Asn1Exception) {
    throw UnsupportedCryptoException("Malformed $what: ${e.message}", e)
} catch (e: IllegalArgumentException) {
    throw UnsupportedCryptoException("Malformed $what: ${e.message}", e)
}

/**
 * Like [declineMalformed], for confidential input: the thrown [UnsupportedCryptoException] carries only [what], never
 * the parser's message or cause, which may render private key material.
 */
internal inline fun <T> declineMalformedPrivateKey(what: String, decode: () -> T): T = try {
    decode()
} catch (_: Asn1Exception) {
    throw UnsupportedCryptoException("Malformed $what")
} catch (_: IllegalArgumentException) {
    throw UnsupportedCryptoException("Malformed $what")
} catch (_: UnsupportedCryptoException) {
    throw UnsupportedCryptoException("Malformed or unsupported $what")
}
