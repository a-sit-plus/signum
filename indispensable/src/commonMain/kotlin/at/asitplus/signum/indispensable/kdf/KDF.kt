package at.asitplus.signum.indispensable.kdf

import at.asitplus.signum.ServiceLoader
import at.asitplus.signum.Signum
import at.asitplus.signum.indispensable.installIndispensable
import at.asitplus.signum.indispensable.misc.BitLength


/** A key derivation function. */
interface KDF {
    companion object {
        init { Signum.installIndispensable() }
    }
}

// @Service
/** Provider contract for performing key derivation. */
interface KDFOperationProvider {
    /** Derives the key or declines with null or [at.asitplus.signum.UnsupportedCryptoException]. Other exceptions propagate. */
    suspend fun deriveKey(kdf: KDF, salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray?
}

/**
 * Derives a key using the specified [KDF] implementation.
 *
 * @param salt the salt to use
 * @param ikm the input key material
 * @param derivedKeyLength the length of the derived key
 */
suspend fun KDF.deriveKey(salt: ByteArray, ikm: ByteArray, derivedKeyLength: BitLength): ByteArray =
    ServiceLoader.load<KDFOperationProvider>().get(this) {
        deriveKey(it, salt, ikm, derivedKeyLength)
    }
