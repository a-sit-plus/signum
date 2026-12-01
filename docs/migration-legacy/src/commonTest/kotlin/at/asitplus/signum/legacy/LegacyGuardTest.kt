package at.asitplus.signum.legacy

import at.asitplus.KmmResult
import at.asitplus.signum.indispensable.CryptoPublicKey
import at.asitplus.signum.indispensable.asn1.Asn1Element
import at.asitplus.signum.supreme.sign.Signer
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.test.runTest
import kotlin.test.Test

/**
 * Guards against the legacy build resolving the in-tree (current) Signum instead of the released 3.26.0 / 0.16.0.
 * Neither a `KmmResult`-returning `Signer.Ephemeral` nor the `at.asitplus.signum.indispensable.asn1` package exist
 * in Signum 4 / Supreme 1 (not even as deprecated aliases), so this file only compiles against the legacy artifacts.
 */
class LegacyGuardTest {
    @Test
    fun legacyApiIsResolved() = runTest {
        val result: KmmResult<Signer> = Signer.Ephemeral { ec { } }
        val publicKey = result.getOrThrow().publicKey
        publicKey.shouldBeInstanceOf<CryptoPublicKey.EC>()
        publicKey.encodeToTlv().shouldBeInstanceOf<Asn1Element>()
    }
}
