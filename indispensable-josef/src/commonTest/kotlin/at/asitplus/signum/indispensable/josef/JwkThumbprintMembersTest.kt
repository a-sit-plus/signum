package at.asitplus.signum.indispensable.josef

import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.assertions.throwables.shouldThrow

/** A JWK Thumbprint hashes the required members (RFC 7638 Section 3.2); a key without one of them has none. */
val JwkThumbprintMembersTest by matrixSuite {
    listOf(
        "an EC key without y" to JsonWebKey(type = JwkType.EC, curve = JwkCurve.P256, x = ByteArray(32) { 1 }),
        "an EC key without crv" to JsonWebKey(type = JwkType.EC, x = ByteArray(32) { 1 }, y = ByteArray(32) { 2 }),
        "an RSA key without e" to JsonWebKey(type = JwkType.RSA, n = ByteArray(256) { 1 }),
        "a symmetric key without k" to JsonWebKey(type = JwkType.SYM),
    ).asData(nameFn = { "Thumbprinting ${it.first} fails" }) test { (_, key) ->
        shouldThrow<IllegalArgumentException> { key.jwkThumbprint }
    }
}
