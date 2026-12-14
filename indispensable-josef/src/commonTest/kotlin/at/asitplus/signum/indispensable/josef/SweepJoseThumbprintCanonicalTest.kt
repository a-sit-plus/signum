// Target: indispensable-josef, src/commonTest/kotlin/at/asitplus/signum/indispensable/josef/
package at.asitplus.signum.indispensable.josef

import at.asitplus.catchingUnwrapped
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe

private fun sweepHex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

/**
 * The manual (indispensable-josef.md, "Thumbprints") promises "the same key always has the same thumbprint". RFC 7518
 * Section 6.2.1.2/6.2.1.3 require full-length EC coordinates and Section 6.3.1 minimal-length RSA integers, and RFC 7638
 * hashes those canonical forms. Today `toPublicKey()` accepts padded encodings, the decoded key retains the padded JWK,
 * and `jsonWebKey.jwkThumbprint` hashes the padding: one key, many thumbprints (RSA: unboundedly many).
 */
val SweepJoseThumbprintCanonicalTest by matrixSuite {
    // P-256 base point G: a valid public key.
    val gx = sweepHex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
    val gy = sweepHex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
    val ecCanonical = JsonWebKey(type = JwkType.EC, curve = JwkCurve.P256, x = gx, y = gy)

    // Any odd modulus with e < n constructs an RsaPublicKey.
    val n = ByteArray(256) { 0xC5.toByte() }
    val e = byteArrayOf(0x01, 0x00, 0x01)
    val rsaCanonical = JsonWebKey(type = JwkType.RSA, n = n, e = e)

    listOf(
        Triple("EC x with a leading zero octet", ecCanonical, ecCanonical.copy(x = byteArrayOf(0) + gx)),
        Triple("EC y with 32 leading zero octets", ecCanonical, ecCanonical.copy(y = ByteArray(32) + gy)),
        Triple("RSA n with a leading zero octet", rsaCanonical, rsaCanonical.copy(n = byteArrayOf(0) + n)),
        Triple("RSA e with leading zero octets", rsaCanonical, rsaCanonical.copy(e = byteArrayOf(0, 0) + e)),
    ).asData(nameFn = { "A JWK with ${it.first} is rejected or thumbprints like the canonical key" }) test { (_, canonical, padded) ->
        val canonicalKey = canonical.toPublicKey()
        val paddedKey = catchingUnwrapped { padded.toPublicKey() }.getOrNull()
        if (paddedKey != null) {
            paddedKey shouldBe canonicalKey // holds today: the keys are equal
            // Fails today: the retained, padded JWK hashes to a different RFC 7638 thumbprint.
            paddedKey.jsonWebKey.jwkThumbprint shouldBe canonicalKey.jsonWebKey.jwkThumbprint
        }
    }
}
